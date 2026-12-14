#!/usr/bin/env python3
"""
BM25 Knowledge Retrieval Component
Provides lexical retrieval from vulnerability knowledge base with
dynamic query construction from predicted CWEs and CWE-aware filtering/boosting.
"""

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional, Set
import typer

try:
    from src.retrieval.cwe_hierarchy import (
        get_cwe_distance,
        get_match_type,
        calculate_hierarchical_boost,
        normalize_cwe_id
    )
except ImportError:
    try:
        from retrieval.cwe_hierarchy import (
            get_cwe_distance,
            get_match_type,
            calculate_hierarchical_boost,
            normalize_cwe_id
        )
    except ImportError:
        from cwe_hierarchy import (
            get_cwe_distance,
            get_match_type,
            calculate_hierarchical_boost,
            normalize_cwe_id
        )

try:
    from rank_bm25 import BM25Okapi
except ImportError:
    # Pure Python implementation of Robertson & Zaragoza's BM25Okapi algorithm
    class BM25Okapi:
        def __init__(self, corpus: List[List[str]], k1: float = 1.5, b: float = 0.75):
            self.k1 = k1
            self.b = b
            self.corpus = corpus
            self.corpus_size = len(corpus)
            self.doc_lengths = [len(doc) for doc in corpus]
            self.avgdl = sum(self.doc_lengths) / self.corpus_size if self.corpus_size > 0 else 1.0
            
            # Precompute document term frequencies and document frequencies
            self.doc_freqs: List[Dict[str, int]] = []
            self.df: Dict[str, int] = {}
            for doc in corpus:
                counts = Counter(doc)
                self.doc_freqs.append(counts)
                for term in counts.keys():
                    self.df[term] = self.df.get(term, 0) + 1
                    
            # Precompute Robertson-Spärck Jones IDF
            self.idf: Dict[str, float] = {}
            for term, freq in self.df.items():
                self.idf[term] = math.log((self.corpus_size - freq + 0.5) / (freq + 0.5) + 1.0)

        def get_scores(self, query: List[str]) -> List[float]:
            scores = [0.0] * self.corpus_size
            for term in query:
                if term not in self.idf:
                    continue
                idf_val = self.idf[term]
                for i, doc_len in enumerate(self.doc_lengths):
                    if doc_len == 0:
                        continue
                    tf = self.doc_freqs[i].get(term, 0)
                    if tf == 0:
                        continue
                    denom = tf + self.k1 * (1.0 - self.b + self.b * (doc_len / self.avgdl))
                    scores[i] += idf_val * (tf * (self.k1 + 1.0)) / denom
            return scores

app = typer.Typer()

# C/common programming keywords and boilerplate to suppress when extracting code tokens
COMMON_CODE_STOPWORDS: Set[str] = {
    "include", "define", "ifdef", "ifndef", "endif", "stdio", "stdlib", "string",
    "unistd", "sys", "int", "char", "void", "float", "double", "long", "short",
    "unsigned", "signed", "struct", "enum", "typedef", "return", "const", "static",
    "sizeof", "argc", "argv", "main", "null", "true", "false", "printf", "fprintf",
    "for", "while", "do", "if", "else", "switch", "case", "default", "break", "continue"
}


def load_knowledge_base(kb_path: Path) -> Tuple[List[Dict[str, Any]], List[List[str]]]:
    """
    Load knowledge base from JSONL file and prepare tokenized corpus for BM25.
    
    Args:
        kb_path: Path to knowledge base JSONL file
        
    Returns:
        Tuple of (knowledge_items, tokenized_corpus)
    """
    knowledge_items = []
    corpus = []
    
    if not kb_path.exists():
        return [], []

    with open(kb_path, 'r', encoding='utf-8') as f:
        for line in f:
            line_str = line.strip()
            if not line_str:
                continue
            item = json.loads(line_str)
            knowledge_items.append(item)
            
            # Create searchable text from all relevant semantic and metadata fields
            searchable_parts = []
            
            if "functional_semantics" in item and isinstance(item["functional_semantics"], dict):
                fs = item["functional_semantics"]
                searchable_parts.append(fs.get("abstract_purpose", ""))
                searchable_parts.append(fs.get("detailed_behavior", ""))
            
            if "cve_description" in item:
                searchable_parts.append(item.get("cve_description", ""))
                
            if "vulnerability_causes" in item and isinstance(item["vulnerability_causes"], dict):
                vc = item["vulnerability_causes"]
                searchable_parts.append(vc.get("triggering_action", ""))
                searchable_parts.append(vc.get("abstract_cause", ""))
                searchable_parts.append(vc.get("detailed_cause", ""))
                
            if "fixing_solution" in item and isinstance(item["fixing_solution"], dict):
                fix = item["fixing_solution"]
                searchable_parts.append(fix.get("general_solution", ""))
                searchable_parts.append(fix.get("patch_description", ""))
                searchable_parts.append(fix.get("code_change_pattern", ""))

            if "cwe" in item and isinstance(item["cwe"], dict):
                cwe = item["cwe"]
                if cwe.get("id"):
                    searchable_parts.append(cwe["id"])
                if cwe.get("name"):
                    searchable_parts.append(cwe["name"])

            if "metadata" in item and isinstance(item["metadata"], dict):
                tags = item["metadata"].get("tags", [])
                if isinstance(tags, list):
                    searchable_parts.extend([str(t) for t in tags])

            searchable_text = " ".join([p for p in searchable_parts if p])
            # Tokenize for BM25 (lowercase alphanumeric words)
            tokens = re.findall(r'\b[a-zA-Z0-9_\-]+\b', searchable_text.lower())
            corpus.append(tokens)
    
    return knowledge_items, corpus


def extract_code_keywords(source_code: str, max_tokens: int = 40) -> List[str]:
    """
    Extract salient code tokens (function names, identifiers) while filtering stopwords.
    """
    raw_tokens = re.findall(r'\b[a-zA-Z_][a-zA-Z0-9_]{2,}\b', source_code.lower())
    filtered = [t for t in raw_tokens if t not in COMMON_CODE_STOPWORDS]
    # Frequency ranking
    freq: Dict[str, int] = {}
    for t in filtered:
        freq[t] = freq.get(t, 0) + 1
    sorted_tokens = sorted(freq.keys(), key=lambda t: freq[t], reverse=True)
    return sorted_tokens[:max_tokens]


def build_retrieval_query(
    source_code: str,
    predicted_cwes: List[Dict[str, Any]],
    include_code_tokens: bool = True,
    max_code_tokens: int = 30
) -> str:
    """
    Dynamically build an enriched retrieval query from source code and predicted CWEs.
    
    Combines:
    1. Predicted CWE IDs and names (repeated according to confidence to boost term frequency)
    2. Matched patterns and keywords identified by the CWE predictor
    3. Extracted salient identifiers from the source code
    
    Args:
        source_code: Source code under analysis
        predicted_cwes: List of predicted CWE dicts from predict_cwe_from_code
        include_code_tokens: Whether to extract and include salient code tokens
        max_code_tokens: Maximum number of salient code tokens to include
        
    Returns:
        Structured text query string for BM25
    """
    query_parts: List[str] = []
    
    # 1. Add CWE identifiers and names with confidence-weighted repetition
    for idx, pred in enumerate(predicted_cwes):
        cwe_id = pred.get("cwe_id", "")
        cwe_name = pred.get("cwe_name", "")
        confidence = float(pred.get("confidence", 0.5))
        
        # Emphasize top predictions
        weight = 3 if idx == 0 else (2 if idx == 1 else 1)
        for _ in range(weight):
            if cwe_id:
                query_parts.append(cwe_id)
            if cwe_name:
                query_parts.append(cwe_name)
        
        # 2. Add matched patterns and keywords from predictor
        patterns = pred.get("matched_patterns", [])
        if isinstance(patterns, list):
            query_parts.extend([p for p in patterns if p])
            
        keywords = pred.get("matched_keywords", [])
        if isinstance(keywords, list):
            query_parts.extend([k for k in keywords if k])

    # 3. Add salient code tokens from source code
    if include_code_tokens and source_code:
        code_tokens = extract_code_keywords(source_code, max_tokens=max_code_tokens)
        query_parts.extend(code_tokens)
        
    return " ".join(query_parts)


def retrieve_knowledge(
    query: str,
    kb_path: Path,
    top_k: int = 5,
    predicted_cwes: Optional[List[Dict[str, Any]]] = None,
    cwe_filter: bool = False,
    cwe_boost_weight: float = 1.5,
    use_hierarchical_boost: bool = True,
    gamma: float = 0.5,
    max_distance: int = 2
) -> List[Dict[str, Any]]:
    """
    Search the vulnerability knowledge base using BM25 with optional hierarchical CWE boosting.
    
    Args:
        query: Search query string
        kb_path: Path to knowledge base JSONL file
        top_k: Number of results to return
        predicted_cwes: List of predicted CWE dicts for filtering/boosting
        cwe_filter: If True, only keep items whose CWE ID matches one of the predicted CWEs
        cwe_boost_weight: Weight applied to boost BM25 score for items matching predicted CWEs (0.0 to disable)
        use_hierarchical_boost: If True, apply hierarchical graph distance decay boosting; if False, flat boosting
        gamma: Geometric decay rate per tree hop (default: 0.5)
        max_distance: Maximum taxonomic hops to boost (default: 2)
        
    Returns:
        List of ranked knowledge items with relevance_score, raw_bm25_score, cwe_boost, match_type, and cwe_distance.
    """
    knowledge_items, corpus = load_knowledge_base(kb_path)
    
    if not corpus or not knowledge_items:
        return []
    
    # Initialize BM25Okapi
    bm25 = BM25Okapi(corpus)
    
    # Tokenize query
    query_tokens = re.findall(r'\b[a-zA-Z0-9_\-]+\b', query.lower())
    if not query_tokens:
        return []
        
    raw_scores = bm25.get_scores(query_tokens)
    
    # Build map of predicted CWEs: {CWE_ID_UPPER: confidence}
    predicted_map: Dict[str, float] = {}
    if predicted_cwes:
        for p in predicted_cwes:
            cwe_id = normalize_cwe_id(p.get("cwe_id", ""))
            if cwe_id:
                conf = float(p.get("confidence", 1.0))
                # If duplicate, keep max confidence
                predicted_map[cwe_id] = max(predicted_map.get(cwe_id, 0.0), conf)
    
    scored_items = []
    for idx, item in enumerate(knowledge_items):
        raw_score = float(raw_scores[idx])
        raw_cwe = item.get("cwe", {}).get("id", "")
        item_cwe_id = normalize_cwe_id(raw_cwe)
        is_exact_match = (item_cwe_id in predicted_map) if predicted_map else False
        
        # Hard filtering check: if enabled and not matched, drop
        if cwe_filter and predicted_map and not is_exact_match:
            continue
            
        # CWE boosting calculation
        best_boost = 1.0
        best_dist: Optional[int] = None
        best_match_type = "unrelated"
        
        if predicted_map and cwe_boost_weight > 0:
            if use_hierarchical_boost:
                # Hierarchical graph boosting with distance decay
                for pred_cwe, pred_conf in predicted_map.items():
                    boost_val, dist_val, match_val = calculate_hierarchical_boost(
                        cwe_predicted=pred_cwe,
                        cwe_kb=item_cwe_id,
                        confidence=pred_conf,
                        boost_alpha=cwe_boost_weight,
                        gamma=gamma,
                        max_distance=max_distance
                    )
                    if boost_val > best_boost:
                        best_boost = boost_val
                        best_dist = dist_val
                        best_match_type = match_val
            else:
                # Flat boosting (exact match only)
                if is_exact_match:
                    cwe_conf = predicted_map[item_cwe_id]
                    best_boost = 1.0 + (cwe_boost_weight * cwe_conf)
                    best_dist = 0
                    best_match_type = "exact"
                else:
                    best_boost = 1.0
                    best_dist = None
                    best_match_type = "unrelated"
        else:
            best_boost = 1.0
            best_dist = None
            best_match_type = "unrelated"
            
        final_score = raw_score * best_boost
        
        scored_items.append({
            "index": idx,
            "raw_score": raw_score,
            "boost": best_boost,
            "final_score": final_score,
            "cwe_match": (best_dist is not None) or is_exact_match,
            "is_exact_match": is_exact_match,
            "match_type": best_match_type,
            "cwe_distance": best_dist,
            "item_cwe_id": item_cwe_id
        })
        
    # Sort items by final_score descending
    scored_items.sort(key=lambda x: x["final_score"], reverse=True)
    
    results = []
    for rank_idx, scored in enumerate(scored_items[:top_k], start=1):
        idx = scored["index"]
        item_copy = knowledge_items[idx].copy()
        item_copy["rank"] = rank_idx
        item_copy["relevance_score"] = round(scored["final_score"], 4)
        item_copy["raw_bm25_score"] = round(scored["raw_score"], 4)
        item_copy["cwe_boost"] = round(scored["boost"], 4)
        item_copy["boost_multiplier"] = round(scored["boost"], 4)
        item_copy["matched_predicted_cwe"] = scored["cwe_match"]
        item_copy["is_exact_cwe_match"] = scored["is_exact_match"]
        item_copy["match_type"] = scored["match_type"]
        item_copy["cwe_distance"] = scored["cwe_distance"]
        results.append(item_copy)
        
    return results


def search_knowledge_base(query: str, kb_path: Path, top_k: int = 5) -> List[Dict[str, Any]]:
    """
    Backward-compatible wrapper for basic BM25 search without predicted CWE metadata.
    """
    return retrieve_knowledge(query=query, kb_path=kb_path, top_k=top_k)


@app.command()
def search(
    query: Optional[str] = typer.Option(None, help="Search query string"),
    source_file: Optional[str] = typer.Option(None, help="Path to source code file to analyze"),
    cwe_prediction_file: Optional[str] = typer.Option(None, help="Path to CWE prediction JSON file"),
    kb_file: str = typer.Option("data/knowledge_base/knowledge_items.jsonl", help="Knowledge base JSONL file"),
    top_k: int = typer.Option(5, help="Number of results to return"),
    cwe_filter: bool = typer.Option(False, help="Filter strictly to predicted CWEs"),
    boost_weight: float = typer.Option(1.5, help="Weight to boost matching CWE items"),
    use_hierarchical: bool = typer.Option(True, "--hierarchical/--flat", help="Use hierarchical CWE graph boosting with decay"),
    gamma: float = typer.Option(0.5, help="Exponential decay rate per hierarchy hop")
):
    """
    Search the vulnerability knowledge base using BM25 retrieval, optionally feeding
    predicted CWEs and source code context.
    """
    kb_path = Path(kb_file)
    
    if not kb_path.exists():
        typer.echo(f"Knowledge base file {kb_path} does not exist")
        raise typer.Exit(1)
        
    source_code = ""
    if source_file:
        sp = Path(source_file)
        if sp.exists():
            source_code = sp.read_text(encoding='utf-8')
        else:
            typer.echo(f"Warning: Source file {source_file} not found")
            
    predicted_cwes: List[Dict[str, Any]] = []
    if cwe_prediction_file:
        pp = Path(cwe_prediction_file)
        if pp.exists():
            with open(pp, 'r', encoding='utf-8') as f:
                pdata = json.load(f)
                predicted_cwes = pdata.get("predicted_cwes", [])
                if not predicted_cwes and pdata.get("top_prediction"):
                    predicted_cwes = [pdata["top_prediction"]]
        else:
            typer.echo(f"Warning: Prediction file {cwe_prediction_file} not found")

    # If query not explicitly provided, build from source code and predictions
    effective_query = query
    if not effective_query:
        if predicted_cwes or source_code:
            effective_query = build_retrieval_query(source_code, predicted_cwes)
        else:
            typer.echo("Error: Please specify either --query or --source-file / --cwe-prediction-file")
            raise typer.Exit(1)
            
    try:
        results = retrieve_knowledge(
            query=effective_query,
            kb_path=kb_path,
            top_k=top_k,
            predicted_cwes=predicted_cwes if predicted_cwes else None,
            cwe_filter=cwe_filter,
            cwe_boost_weight=boost_weight,
            use_hierarchical_boost=use_hierarchical,
            gamma=gamma
        )
        
        if not results:
            typer.echo("No results found")
            return
            
        typer.echo(f"\nTop {len(results)} results (Query: '{effective_query[:70]}...')\n")
        typer.echo("=" * 80)
        
        for result in results:
            typer.echo(f"Rank: {result['rank']}")
            typer.echo(f"Knowledge ID: {result['knowledge_id']} | CVE ID: {result['cve_id']}")
            typer.echo(f"Relevance Score: {result['relevance_score']:.4f} (Raw BM25: {result['raw_bm25_score']:.4f}, Boost: {result['cwe_boost']:.2f}, Type: {result.get('match_type', 'N/A')}, Dist: {result.get('cwe_distance')})")
            typer.echo(f"CWE: {result.get('cwe', {}).get('id', 'N/A')} - {result.get('cwe', {}).get('name', 'N/A')}")
            typer.echo(f"CVSS: {result.get('cvss', {}).get('score', 'N/A')} ({result.get('cvss', {}).get('severity', 'N/A')})")
            typer.echo(f"Description: {result.get('cve_description', 'N/A')[:100]}...")
            typer.echo("-" * 80)
            
    except Exception as e:
        typer.echo(f"Error during search: {e}")
        raise typer.Exit(1)


if __name__ == "__main__":
    app()