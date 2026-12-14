#!/usr/bin/env python3
"""
Empirical Comparative Retrieval Benchmark

Evaluates information retrieval performance over the Big-Vul evaluation dataset
against the expanded zero-leakage vulnerability knowledge base across:
1. Plain BM25 (Lexical Only)
2. Flat CWE Boosting (Exact String Match Only)
3. Hierarchical CWE Graph Boosting (Proposed System with MITRE Distance Decay)

Computes both Exact (d=0) and Taxonomic/Family (d<=2) IR metrics:
- HitRate@1, HitRate@3, HitRate@5
- Precision@5
- Mean Reciprocal Rank (MRR)
- Average Retrieval Relevance Score

Author: Antigravity Team
Date: 2026-10-16
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

try:
    from src.analysis.predict_cwe import predict_cwe_from_code
    from src.retrieval.bm25_retrieval import build_retrieval_query, retrieve_knowledge
    from src.retrieval.cwe_hierarchy import get_cwe_distance, normalize_cwe_id
except ImportError:
    from analysis.predict_cwe import predict_cwe_from_code
    from retrieval.bm25_retrieval import build_retrieval_query, retrieve_knowledge
    from retrieval.cwe_hierarchy import get_cwe_distance, normalize_cwe_id

DEFAULT_DATASET = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"
DEFAULT_KB = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items_expanded.jsonl"


def is_relevant(retrieved_cwe: str, ground_truth_cwes: List[str], mode: str = "exact") -> bool:
    """
    Check if retrieved item CWE is relevant to ground truth.
    
    Args:
        retrieved_cwe: CWE ID of retrieved knowledge item
        ground_truth_cwes: List of ground-truth CWE IDs
        mode: 'exact' (d == 0) or 'taxonomic' (d <= 2)
    """
    ret_norm = normalize_cwe_id(retrieved_cwe)
    for gt in ground_truth_cwes:
        gt_norm = normalize_cwe_id(gt)
        if not ret_norm or not gt_norm:
            continue
        dist = get_cwe_distance(ret_norm, gt_norm, max_distance=2)
        if mode == "exact":
            if dist == 0:
                return True
        elif mode == "taxonomic":
            if dist is not None and dist <= 2:
                return True
    return False


def evaluate_retrieval_system(
    samples: List[Dict[str, Any]],
    kb_path: Path,
    system_name: str,
    use_target_family: bool = True,
    use_cwe_boost: bool = True,
    use_hierarchical: bool = True,
    boost_weight: float = 1.5,
    top_k: int = 5
) -> Dict[str, Any]:
    """Run retrieval evaluation across given samples for a specific configuration."""
    exact_hits_1 = 0
    exact_hits_3 = 0
    exact_hits_5 = 0
    exact_prec_5_sum = 0.0
    exact_rr_sum = 0.0

    tax_hits_1 = 0
    tax_hits_3 = 0
    tax_hits_5 = 0
    tax_prec_5_sum = 0.0
    tax_rr_sum = 0.0

    top1_scores = []
    total_samples = len(samples)

    for sample in samples:
        code = sample.get("source_code", "")
        lang = f".{sample.get('language', 'c')}"
        gt_cwes = list(sample.get("ground_truth", {}).get("cwes", []))

        # If evaluating target weakness family for remediation context (including patched pairs)
        if use_target_family and not gt_cwes:
            pid = sample.get("pair_id", "").lower()
            if "cwe78" in pid:
                gt_cwes = ["CWE-78"]
            elif "cwe119" in pid:
                gt_cwes = ["CWE-119"]

        # Predict CWE hypotheses and code tokens
        predictions = predict_cwe_from_code(code, lang)
        query = build_retrieval_query(code, predictions)

        # Retrieve
        eff_boost = boost_weight if use_cwe_boost else 0.0
        results = retrieve_knowledge(
            query=query,
            kb_path=kb_path,
            top_k=top_k,
            predicted_cwes=predictions if use_cwe_boost else None,
            cwe_boost_weight=eff_boost,
            use_hierarchical_boost=use_hierarchical
        )

        if results:
            top1_scores.append(results[0].get("relevance_score", 0.0))
        else:
            top1_scores.append(0.0)

        # --- Evaluate Exact Match (d = 0) ---
        exact_rr = 0.0
        exact_rel_in_top1 = False
        exact_rel_in_top3 = False
        exact_rel_in_top5 = False
        exact_rel_count_5 = 0

        for rank_idx, item in enumerate(results, start=1):
            item_cwe = item.get("cwe", {}).get("id", "")
            if is_relevant(item_cwe, gt_cwes, mode="exact"):
                if exact_rr == 0.0:
                    exact_rr = 1.0 / rank_idx
                if rank_idx <= 1:
                    exact_rel_in_top1 = True
                if rank_idx <= 3:
                    exact_rel_in_top3 = True
                if rank_idx <= 5:
                    exact_rel_in_top5 = True
                    exact_rel_count_5 += 1

        if exact_rel_in_top1: exact_hits_1 += 1
        if exact_rel_in_top3: exact_hits_3 += 1
        if exact_rel_in_top5: exact_hits_5 += 1
        exact_rr_sum += exact_rr
        exact_prec_5_sum += (exact_rel_count_5 / top_k)

        # --- Evaluate Taxonomic Match (d <= 2) ---
        tax_rr = 0.0
        tax_rel_in_top1 = False
        tax_rel_in_top3 = False
        tax_rel_in_top5 = False
        tax_rel_count_5 = 0

        for rank_idx, item in enumerate(results, start=1):
            item_cwe = item.get("cwe", {}).get("id", "")
            if is_relevant(item_cwe, gt_cwes, mode="taxonomic"):
                if tax_rr == 0.0:
                    tax_rr = 1.0 / rank_idx
                if rank_idx <= 1:
                    tax_rel_in_top1 = True
                if rank_idx <= 3:
                    tax_rel_in_top3 = True
                if rank_idx <= 5:
                    tax_rel_in_top5 = True
                    tax_rel_count_5 += 1

        if tax_rel_in_top1: tax_hits_1 += 1
        if tax_rel_in_top3: tax_hits_3 += 1
        if tax_rel_in_top5: tax_hits_5 += 1
        tax_rr_sum += tax_rr
        tax_prec_5_sum += (tax_rel_count_5 / top_k)

    return {
        "system": system_name,
        "samples_evaluated": total_samples,
        "avg_top1_score": sum(top1_scores) / total_samples if total_samples else 0.0,
        "exact": {
            "hit_rate_at_1": (exact_hits_1 / total_samples) * 100.0 if total_samples else 0.0,
            "hit_rate_at_3": (exact_hits_3 / total_samples) * 100.0 if total_samples else 0.0,
            "hit_rate_at_5": (exact_hits_5 / total_samples) * 100.0 if total_samples else 0.0,
            "precision_at_5": (exact_prec_5_sum / total_samples) * 100.0 if total_samples else 0.0,
            "mrr": exact_rr_sum / total_samples if total_samples else 0.0,
        },
        "taxonomic": {
            "hit_rate_at_1": (tax_hits_1 / total_samples) * 100.0 if total_samples else 0.0,
            "hit_rate_at_3": (tax_hits_3 / total_samples) * 100.0 if total_samples else 0.0,
            "hit_rate_at_5": (tax_hits_5 / total_samples) * 100.0 if total_samples else 0.0,
            "precision_at_5": (tax_prec_5_sum / total_samples) * 100.0 if total_samples else 0.0,
            "mrr": tax_rr_sum / total_samples if total_samples else 0.0,
        }
    }


def print_comparison_tables(results: List[Dict[str, Any]], title: str):
    print("\n" + "=" * 90)
    print(f"  {title.upper()}")
    print("=" * 90)
    print(f"{'Retrieval Architecture':<34} | {'Exact Hit@5':<12} | {'Exact MRR':<10} | {'Tax Hit@5':<11} | {'Tax MRR':<8} | {'Avg Score':<9}")
    print("-" * 90)
    for r in results:
        sys_name = r["system"]
        e_h5 = f"{r['exact']['hit_rate_at_5']:.1f}%"
        e_mrr = f"{r['exact']['mrr']:.4f}"
        t_h5 = f"{r['taxonomic']['hit_rate_at_5']:.1f}%"
        t_mrr = f"{r['taxonomic']['mrr']:.4f}"
        avg_s = f"{r['avg_top1_score']:.2f}"
        print(f"{sys_name:<34} | {e_h5:<12} | {e_mrr:<10} | {t_h5:<11} | {t_mrr:<8} | {avg_s:<9}")
    print("=" * 90)

    print("\nDETAILED BREAKDOWN BY METRIC:")
    print("-" * 90)
    print(f"{'Metric':<25} | {'Plain BM25':<18} | {'Flat CWE Boost':<18} | {'Hierarchical Boost':<18}")
    print("-" * 90)
    
    metrics = [
        ("Exact HitRate@1", lambda r: f"{r['exact']['hit_rate_at_1']:.1f}%"),
        ("Exact HitRate@3", lambda r: f"{r['exact']['hit_rate_at_3']:.1f}%"),
        ("Exact HitRate@5", lambda r: f"{r['exact']['hit_rate_at_5']:.1f}%"),
        ("Exact Precision@5", lambda r: f"{r['exact']['precision_at_5']:.1f}%"),
        ("Exact MRR", lambda r: f"{r['exact']['mrr']:.4f}"),
        ("Taxonomic HitRate@1", lambda r: f"{r['taxonomic']['hit_rate_at_1']:.1f}%"),
        ("Taxonomic HitRate@3", lambda r: f"{r['taxonomic']['hit_rate_at_3']:.1f}%"),
        ("Taxonomic HitRate@5", lambda r: f"{r['taxonomic']['hit_rate_at_5']:.1f}%"),
        ("Taxonomic Precision@5", lambda r: f"{r['taxonomic']['precision_at_5']:.1f}%"),
        ("Taxonomic MRR", lambda r: f"{r['taxonomic']['mrr']:.4f}"),
    ]
    for label, fn in metrics:
        v1 = fn(results[0])
        v2 = fn(results[1])
        v3 = fn(results[2])
        print(f"{label:<25} | {v1:<18} | {v2:<18} | {v3:<18}")
    print("-" * 90 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Empirical Comparative Retrieval Benchmark")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET, help="Evaluation dataset path")
    parser.add_argument("--kb", type=Path, default=DEFAULT_KB, help="Knowledge base path")
    parser.add_argument("--top-k", type=int, default=5, help="Number of retrieved items to evaluate")
    parser.add_argument("--output-json", type=Path, default=None, help="Save benchmark results to JSON")
    args = parser.parse_args()

    all_samples = []
    with open(args.dataset, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                all_samples.append(json.loads(line))

    vuln_samples = [s for s in all_samples if s.get("pair_role") == "vulnerable"]

    print("\n" + "=" * 90)
    print("  KNOWLEDGE RETRIEVAL BENCHMARK: EXACT (d=0) vs TAXONOMIC (d<=2)")
    print(f"  Dataset : {args.dataset} ({len(all_samples)} Big-Vul samples: {len(vuln_samples)} vuln, {len(all_samples)-len(vuln_samples)} patched)")
    print(f"  KB      : {args.kb} (Expanded authentic C/C++ CVEs)")
    print("=" * 90)

    # ----------------------------------------------------
    # Benchmark 1: All 40 Samples (Target Weakness Context)
    # ----------------------------------------------------
    res_bm25_all = evaluate_retrieval_system(all_samples, args.kb, "Plain BM25 (Lexical)", use_target_family=True, use_cwe_boost=False, top_k=args.top_k)
    res_flat_all = evaluate_retrieval_system(all_samples, args.kb, "Flat CWE Boost (Exact)", use_target_family=True, use_cwe_boost=True, use_hierarchical=False, top_k=args.top_k)
    res_hier_all = evaluate_retrieval_system(all_samples, args.kb, "Hierarchical CWE Boost (Proposed)", use_target_family=True, use_cwe_boost=True, use_hierarchical=True, top_k=args.top_k)

    print_comparison_tables(
        [res_bm25_all, res_flat_all, res_hier_all],
        "Benchmark 1: Target Weakness & Remediation Context Retrieval (All 40 Samples)"
    )

    # ----------------------------------------------------
    # Benchmark 2: Vulnerable Samples (N=20 Ground-Truth Flaws)
    # ----------------------------------------------------
    res_bm25_vuln = evaluate_retrieval_system(vuln_samples, args.kb, "Plain BM25 (Lexical)", use_target_family=False, use_cwe_boost=False, top_k=args.top_k)
    res_flat_vuln = evaluate_retrieval_system(vuln_samples, args.kb, "Flat CWE Boost (Exact)", use_target_family=False, use_cwe_boost=True, use_hierarchical=False, top_k=args.top_k)
    res_hier_vuln = evaluate_retrieval_system(vuln_samples, args.kb, "Hierarchical CWE Boost (Proposed)", use_target_family=False, use_cwe_boost=True, use_hierarchical=True, top_k=args.top_k)

    print_comparison_tables(
        [res_bm25_vuln, res_flat_vuln, res_hier_vuln],
        "Benchmark 2: Vulnerability Detection Retrieval (20 Vulnerable Benchmark Samples)"
    )

    if args.output_json:
        report_data = {
            "all_40_samples": [res_bm25_all, res_flat_all, res_hier_all],
            "vulnerable_20_samples": [res_bm25_vuln, res_flat_vuln, res_hier_vuln]
        }
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)
        print(f"[✓] Saved benchmark results to {args.output_json}")


if __name__ == "__main__":
    main()
