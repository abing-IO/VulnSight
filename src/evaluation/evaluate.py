#!/usr/bin/env python3
"""
Evaluation Framework
Runs empirical evaluation over the frozen 40-sample evaluation dataset (20 vulnerable/patched pairs)
comparing three systems:
  A. Direct LLM Baseline (no retrieval, no CWE hints)
  B. Plain BM25 RAG Baseline (code tokens only, unboosted BM25)
  C. CWE-Aware RAG (heuristic CWE predictor + CWE-aware boosted BM25 + Qwen2.5-Coder 3B)

Calculates and reports metrics for RQ1 (CWE Prediction), RQ2 (Retrieval Quality),
and RQ3/RQ4 (Vulnerability Detection & Component Isolation).
"""

import os
import sys
import json
import time
import statistics
import re
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional, Set

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

try:
    from src.analysis.predict_cwe import predict_cwe_from_code, analyze_mitigations
    from src.retrieval.bm25_retrieval import build_retrieval_query, retrieve_knowledge
    from src.reasoning.knowledge_reasoning import (
        build_reasoning_prompt,
        call_ollama_reasoning,
        parse_bool_safe,
        arbitrate_vulnerability_verdict,
        calculate_calibrated_confidence,
        DEFAULT_OLLAMA_MODEL,
        OLLAMA_API_BASE,
        OllamaReasoningError
    )
except ImportError:
    from analysis.predict_cwe import predict_cwe_from_code, analyze_mitigations
    from retrieval.bm25_retrieval import build_retrieval_query, retrieve_knowledge
    from reasoning.knowledge_reasoning import (
        build_reasoning_prompt,
        call_ollama_reasoning,
        parse_bool_safe,
        arbitrate_vulnerability_verdict,
        calculate_calibrated_confidence,
        DEFAULT_OLLAMA_MODEL,
        OLLAMA_API_BASE,
        OllamaReasoningError
    )

# Constants & Paths
DATASET_PATH = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"
KB_PATH = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items.jsonl"
EXPANDED_KB_PATH = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items_expanded.jsonl"
DEFAULT_KB_PATH = EXPANDED_KB_PATH if EXPANDED_KB_PATH.exists() else KB_PATH
RESULTS_DIR = PROJECT_ROOT / "data" / "evaluation" / "results"


# ==============================================================================
# 1. Dataset Loading & Validation
# ==============================================================================

def load_evaluation_dataset(dataset_path: Path = DATASET_PATH) -> List[Dict[str, Any]]:
    """Load evaluation samples from dataset.jsonl."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Evaluation dataset not found at {dataset_path}")
    
    samples = []
    with open(dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            line_str = line.strip()
            if line_str:
                samples.append(json.loads(line_str))
                
    if len(samples) != 40:
        raise ValueError(f"Expected exactly 40 evaluation samples, found {len(samples)}")
    return samples


# ==============================================================================
# 2. Pipeline Execution Functions for the Three Systems
# ==============================================================================

def run_direct_llm_sample(
    source_code: str,
    model: str = DEFAULT_OLLAMA_MODEL,
    temperature: float = 0.1,
    timeout: int = 120
) -> Dict[str, Any]:
    """
    System A: Direct LLM Baseline.
    Source Code → Qwen2.5-Coder 3B (no retrieved knowledge, no CWE hints).
    """
    start_total = time.time()
    
    # Empty hypotheses and empty evidence
    prompt = build_reasoning_prompt(
        source_code=source_code,
        predicted_cwes=[],
        knowledge_items=[]
    )
    
    start_llm = time.time()
    llm_output = call_ollama_reasoning(
        prompt=prompt,
        model=model,
        temperature=temperature,
        timeout=timeout
    )
    llm_time = time.time() - start_llm
    total_time = time.time() - start_total
    
    predicted_vuln = parse_bool_safe(llm_output.get("is_vulnerable"), default=False)
    primary_cwe = llm_output.get("primary_cwe", {})
    predicted_cwe_id = primary_cwe.get("cwe_id", "Unknown") if isinstance(primary_cwe, dict) else "Unknown"
    confidence = float(llm_output.get("confidence", 0.0))
    
    return {
        "predicted_vulnerable": predicted_vuln,
        "predicted_cwe": predicted_cwe_id,
        "confidence": confidence,
        "raw_llm_output": llm_output,
        "retrieved_cves": [],
        "retrieval_scores": [],
        "cwe_predictions": [],
        "latency": {
            "cwe_prediction_time_sec": 0.0,
            "retrieval_time_sec": 0.0,
            "llm_time_sec": round(llm_time, 4),
            "total_time_sec": round(total_time, 4)
        }
    }


def run_plain_bm25_sample(
    source_code: str,
    kb_path: Path = DEFAULT_KB_PATH,
    top_k: int = 5,
    model: str = DEFAULT_OLLAMA_MODEL,
    temperature: float = 0.1,
    timeout: int = 120
) -> Dict[str, Any]:
    """
    System B: Plain BM25 RAG Baseline.
    Source Code → Unboosted BM25 (code tokens only, boost=0.0) → Top-K items → Qwen2.5-Coder 3B.
    """
    start_total = time.time()
    
    # 1. Plain query from code tokens without predicted CWE hints
    start_retrieval = time.time()
    query = build_retrieval_query(source_code=source_code, predicted_cwes=[])
    if not query.strip():
        query = "vulnerability flaw buffer execution memory"
        
    knowledge_items = retrieve_knowledge(
        query=query,
        kb_path=kb_path,
        top_k=top_k,
        predicted_cwes=None,
        cwe_filter=False,
        cwe_boost_weight=0.0  # Explicitly unboosted
    )
    retrieval_time = time.time() - start_retrieval
    
    # 2. LLM reasoning with retrieved items, but no predicted CWE hints
    prompt = build_reasoning_prompt(
        source_code=source_code,
        predicted_cwes=[],
        knowledge_items=knowledge_items
    )
    
    start_llm = time.time()
    llm_output = call_ollama_reasoning(
        prompt=prompt,
        model=model,
        temperature=temperature,
        timeout=timeout
    )
    llm_time = time.time() - start_llm
    total_time = time.time() - start_total
    
    predicted_vuln = parse_bool_safe(llm_output.get("is_vulnerable"), default=False)
    primary_cwe = llm_output.get("primary_cwe", {})
    predicted_cwe_id = primary_cwe.get("cwe_id", "Unknown") if isinstance(primary_cwe, dict) else "Unknown"
    confidence = float(llm_output.get("confidence", 0.0))
    
    retrieval_scores = [
        {
            "cve_id": item.get("cve_id", "Unknown"),
            "cwe_id": item.get("cwe", {}).get("id", "Unknown"),
            "raw_score": round(item.get("raw_bm25_score", 0.0), 4),
            "boost": round(item.get("cwe_boost", 1.0), 4),
            "final_score": round(item.get("relevance_score", 0.0), 4),
            "cwe_matched": item.get("matched_predicted_cwe", False)
        }
        for item in knowledge_items
    ]
    
    return {
        "predicted_vulnerable": predicted_vuln,
        "predicted_cwe": predicted_cwe_id,
        "confidence": confidence,
        "raw_llm_output": llm_output,
        "retrieved_cves": [item.get("cve_id") for item in knowledge_items if item.get("cve_id")],
        "retrieval_scores": retrieval_scores,
        "cwe_predictions": [],
        "latency": {
            "cwe_prediction_time_sec": 0.0,
            "retrieval_time_sec": round(retrieval_time, 4),
            "llm_time_sec": round(llm_time, 4),
            "total_time_sec": round(total_time, 4)
        }
    }


def run_cwe_rag_sample(
    source_code: str,
    kb_path: Path = DEFAULT_KB_PATH,
    top_k: int = 5,
    cwe_boost_weight: float = 1.5,
    model: str = DEFAULT_OLLAMA_MODEL,
    temperature: float = 0.1,
    timeout: int = 120
) -> Dict[str, Any]:
    """
    System C: CWE-Aware RAG.
    Source Code → Heuristic CWE Predictor → CWE-Aware Boosted BM25 (boost=1.5) → Top-K items → Qwen2.5-Coder 3B.
    """
    start_total = time.time()
    
    # 1. CWE prediction & Defensive Mitigation Analysis
    start_cwe = time.time()
    predicted_cwes = predict_cwe_from_code(source_code)
    mitigation_analysis = analyze_mitigations(source_code, predicted_cwes=predicted_cwes)
    cwe_time = time.time() - start_cwe
    
    # 2. Dynamic query and CWE-boosted retrieval
    start_retrieval = time.time()
    query = build_retrieval_query(source_code=source_code, predicted_cwes=predicted_cwes)
    knowledge_items = retrieve_knowledge(
        query=query,
        kb_path=kb_path,
        top_k=top_k,
        predicted_cwes=predicted_cwes,
        cwe_filter=False,
        cwe_boost_weight=cwe_boost_weight
    )
    retrieval_time = time.time() - start_retrieval
    
    # 3. LLM reasoning with hypotheses, defensive mitigation guards, and retrieved evidence
    prompt = build_reasoning_prompt(
        source_code=source_code,
        predicted_cwes=predicted_cwes,
        knowledge_items=knowledge_items,
        mitigation_analysis=mitigation_analysis
    )
    
    start_llm = time.time()
    llm_output = call_ollama_reasoning(
        prompt=prompt,
        model=model,
        temperature=temperature,
        timeout=timeout
    )
    llm_time = time.time() - start_llm
    total_time = time.time() - start_total
    
    predicted_vuln, confidence, rationale = arbitrate_vulnerability_verdict(
        llm_output=llm_output,
        mitigation_analysis=mitigation_analysis,
        predicted_cwes=predicted_cwes,
        source_code=source_code
    )
    primary_cwe = llm_output.get("primary_cwe", {})
    predicted_cwe_id = primary_cwe.get("cwe_id", "Unknown") if isinstance(primary_cwe, dict) else "Unknown"
    
    retrieval_scores = [
        {
            "cve_id": item.get("cve_id", "Unknown"),
            "cwe_id": item.get("cwe", {}).get("id", "Unknown"),
            "raw_score": round(item.get("raw_bm25_score", 0.0), 4),
            "boost": round(item.get("cwe_boost", 1.0), 4),
            "final_score": round(item.get("relevance_score", 0.0), 4),
            "cwe_matched": item.get("matched_predicted_cwe", False)
        }
        for item in knowledge_items
    ]
    
    return {
        "predicted_vulnerable": predicted_vuln,
        "raw_llm_is_vulnerable": parse_bool_safe(llm_output.get("is_vulnerable")),
        "is_conflict": predicted_vuln == "conflict",
        "predicted_cwe": predicted_cwe_id,
        "confidence": confidence,
        "raw_llm_output": llm_output,
        "retrieved_cves": [item.get("cve_id") for item in knowledge_items if item.get("cve_id")],
        "retrieval_scores": retrieval_scores,
        "cwe_predictions": predicted_cwes,
        "mitigation_analysis": mitigation_analysis,
        "arbitration_rationale": rationale,
        "latency": {
            "cwe_prediction_time_sec": round(cwe_time, 4),
            "retrieval_time_sec": round(retrieval_time, 4),
            "llm_time_sec": round(llm_time, 4),
            "total_time_sec": round(total_time, 4)
        }
    }


# ==============================================================================
# 3. Metric Calculations (RQ1, RQ2, RQ3, RQ4)
# ==============================================================================

def compute_rq1_cwe_metrics(samples: List[Dict[str, Any]], results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    RQ1: Evaluate CWE Predictor accuracy on source code.
    Evaluates top-1 accuracy, top-3 hit rate, precision, recall, and F1 on vulnerable samples.
    """
    vuln_indices = [i for i, s in enumerate(samples) if s["pair_role"] == "vulnerable"]
    total_vuln = len(vuln_indices)
    if total_vuln == 0:
        return {}
    
    top1_correct = 0
    top3_hit = 0
    
    # Class-level confusion matrices for CWE-78 and CWE-119
    classes = ["CWE-78", "CWE-119"]
    tp = {c: 0 for c in classes}
    fp = {c: 0 for c in classes}
    fn = {c: 0 for c in classes}
    
    for i in vuln_indices:
        sample = samples[i]
        res = results[i]
        gt_cwes = sample["ground_truth"]["cwes"]
        gt_cwe = gt_cwes[0] if gt_cwes else "None"
        
        preds = res.get("cwe_predictions", [])
        pred_ids = [p["cwe_id"] for p in preds if "cwe_id" in p]
        
        # Top-1 accuracy
        top1_id = pred_ids[0] if pred_ids else "None"
        if top1_id == gt_cwe:
            top1_correct += 1
            
        # Top-3 hit rate
        if gt_cwe in pred_ids[:3]:
            top3_hit += 1
            
        # Class-level stats based on top-1 prediction
        for c in classes:
            if top1_id == c and gt_cwe == c:
                tp[c] += 1
            elif top1_id == c and gt_cwe != c:
                fp[c] += 1
            elif top1_id != c and gt_cwe == c:
                fn[c] += 1

    per_class = {}
    f1_list = []
    for c in classes:
        p = tp[c] / (tp[c] + fp[c]) if (tp[c] + fp[c]) > 0 else 0.0
        r = tp[c] / (tp[c] + fn[c]) if (tp[c] + fn[c]) > 0 else 0.0
        f1 = (2 * p * r) / (p + r) if (p + r) > 0 else 0.0
        per_class[c] = {
            "tp": tp[c],
            "fp": fp[c],
            "fn": fn[c],
            "precision": round(p, 4),
            "recall": round(r, 4),
            "f1": round(f1, 4)
        }
        f1_list.append(f1)
        
    macro_f1 = statistics.mean(f1_list) if f1_list else 0.0
    
    return {
        "total_vulnerable_evaluated": total_vuln,
        "top1_accuracy": round(top1_correct / total_vuln, 4),
        "top3_hit_rate": round(top3_hit / total_vuln, 4),
        "macro_f1": round(macro_f1, 4),
        "per_class": per_class
    }


def compute_rq2_retrieval_metrics(
    samples: List[Dict[str, Any]],
    results: List[Dict[str, Any]],
    top_k: int = 5
) -> Dict[str, Any]:
    """
    RQ2: Evaluate retrieval quality on vulnerable samples (HitRate@5, Precision@5, MRR).
    Relevant if retrieved item's CWE ID matches the ground-truth CWE ID.
    """
    vuln_indices = [i for i, s in enumerate(samples) if s["pair_role"] == "vulnerable"]
    if not vuln_indices:
        return {}
    
    hits = 0
    precisions = []
    reciprocal_ranks = []
    
    per_cwe_stats = {"CWE-78": {"hits": 0, "precisions": [], "rr": [], "total": 0},
                    "CWE-119": {"hits": 0, "precisions": [], "rr": [], "total": 0}}
    
    for i in vuln_indices:
        sample = samples[i]
        res = results[i]
        gt_cwes = sample["ground_truth"]["cwes"]
        gt_cwe = gt_cwes[0] if gt_cwes else ""
        
        retrieved_scores = res.get("retrieval_scores", [])[:top_k]
        retrieved_cwe_ids = [item.get("cwe_id", "") for item in retrieved_scores]
        
        # HitRate@K
        match_flags = [cwe == gt_cwe for cwe in retrieved_cwe_ids]
        is_hit = any(match_flags)
        if is_hit:
            hits += 1
            
        # Precision@K
        p_at_k = sum(match_flags) / max(len(retrieved_cwe_ids), 1)
        precisions.append(p_at_k)
        
        # MRR
        first_rank = 0
        for rank, match in enumerate(match_flags, start=1):
            if match:
                first_rank = rank
                break
        rr = 1.0 / first_rank if first_rank > 0 else 0.0
        reciprocal_ranks.append(rr)
        
        if gt_cwe in per_cwe_stats:
            per_cwe_stats[gt_cwe]["total"] += 1
            if is_hit:
                per_cwe_stats[gt_cwe]["hits"] += 1
            per_cwe_stats[gt_cwe]["precisions"].append(p_at_k)
            per_cwe_stats[gt_cwe]["rr"].append(rr)

    n_vuln = len(vuln_indices)
    hit_rate = hits / n_vuln
    mean_precision = statistics.mean(precisions) if precisions else 0.0
    mrr = statistics.mean(reciprocal_ranks) if reciprocal_ranks else 0.0
    
    per_cwe_summary = {}
    for cwe, stats in per_cwe_stats.items():
        cnt = max(stats["total"], 1)
        per_cwe_summary[cwe] = {
            "count": stats["total"],
            "hit_rate_at_k": round(stats["hits"] / cnt, 4),
            "precision_at_k": round(statistics.mean(stats["precisions"]), 4) if stats["precisions"] else 0.0,
            "mrr": round(statistics.mean(stats["rr"]), 4) if stats["rr"] else 0.0
        }

    return {
        "top_k": top_k,
        "vulnerable_samples_evaluated": n_vuln,
        "hit_rate_at_k": round(hit_rate, 4),
        "precision_at_k": round(mean_precision, 4),
        "mrr": round(mrr, 4),
        "per_cwe": per_cwe_summary
    }


def compute_rq3_rq4_detection_metrics(
    samples: List[Dict[str, Any]],
    results: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    RQ3/RQ4: Compute vulnerability detection metrics:
    Accuracy, Precision, Recall, F1, Vulnerable Recall, Patched FPR, Pairwise Accuracy, and CWE match.
    """
    total = len(samples)
    if total == 0:
        return {}
    
    tp = fp = tn = fn = 0
    correct_cwe_on_tp = 0
    
    pair_eval: Dict[str, Dict[str, bool]] = {}
    cwe_breakdown: Dict[str, Dict[str, int]] = {
        "CWE-78": {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "pairs_total": 0, "pairs_correct": 0},
        "CWE-119": {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "pairs_total": 0, "pairs_correct": 0}
    }
    
    for sample, res in zip(samples, results):
        pid = sample["pair_id"]
        role = sample["pair_role"]
        gt_vuln = sample["ground_truth"]["vulnerable"]
        pred_vuln = res["predicted_vulnerable"]
        
        # Track for pairwise accuracy
        if pid not in pair_eval:
            pair_eval[pid] = {}
        pair_eval[pid][role] = pred_vuln
        
        # Identify CWE group (from pair_id prefix)
        cwe_group = "CWE-78" if pid.startswith("cwe78") else "CWE-119"
        
        is_pred_true = (pred_vuln is True)
        is_pred_false = (pred_vuln is False)

        if gt_vuln and is_pred_true:
            tp += 1
            cwe_breakdown[cwe_group]["tp"] += 1
            # Check if predicted CWE matches ground truth
            gt_cwes = sample["ground_truth"]["cwes"]
            pred_cwe = res["predicted_cwe"]
            if gt_cwes and (pred_cwe in gt_cwes or any(c in pred_cwe for c in gt_cwes)):
                correct_cwe_on_tp += 1
        elif not gt_vuln and is_pred_true:
            fp += 1
            cwe_breakdown[cwe_group]["fp"] += 1
        elif not gt_vuln and is_pred_false:
            tn += 1
            cwe_breakdown[cwe_group]["tn"] += 1
        elif gt_vuln and is_pred_false:
            fn += 1
            cwe_breakdown[cwe_group]["fn"] += 1

    # Pairwise Accuracy: A pair is correct iff vuln is predicted True AND patched is predicted False
    pairwise_correct = 0
    total_pairs = len(pair_eval)
    for pid, roles in pair_eval.items():
        cwe_group = "CWE-78" if pid.startswith("cwe78") else "CWE-119"
        cwe_breakdown[cwe_group]["pairs_total"] += 1
        is_pair_correct = (roles.get("vulnerable") is True) and (roles.get("patched") is False)
        if is_pair_correct:
            pairwise_correct += 1
            cwe_breakdown[cwe_group]["pairs_correct"] += 1

    accuracy = (tp + tn) / total
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    
    vuln_recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    patched_fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    true_negative_rate = 1.0 - patched_fpr
    balanced_acc = (vuln_recall + true_negative_rate) / 2.0
    pairwise_acc = pairwise_correct / total_pairs if total_pairs > 0 else 0.0
    cwe_acc_tp = correct_cwe_on_tp / tp if tp > 0 else 0.0

    # Format per-CWE results
    per_cwe_res = {}
    for cwe, counts in cwe_breakdown.items():
        c_tp = counts["tp"]
        c_fp = counts["fp"]
        c_tn = counts["tn"]
        c_fn = counts["fn"]
        c_tot = c_tp + c_fp + c_tn + c_fn
        c_p = c_tp / (c_tp + c_fp) if (c_tp + c_fp) > 0 else 0.0
        c_r = c_tp / (c_tp + c_fn) if (c_tp + c_fn) > 0 else 0.0
        c_f1 = (2 * c_p * c_r) / (c_p + c_r) if (c_p + c_r) > 0 else 0.0
        c_fpr = c_fp / (c_fp + c_tn) if (c_fp + c_tn) > 0 else 0.0
        c_tnr = 1.0 - c_fpr
        c_bal_acc = (c_r + c_tnr) / 2.0
        c_pair_acc = counts["pairs_correct"] / counts["pairs_total"] if counts["pairs_total"] > 0 else 0.0
        
        per_cwe_res[cwe] = {
            "samples": c_tot,
            "tp": c_tp, "fp": c_fp, "tn": c_tn, "fn": c_fn,
            "accuracy": round((c_tp + c_tn) / c_tot if c_tot > 0 else 0.0, 4),
            "precision": round(c_p, 4),
            "recall": round(c_r, 4),
            "f1": round(c_f1, 4),
            "patched_fpr": round(c_fpr, 4),
            "true_negative_rate": round(c_tnr, 4),
            "balanced_accuracy": round(c_bal_acc, 4),
            "pairs_total": counts["pairs_total"],
            "pairs_correct": counts["pairs_correct"],
            "pairwise_accuracy": round(c_pair_acc, 4)
        }

    # Latency statistics
    latencies = [r.get("latency", {}) for r in results]
    cwe_times = [l.get("cwe_prediction_time_sec", 0.0) for l in latencies]
    ret_times = [l.get("retrieval_time_sec", 0.0) for l in latencies]
    llm_times = [l.get("llm_time_sec", 0.0) for l in latencies]
    tot_times = [l.get("total_time_sec", 0.0) for l in latencies]

    latency_stats = {
        "cwe_prediction_sec": {
            "mean": round(statistics.mean(cwe_times), 4) if cwe_times else 0.0,
            "median": round(statistics.median(cwe_times), 4) if cwe_times else 0.0
        },
        "retrieval_sec": {
            "mean": round(statistics.mean(ret_times), 4) if ret_times else 0.0,
            "median": round(statistics.median(ret_times), 4) if ret_times else 0.0
        },
        "llm_sec": {
            "mean": round(statistics.mean(llm_times), 4) if llm_times else 0.0,
            "median": round(statistics.median(llm_times), 4) if llm_times else 0.0
        },
        "total_sec": {
            "mean": round(statistics.mean(tot_times), 4) if tot_times else 0.0,
            "median": round(statistics.median(tot_times), 4) if tot_times else 0.0
        }
    }

    return {
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": round(accuracy, 4),
        "balanced_accuracy": round(balanced_acc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "vulnerable_recall": round(vuln_recall, 4),
        "patched_false_positive_rate": round(patched_fpr, 4),
        "true_negative_rate": round(true_negative_rate, 4),
        "total_pairs": total_pairs,
        "pairwise_correct": pairwise_correct,
        "pairwise_accuracy": round(pairwise_acc, 4),
        "cwe_accuracy_on_true_positives": round(cwe_acc_tp, 4),
        "per_cwe": per_cwe_res,
        "latency": latency_stats
    }


# ==============================================================================
# 4. Result Serialization & Runner
# ==============================================================================

def serialize_sample_result(sample: Dict[str, Any], output: Dict[str, Any], system_name: str) -> Dict[str, Any]:
    """Combine sample ground truth with system output into standardized result record."""
    return {
        "sample_id": sample["sample_id"],
        "pair_id": sample["pair_id"],
        "pair_role": sample["pair_role"],
        "target_function": sample["target_function"],
        "system": system_name,
        "ground_truth_vulnerable": sample["ground_truth"]["vulnerable"],
        "ground_truth_cwes": sample["ground_truth"]["cwes"],
        "ground_truth_root_cause": sample["ground_truth"]["root_cause"],
        "predicted_vulnerable": output["predicted_vulnerable"],
        "predicted_cwe": output["predicted_cwe"],
        "confidence": output["confidence"],
        "retrieved_cves": output["retrieved_cves"],
        "retrieval_scores": output["retrieval_scores"],
        "cwe_predictions": output["cwe_predictions"],
        "mitigation_analysis": output.get("mitigation_analysis", {}),
        "arbitration_rationale": output.get("arbitration_rationale", ""),
        "latency": output["latency"],
        "raw_llm_output": output["raw_llm_output"]
    }


def evaluate_system(
    system_name: str,
    samples: List[Dict[str, Any]],
    kb_path: Path = DEFAULT_KB_PATH,
    model: str = DEFAULT_OLLAMA_MODEL,
    temperature: float = 0.1,
    top_k: int = 5,
    cwe_boost_weight: float = 1.5,
    timeout: int = 240,
    output_file: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """Execute evaluation over all samples for one specific system condition."""
    print(f"\n==================================================")
    print(f"RUNNING EVALUATION: {system_name.upper()} (N={len(samples)})")
    print(f"==================================================")
    
    results = []
    done_ids = set()
    if output_file and output_file.exists():
        with open(output_file, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if line_str:
                    try:
                        rec = json.loads(line_str)
                        results.append(rec)
                        done_ids.add(rec["sample_id"])
                    except json.JSONDecodeError:
                        pass
        if done_ids:
            print(f"  Found {len(done_ids)} previously completed samples in {output_file.name}. Resuming...")
    elif output_file:
        output_file.parent.mkdir(parents=True, exist_ok=True)

    for i, sample in enumerate(samples, start=1):
        sid = sample["sample_id"]
        role = sample["pair_role"]
        code = sample["source_code"]
        
        if sid in done_ids:
            print(f"[{i:02d}/{len(samples):02d}] {system_name} {sid} ({role}) already completed (cached)")
            continue
            
        print(f"[{i:02d}/{len(samples):02d}] {system_name} processing {sid} ({role})...", end="", flush=True)
        
        try:
            t0 = time.time()
            if system_name == "direct_llm":
                out = run_direct_llm_sample(code, model=model, temperature=temperature, timeout=timeout)
            elif system_name == "plain_bm25":
                out = run_plain_bm25_sample(code, kb_path=kb_path, top_k=top_k, model=model, temperature=temperature, timeout=timeout)
            elif system_name == "cwe_rag":
                out = run_cwe_rag_sample(code, kb_path=kb_path, top_k=top_k, cwe_boost_weight=cwe_boost_weight, model=model, temperature=temperature, timeout=timeout)
            else:
                raise ValueError(f"Unknown system name: {system_name}")
                
            dur = time.time() - t0
            pred_v = out["predicted_vulnerable"]
            print(f" -> pred_vuln={pred_v} (took {dur:.2f}s)")
        except Exception as e:
            dur = time.time() - t0
            print(f" -> ERROR: {e} (took {dur:.2f}s)")
            out = {
                "predicted_vulnerable": None,
                "is_error": True,
                "is_conflict": False,
                "predicted_cwe": "Error",
                "confidence": 0.0,
                "raw_llm_output": {"error": str(e), "is_vulnerable": None},
                "raw_llm_is_vulnerable": None,
                "retrieved_cves": [],
                "retrieval_scores": [],
                "cwe_predictions": [],
                "error": str(e),
                "latency": {
                    "cwe_prediction_time_sec": 0.0,
                    "retrieval_time_sec": 0.0,
                    "llm_time_sec": round(dur, 4),
                    "total_time_sec": round(dur, 4)
                }
            }
        
        full_rec = serialize_sample_result(sample, out, system_name)
        results.append(full_rec)
        done_ids.add(sid)
        
        if output_file:
            with open(output_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(full_rec, ensure_ascii=False) + "\n")
                f.flush()
        time.sleep(0.5)
        
    return results


def run_full_evaluation(
    dataset_path: Path = DATASET_PATH,
    kb_path: Optional[Path] = None,
    results_dir: Path = RESULTS_DIR,
    model: str = DEFAULT_OLLAMA_MODEL,
    temperature: float = 0.1,
    top_k: int = 5,
    cwe_boost_weight: float = 1.5,
    timeout: int = 240,
    system: str = "all"
) -> Dict[str, Any]:
    """
    Run empirical evaluation across Direct LLM, Plain BM25, and/or CWE-Aware RAG.
    Saves results to JSONL files and generates evaluation_summary.json.
    """
    if kb_path is None:
        kb_path = EXPANDED_KB_PATH if EXPANDED_KB_PATH.exists() else KB_PATH

    results_dir.mkdir(parents=True, exist_ok=True)
    samples = load_evaluation_dataset(dataset_path)

    direct_results = []
    plain_bm25_results = []
    cwe_rag_results = []

    # 1. Run Direct LLM Baseline (Condition A)
    if system in ("direct_llm", "all"):
        direct_results = evaluate_system(
            "direct_llm", samples, kb_path=kb_path, model=model,
            temperature=temperature, timeout=timeout,
            output_file=results_dir / "direct_llm.jsonl"
        )

    # 2. Run Plain BM25 RAG Baseline (Condition B)
    if system in ("plain_bm25", "all"):
        plain_bm25_results = evaluate_system(
            "plain_bm25", samples, kb_path=kb_path, top_k=top_k,
            model=model, temperature=temperature, timeout=timeout,
            output_file=results_dir / "plain_bm25.jsonl"
        )

    # 3. Run CWE-Aware RAG (Condition C)
    if system in ("cwe_rag", "all"):
        cwe_rag_results = evaluate_system(
            "cwe_rag", samples, kb_path=kb_path, top_k=top_k,
            cwe_boost_weight=cwe_boost_weight, model=model,
            temperature=temperature, timeout=timeout,
            output_file=results_dir / "cwe_rag.jsonl"
        )

    # ==========================================================================
    # Metric Aggregation
    # ==========================================================================
    summary: Dict[str, Any] = {
        "metadata": {
            "evaluation_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "total_samples": len(samples),
            "total_pairs": len(samples) // 2,
            "model_used": model,
            "temperature": temperature,
            "top_k": top_k,
            "cwe_boost_weight": cwe_boost_weight,
            "kb_path": str(kb_path),
            "dataset_path": str(dataset_path),
            "evaluated_system": system
        }
    }

    # RQ1: CWE Prediction (measured on CWE-Aware RAG output if executed)
    if cwe_rag_results:
        summary["rq1_cwe_prediction"] = compute_rq1_cwe_metrics(samples, cwe_rag_results)

    # RQ2: Retrieval Comparison
    summary_rq2: Dict[str, Any] = {}
    if plain_bm25_results:
        summary_rq2["plain_bm25"] = compute_rq2_retrieval_metrics(samples, plain_bm25_results, top_k=top_k)
    if cwe_rag_results:
        summary_rq2["cwe_aware_rag"] = compute_rq2_retrieval_metrics(samples, cwe_rag_results, top_k=top_k)
    if plain_bm25_results and cwe_rag_results:
        summary_rq2["delta_hit_rate"] = round(summary_rq2["cwe_aware_rag"].get("hit_rate_at_k", 0) - summary_rq2["plain_bm25"].get("hit_rate_at_k", 0), 4)
        summary_rq2["delta_precision"] = round(summary_rq2["cwe_aware_rag"].get("precision_at_k", 0) - summary_rq2["plain_bm25"].get("precision_at_k", 0), 4)
        summary_rq2["delta_mrr"] = round(summary_rq2["cwe_aware_rag"].get("mrr", 0) - summary_rq2["plain_bm25"].get("mrr", 0), 4)
    if summary_rq2:
        summary["rq2_retrieval"] = summary_rq2

    # RQ3 & RQ4: Detection Metrics
    summary_det: Dict[str, Any] = {}
    if direct_results:
        summary_det["direct_llm"] = compute_rq3_rq4_detection_metrics(samples, direct_results)
    if plain_bm25_results:
        summary_det["plain_bm25_rag"] = compute_rq3_rq4_detection_metrics(samples, plain_bm25_results)
    if cwe_rag_results:
        summary_det["cwe_aware_rag"] = compute_rq3_rq4_detection_metrics(samples, cwe_rag_results)
    if summary_det:
        summary["rq3_rq4_detection"] = summary_det

    # Save summary
    summary_path = results_dir / "evaluation_summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write(json.dumps(summary, indent=2, ensure_ascii=False))

    print_console_summary(summary)
    return summary


def print_console_summary(summary: Dict[str, Any]):
    """Print clean, professional ASCII summary table to console."""
    meta = summary["metadata"]
    rq1 = summary.get("rq1_cwe_prediction")
    rq2 = summary.get("rq2_retrieval")
    det = summary.get("rq3_rq4_detection", {})

    print("\n" + "=" * 78)
    print("                     EMPIRICAL EVALUATION SUMMARY REPORT")
    print("=" * 78)
    print(f"Model: {meta['model_used']} | Temp: {meta['temperature']} | Samples: {meta['total_samples']} | Pairs: {meta['total_pairs']}")
    print(f"KB Path: {meta.get('kb_path', 'N/A')}")
    print("-" * 78)

    # RQ1
    if rq1:
        print("\n[RQ1: CWE PREDICTOR ACCURACY (ON VULNERABLE SAMPLES)]")
        print(f"  Top-1 Accuracy: {rq1.get('top1_accuracy', 0.0):.2%}")
        print(f"  Top-3 Hit Rate: {rq1.get('top3_hit_rate', 0.0):.2%}")
        print(f"  Macro-F1:       {rq1.get('macro_f1', 0.0):.4f}")
        for cwe, stats in rq1.get("per_class", {}).items():
            print(f"    - {cwe}: Precision={stats['precision']:.2f}, Recall={stats['recall']:.2f}, F1={stats['f1']:.2f}")

    # RQ2
    if rq2:
        print("\n[RQ2: RETRIEVAL QUALITY]")
        if "plain_bm25" in rq2 and "cwe_aware_rag" in rq2:
            plain = rq2["plain_bm25"]
            cwe = rq2["cwe_aware_rag"]
            print(f"  Metric         | Plain BM25 | CWE-Aware RAG | Delta")
            print(f"  -------------- | ---------- | ------------- | ------")
            print(f"  HitRate@5      | {plain.get('hit_rate_at_k', 0):>10.2%} | {cwe.get('hit_rate_at_k', 0):>13.2%} | {rq2.get('delta_hit_rate', 0):>+6.2%}")
            print(f"  Precision@5    | {plain.get('precision_at_k', 0):>10.4f} | {cwe.get('precision_at_k', 0):>13.4f} | {rq2.get('delta_precision', 0):>+6.4f}")
            print(f"  MRR            | {plain.get('mrr', 0):>10.4f} | {cwe.get('mrr', 0):>13.4f} | {rq2.get('delta_mrr', 0):>+6.4f}")
        elif "cwe_aware_rag" in rq2:
            cwe = rq2["cwe_aware_rag"]
            print(f"  CWE-Aware RAG HitRate@5:   {cwe.get('hit_rate_at_k', 0):.2%}")
            print(f"  CWE-Aware RAG Precision@5: {cwe.get('precision_at_k', 0):.4f}")
            print(f"  CWE-Aware RAG MRR:         {cwe.get('mrr', 0):.4f}")

    # RQ3 & RQ4
    if det:
        print("\n[RQ3 & RQ4: END-TO-END VULNERABILITY DETECTION & PAIRWISE DISCRIMINATION]")
        all_systems = [s for s in ["direct_llm", "plain_bm25_rag", "cwe_aware_rag"] if s in det]

        if len(all_systems) > 1:
            headers = ["Metric"] + [s.replace("_", " ").title() for s in all_systems]
            col_w = 16
            header_str = f"  {'Metric':<22} | " + " | ".join(f"{h:>{col_w}}" for h in headers[1:])
            sep_str = f"  {'-'*22}-|-" + "-|-".join(f"{'-'*col_w}" for _ in headers[1:])
            print(header_str)
            print(sep_str)

            metric_rows = [
                ("Accuracy", lambda d: f"{d.get('accuracy', 0.0):.2%}"),
                ("Balanced Accuracy", lambda d: f"{d.get('balanced_accuracy', 0.0):.2%}"),
                ("Precision", lambda d: f"{d.get('precision', 0.0):.4f}"),
                ("Recall (Vuln TPR)", lambda d: f"{d.get('recall', 0.0):.2%}"),
                ("F1 Score", lambda d: f"{d.get('f1', 0.0):.4f}"),
                ("Patched FPR", lambda d: f"{d.get('patched_false_positive_rate', 0.0):.2%}"),
                ("Patched TNR", lambda d: f"{d.get('true_negative_rate', 0.0):.2%}"),
                ("Pairwise Accuracy", lambda d: f"{d.get('pairwise_accuracy', 0.0):.2%}"),
                ("CWE Match on TPs", lambda d: f"{d.get('cwe_accuracy_on_true_positives', 0.0):.2%}"),
                ("Mean Latency (s)", lambda d: f"{d.get('latency', {}).get('total_sec', {}).get('mean', 0.0):.2f}s")
            ]
            for label, fn in metric_rows:
                vals = [fn(det[s]) for s in all_systems]
                row_str = f"  {label:<22} | " + " | ".join(f"{v:>{col_w}}" for v in vals)
                print(row_str)
        else:
            s_name = all_systems[0]
            d = det[s_name]
            cm = d.get("confusion_matrix", {})
            print(f"  System: {s_name.replace('_', ' ').title()}")
            print(f"  Confusion Matrix: TP={cm.get('tp', 0)}, FP={cm.get('fp', 0)}, TN={cm.get('tn', 0)}, FN={cm.get('fn', 0)}")
            print(f"  Accuracy:             {d.get('accuracy', 0.0):.2%}")
            print(f"  Balanced Accuracy:    {d.get('balanced_accuracy', 0.0):.2%}")
            print(f"  Precision:            {d.get('precision', 0.0):.4f}")
            print(f"  Recall (Vuln TPR):    {d.get('recall', 0.0):.2%}")
            print(f"  F1 Score:             {d.get('f1', 0.0):.4f}")
            print(f"  Patched FPR:          {d.get('patched_false_positive_rate', 0.0):.2%}")
            print(f"  Patched TNR:          {d.get('true_negative_rate', 0.0):.2%}")
            print(f"  Pairwise Accuracy:    {d.get('pairwise_accuracy', 0.0):.2%}")
            print(f"  CWE Match on TPs:     {d.get('cwe_accuracy_on_true_positives', 0.0):.2%}")
            print(f"  Mean Latency:         {d.get('latency', {}).get('total_sec', {}).get('mean', 0.0):.2f}s")

            print("\n  Per-CWE Breakdown:")
            for cwe_k, cwe_v in d.get("per_cwe", {}).items():
                print(f"    • {cwe_k}: N={cwe_v.get('samples', 0)} | TPR={cwe_v.get('recall', 0):.2%} | FPR={cwe_v.get('patched_fpr', 0):.2%} | TNR={cwe_v.get('true_negative_rate', 0):.2%} | BalAcc={cwe_v.get('balanced_accuracy', 0):.2%} | PairAcc={cwe_v.get('pairwise_accuracy', 0):.2%}")

    print("=" * 78 + "\n")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run evaluation framework")
    parser.add_argument("--results-dir", type=str, default=str(RESULTS_DIR / "phase3_2"), help="Directory to save evaluation results")
    parser.add_argument("--timeout", type=int, default=240, help="Per-sample timeout in seconds")
    parser.add_argument("--model", type=str, default=DEFAULT_OLLAMA_MODEL, help="Ollama model name")
    parser.add_argument("--temperature", type=float, default=0.1, help="Sampling temperature")
    default_kb = str(EXPANDED_KB_PATH if EXPANDED_KB_PATH.exists() else KB_PATH)
    parser.add_argument("--kb-path", type=str, default=default_kb, help="Path to knowledge base JSONL file")
    parser.add_argument("--top-k", type=int, default=5, help="Number of retrieved items")
    parser.add_argument("--cwe-boost-weight", type=float, default=1.5, help="Weight for CWE-aware BM25 boosting")
    parser.add_argument("--system", type=str, default="all", choices=["all", "cwe_rag", "direct_llm", "plain_bm25"], help="System condition to evaluate")
    args = parser.parse_args()
    
    run_full_evaluation(
        kb_path=Path(args.kb_path),
        results_dir=Path(args.results_dir),
        model=args.model,
        temperature=args.temperature,
        top_k=args.top_k,
        cwe_boost_weight=args.cwe_boost_weight,
        timeout=args.timeout,
        system=args.system
    )
