#!/usr/bin/env python3
"""
Targeted Evaluation of Patched Samples (Contrastive Defense & FPR Benchmark)
Runs the 20 patched C code samples from the Big-Vul evaluation benchmark through:
  1. AST & Heuristic Mitigation Analysis (analyze_mitigations)
  2. End-to-End CWE-Aware RAG Reasoning with Qwen2.5-Coder 3B

Computes the empirical Patched False-Positive Rate (FPR) and True Negative Rate (TNR),
comparing against the historical 90.0% baseline from Phase 3.1.
"""

import sys
import os
import json
import time
import argparse
from pathlib import Path
from typing import Dict, Any, List

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.analysis.predict_cwe import predict_cwe_from_code, analyze_mitigations
from src.retrieval.bm25_retrieval import build_retrieval_query, retrieve_knowledge
from src.reasoning.knowledge_reasoning import (
    build_reasoning_prompt,
    call_ollama_reasoning,
    parse_bool_safe,
    DEFAULT_OLLAMA_MODEL,
    OLLAMA_API_BASE
)
from src.evaluation.evaluate import run_cwe_rag_sample

DATASET_PATH = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"
KB_PATH = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items.jsonl"
EXPANDED_KB_PATH = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items_expanded.jsonl"
DEFAULT_KB_PATH = EXPANDED_KB_PATH if EXPANDED_KB_PATH.exists() else KB_PATH
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "data" / "evaluation" / "results" / "phase3_2"


def evaluate_patched_samples(
    dataset_path: Path = DATASET_PATH,
    kb_path: Path = DEFAULT_KB_PATH,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    model: str = DEFAULT_OLLAMA_MODEL,
    temperature: float = 0.1,
    timeout: int = 120,
    limit: int = 0
) -> Dict[str, Any]:
    """Execute evaluation on all patched samples."""
    print("=" * 80)
    print("      EVALUATION: PATCHED SAMPLES FALSE-POSITIVE RATE (FPR) BENCHMARK")
    print("=" * 80)
    print(f"Dataset:       {dataset_path}")
    print(f"KB Path:       {kb_path}")
    print(f"LLM Model:     {model}")
    print(f"Temperature:   {temperature}")
    print(f"Output Dir:    {output_dir}")
    print("-" * 80)

    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load patched samples
    samples = []
    with open(dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            line_str = line.strip()
            if not line_str:
                continue
            entry = json.loads(line_str)
            if entry.get("pair_role") == "patched":
                samples.append(entry)

    if limit > 0:
        samples = samples[:limit]

    print(f"Loaded {len(samples)} patched samples for evaluation.\n")

    results = []
    tp_count = 0  # Should be 0 since ground_truth is not vulnerable
    fp_count = 0  # Predicted vulnerable: True (False Positive)
    tn_count = 0  # Predicted vulnerable: False (True Negative)
    conflict_count = 0  # AST vs LLM disagreement
    parse_error_count = 0

    per_cwe = {
        "CWE-78": {"total": 0, "tn": 0, "fp": 0, "conflicts": 0, "parse_errors": 0, "mitigation_detected": 0},
        "CWE-119": {"total": 0, "tn": 0, "fp": 0, "conflicts": 0, "parse_errors": 0, "mitigation_detected": 0}
    }

    start_total_time = time.time()

    for idx, sample in enumerate(samples, 1):
        sample_id = sample.get("sample_id", f"sample_{idx}")
        pair_id = sample.get("pair_id", "unknown")
        code = sample.get("source_code", "")
        
        # Ground truth class from pair_id prefix
        expected_cwe = "CWE-78" if "cwe78" in pair_id else "CWE-119"
        per_cwe[expected_cwe]["total"] += 1

        print(f"[{idx:02d}/{len(samples):02d}] Evaluating {sample_id} ({expected_cwe})...")

        # 1. Standalone AST & Heuristic Mitigation Analysis
        pred_cwes = predict_cwe_from_code(code)
        mit_analysis = analyze_mitigations(code, predicted_cwes=pred_cwes)
        is_mit_patched = mit_analysis.get("is_likely_patched", "unknown")
        guards = mit_analysis.get("detected_guards", [])
        
        if is_mit_patched is True:
            per_cwe[expected_cwe]["mitigation_detected"] += 1

        # 2. End-to-End CWE-Aware RAG Execution
        t0 = time.time()
        sample_res = run_cwe_rag_sample(
            source_code=code,
            kb_path=kb_path,
            top_k=5,
            cwe_boost_weight=1.5,
            model=model,
            temperature=temperature,
            timeout=timeout
        )
        latency = time.time() - t0

        pred_vuln = sample_res.get("predicted_vulnerable")
        pred_cwe = sample_res.get("predicted_cwe", "Unknown")
        conf = sample_res.get("confidence", 0.0)
        raw_llm = sample_res.get("raw_llm_output", {})
        raw_llm_vuln = sample_res.get("raw_llm_is_vulnerable")
        if raw_llm_vuln is None and isinstance(raw_llm, dict):
            raw_llm_vuln = parse_bool_safe(raw_llm.get("is_vulnerable"))
        is_conflict = (pred_vuln == "conflict") or sample_res.get("is_conflict", False)
        is_error = sample_res.get("is_error", False) or not raw_llm or ("error" in raw_llm)
        root_cause = raw_llm.get("vulnerability_analysis", {}).get("root_cause", "N/A") if isinstance(raw_llm, dict) else "N/A"

        if is_error:
            parse_error_count += 1
            per_cwe[expected_cwe]["parse_errors"] += 1
            outcome = "PARSE / EXECUTION ERROR"
        elif is_conflict:
            conflict_count += 1
            per_cwe[expected_cwe]["conflicts"] += 1
            outcome = "CONFLICT (AST vs LLM Disagreement)"
        elif pred_vuln is True:
            fp_count += 1
            per_cwe[expected_cwe]["fp"] += 1
            outcome = "FALSE POSITIVE (False Alarm)"
        elif pred_vuln is False:
            tn_count += 1
            per_cwe[expected_cwe]["tn"] += 1
            outcome = "TRUE NEGATIVE (Correctly Recognized Clean/Patched)"
        else:
            parse_error_count += 1
            per_cwe[expected_cwe]["parse_errors"] += 1
            outcome = "INCONCLUSIVE / ERROR"

        print(f"       -> Result: {outcome}")
        print(f"       -> Raw LLM is_vulnerable: {raw_llm_vuln}")
        print(f"       -> AST Likely Patched: {is_mit_patched} ({len(guards)} guards)")
        print(f"       -> Final Arbitrated: {pred_vuln}, CWE={pred_cwe}, conf={conf:.2f}, time={latency:.2f}s")
        print(f"       -> Root Cause text: {str(root_cause)[:80]}...\n")

        results.append({
            "sample_id": sample_id,
            "pair_id": pair_id,
            "expected_cwe_family": expected_cwe,
            "ground_truth_vulnerable": False,
            "predicted_vulnerable": pred_vuln,
            "raw_llm_is_vulnerable": raw_llm_vuln,
            "is_conflict": is_conflict,
            "predicted_cwe": pred_cwe,
            "confidence": conf,
            "outcome": outcome,
            "latency_seconds": round(latency, 2),
            "ast_mitigation": {
                "is_likely_patched": is_mit_patched,
                "mitigation_score": mit_analysis.get("mitigation_score", 0.0),
                "guard_count": len(guards),
                "guards": guards
            },
            "raw_llm_output": raw_llm
        })

    total_time = time.time() - start_total_time
    total_evaluated = len(samples)
    fpr = (fp_count / total_evaluated) if total_evaluated > 0 else 0.0
    tnr = (tn_count / total_evaluated) if total_evaluated > 0 else 0.0
    conflict_rate = (conflict_count / total_evaluated) if total_evaluated > 0 else 0.0

    summary = {
        "metadata": {
            "evaluation_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "dataset_path": str(dataset_path),
            "kb_path": str(kb_path),
            "model_used": model,
            "temperature": temperature,
            "total_patched_evaluated": total_evaluated,
            "total_elapsed_seconds": round(total_time, 2)
        },
        "overall_metrics": {
            "total_patched": total_evaluated,
            "true_negatives": tn_count,
            "false_positives": fp_count,
            "conflicts": conflict_count,
            "parse_errors": parse_error_count,
            "patched_false_positive_rate": round(fpr, 4),
            "patched_true_negative_rate": round(tnr, 4),
            "conflict_rate": round(conflict_rate, 4),
            "historical_baseline_fpr": 0.90,
            "fpr_reduction_delta": round(0.90 - fpr, 4)
        },
        "ast_mitigation_metrics": {
            "total_flagged_patched_by_ast": sum(c["mitigation_detected"] for c in per_cwe.values()),
            "ast_detection_rate": round(sum(c["mitigation_detected"] for c in per_cwe.values()) / total_evaluated, 4) if total_evaluated else 0.0
        },
        "per_cwe_breakdown": {
            cwe: {
                "total": data["total"],
                "true_negatives": data["tn"],
                "false_positives": data["fp"],
                "conflicts": data["conflicts"],
                "parse_errors": data["parse_errors"],
                "fpr": round(data["fp"] / data["total"], 4) if data["total"] else 0.0,
                "tnr": round(data["tn"] / data["total"], 4) if data["total"] else 0.0,
                "ast_mitigations_detected": data["mitigation_detected"]
            }
            for cwe, data in per_cwe.items()
        },
        "sample_results": results
    }

    # Save to output directory
    output_file = output_dir / "patched_evaluation.json"
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("=" * 80)
    print("                        BENCHMARK RESULTS SUMMARY")
    print("=" * 80)
    print(f"Total Patched Evaluated:   {total_evaluated}")
    print(f"True Negatives (Clean):    {tn_count} / {total_evaluated} ({tnr:.1%})")
    print(f"False Positives (Alarms):  {fp_count} / {total_evaluated} ({fpr:.1%})")
    print(f"Conflicts (AST vs LLM):    {conflict_count} / {total_evaluated} ({conflict_rate:.1%})")
    print(f"Parse / Execution Errors:  {parse_error_count} / {total_evaluated}")
    print(f"Patched FPR:               {fpr:.1%} ({fp_count} FP / {total_evaluated} Patched)")
    print("-" * 80)
    for cwe, data in per_cwe.items():
        cwe_fpr = (data["fp"] / data["total"]) if data["total"] else 0.0
        cwe_tnr = (data["tn"] / data["total"]) if data["total"] else 0.0
        print(f"  {cwe:8s} -> TN: {data['tn']:2d}/{data['total']:2d} ({cwe_tnr:5.1%}) | FP: {data['fp']:2d}/{data['total']:2d} (FPR: {cwe_fpr:5.1%}) | Conflicts: {data['conflicts']:2d} | AST Flags: {data['mitigation_detected']:2d}")
    print("=" * 80)
    print(f"Detailed results saved to: {output_file}")
    print(f"Total execution time:      {total_time:.1f}s")
    print("=" * 80)

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate patched samples against False Positive Rate")
    parser.add_argument("--dataset-path", type=str, default=str(DATASET_PATH), help="Path to evaluation dataset")
    parser.add_argument("--kb-path", type=str, default=str(DEFAULT_KB_PATH), help="Path to knowledge base")
    parser.add_argument("--output-dir", type=str, default=str(DEFAULT_OUTPUT_DIR), help="Output directory")
    parser.add_argument("--model", type=str, default=DEFAULT_OLLAMA_MODEL, help="Ollama model")
    parser.add_argument("--temperature", type=float, default=0.1, help="Temperature")
    parser.add_argument("--timeout", type=int, default=120, help="Per-sample timeout")
    parser.add_argument("--limit", type=int, default=0, help="Limit number of samples (0 for all)")
    args = parser.parse_args()

    evaluate_patched_samples(
        dataset_path=Path(args.dataset_path),
        kb_path=Path(args.kb_path),
        output_dir=Path(args.output_dir),
        model=args.model,
        temperature=args.temperature,
        timeout=args.timeout,
        limit=args.limit
    )
