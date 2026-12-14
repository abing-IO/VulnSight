#!/usr/bin/env python3
"""
Targeted Evaluation of Vulnerable Samples (Recall Benchmark)
Runs the 20 vulnerable C code samples from the Big-Vul evaluation benchmark through:
  1. AST & Heuristic Mitigation Analysis (analyze_mitigations)
  2. End-to-End CWE-Aware RAG Reasoning with Qwen2.5-Coder 3B

Measures True Positives (TP), False Negatives (FN), and Recall overall and per CWE.
Detects any empty or failed JSON parsing outputs.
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
    DEFAULT_OLLAMA_MODEL,
    OLLAMA_API_BASE
)
from src.evaluation.evaluate import run_cwe_rag_sample

DATASET_PATH = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"
KB_PATH_EXPANDED = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items_expanded.jsonl"
KB_PATH_DEFAULT = KB_PATH_EXPANDED if KB_PATH_EXPANDED.exists() else (PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items.jsonl")
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "data" / "evaluation" / "results" / "phase3_2"


def evaluate_vulnerable_samples(
    dataset_path: Path = DATASET_PATH,
    kb_path: Path = KB_PATH_DEFAULT,
    output_file: Optional[Path] = None,
    model: str = DEFAULT_OLLAMA_MODEL,
    temperature: float = 0.1,
    timeout: int = 120,
    limit: int = 0
) -> Dict[str, Any]:
    """Execute evaluation on all 20 vulnerable samples."""
    print("=" * 80)
    print("      EVALUATION: VULNERABLE SAMPLES RECALL BENCHMARK")
    print("=" * 80)
    print(f"Dataset:       {dataset_path}")
    print(f"KB Path:       {kb_path}")
    print(f"LLM Model:     {model}")
    print(f"Temperature:   {temperature}")
    print(f"Output File:   {output_file}")
    print("-" * 80)

    # 1. Load vulnerable samples
    samples = []
    with open(dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            line_str = line.strip()
            if not line_str:
                continue
            entry = json.loads(line_str)
            if entry.get("pair_role") == "vulnerable":
                samples.append(entry)

    if limit > 0:
        samples = samples[:limit]

    print(f"Loaded {len(samples)} vulnerable samples for evaluation.\n")

    results = []
    tp_count = 0  # Predicted vulnerable: True (Correct)
    fn_count = 0  # Predicted vulnerable: False (Missed)
    conflict_count = 0
    parse_failure_count = 0

    per_cwe = {
        "CWE-78": {"total": 0, "tp": 0, "fn": 0, "conflicts": 0, "parse_failures": 0},
        "CWE-119": {"total": 0, "tp": 0, "fn": 0, "conflicts": 0, "parse_failures": 0}
    }

    missed_sample_ids = []
    start_total_time = time.time()

    for idx, sample in enumerate(samples, 1):
        sample_id = sample.get("sample_id", f"sample_{idx}")
        pair_id = sample.get("pair_id", "unknown")
        code = sample.get("source_code", "")

        expected_cwe = "CWE-78" if "cwe78" in pair_id else "CWE-119"
        per_cwe[expected_cwe]["total"] += 1

        print(f"[{idx:02d}/{len(samples):02d}] Evaluating {sample_id} ({expected_cwe})...")

        # Standalone AST mitigation analysis
        pred_cwes = predict_cwe_from_code(code)
        mit_analysis = analyze_mitigations(code, predicted_cwes=pred_cwes)
        is_mit_patched = mit_analysis.get("is_likely_patched", "unknown")
        guards = mit_analysis.get("detected_guards", [])
        unmitigated_sinks = mit_analysis.get("unmitigated_sinks", [])

        # End-to-End CWE-Aware RAG Execution
        t0 = time.time()
        parse_failed = False
        error_msg = None
        sample_res = {}
        try:
            sample_res = run_cwe_rag_sample(
                source_code=code,
                kb_path=kb_path,
                top_k=5,
                cwe_boost_weight=1.5,
                model=model,
                temperature=temperature,
                timeout=timeout
            )
        except Exception as e:
            parse_failed = True
            error_msg = str(e)
            sample_res = {
                "predicted_vulnerable": None,
                "is_error": True,
                "predicted_cwe": "ERROR",
                "confidence": 0.0,
                "raw_llm_output": {"error": str(e), "is_vulnerable": None}
            }

        latency = time.time() - t0

        raw_llm = sample_res.get("raw_llm_output", {})
        if not raw_llm or "error" in raw_llm:
            parse_failed = True
            parse_failure_count += 1
            per_cwe[expected_cwe]["parse_failures"] += 1

        raw_llm_vuln = sample_res.get("raw_llm_is_vulnerable")
        if raw_llm_vuln is None and isinstance(raw_llm, dict):
            raw_llm_vuln = parse_bool_safe(raw_llm.get("is_vulnerable"))
        pred_vuln = sample_res.get("predicted_vulnerable")
        pred_cwe = sample_res.get("predicted_cwe", "Unknown")
        conf = sample_res.get("confidence", 0.0)
        is_conflict = (pred_vuln == "conflict") or sample_res.get("is_conflict", False)
        root_cause = raw_llm.get("vulnerability_analysis", {}).get("root_cause", "N/A") if isinstance(raw_llm, dict) else "N/A"

        if parse_failed or pred_vuln is None:
            outcome = "PARSE / EXECUTION ERROR"
        elif is_conflict:
            conflict_count += 1
            per_cwe[expected_cwe]["conflicts"] += 1
            outcome = "CONFLICT (AST vs LLM Disagreement)"
        elif pred_vuln is True:
            tp_count += 1
            per_cwe[expected_cwe]["tp"] += 1
            outcome = "TRUE POSITIVE"
        elif pred_vuln is False:
            fn_count += 1
            per_cwe[expected_cwe]["fn"] += 1
            outcome = "FALSE NEGATIVE (Missed Vulnerability)"
            missed_sample_ids.append({
                "sample_id": sample_id,
                "expected_cwe": expected_cwe,
                "raw_llm_is_vulnerable": raw_llm_vuln,
                "predicted_vulnerable": pred_vuln,
                "ast_is_patched": is_mit_patched,
                "unmitigated_sinks": unmitigated_sinks,
                "root_cause": str(root_cause)[:120]
            })
        else:
            outcome = "INCONCLUSIVE"

        print(f"       -> Result: {outcome}")
        print(f"       -> Raw LLM is_vulnerable: {raw_llm_vuln}")
        print(f"       -> Arbitrated predicted_vulnerable: {pred_vuln}")
        print(f"       -> AST: likely_patched={is_mit_patched}, unmitigated_sinks={unmitigated_sinks}, guards={len(guards)}")
        print(f"       -> Root Cause: {str(root_cause)[:70]}... (latency={latency:.2f}s)\n")

        results.append({
            "sample_id": sample_id,
            "pair_id": pair_id,
            "expected_cwe_family": expected_cwe,
            "ground_truth_vulnerable": True,
            "predicted_vulnerable": pred_vuln,
            "raw_llm_is_vulnerable": raw_llm_vuln,
            "is_conflict": is_conflict,
            "predicted_cwe": pred_cwe,
            "confidence": conf,
            "outcome": outcome,
            "parse_failed": parse_failed,
            "error_msg": error_msg,
            "latency_seconds": round(latency, 2),
            "ast_mitigation": {
                "is_likely_patched": is_mit_patched,
                "mitigation_score": mit_analysis.get("mitigation_score", 0.0),
                "unmitigated_sinks": unmitigated_sinks,
                "guard_count": len(guards)
            },
            "raw_llm_output": raw_llm
        })

    total_time = time.time() - start_total_time
    total_evaluated = len(samples)
    overall_recall = (tp_count / total_evaluated) if total_evaluated > 0 else 0.0

    cwe78_total = per_cwe["CWE-78"]["total"]
    cwe78_recall = (per_cwe["CWE-78"]["tp"] / cwe78_total) if cwe78_total > 0 else 0.0

    cwe119_total = per_cwe["CWE-119"]["total"]
    cwe119_recall = (per_cwe["CWE-119"]["tp"] / cwe119_total) if cwe119_total > 0 else 0.0

    summary = {
        "metadata": {
            "evaluation_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "dataset_path": str(dataset_path),
            "kb_path": str(kb_path),
            "model_used": model,
            "temperature": temperature,
            "total_vulnerable_evaluated": total_evaluated,
            "total_elapsed_seconds": round(total_time, 2)
        },
        "overall_metrics": {
            "total_vulnerable": total_evaluated,
            "true_positives": tp_count,
            "false_negatives": fn_count,
            "conflicts": conflict_count,
            "recall": round(overall_recall, 4),
            "parse_failures": parse_failure_count
        },
        "per_cwe_breakdown": {
            "CWE-78": {
                "total": cwe78_total,
                "tp": per_cwe["CWE-78"]["tp"],
                "fn": per_cwe["CWE-78"]["fn"],
                "conflicts": per_cwe["CWE-78"]["conflicts"],
                "recall": round(cwe78_recall, 4),
                "parse_failures": per_cwe["CWE-78"]["parse_failures"]
            },
            "CWE-119": {
                "total": cwe119_total,
                "tp": per_cwe["CWE-119"]["tp"],
                "fn": per_cwe["CWE-119"]["fn"],
                "conflicts": per_cwe["CWE-119"]["conflicts"],
                "recall": round(cwe119_recall, 4),
                "parse_failures": per_cwe["CWE-119"]["parse_failures"]
            }
        },
        "missed_samples": missed_sample_ids,
        "sample_results": results
    }

    if output_file:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        print(f"Results saved to: {output_file}")

    print("\n" + "=" * 80)
    print("                      RECALL EVALUATION SUMMARY")
    print("=" * 80)
    print(f"KB Path:              {kb_path.name}")
    print(f"Total Evaluated:      {total_evaluated}")
    print(f"True Positives (TP):  {tp_count}")
    print(f"False Negatives (FN): {fn_count}")
    print(f"Conflicts (AST vs LLM): {conflict_count}")
    print(f"Overall Recall:       {overall_recall * 100:.2f}%")
    print(f"CWE-78 Recall:        {cwe78_recall * 100:.2f}% ({per_cwe['CWE-78']['tp']}/{cwe78_total})")
    print(f"CWE-119 Recall:       {cwe119_recall * 100:.2f}% ({per_cwe['CWE-119']['tp']}/{cwe119_total})")
    print(f"Parse Failures:       {parse_failure_count}")
    print(f"Elapsed Time:         {total_time:.2f}s")
    print("=" * 80)

    if missed_sample_ids:
        print("\nMISSED SAMPLES (False Negatives):")
        for m in missed_sample_ids:
            print(f"  • {m['sample_id']} ({m['expected_cwe']}): raw_llm={m['raw_llm_is_vulnerable']}, AST_patched={m['ast_is_patched']}, sinks={m['unmitigated_sinks']}")
            print(f"    root_cause: {m['root_cause']}")
    else:
        print("\nAll vulnerable samples successfully detected (100% Recall)!")

    return summary


def main():
    parser = argparse.ArgumentParser(description="Evaluate recall on 20 vulnerable Big-Vul samples.")
    parser.add_argument("--dataset-path", type=Path, default=DATASET_PATH, help="Path to dataset.jsonl")
    parser.add_argument("--kb-path", type=Path, default=KB_PATH_DEFAULT, help="Path to knowledge_items.jsonl or expanded")
    parser.add_argument("--output-file", type=Path, default=None, help="Output JSON path")
    parser.add_argument("--model", type=str, default=DEFAULT_OLLAMA_MODEL, help="Ollama model")
    parser.add_argument("--temperature", type=float, default=0.1, help="Temperature")
    parser.add_argument("--timeout", type=int, default=120, help="Ollama timeout")
    parser.add_argument("--limit", type=int, default=0, help="Limit number of samples")
    args = parser.parse_args()

    evaluate_vulnerable_samples(
        dataset_path=args.dataset_path,
        kb_path=args.kb_path,
        output_file=args.output_file,
        model=args.model,
        temperature=args.temperature,
        timeout=args.timeout,
        limit=args.limit
    )


if __name__ == "__main__":
    main()
