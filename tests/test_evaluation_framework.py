#!/usr/bin/env python3
"""
Test Suite for Evaluation Framework
Tests:
- dataset loading and sample counts
- pair integrity (vuln vs patched matching)
- leakage checks (CVE and code content disjointness)
- metric calculations (RQ1, RQ2, RQ3/RQ4, Pairwise Accuracy)
- result schema compliance
- baseline configuration (Direct LLM, Plain BM25, CWE-Aware RAG)
- no-CWE-boost behavior for Plain BM25
- CWE-aware boosting behavior for CWE-Aware RAG
"""

import pytest
import json
import re
import sys
from pathlib import Path

# Ensure project root and src are on sys.path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

try:
    from src.evaluation.evaluate import (
        load_evaluation_dataset,
        compute_rq1_cwe_metrics,
        compute_rq2_retrieval_metrics,
        compute_rq3_rq4_detection_metrics,
        serialize_sample_result,
        run_direct_llm_sample,
        run_plain_bm25_sample,
        run_cwe_rag_sample,
        DATASET_PATH,
        KB_PATH
    )
except ImportError:
    from evaluation.evaluate import (
        load_evaluation_dataset,
        compute_rq1_cwe_metrics,
        compute_rq2_retrieval_metrics,
        compute_rq3_rq4_detection_metrics,
        serialize_sample_result,
        run_direct_llm_sample,
        run_plain_bm25_sample,
        run_cwe_rag_sample,
        DATASET_PATH,
        KB_PATH
    )

try:
    from src.retrieval.bm25_retrieval import retrieve_knowledge, build_retrieval_query
except ImportError:
    from retrieval.bm25_retrieval import retrieve_knowledge, build_retrieval_query


# ==============================================================================
# 1. Dataset Loading & Structure
# ==============================================================================

def test_dataset_loading_counts():
    """Verify evaluation dataset contains exactly 40 samples, 20 pairs, 1:1 balance."""
    samples = load_evaluation_dataset(DATASET_PATH)
    assert len(samples) == 40
    
    vuln_samples = [s for s in samples if s["pair_role"] == "vulnerable"]
    patched_samples = [s for s in samples if s["pair_role"] == "patched"]
    assert len(vuln_samples) == 20
    assert len(patched_samples) == 20

    cwe78_pairs = set(s["pair_id"] for s in samples if s["pair_id"].startswith("cwe78"))
    cwe119_pairs = set(s["pair_id"] for s in samples if s["pair_id"].startswith("cwe119"))
    assert len(cwe78_pairs) == 10
    assert len(cwe119_pairs) == 10


def test_pair_integrity():
    """Verify each pair has 1 vuln and 1 patched with matching metadata and different code."""
    samples = load_evaluation_dataset(DATASET_PATH)
    pairs = {}
    for s in samples:
        pid = s["pair_id"]
        role = s["pair_role"]
        if pid not in pairs:
            pairs[pid] = {}
        pairs[pid][role] = s

    assert len(pairs) == 20
    for pid, pair in pairs.items():
        assert "vulnerable" in pair, f"Missing vulnerable sample for {pid}"
        assert "patched" in pair, f"Missing patched sample for {pid}"
        
        v = pair["vulnerable"]
        p = pair["patched"]
        
        # Function and CVE consistency
        assert v["target_function"] == p["target_function"]
        assert v["provenance"]["original_cve"] == p["provenance"]["original_cve"]
        
        # Code difference
        assert v["source_code"] != p["source_code"], f"Code is identical in pair {pid}"
        assert len(v["source_code"]) > 50
        assert len(p["source_code"]) > 50
        
        # Ground truth validity
        assert v["ground_truth"]["vulnerable"] is True
        assert len(v["ground_truth"]["cwes"]) == 1
        assert p["ground_truth"]["vulnerable"] is False
        assert p["ground_truth"]["cwes"] == []
        assert p["ground_truth"]["flawed_construct"] is None
        
        # Commit provenance
        assert re.match(r"^[0-9a-fA-F]{7,40}$", v["provenance"]["commit"])
        assert re.match(r"^[0-9a-fA-F]{7,40}$", v["provenance"]["fixing_commit"])
        assert re.match(r"^[0-9a-fA-F]{7,40}$", v["provenance"]["vulnerable_commit"])


# ==============================================================================
# 2. Strengthened Zero-Leakage Tests
# ==============================================================================

def test_zero_leakage_cve_ids():
    """Verify strict zero CVE-ID overlap between evaluation dataset and frozen 13-CVE KB."""
    samples = load_evaluation_dataset(DATASET_PATH)
    eval_cves = set(s["provenance"]["original_cve"] for s in samples)
    assert len(eval_cves) == 16  # Exactly 16 unique CVEs
    
    kb_cves = set()
    with open(KB_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                item = json.loads(line)
                kb_cves.add(item["cve_id"])
    assert len(kb_cves) == 13  # Exactly 13 frozen KB CVEs
    
    overlap = eval_cves.intersection(kb_cves)
    assert len(overlap) == 0, f"DATA LEAKAGE DETECTED! Overlap: {overlap}"


def test_zero_leakage_code_and_functions():
    """Verify no evaluation target function names or substantive code snippets exist in KB."""
    samples = load_evaluation_dataset(DATASET_PATH)
    with open(KB_PATH, "r", encoding="utf-8") as f:
        kb_text = f.read().lower()
        
    for s in samples:
        tfunc = s["target_function"].lower()
        if len(tfunc) > 4:
            assert tfunc not in kb_text, f"Target function '{tfunc}' found in KB text!"
            
        for line in s["source_code"].splitlines():
            line_clean = line.strip().lower()
            if len(line_clean) > 35:
                assert line_clean not in kb_text, f"Code line '{line_clean}' leaked into KB!"


# ==============================================================================
# 3. Metric Calculations (Unit Tests with Synthetic Data)
# ==============================================================================

def test_compute_rq1_cwe_metrics():
    """Verify RQ1 formula calculations (top-1 accuracy, top-3 hit rate, F1)."""
    mock_samples = [
        {"pair_role": "vulnerable", "ground_truth": {"cwes": ["CWE-78"]}},
        {"pair_role": "vulnerable", "ground_truth": {"cwes": ["CWE-78"]}},
        {"pair_role": "vulnerable", "ground_truth": {"cwes": ["CWE-119"]}},
        {"pair_role": "vulnerable", "ground_truth": {"cwes": ["CWE-119"]}},
        {"pair_role": "patched", "ground_truth": {"cwes": []}}
    ]
    mock_results = [
        {"cwe_predictions": [{"cwe_id": "CWE-78"}, {"cwe_id": "CWE-119"}]},  # Correct top1 & top3
        {"cwe_predictions": [{"cwe_id": "CWE-89"}, {"cwe_id": "CWE-78"}]},   # Incorrect top1, correct top3
        {"cwe_predictions": [{"cwe_id": "CWE-119"}, {"cwe_id": "CWE-78"}]},  # Correct top1 & top3
        {"cwe_predictions": [{"cwe_id": "CWE-22"}]},                          # Incorrect top1 & top3
        {"cwe_predictions": []}
    ]
    
    metrics = compute_rq1_cwe_metrics(mock_samples, mock_results)
    assert metrics["total_vulnerable_evaluated"] == 4
    assert metrics["top1_accuracy"] == 0.5  # 2/4 correct
    assert metrics["top3_hit_rate"] == 0.75  # 3/4 correct
    assert "macro_f1" in metrics
    assert "per_class" in metrics


def test_compute_rq2_retrieval_metrics():
    """Verify RQ2 formula calculations (HitRate@K, Precision@K, MRR)."""
    mock_samples = [
        {"pair_role": "vulnerable", "ground_truth": {"cwes": ["CWE-78"]}},
        {"pair_role": "vulnerable", "ground_truth": {"cwes": ["CWE-119"]}},
    ]
    mock_results = [
        # Sample 1: Target CWE-78. 1st item matches -> hit=1, p@2=1/2=0.5, rr=1.0
        {"retrieval_scores": [{"cwe_id": "CWE-78"}, {"cwe_id": "CWE-119"}]},
        # Sample 2: Target CWE-119. 2nd item matches -> hit=1, p@2=1/2=0.5, rr=0.5
        {"retrieval_scores": [{"cwe_id": "CWE-78"}, {"cwe_id": "CWE-119"}]},
    ]
    
    metrics = compute_rq2_retrieval_metrics(mock_samples, mock_results, top_k=2)
    assert metrics["hit_rate_at_k"] == 1.0
    assert metrics["precision_at_k"] == 0.5
    assert metrics["mrr"] == 0.75  # (1.0 + 0.5) / 2


def test_compute_rq3_rq4_detection_and_pairwise():
    """Verify RQ3/RQ4 formulas, including Pairwise Accuracy logic."""
    mock_samples = [
        {"pair_id": "cwe78_p1", "pair_role": "vulnerable", "ground_truth": {"vulnerable": True, "cwes": ["CWE-78"]}},
        {"pair_id": "cwe78_p1", "pair_role": "patched", "ground_truth": {"vulnerable": False, "cwes": []}},
        {"pair_id": "cwe119_p2", "pair_role": "vulnerable", "ground_truth": {"vulnerable": True, "cwes": ["CWE-119"]}},
        {"pair_id": "cwe119_p2", "pair_role": "patched", "ground_truth": {"vulnerable": False, "cwes": []}},
    ]
    mock_results = [
        # Pair 1: vuln pred True, patched pred False -> Pair 1 is CORRECT (TP=1, TN=1)
        {"predicted_vulnerable": True, "predicted_cwe": "CWE-78", "latency": {}},
        {"predicted_vulnerable": False, "predicted_cwe": "None", "latency": {}},
        # Pair 2: vuln pred True, patched pred True (FP) -> Pair 2 is INCORRECT (TP=1, FP=1)
        {"predicted_vulnerable": True, "predicted_cwe": "CWE-119", "latency": {}},
        {"predicted_vulnerable": True, "predicted_cwe": "CWE-119", "latency": {}},
    ]
    
    metrics = compute_rq3_rq4_detection_metrics(mock_samples, mock_results)
    # TP=2, FP=1, TN=1, FN=0
    assert metrics["confusion_matrix"]["tp"] == 2
    assert metrics["confusion_matrix"]["fp"] == 1
    assert metrics["confusion_matrix"]["tn"] == 1
    assert metrics["confusion_matrix"]["fn"] == 0
    assert metrics["accuracy"] == 0.75  # 3/4
    assert metrics["vulnerable_recall"] == 1.0  # 2/2
    assert metrics["patched_false_positive_rate"] == 0.5  # 1 FP out of 2 patched
    assert metrics["total_pairs"] == 2
    assert metrics["pairwise_correct"] == 1  # Only Pair 1
    assert metrics["pairwise_accuracy"] == 0.5


# ==============================================================================
# 4. Retrieval Behavior Tests (Unboosted vs CWE-Boosted)
# ==============================================================================

def test_plain_bm25_no_cwe_boost():
    """Verify that Plain BM25 assigns boost == 1.0 to all items and relevance_score == raw_bm25_score."""
    query = "buffer overflow string copy"
    items = retrieve_knowledge(
        query=query,
        kb_path=KB_PATH,
        top_k=5,
        predicted_cwes=None,
        cwe_boost_weight=0.0
    )
    assert len(items) > 0
    for item in items:
        assert item["cwe_boost"] == 1.0
        assert item["relevance_score"] == item["raw_bm25_score"]


def test_cwe_aware_boost_behavior():
    """Verify that CWE-Aware retrieval applies boost > 1.0 to matching predicted CWE items."""
    predicted_cwes = [{"cwe_id": "CWE-78", "confidence": 1.0}]
    query = build_retrieval_query("system(cmd);", predicted_cwes)
    items = retrieve_knowledge(
        query=query,
        kb_path=KB_PATH,
        top_k=5,
        predicted_cwes=predicted_cwes,
        cwe_boost_weight=1.5
    )
    assert len(items) > 0
    
    # At least one item should be CWE-78 and boosted
    cwe78_items = [item for item in items if item.get("cwe", {}).get("id") == "CWE-78"]
    assert len(cwe78_items) > 0
    for it in cwe78_items:
        assert it["cwe_boost"] > 1.0
        assert it["matched_predicted_cwe"] is True
        assert it["relevance_score"] > it["raw_bm25_score"]


# ==============================================================================
# 5. Serialization & Schema Compliance
# ==============================================================================

def test_result_schema_compliance():
    """Verify serialized sample result contains all required fields and correct types."""
    mock_sample = {
        "sample_id": "cwe78_pair01_vuln",
        "pair_id": "cwe78_pair01",
        "pair_role": "vulnerable",
        "target_function": "test_func",
        "ground_truth": {
            "vulnerable": True,
            "cwes": ["CWE-78"],
            "root_cause": "Test cause"
        }
    }
    mock_output = {
        "predicted_vulnerable": True,
        "predicted_cwe": "CWE-78",
        "confidence": 0.9,
        "raw_llm_output": {"is_vulnerable": True},
        "retrieved_cves": ["CVE-1999-0067"],
        "retrieval_scores": [{"cve_id": "CVE-1999-0067", "final_score": 5.2}],
        "cwe_predictions": [{"cwe_id": "CWE-78"}],
        "latency": {"total_time_sec": 1.2}
    }
    
    res = serialize_sample_result(mock_sample, mock_output, "cwe_rag")
    required_keys = [
        "sample_id", "pair_id", "pair_role", "target_function", "system",
        "ground_truth_vulnerable", "ground_truth_cwes", "ground_truth_root_cause",
        "predicted_vulnerable", "predicted_cwe", "confidence",
        "retrieved_cves", "retrieval_scores", "cwe_predictions",
        "latency", "raw_llm_output"
    ]
    for key in required_keys:
        assert key in res, f"Missing key: {key} in serialized result"
        
    assert res["system"] == "cwe_rag"
    assert res["ground_truth_vulnerable"] is True
    assert res["predicted_vulnerable"] is True
