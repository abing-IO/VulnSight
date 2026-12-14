#!/usr/bin/env python3
"""
Unit and integration tests for the MITRE CWE Hierarchy Taxonomy Engine,
Hierarchical Graph Boosting in BM25 retrieval, and Zero Data Leakage guarantees.
"""

import sys
import json
from pathlib import Path
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

try:
    from src.retrieval.cwe_hierarchy import (
        normalize_cwe_id,
        get_cwe_name,
        get_cwe_distance,
        get_match_type,
        calculate_hierarchical_boost
    )
    from src.retrieval.bm25_retrieval import retrieve_knowledge
    from src.knowledge_base.expand_kb import extract_evaluation_cves
except ImportError:
    from retrieval.cwe_hierarchy import (
        normalize_cwe_id,
        get_cwe_name,
        get_cwe_distance,
        get_match_type,
        calculate_hierarchical_boost
    )
    from retrieval.bm25_retrieval import retrieve_knowledge
    from knowledge_base.expand_kb import extract_evaluation_cves

EXPANDED_KB_PATH = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items_expanded.jsonl"
ORIGINAL_KB_PATH = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items.jsonl"
DATASET_PATH = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"


def test_normalize_cwe_id():
    assert normalize_cwe_id("CWE-78") == "CWE-78"
    assert normalize_cwe_id("cwe-78") == "CWE-78"
    assert normalize_cwe_id("CWE78") == "CWE-78"
    assert normalize_cwe_id("cwe_119") == "CWE-119"
    assert normalize_cwe_id("") == ""
    assert normalize_cwe_id(None) == ""


def test_cwe_exact_distance():
    assert get_cwe_distance("CWE-78", "CWE-78") == 0
    assert get_cwe_distance("CWE-119", "CWE-119") == 0
    assert get_match_type("CWE-78", "CWE-78") == "exact"


def test_cwe_parent_child_distance():
    # Memory Buffer hierarchy: CWE-119 -> CWE-120, CWE-125, CWE-787
    assert get_cwe_distance("CWE-119", "CWE-120") == 1
    assert get_cwe_distance("CWE-120", "CWE-119") == 1
    assert get_cwe_distance("CWE-119", "CWE-125") == 1
    assert get_cwe_distance("CWE-119", "CWE-787") == 1
    assert get_cwe_distance("CWE-125", "CWE-126") == 1
    assert get_cwe_distance("CWE-125", "CWE-127") == 1
    assert get_cwe_distance("CWE-119", "CWE-126") == 2
    assert get_cwe_distance("CWE-119", "CWE-127") == 2
    assert get_match_type("CWE-119", "CWE-120") == "parent_child"
    assert get_match_type("CWE-125", "CWE-126") == "parent_child"
    assert get_match_type("CWE-119", "CWE-126") == "grandparent_grandchild"

    # Command Injection hierarchy: CWE-77 -> CWE-78 -> CWE-88
    assert get_cwe_distance("CWE-77", "CWE-78") == 1
    assert get_cwe_distance("CWE-78", "CWE-88") == 1
    assert get_match_type("CWE-78", "CWE-88") == "parent_child"


def test_cwe_sibling_and_grandparent_distance():
    # Sibling pairs (distance 2, share parent CWE-119)
    assert get_cwe_distance("CWE-120", "CWE-125") == 2
    assert get_match_type("CWE-120", "CWE-125") == "sibling"

    # Sibling pairs (distance 2, share parent CWE-120 or CWE-787)
    assert get_cwe_distance("CWE-121", "CWE-122") == 2
    assert get_match_type("CWE-121", "CWE-122") == "sibling"

    # Grandparent / Grandchild pairs (distance 2)
    assert get_cwe_distance("CWE-119", "CWE-121") == 2
    assert get_cwe_distance("CWE-119", "CWE-122") == 2
    assert get_match_type("CWE-119", "CWE-121") == "grandparent_grandchild"

    assert get_cwe_distance("CWE-74", "CWE-78") == 2
    assert get_cwe_distance("CWE-77", "CWE-88") == 2
    assert get_match_type("CWE-77", "CWE-88") == "grandparent_grandchild"


def test_cwe_unrelated_distance():
    # Completely distinct branches
    assert get_cwe_distance("CWE-78", "CWE-119") is None
    assert get_match_type("CWE-78", "CWE-119") == "unrelated"

    assert get_cwe_distance("CWE-88", "CWE-476") is None
    assert get_match_type("CWE-88", "CWE-476") == "unrelated"

    assert get_cwe_distance("CWE-121", "CWE-89") is None
    assert get_match_type("CWE-121", "CWE-89") == "unrelated"


def test_calculate_hierarchical_boost_values():
    # Exact match: 1.0 + 1.5 * 1.0 * (0.5^0) = 2.5000
    boost_0, dist_0, type_0 = calculate_hierarchical_boost("CWE-78", "CWE-78", confidence=1.0, boost_alpha=1.5, gamma=0.5)
    assert dist_0 == 0
    assert type_0 == "exact"
    assert boost_0 == pytest.approx(2.5000)

    # 1-hop (parent-child): 1.0 + 1.5 * 1.0 * (0.5^1) = 1.7500
    boost_1, dist_1, type_1 = calculate_hierarchical_boost("CWE-78", "CWE-88", confidence=1.0, boost_alpha=1.5, gamma=0.5)
    assert dist_1 == 1
    assert type_1 == "parent_child"
    assert boost_1 == pytest.approx(1.7500)

    # 2-hop (sibling/grandparent): 1.0 + 1.5 * 1.0 * (0.5^2) = 1.3750
    boost_2, dist_2, type_2 = calculate_hierarchical_boost("CWE-119", "CWE-121", confidence=1.0, boost_alpha=1.5, gamma=0.5)
    assert dist_2 == 2
    assert type_2 == "grandparent_grandchild"
    assert boost_2 == pytest.approx(1.3750)

    # Unrelated: no boost (1.0000)
    boost_u, dist_u, type_u = calculate_hierarchical_boost("CWE-78", "CWE-119", confidence=1.0, boost_alpha=1.5, gamma=0.5)
    assert dist_u is None
    assert type_u == "unrelated"
    assert boost_u == pytest.approx(1.0000)


def test_hierarchical_retrieval_boosts_subtypes_on_expanded_kb():
    assert EXPANDED_KB_PATH.exists()
    
    # Query predicting parent CWE-119 with confidence 1.0
    predicted = [{"cwe_id": "CWE-119", "cwe_name": "Buffer Operations", "confidence": 1.0}]
    
    # Run hierarchical retrieval
    results = retrieve_knowledge(
        query="stack heap buffer overflow bounds check copy memory",
        kb_path=EXPANDED_KB_PATH,
        top_k=10,
        predicted_cwes=predicted,
        cwe_boost_weight=1.5,
        use_hierarchical_boost=True
    )

    assert len(results) > 0
    
    # Check that items with child CWEs (CWE-120, CWE-121, CWE-122, CWE-125, CWE-787)
    # receive appropriate hierarchical decay boost (> 1.0)
    hierarchically_boosted = [r for r in results if r["cwe_distance"] in (1, 2)]
    assert len(hierarchically_boosted) > 0

    for item in hierarchically_boosted:
        assert item["cwe_boost"] > 1.0
        assert item["match_type"] in ("parent_child", "sibling", "grandparent_grandchild")
        assert item["relevance_score"] > item["raw_bm25_score"]


def test_strict_zero_data_leakage():
    eval_cves = extract_evaluation_cves(DATASET_PATH)
    assert len(eval_cves) == 16, f"Expected 16 evaluation CVEs, got {len(eval_cves)}"

    # Check original KB
    orig_cves = set()
    with open(ORIGINAL_KB_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                orig_cves.add(json.loads(line).get("cve_id", "").strip().upper())

    # Check expanded KB
    exp_cves = set()
    with open(EXPANDED_KB_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                exp_cves.add(json.loads(line).get("cve_id", "").strip().upper())

    assert len(orig_cves.intersection(eval_cves)) == 0, "Leakage detected in original KB!"
    assert len(exp_cves.intersection(eval_cves)) == 0, "Leakage detected in expanded KB!"
    assert len(exp_cves) >= 70, f"Expected at least 70 items in expanded KB, found {len(exp_cves)}"
