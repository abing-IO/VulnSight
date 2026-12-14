#!/usr/bin/env python3
"""
Unit and integration tests for dynamic CWE predictor to BM25 retrieval pipeline.
"""

import sys
from pathlib import Path
import pytest

# Ensure src is on sys.path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from analysis.predict_cwe import predict_cwe_from_code
from retrieval.bm25_retrieval import (
    build_retrieval_query,
    retrieve_knowledge,
    load_knowledge_base
)
from reasoning.knowledge_reasoning import (
    retrieve_relevant_knowledge,
    generate_explanation_with_knowledge
)

KB_PATH = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items.jsonl"
SAMPLE_C_CODE = """
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void vuln(char *str) {
    char buf[32];
    strcpy(buf, str);
    system(buf);
}
"""


def test_predict_cwe_detects_patterns():
    predictions = predict_cwe_from_code(SAMPLE_C_CODE, ".c")
    assert len(predictions) >= 2
    cwe_ids = [p["cwe_id"] for p in predictions]
    assert "CWE-78" in cwe_ids
    assert "CWE-119" in cwe_ids


def test_build_retrieval_query_incorporates_cwes_and_code():
    predictions = predict_cwe_from_code(SAMPLE_C_CODE, ".c")
    query = build_retrieval_query(SAMPLE_C_CODE, predictions)
    
    assert "CWE-78" in query
    assert "CWE-119" in query
    assert "system" in query.lower()
    assert "strcpy" in query.lower()


def test_load_knowledge_base_non_empty():
    items, corpus = load_knowledge_base(KB_PATH)
    assert len(items) >= 10
    assert len(corpus) == len(items)
    # Check that both CWE-78 and CWE-119 exist in the knowledge base
    cwe_set = {item.get("cwe", {}).get("id") for item in items}
    assert "CWE-78" in cwe_set
    assert "CWE-119" in cwe_set


def test_retrieval_with_cwe_boosting():
    predictions = predict_cwe_from_code(SAMPLE_C_CODE, ".c")
    query = build_retrieval_query(SAMPLE_C_CODE, predictions)
    
    # Retrieve without boost
    unboosted = retrieve_knowledge(
        query=query,
        kb_path=KB_PATH,
        top_k=5,
        predicted_cwes=predictions,
        cwe_filter=False,
        cwe_boost_weight=0.0
    )
    
    # Retrieve with boost
    boosted = retrieve_knowledge(
        query=query,
        kb_path=KB_PATH,
        top_k=5,
        predicted_cwes=predictions,
        cwe_filter=False,
        cwe_boost_weight=2.0
    )
    
    assert len(boosted) > 0
    # Boosted items matching predicted CWE should have cwe_boost > 1.0
    for item in boosted:
        if item.get("cwe", {}).get("id") in ["CWE-78", "CWE-119"]:
            assert item["cwe_boost"] > 1.0
            assert item["relevance_score"] > item["raw_bm25_score"]


def test_retrieval_with_cwe_filter():
    # Only predict CWE-78
    single_cwe = [{"cwe_id": "CWE-78", "cwe_name": "Command Injection", "confidence": 0.9}]
    query = "command execution shell injection"
    
    filtered = retrieve_knowledge(
        query=query,
        kb_path=KB_PATH,
        top_k=10,
        predicted_cwes=single_cwe,
        cwe_filter=True,
        cwe_boost_weight=1.0
    )
    
    assert len(filtered) > 0
    # Every single returned item MUST be CWE-78
    for item in filtered:
        assert item.get("cwe", {}).get("id") == "CWE-78"


from unittest.mock import patch


def test_end_to_end_reasoning_integration():
    predictions = predict_cwe_from_code(SAMPLE_C_CODE, ".c")
    knowledge_items = retrieve_relevant_knowledge(
        cwe_or_predictions=predictions,
        kb_path=KB_PATH,
        source_code=SAMPLE_C_CODE,
        top_k=5
    )
    
    assert len(knowledge_items) == 5
    
    mock_llm_response = {
        "is_vulnerable": True,
        "confidence": 0.95,
        "primary_cwe": {
            "cwe_id": "CWE-78",
            "cwe_name": "OS Command Injection",
            "justification": "Direct execution via system()"
        },
        "source_code_observations": {
            "vulnerable_functions_or_buffers": ["system(buf)", "strcpy(buf, str)"],
            "execution_flow": "User str copied to 32 byte buf and passed to system",
            "missing_checks": "No length check on str, no escaping before system"
        },
        "retrieved_evidence_analysis": [
            {
                "cve_id": knowledge_items[0].get("cve_id"),
                "relevance_explanation": "Historical example of shell metacharacter execution"
            }
        ],
        "vulnerability_analysis": {
            "root_cause": "Improper input validation and unsafe system() call",
            "triggering_condition": "Input exceeding buffer size or containing metacharacters",
            "impact": "Arbitrary command execution and memory corruption"
        },
        "remediation": {
            "general_strategy": "Avoid system() and use safe string copying",
            "concrete_code_fixes": ["Use snprintf with buffer size", "Use execve instead of system"],
            "safe_alternatives": ["execve", "strncpy"]
        },
        "limitations": "Only analyzed vulnerable function snippet"
    }
    
    with patch("reasoning.knowledge_reasoning.call_ollama_reasoning", return_value=mock_llm_response):
        explanation = generate_explanation_with_knowledge(
            source_code=SAMPLE_C_CODE,
            predicted_cwe=predictions,
            knowledge_items=knowledge_items
        )
    
    assert explanation["detection_result"]["vulnerable"] is True
    assert explanation["cwe_classification"]["primary_cwe"] in ["CWE-78", "CWE-119"]
    assert len(explanation["knowledge_augmentation"]["knowledge_item_ids"]) == 5
    assert len(explanation["knowledge_augmentation"]["retrieval_ranks"]) == 5
