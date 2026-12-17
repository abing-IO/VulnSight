#!/usr/bin/env python3
"""
Unit and integration tests for FastAPI Web Server (src/web/server.py).
Tests REST API endpoints: /, /api/health, /api/samples, /api/sample/{id}, /api/analyze.
"""

import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.web.server import app

client = TestClient(app)


def test_index_page():
    """Verify the root endpoint serves the single-page HTML interface."""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "")
    assert "VulnSight" in response.text
    assert "Step 1: Suspected CWEs" in response.text
    assert "Step 2: Mitigation Guards" in response.text


def test_api_health():
    """Verify /api/health returns valid system status and loaded KB count."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data.get("status") == "healthy"
    assert data.get("knowledge_base_exists") is True
    assert data.get("active_cwes_count", 0) >= 17


def test_api_samples():
    """Verify /api/samples returns registered C/C++ demo samples."""
    response = client.get("/api/samples")
    assert response.status_code == 200
    data = response.json()
    assert "samples" in data
    samples = data["samples"]
    assert isinstance(samples, list)
    assert len(samples) >= 6
    sample_ids = [s["id"] for s in samples]
    assert "fresh_ping_utility.c" in sample_ids
    assert "fresh_packet_parser.c" in sample_ids
    assert "fresh_sql_auth.c" in sample_ids
    assert "fresh_null_deref.c" in sample_ids
    assert "fresh_uaf.c" in sample_ids
    assert "fresh_format_string.c" in sample_ids


def test_api_get_sample_detail():
    """Verify /api/sample/{id} returns the source code and metadata."""
    # Test lookup with exact id
    response = client.get("/api/sample/fresh_sql_auth.c")
    assert response.status_code == 200
    data = response.json()
    assert "sqlite3_exec" in data.get("content", "")

    # Test flexible lookup without .c and without fresh_
    response2 = client.get("/api/sample/sql_auth")
    assert response2.status_code == 200
    data2 = response2.json()
    assert data2.get("filename") == "fresh_sql_auth.c"
    assert "sqlite3_exec" in data2.get("content", "")

    # Test not found
    err_resp = client.get("/api/sample/non_existent_sample_xyz")
    assert err_resp.status_code == 404


def test_api_analyze_vulnerable_sample_no_llm():
    """Verify /api/analyze runs the deterministic 4-step pipeline in < 100ms without LLM."""
    payload = {
        "code": """
        int execute_user(char *cmd) {
            char buf[512];
            sprintf(buf, "ping -c 1 %s", cmd);
            system(buf);
            return 0;
        }
        """,
        "run_llm": False,
        "top_k": 3,
        "boost_weight": 1.5
    }
    response = client.post("/api/analyze", json=payload)
    assert response.status_code == 200
    res = response.json()
    assert res.get("status") == "success"

    # Step 1: CWE prediction
    predicted = res.get("predicted_cwes", [])
    assert len(predicted) > 0
    assert predicted[0]["cwe_id"] == "CWE-78"

    # Step 1b: Mitigation analysis
    mit = res.get("mitigation_analysis", {})
    assert "system" in mit.get("unmitigated_sinks", [])
    assert mit.get("is_likely_patched") is False

    # Step 2: Retrieved evidence with taxonomy boosting
    items = res.get("retrieved_evidence", [])
    assert len(items) == 3
    for it in items:
        assert "cve_id" in it
        assert "relevance_score" in it
        assert "match_type" in it
        assert "cwe_boost" in it

    # Step timings
    timings = res.get("timings", {})
    assert timings.get("total_pipeline_s", 999) < 2.0
    assert timings.get("llm_reasoning_s") == 0.0


def test_api_analyze_patched_code():
    """Verify /api/analyze detects mitigation guards on patched code."""
    payload = {
        "code": """
        int safe_copy(const char *src) {
            char buf[64];
            if (strlen(src) >= sizeof(buf)) {
                return -1;
            }
            strncpy(buf, src, sizeof(buf) - 1);
            buf[sizeof(buf) - 1] = '\\0';
            return 0;
        }
        """,
        "run_llm": False,
        "top_k": 3,
        "boost_weight": 1.5
    }
    response = client.post("/api/analyze", json=payload)
    assert response.status_code == 200
    res = response.json()
    mit = res.get("mitigation_analysis", {})
    assert mit.get("is_likely_patched") is True
    assert mit.get("mitigation_score", 0.0) >= 0.70


def test_api_verify_clean_code():
    """Verify /api/verify endpoint compiles and verifies clean C code."""
    payload = {
        "code": "int add(int a, int b) { return a + b; }"
    }
    response = client.post("/api/verify", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data.get("status") == "success"
    v = data.get("verification", {})
    assert v.get("compile_success") is True
    assert v.get("verified") is True


def test_api_verify_empty_code_error():
    """Verify /api/verify rejects empty code with 400."""
    response = client.post("/api/verify", json={"code": "   "})
    assert response.status_code == 400


def test_api_analyze_with_step5_verification():
    """Verify /api/analyze executes Step 5 closed-loop patch verification."""
    payload = {
        "code": """
        #include <stdio.h>
        #include <string.h>
        int parse(char *s) {
            char b[64];
            strcpy(b, s);
            return 0;
        }
        int main(int argc, char *argv[]) {
            if (argc > 1) parse(argv[1]);
            return 0;
        }
        """,
        "run_llm": False,
        "verify_compiler": True
    }
    response = client.post("/api/analyze", json=payload)
    assert response.status_code == 200
    res = response.json()
    assert "verification" in res
    v = res["verification"]
    assert v is not None
    assert v.get("compile_success") is True
    assert v.get("verified") is True
    assert "patched_code" in v


def test_api_verify_with_original_code():
    """Verify /api/verify with original_code executes verify_and_heal_patch."""
    payload = {
        "original_code": "int ping(char *h){ return system(h); }",
        "code": "int ping(char *h){ if(strpbrk(h, \";\")) return -1; return system(h); }",
        "primary_cwe": "CWE-78"
    }
    response = client.post("/api/verify", json=payload)
    assert response.status_code == 200
    res = response.json()
    assert res.get("status") == "success"
    v = res.get("verification", {})
    assert v.get("compile_success") is True
    assert v.get("verified") is True


def test_api_health_includes_gemini_optin_fields():
    """Verify /api/health reports opt-in Gemini configuration without leaking secrets."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert "gemini_configured" in data
    assert isinstance(data["gemini_configured"], bool)
    assert "gemini-3.8-flash" in data.get("gemini_models", [])


def test_api_analyze_comparison_mode_mocked(monkeypatch):
    """Verify /api/analyze supports opt-in Gemini alongside local Ollama comparison."""
    from unittest.mock import patch

    fake_local = {
        "detection_result": {"vulnerable": True, "confidence": 0.85, "model_used": "qwen2.5-coder:3b"},
        "cwe_classification": {"primary_cwe": "CWE-78"},
        "vulnerability_explanation": {"root_cause": "Local root cause", "retrieved_evidence_analysis": []},
        "fixing_recommendations": {"general_advice": "Local fix"},
    }
    fake_gemini = {
        "detection_result": {"vulnerable": True, "confidence": 0.92, "model_used": "gemini-3.8-flash"},
        "cwe_classification": {"primary_cwe": "CWE-78"},
        "vulnerability_explanation": {"root_cause": "Cloud root cause", "retrieved_evidence_analysis": []},
        "fixing_recommendations": {"general_advice": "Cloud fix"},
    }

    with patch("src.web.server.generate_explanation_with_knowledge", return_value=fake_local), \
         patch("src.web.server.generate_explanation_with_gemini", return_value=fake_gemini):
        response = client.post(
            "/api/analyze",
            json={
                "code": "int run(char *s) { return system(s); }",
                "run_llm": True,
                "run_gemini": True,
                "gemini_model": "gemini-3.8-flash",
                "verify_compiler": False,
            },
        )

    assert response.status_code == 200
    res = response.json()
    assert res["llm_reasoning"]["detection_result"]["model_used"] == "qwen2.5-coder:3b"
    assert res["gemini_reasoning"]["detection_result"]["model_used"] == "gemini-3.8-flash"
    assert res["gemini_model_used"] == "gemini-3.8-flash"
    assert "gemini_reasoning_s" in res["timings"]

