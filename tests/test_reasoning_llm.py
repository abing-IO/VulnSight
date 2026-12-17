#!/usr/bin/env python3
"""
Unit tests for knowledge-augmented LLM reasoning using Ollama.
All tests use mocks to run offline deterministically without requiring a live Ollama server.
"""

import sys
import json
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
import requests

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from reasoning.knowledge_reasoning import (
    build_reasoning_prompt,
    call_ollama_reasoning,
    call_gemini_reasoning,
    generate_explanation_with_knowledge,
    generate_explanation_with_gemini,
    list_gemini_models,
    synthesize_secure_patch,
    OllamaReasoningError,
    GeminiReasoningError,
    OLLAMA_API_BASE,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_GEMINI_MODEL,
    AVAILABLE_GEMINI_MODELS,
)

SAMPLE_CODE = """
void test_func(char *input) {
    char buf[64];
    strcpy(buf, input);
    system(buf);
}
"""

SAMPLE_PREDICTIONS = [
    {
        "cwe_id": "CWE-78",
        "cwe_name": "OS Command Injection",
        "confidence": 0.5,
        "matched_patterns": ["system\\s*\\("],
        "matched_keywords": ["system"]
    },
    {
        "cwe_id": "CWE-119",
        "cwe_name": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        "confidence": 0.5,
        "matched_patterns": ["strcpy\\s*\\("],
        "matched_keywords": ["strcpy"]
    }
]

SAMPLE_KNOWLEDGE_ITEMS = [
    {
        "knowledge_id": "kb_cve-2002-1898",
        "cve_id": "CVE-2002-1898",
        "cve_description": "Command execution flaw in mail program",
        "cve_references": ["http://example.com/ref1"],
        "cvss": {"score": 7.5, "severity": "HIGH"},
        "cwe": {"id": "CWE-78"},
        "functional_semantics": {
            "abstract_purpose": "Mail program helper",
            "detailed_behavior": "Executes shell commands with user supplied arguments"
        },
        "vulnerability_causes": {
            "triggering_action": "Passing unsanitized shell metacharacters",
            "abstract_cause": "Improper input sanitization",
            "detailed_cause": "The program calls system without checking for semicolons"
        },
        "fixing_solution": {
            "general_solution": "Use parameterized execve instead of system",
            "patch_description": "Replaced system with execve",
            "code_change_pattern": "Avoid shell invocation"
        },
        "rank": 1,
        "relevance_score": 5.43,
        "raw_bm25_score": 3.62,
        "cwe_boost": 1.5,
        "metadata": {
            "source": "NVD",
            "llm_model_used": "qwen2.5-coder:3b"
        }
    },
    {
        "knowledge_id": "kb_cve-1999-0027",
        "cve_id": "CVE-1999-0027",
        "cve_description": "Buffer overflow in ftp daemon via long commands",
        "cve_references": ["http://example.com/ref2"],
        "cvss": {"score": 10.0, "severity": "HIGH"},
        "cwe": {"id": "CWE-119"},
        "functional_semantics": {
            "abstract_purpose": "FTP command parser",
            "detailed_behavior": "Copies input command into fixed length buffer"
        },
        "vulnerability_causes": {
            "triggering_action": "Oversized input string",
            "abstract_cause": "Missing bounds checking on strcpy",
            "detailed_cause": "Unchecked strcpy into stack buffer"
        },
        "fixing_solution": {
            "general_solution": "Use bounded string copy functions",
            "patch_description": "Replaced strcpy with strncpy",
            "code_change_pattern": "Bounds check input length"
        },
        "rank": 2,
        "relevance_score": 4.80,
        "raw_bm25_score": 3.20,
        "cwe_boost": 1.5,
        "metadata": {
            "source": "NVD",
            "llm_model_used": "qwen2.5-coder:3b"
        }
    }
]


# 1. Test Prompt Construction
def test_prompt_construction():
    prompt = build_reasoning_prompt(
        source_code=SAMPLE_CODE,
        predicted_cwes=SAMPLE_PREDICTIONS,
        knowledge_items=SAMPLE_KNOWLEDGE_ITEMS
    )
    
    # Prompt must contain source code
    assert "void test_func" in prompt
    assert "strcpy(buf, input)" in prompt
    assert "system(buf)" in prompt
    
    # Prompt must contain predicted CWE candidates
    assert "CWE-78" in prompt
    assert "CWE-119" in prompt
    
    # Prompt must contain retrieved CVE evidence
    assert "CVE-2002-1898" in prompt
    assert "CVE-1999-0027" in prompt
    
    # Prompt must enforce strict anti-hallucination and evidence grounding instructions
    assert "SOURCE CODE OBSERVATION" in prompt
    assert "HISTORICAL CVE EVIDENCE" in prompt
    assert "Do NOT invent or hallucinate any external CVE IDs" in prompt
    assert "OUTPUT FORMAT" in prompt


# 2. Test Successful Ollama API Call & JSON Parsing
def test_successful_ollama_call():
    mock_payload = {
        "response": json.dumps({
            "is_vulnerable": True,
            "confidence": 0.92,
            "primary_cwe": {
                "cwe_id": "CWE-78",
                "cwe_name": "OS Command Injection",
                "justification": "Input passed to system()"
            },
            "source_code_observations": {
                "vulnerable_functions_or_buffers": ["system(buf)"],
                "execution_flow": "input copied to buf and passed to system",
                "missing_checks": "no sanitization"
            },
            "retrieved_evidence_analysis": [
                {
                    "cve_id": "CVE-2002-1898",
                    "relevance_explanation": "Similar use of system call"
                }
            ],
            "vulnerability_analysis": {
                "root_cause": "Direct system execution",
                "triggering_condition": "Metacharacters in input",
                "impact": "Command execution"
            },
            "remediation": {
                "general_strategy": "Use execve",
                "concrete_code_fixes": ["Replace system with execve"],
                "safe_alternatives": ["execve"]
            },
            "limitations": "Snippet only"
        })
    }
    
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = mock_payload
    
    with patch("requests.post", return_value=mock_response) as mock_post:
        result = call_ollama_reasoning("test prompt", model="qwen2.5-coder:3b", temperature=0.1)
        
        assert mock_post.called
        call_kwargs = mock_post.call_args[1]
        assert call_kwargs["json"]["model"] == "qwen2.5-coder:3b"
        assert call_kwargs["json"]["format"] == "json"
        assert call_kwargs["json"]["options"]["temperature"] == 0.1
        
        assert result["is_vulnerable"] is True
        assert result["primary_cwe"]["cwe_id"] == "CWE-78"
        assert len(result["retrieved_evidence_analysis"]) == 1


# 3. Test Malformed/Non-JSON Response from Ollama (Must Raise OllamaReasoningError)
def test_malformed_json_response_raises_error():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"response": "This is plain text, not valid JSON { broken"}
    
    with patch("requests.post", return_value=mock_response):
        with pytest.raises(OllamaReasoningError) as exc_info:
            call_ollama_reasoning("test prompt")
        assert "not valid JSON" in str(exc_info.value)


# 4. Test Empty Response from Ollama (Must Raise OllamaReasoningError)
def test_empty_response_raises_error():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"response": "   "}
    
    with patch("requests.post", return_value=mock_response):
        with pytest.raises(OllamaReasoningError) as exc_info:
            call_ollama_reasoning("test prompt")
        assert "empty response" in str(exc_info.value)


# 5. Test Ollama Server HTTP 500 Error (Must Raise OllamaReasoningError)
def test_ollama_http_500_error():
    mock_response = MagicMock()
    mock_response.status_code = 500
    mock_response.text = "Internal Server Error"
    
    with patch("requests.post", return_value=mock_response):
        with pytest.raises(OllamaReasoningError) as exc_info:
            call_ollama_reasoning("test prompt")
        assert "HTTP error 500" in str(exc_info.value)


# 6. Test Ollama Server Connection Failure (Must Raise OllamaReasoningError, NOT Mock Fallback)
def test_ollama_connection_failure():
    with patch("requests.post", side_effect=requests.exceptions.ConnectionError("Connection refused")):
        with pytest.raises(OllamaReasoningError) as exc_info:
            call_ollama_reasoning("test prompt")
        assert "Failed to connect to local Ollama server" in str(exc_info.value)


# 7. Test Explanation Generation Preserves Retrieval Provenance & Schema
def test_generate_explanation_schema_and_provenance():
    mock_llm_dict = {
        "is_vulnerable": True,
        "confidence": 0.95,
        "primary_cwe": {
            "cwe_id": "CWE-78",
            "cwe_name": "OS Command Injection",
            "justification": "Direct execution via system()"
        },
        "source_code_observations": {
            "vulnerable_functions_or_buffers": ["system(buf)", "strcpy(buf, input)"],
            "execution_flow": "input is copied to 64 byte buffer then passed to system",
            "missing_checks": "No length check on input, no metacharacter filter"
        },
        "retrieved_evidence_analysis": [
            {
                "cve_id": "CVE-2002-1898",
                "relevance_explanation": "Similar system command injection vulnerability"
            },
            {
                "cve_id": "CVE-1999-0027",
                "relevance_explanation": "Similar buffer overflow pattern via unchecked string copy"
            }
        ],
        "vulnerability_analysis": {
            "root_cause": "Unchecked string copy and unvalidated system call",
            "triggering_condition": "Passing long string or shell metacharacters",
            "impact": "Remote command execution and memory corruption"
        },
        "remediation": {
            "general_strategy": "Avoid shell execution and use bounded copies",
            "concrete_code_fixes": [
                "Replace strcpy with snprintf(buf, sizeof(buf), \"%s\", input)",
                "Avoid system(buf); use execv or fork/exec pattern"
            ],
            "safe_alternatives": ["execv", "snprintf"]
        },
        "limitations": "Analysis based on provided snippet"
    }

    with patch("reasoning.knowledge_reasoning.call_ollama_reasoning", return_value=mock_llm_dict):
        explanation = generate_explanation_with_knowledge(
            source_code=SAMPLE_CODE,
            predicted_cwe=SAMPLE_PREDICTIONS,
            knowledge_items=SAMPLE_KNOWLEDGE_ITEMS,
            llm_model="qwen2.5-coder:3b"
        )

    # 1. Detection Result
    assert explanation["detection_result"]["vulnerable"] is True
    assert 0.50 <= explanation["detection_result"]["confidence"] <= 1.0
    assert explanation["detection_result"]["model_used"] == "qwen2.5-coder:3b"
    assert explanation["detection_result"]["detection_method"] == "CWE-aware Knowledge-level RAG"

    # 2. CWE Classification
    assert explanation["cwe_classification"]["primary_cwe"] == "CWE-78"
    assert "system()" in explanation["cwe_classification"]["justification"]

    # 3. Grounded Source Observations vs Historical Evidence
    obs = explanation["vulnerability_explanation"]["source_code_observations"]
    assert "system(buf)" in obs["vulnerable_functions_or_buffers"]
    
    evidence = explanation["vulnerability_explanation"]["retrieved_evidence_analysis"]
    assert len(evidence) == 2
    assert evidence[0]["cve_id"] == "CVE-2002-1898"
    assert evidence[0]["verified_in_retrieval"] is True
    assert evidence[1]["cve_id"] == "CVE-1999-0027"
    assert evidence[1]["verified_in_retrieval"] is True

    # 4. Retrieval Provenance (Strictly Preserved)
    aug = explanation["knowledge_augmentation"]
    assert aug["knowledge_items_used"] == 2
    assert aug["retrieved_cves"] == ["CVE-2002-1898", "CVE-1999-0027"]
    ranks = aug["retrieval_ranks"]
    assert len(ranks) == 2
    assert ranks[0]["cve_id"] == "CVE-2002-1898"
    assert ranks[0]["rank"] == 1
    assert ranks[0]["relevance_score"] == 5.43
    assert ranks[0]["raw_bm25_score"] == 3.62
    assert ranks[0]["cwe_boost"] == 1.5

    # 5. Remediation & Limitations
    remed = explanation["fixing_recommendations"]
    assert len(remed["specific_practices"]) == 2
    assert "snprintf" in remed["safe_alternatives"]
    assert explanation["limitations_and_assumptions"]["analysis_limitations"] == "Analysis based on provided snippet"


# 8. Test That Ollama Failure with raise_on_error=False Preserves Retrieval Metadata
def test_generate_explanation_failure_payload():
    with patch("requests.post", side_effect=requests.exceptions.ConnectionError("Connection refused")):
        failed_explanation = generate_explanation_with_knowledge(
            source_code=SAMPLE_CODE,
            predicted_cwe=SAMPLE_PREDICTIONS,
            knowledge_items=SAMPLE_KNOWLEDGE_ITEMS,
            llm_model="qwen2.5-coder:3b",
            raise_on_error=False
        )

    assert failed_explanation["detection_result"]["vulnerable"] is None
    assert "FAILED" in failed_explanation["detection_result"]["detection_method"]
    assert "Connection refused" in failed_explanation["detection_result"]["error"]
    
    # Provenance must still be preserved even on LLM failure!
    assert failed_explanation["knowledge_augmentation"]["knowledge_items_used"] == 2
    assert failed_explanation["knowledge_augmentation"]["retrieved_cves"] == ["CVE-2002-1898", "CVE-1999-0027"]


# 9. Test Opt-In Gemini API Missing Key Handling
def test_gemini_missing_key_handling(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    with pytest.raises(GeminiReasoningError):
        call_gemini_reasoning("test prompt")

    failed = generate_explanation_with_gemini(
        source_code=SAMPLE_CODE,
        predicted_cwe=SAMPLE_PREDICTIONS,
        knowledge_items=SAMPLE_KNOWLEDGE_ITEMS,
        raise_on_error=False,
    )
    assert failed["detection_result"]["vulnerable"] is None
    assert "GEMINI_FAILED" in failed["detection_result"]["detection_method"]
    assert "GEMINI_API_KEY" in failed["detection_result"]["error"]


# 10. Test Opt-In Gemini Reasoning Schema Parity (Mocked)
def test_generate_explanation_with_gemini_mocked(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-dummy-key")
    gemini_json = json.dumps({
        "source_code_observations": {"observed_sinks": ["system(buf)"]},
        "guard_evaluation": {"guards_effective_and_complete": False, "explanation": "No guard"},
        "vulnerability_analysis": {
            "root_cause": "Unvalidated input passed to system()",
            "triggering_condition": "Shell metacharacters in input",
            "impact": "Remote code execution",
        },
        "primary_cwe": {"cwe_id": "CWE-78", "cwe_name": "OS Command Injection", "justification": "system() call"},
        "retrieved_evidence_analysis": [{"cve_id": "CVE-2002-1898", "relevance_explanation": "Same shell pattern"}],
        "remediation": {"general_strategy": "Use execve", "concrete_code_fixes": ["Validate input"], "safe_alternatives": ["execvp"]},
        "is_vulnerable": True,
        "confidence": 0.91,
        "limitations": "None",
    })
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": gemini_json}]}}]
    }

    with patch("requests.post", return_value=mock_resp) as mock_post:
        res = generate_explanation_with_gemini(
            source_code=SAMPLE_CODE,
            predicted_cwe=SAMPLE_PREDICTIONS,
            knowledge_items=SAMPLE_KNOWLEDGE_ITEMS,
            gemini_model=DEFAULT_GEMINI_MODEL,
        )

    assert mock_post.called
    assert res["detection_result"]["vulnerable"] is True
    assert res["detection_result"]["model_used"] == DEFAULT_GEMINI_MODEL
    assert "Gemini Cloud Opt-In" in res["detection_result"]["detection_method"]
    assert res["cwe_classification"]["primary_cwe"] == "CWE-78"
    assert res["vulnerability_explanation"]["retrieved_evidence_analysis"][0]["verified_in_retrieval"] is True
    assert res["limitations_and_assumptions"]["reasoning_engine"] == "Gemini Cloud API (Opt-In Comparison)"


# 11. Test Opt-In Gemini Patch Synthesis (Mocked)
def test_synthesize_secure_patch_gemini_mocked(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-dummy-key")
    patched_c = "```c\n#include <stdio.h>\nint safe_fn(void) { return 0; }\n```"
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": patched_c}]}}]
    }

    with patch("requests.post", return_value=mock_resp):
        code_out, source_tag = synthesize_secure_patch(
            source_code="int safe_fn(void) { return 0; }",
            primary_cwe="CWE-119",
            model=DEFAULT_GEMINI_MODEL,
            provider="gemini",
        )

    assert source_tag == "gemini_synthesized"
    assert "int safe_fn(void)" in code_out


# 12. Test Dynamic Gemini Model Discovery + Fallback
def test_list_gemini_models_fallback_and_dynamic(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    assert list_gemini_models() == AVAILABLE_GEMINI_MODELS

    monkeypatch.setenv("GEMINI_API_KEY", "test-dummy-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "models": [
            {"name": "models/gemini-embedding-001", "supportedGenerationMethods": ["embedContent"]},
            {"name": "models/gemini-3.8-live", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-4-carbon", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-3.8-flash", "supportedGenerationMethods": ["generateContent"]},
        ]
    }
    with patch("requests.get", return_value=mock_resp):
        models = list_gemini_models()
    assert models == ["gemini-3.8-flash", "gemini-4-carbon"]
