#!/usr/bin/env python3
"""
Unit tests for defensive mitigation and sanitizer analysis (predict_cwe.py).
Tests AST and heuristic detection for:
  - CWE-78 guards (vector execution, argument quoting/sanitizing, atoi parsing, metacharacter filtering)
  - CWE-119 guards (explicit bounds checks, capacity check macros, overflow guards, safe zero-init)
  - CWE-specific mitigation scoping (e.g. snprintf does NOT neutralize command execution)
  - Prompt construction with mitigation analysis
"""

import sys
from pathlib import Path
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.analysis.predict_cwe import (
    analyze_mitigations,
    predict_cwe_from_code,
    strip_c_comments
)
from src.reasoning.knowledge_reasoning import build_reasoning_prompt


def test_strip_c_comments():
    code = """
    // Single line comment
    int x = 1; /* inline comment */
    /*
     * Multi-line comment mentioning:
     * No bounds check against capacity
     */
    int y = 2;
    """
    stripped = strip_c_comments(code)
    # Line count preserved
    assert len(stripped.splitlines()) == len(code.splitlines())
    # Comment text removed
    assert "No bounds check against capacity" not in stripped
    assert "inline comment" not in stripped
    # Code preserved
    assert "int x = 1;" in stripped
    assert "int y = 2;" in stripped


def test_cwe78_exec_vector_guard():
    code = """
    #include <unistd.h>
    int run_safe(char *arg) {
        char *args[] = {"/bin/ping", "-c", "3", arg, NULL};
        execvp(args[0], args);
        return 0;
    }
    """
    res = analyze_mitigations(code, ".c", predicted_cwes=[{"cwe_id": "CWE-78"}])
    assert res["is_likely_patched"] is True
    assert res["mitigation_score"] >= 0.7
    guard_types = [g["type"] for g in res["detected_guards"]]
    assert "vector_execution" in guard_types


def test_cwe78_argument_quoting_guard():
    code = """
    #include <stdlib.h>
    #include <string.h>
    void execute_cmd(const char *user) {
        char safe[256];
        imap_quote_string(safe, sizeof(safe), user);
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "/usr/bin/mail %s", safe);
        system(cmd);
    }
    """
    res = analyze_mitigations(code, ".c", predicted_cwes=[{"cwe_id": "CWE-78"}])
    assert res["is_likely_patched"] is True
    guard_types = [g["type"] for g in res["detected_guards"]]
    assert "argument_sanitizer" in guard_types


def test_cwe78_atoi_guard():
    code = """
    #include <stdlib.h>
    void ping_host(const char *count_str) {
        int count = atoi(count_str);
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "ping -c %d localhost", count);
        system(cmd);
    }
    """
    res = analyze_mitigations(code, ".c", predicted_cwes=[{"cwe_id": "CWE-78"}])
    assert res["is_likely_patched"] is True
    guard_types = [g["type"] for g in res["detected_guards"]]
    assert "numerical_coercion" in guard_types


def test_cwe78_metachar_whitelist_guard():
    code = """
    #include <string.h>
    #include <stdlib.h>
    void process(char *input) {
        if (strspn(input, "abcdefghijklmnopqrstuvwxyz0123456789") != strlen(input)) {
            return;
        }
        char cmd[128];
        sprintf(cmd, "echo %s", input);
        system(cmd);
    }
    """
    res = analyze_mitigations(code, ".c", predicted_cwes=[{"cwe_id": "CWE-78"}])
    assert res["is_likely_patched"] is True
    guard_types = [g["type"] for g in res["detected_guards"]]
    assert "metacharacter_filter" in guard_types


def test_cwe119_explicit_bounds_check():
    code = """
    #include <string.h>
    int copy_data(char *dst, size_t dst_sz, const char *src) {
        size_t len = strlen(src);
        if (len >= dst_sz) {
            return -1;
        }
        memcpy(dst, src, len + 1);
        return 0;
    }
    """
    res = analyze_mitigations(code, ".c", predicted_cwes=[{"cwe_id": "CWE-119"}])
    assert res["is_likely_patched"] is True
    guard_types = [g["type"] for g in res["detected_guards"]]
    assert "bounds_check" in guard_types


def test_cwe119_capacity_macro_guard():
    code = """
    #include <stdio.h>
    void parse_packet(const u_char *bp, int length) {
        ND_TCHECK_8BITS(bp);
        ND_TCHECK_16BITS(bp + 1);
        printf("%02x\n", *bp);
    }
    """
    res = analyze_mitigations(code, ".c", predicted_cwes=[{"cwe_id": "CWE-119"}])
    assert res["is_likely_patched"] is True  # Capacity macro bounds validation with no dangerous sinks -> True
    guard_types = [g["type"] for g in res["detected_guards"]]
    assert "capacity_macro" in guard_types


def test_cwe119_integer_overflow_guard():
    code = """
    #include <stdlib.h>
    void *alloc_elements(size_t count, size_t size) {
        if (count > 0 && size > SIZE_MAX / count) {
            return NULL;
        }
        return malloc(count * size);
    }
    """
    res = analyze_mitigations(code, ".c", predicted_cwes=[{"cwe_id": "CWE-119"}])
    assert res["is_likely_patched"] is True
    guard_types = [g["type"] for g in res["detected_guards"]]
    assert "overflow_guard" in guard_types


def test_cwe_specific_scoping_rule():
    """
    MANDATORY USER REFINEMENT 1:
    snprintf(..., sizeof(...)) alone must NOT neutralize an unguarded CWE-78 command sink.
    fresh_ping_utility.c pattern: snprintf(cmd, sizeof(cmd), ...) followed by system(cmd).
    is_likely_patched MUST remain False!
    """
    code = """
    #include <stdio.h>
    #include <stdlib.h>
    int run_ping(const char *user_target) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "ping -c 1 %s", user_target);
        system(cmd);
        return 0;
    }
    """
    predictions = predict_cwe_from_code(code)
    res = analyze_mitigations(code, ".c", predicted_cwes=predictions)
    # Target is CWE-78, buffer guard does not mitigate command execution!
    assert res["is_likely_patched"] is False
    assert "system" in res["unmitigated_sinks"]


def test_unmitigated_buffer_overflow():
    code = """
    #include <string.h>
    void process(char *input) {
        char buf[64];
        strcpy(buf, input);
    }
    """
    predictions = predict_cwe_from_code(code)
    res = analyze_mitigations(code, ".c", predicted_cwes=predictions)
    assert res["is_likely_patched"] is False
    assert res["mitigation_score"] < 0.5


def test_build_reasoning_prompt_with_mitigation():
    code = "int main() { return 0; }"
    cwes = [{"cwe_id": "CWE-119", "cwe_name": "Buffer Overflow"}]
    kb = [{"cve_id": "CVE-2020-0001", "cwe": {"id": "CWE-119"}}]
    
    # Without mitigation
    prompt_no_mit = build_reasoning_prompt(code, cwes, kb, mitigation_analysis=None)
    assert "=== DEFENSIVE MITIGATION & GUARD ANALYSIS ===" not in prompt_no_mit
    assert "CRITICAL: Presence of a dangerous sink or CWE keyword does NOT automatically mean the code is VULNERABLE." in prompt_no_mit
    
    # With mitigation
    mit = {
        "is_likely_patched": True,
        "mitigation_score": 0.85,
        "detected_guards": [
            {"line": 5, "cwe_target": "CWE-119", "description": "Explicit bounds check with early exit", "snippet": "if (len >= 64) return;"}
        ],
        "neutralized_sinks": ["strcpy"]
    }
    prompt_with_mit = build_reasoning_prompt(code, cwes, kb, mitigation_analysis=mit)
    assert "=== DEFENSIVE MITIGATION & GUARD ANALYSIS ===" in prompt_with_mit
    assert "Is Likely Patched / Mitigated: True" in prompt_with_mit
    assert "Explicit bounds check with early exit" in prompt_with_mit
    assert "Neutralized Dangerous Sinks: strcpy" in prompt_with_mit


def test_cwe190_unmitigated_vs_mitigated():
    vuln_code = """
    void allocate_records(unsigned int count) {
        unsigned int total_bytes = count * 64;
        char *records = (char *)malloc(total_bytes);
        if (!records) return;
        memset(records, 0, count * 64);
        free(records);
    }
    """
    preds_v = predict_cwe_from_code(vuln_code, ".c")
    res_v = analyze_mitigations(vuln_code, ".c", predicted_cwes=preds_v)
    assert res_v["is_likely_patched"] is False
    assert len(res_v["unmitigated_sinks"]) > 0

    safe_code = """
    #include <limits.h>
    void allocate_records(unsigned int count) {
        if (count > UINT_MAX / 64) return;
        unsigned int total_bytes = count * 64;
        char *records = (char *)malloc(total_bytes);
        if (!records) return;
        memset(records, 0, count * 64);
        free(records);
    }
    """
    preds_s = predict_cwe_from_code(safe_code, ".c")
    res_s = analyze_mitigations(safe_code, ".c", predicted_cwes=preds_s)
    assert res_s["is_likely_patched"] is True
    assert res_s["mitigation_score"] >= 0.70