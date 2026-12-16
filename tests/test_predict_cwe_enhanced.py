#!/usr/bin/env python3
"""
Unit and regression tests for the enhanced CWE predictor (Phase 3.1).

Covers:
  - Case A: Simple classic patterns (strcpy, system, sprintf)
  - Case B: Long functions (> 30 lines) where length penalty previously zeroed confidence
  - Case C: Formatting APIs (snprintf with command buffers)
  - Case D: Exec variants (execl, execvp, execve, fexecve, posix_spawn)
  - Case E: Shell filter and quote escaping patterns (__filterShell)
  - Case F: Bounds arithmetic and scanline stride operations
  - Case G: Allocation-size multiplication overflow (malloc(sizeof(T) * n))
  - Case H: False-positive controls (safe arithmetic, safe password format strings)
  - Case I: Unsupported CWE isolation and output schema compliance
  - Case J: Confidence ordering and monotonicity
  - Case K: Regression on Phase 2 noisy cases (pair05, pair09, pair10)
"""

import sys
import json
from pathlib import Path
import pytest

# Ensure src is on sys.path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from analysis.predict_cwe import predict_cwe_from_code

SUPPORTED_CWES = {
    "CWE-119", "CWE-78", "CWE-89", "CWE-22",
    "CWE-352", "CWE-79", "CWE-20", "CWE-259",
    "CWE-476", "CWE-416", "CWE-134", "CWE-190"
}
DATASET_PATH = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"


# ==============================================================================
# Case A: Simple Classic Patterns
# ==============================================================================
def test_case_a_simple_classic_patterns():
    # Classic buffer overflow
    c_strcpy = """
    void handle_input(char *user_input) {
        char buffer[64];
        strcpy(buffer, user_input);
    }
    """
    preds = predict_cwe_from_code(c_strcpy, ".c")
    assert len(preds) > 0
    assert preds[0]["cwe_id"] == "CWE-119"
    assert preds[0]["confidence"] >= 0.20

    # Classic command injection
    c_system = """
    void run_user_cmd(char *cmd) {
        system(cmd);
    }
    """
    preds_cmd = predict_cwe_from_code(c_system, ".c")
    assert len(preds_cmd) > 0
    assert preds_cmd[0]["cwe_id"] == "CWE-78"
    assert preds_cmd[0]["confidence"] >= 0.20


# ==============================================================================
# Case B: Long Functions (> 30 lines)
# ==============================================================================
def test_case_b_long_functions_no_length_penalty_extinction():
    # A 60-line function with boilerplate and an unsafe buffer operation
    boilerplate = "\n".join([f"    int temp_var_{i} = {i} * 2;" for i in range(50)])
    long_code = f"""
    int complex_processor(char *input_data) {{
{boilerplate}
        char dest_buffer[128];
        strcpy(dest_buffer, input_data);
        return 0;
    }}
    """
    assert len(long_code.splitlines()) > 50

    preds = predict_cwe_from_code(long_code, ".c")
    assert len(preds) > 0, "Long function should not be suppressed by length penalty"
    assert preds[0]["cwe_id"] == "CWE-119"
    assert preds[0]["confidence"] >= 0.20, f"Confidence {preds[0]['confidence']} should be >= 0.20"


# ==============================================================================
# Case C: Formatting APIs with Command Buffers
# ==============================================================================
def test_case_c_formatting_apis_command_construction():
    code = """
    int launch_service(char *service_name) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "/usr/bin/service --start %s", service_name);
        return system(cmd);
    }
    """
    preds = predict_cwe_from_code(code, ".c")
    cwe_ids = [p["cwe_id"] for p in preds]
    assert "CWE-78" in cwe_ids
    assert preds[0]["cwe_id"] == "CWE-78"


# ==============================================================================
# Case D: POSIX Exec Variants & posix_spawn
# ==============================================================================
@pytest.mark.parametrize("exec_func", [
    "execl", "execlp", "execle", "execv", "execvp", "execvpe", "fexecve", "posix_spawn"
])
def test_case_d_exec_variants(exec_func):
    code = f"""
    void run_task(char *path, char **args) {{
        {exec_func}(path, args);
    }}
    """
    preds = predict_cwe_from_code(code, ".c")
    cwe_ids = [p["cwe_id"] for p in preds]
    assert "CWE-78" in cwe_ids, f"Expected CWE-78 for API {exec_func}"
    assert preds[0]["cwe_id"] == "CWE-78"


# ==============================================================================
# Case E: Shell Filter & Quote Escaping Patterns
# ==============================================================================
def test_case_e_shell_filter_and_quote_escaping():
    shell_filter_code = """
    static char *filter_shell_arg(const char *arg) {
        char *ret = malloc(strlen(arg) * 2 + 1);
        char *p = ret;
        while (*arg) {
            switch (*arg) {
                case ';':
                case '|':
                case '&':
                case '`':
                case '$':
                    *p++ = '\\\\';
                    break;
            }
            *p++ = *arg++;
        }
        *p = '\\0';
        return ret;
    }
    """
    preds = predict_cwe_from_code(shell_filter_code, ".c")
    cwe_ids = [p["cwe_id"] for p in preds]
    assert "CWE-78" in cwe_ids
    assert preds[0]["cwe_id"] == "CWE-78", "Shell filtering should be recognized as CWE-78"


# ==============================================================================
# Case F: Bounds Arithmetic & Scanline Stride Operations
# ==============================================================================
def test_case_f_bounds_arithmetic_and_scanline():
    code = """
    int process_scanlines(TIFF *tif) {
        tsize_t scanlinesize = TIFFScanlineSize(tif);
        tdata_t buf = _TIFFmalloc(scanlinesize);
        uint32 row;
        for (row = 0; row < height; row++) {
            TIFFReadScanline(tif, buf, row, 0);
            ptr += scanlinesize;
        }
        return 0;
    }
    """
    preds = predict_cwe_from_code(code, ".c")
    cwe_ids = [p["cwe_id"] for p in preds]
    assert "CWE-119" in cwe_ids
    assert preds[0]["cwe_id"] == "CWE-119"


# ==============================================================================
# Case G: Allocation-size Multiplication Overflow
# ==============================================================================
def test_case_g_allocation_size_multiplication_overflow():
    code = """
    void *alloc_table(size_t num_elements) {
        struct Entry *table = malloc(sizeof(struct Entry) * num_elements);
        if (!table) return NULL;
        return table;
    }
    """
    preds = predict_cwe_from_code(code, ".c")
    cwe_ids = [p["cwe_id"] for p in preds]
    assert "CWE-119" in cwe_ids
    assert preds[0]["cwe_id"] == "CWE-119"


# ==============================================================================
# Case H: False-Positive Controls
# ==============================================================================
def test_case_h_safe_code_no_false_positives():
    # Completely benign arithmetic code
    safe_math = """
    int fibonacci(int n) {
        if (n <= 1) return n;
        int a = 0, b = 1, c;
        for (int i = 2; i <= n; i++) {
            c = a + b;
            a = b;
            b = c;
        }
        return b;
    }
    """
    preds = predict_cwe_from_code(safe_math, ".c")
    assert len(preds) == 0, f"Safe code should trigger 0 predictions, got: {preds}"

    # String format with password placeholder must NOT trigger CWE-259
    safe_config = """
    void output_json_config(const char *user, const char *pass) {
        printf("{\\"username\\":\\"%s\\", \\"password\\":\\"%s\\"}\\n", user, pass);
    }
    """
    preds_config = predict_cwe_from_code(safe_config, ".c")
    cwe_ids = [p["cwe_id"] for p in preds_config]
    assert "CWE-259" not in cwe_ids, "Format string with password placeholder should not trigger CWE-259"


# ==============================================================================
# Case I: Unsupported CWE Isolation & Output Schema
# ==============================================================================
def test_case_i_unsupported_cwe_isolation_and_schema():
    code = """
    void execute_routine(char *input) {
        char buf[128];
        strcpy(buf, input);
        system(buf);
    }
    """
    preds = predict_cwe_from_code(code, ".c")
    assert len(preds) > 0

    required_keys = {"cwe_id", "cwe_name", "confidence", "matched_patterns", "matched_keywords", "explanation"}
    for p in preds:
        assert p["cwe_id"] in SUPPORTED_CWES, f"Unexpected CWE {p['cwe_id']}"
        assert required_keys.issubset(p.keys())
        assert 0.0 <= p["confidence"] <= 1.0
        assert isinstance(p["matched_patterns"], list)
        assert isinstance(p["matched_keywords"], list)
        assert isinstance(p["explanation"], str)


# ==============================================================================
# Case J: Confidence Ordering & Monotonicity
# ==============================================================================
def test_case_j_confidence_ordering():
    # Multi-evidence command injection
    strong_cmd = """
    int run_shell(char *arg) {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "/bin/sh -c %s", arg);
        system(cmd);
        execvp("/bin/sh", NULL);
        return 0;
    }
    """
    preds = predict_cwe_from_code(strong_cmd, ".c")
    assert len(preds) > 0

    # Ensure list is sorted strictly descending by confidence
    confidences = [p["confidence"] for p in preds]
    assert confidences == sorted(confidences, reverse=True), "Predictions must be sorted descending by confidence"
    assert preds[0]["confidence"] > 0.45


# ==============================================================================
# Case K: Regression on Phase 2 Noisy Cases
# ==============================================================================
def test_case_k_phase2_noisy_cases():
    assert DATASET_PATH.exists(), f"Dataset file missing at {DATASET_PATH}"
    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        samples = {s["sample_id"]: s for s in (json.loads(line) for line in f)}

    # 1. cwe78_pair05_vuln: previously misclassified as CWE-259
    assert "cwe78_pair05_vuln" in samples
    s05 = samples["cwe78_pair05_vuln"]
    p05 = predict_cwe_from_code(s05["source_code"], ".c")
    assert len(p05) > 0, "pair05 should have predictions"
    assert p05[0]["cwe_id"] == "CWE-78", f"pair05 top prediction should be CWE-78, got {p05[0]['cwe_id']}"
    assert "CWE-259" not in [p["cwe_id"] for p in p05], "pair05 should not trigger CWE-259 false positive"

    # 2. cwe78_pair09_vuln: previously misclassified as CWE-119
    assert "cwe78_pair09_vuln" in samples
    s09 = samples["cwe78_pair09_vuln"]
    p09 = predict_cwe_from_code(s09["source_code"], ".c")
    assert len(p09) > 0, "pair09 should have predictions"
    assert p09[0]["cwe_id"] == "CWE-78", f"pair09 top prediction should be CWE-78, got {p09[0]['cwe_id']}"

    # 3. cwe78_pair10_vuln: previously misclassified as CWE-119
    assert "cwe78_pair10_vuln" in samples
    s10 = samples["cwe78_pair10_vuln"]
    p10 = predict_cwe_from_code(s10["source_code"], ".c")
    assert len(p10) > 0, "pair10 should have predictions"
    assert p10[0]["cwe_id"] == "CWE-78", f"pair10 top prediction should be CWE-78, got {p10[0]['cwe_id']}"


# ==============================================================================
# Case L: Integer Overflow Wraparound Before Allocation (CWE-190)
# ==============================================================================
def test_case_l_cwe190_intermediate_multiplication():
    code = """
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>

    void allocate_records(unsigned int count) {
        // Multiplication can wrap around 32-bit unsigned int
        unsigned int total_bytes = count * 64;
        char *records = (char *)malloc(total_bytes);
        if (!records) return;

        memset(records, 0, count * 64);
        printf("Allocated %u bytes\\n", total_bytes);
        free(records);
    }
    """
    preds = predict_cwe_from_code(code, ".c")
    assert len(preds) > 0
    assert preds[0]["cwe_id"] == "CWE-190"
