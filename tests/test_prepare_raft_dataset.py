"""Unit tests for RA-FT dataset preparation, Juliet de-shortcutting, and Kaggle notebook invariants."""

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.training.prepare_raft_dataset import (
    _FORBIDDEN_SHORTCUT_PATTERN,
    clean_juliet_c_pair,
    load_eval_leakage_guards,
    normalized_code_hash,
    strip_c_comments_safe,
)

RAFT_JSONL_PATH = PROJECT_ROOT / "data" / "training" / "raft_raw_pairs.jsonl"
EVAL_DATASET_PATH = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"
NOTEBOOK_PATH = PROJECT_ROOT / "notebooks" / "distill_and_train_vulnsight_3b.ipynb"

SAMPLE_JULIET_RAW = """/* TEMPLATE GENERATED TESTCASE FILE */
#include "std_testcase.h"
#ifdef _WIN32
#define FULL_COMMAND "dir "
#define SYSTEM system
#else
#include <unistd.h>
#define FULL_COMMAND "ls "
#define SYSTEM system
#endif

#ifndef OMITBAD
void CWE78_OS_Command_Injection__char_console_system_01_bad()
{
    char * data;
    char data_buf[100] = FULL_COMMAND;
    data = data_buf;
    /* POTENTIAL FLAW: Read data from the console */
    if (fgets(data + strlen(data), 50, stdin) != NULL)
    {
        size_t len = strlen(data);
        if (len > 0 && data[len - 1] == '\\n') data[len - 1] = '\\0';
    }
    /* POTENTIAL FLAW: Execute command in data */
    if (SYSTEM(data) != 0)
    {
        printLine("command execution failed!");
        exit(1);
    }
}
#endif /* OMITBAD */

#ifndef OMITGOOD
static void goodG2B()
{
    char * data;
    char data_buf[100] = FULL_COMMAND;
    data = data_buf;
    /* FIX: Append a fixed string */
    strcat(data, "*.*");
    if (SYSTEM(data) != 0)
    {
        printLine("command execution failed!");
        exit(1);
    }
}
void CWE78_OS_Command_Injection__char_console_system_01_good()
{
    goodG2B();
}
#endif /* OMITGOOD */
"""


def test_strip_c_comments_preserves_string_literals():
    src = 'const char *fmt = "/* keep me */ // also keep"; /* drop comment */\nint x = 1; // drop line\n'
    cleaned = strip_c_comments_safe(src)
    assert "/* keep me */ // also keep" in cleaned
    assert "drop comment" not in cleaned
    assert "drop line" not in cleaned


def test_clean_juliet_c_pair_removes_all_shortcuts_and_keeps_linux_branch():
    pair = clean_juliet_c_pair(SAMPLE_JULIET_RAW, neutral_fn_name="execute_service_command")
    assert pair is not None
    vuln_code, safe_code = pair

    for snippet in (vuln_code, safe_code):
        assert "execute_service_command" in snippet
        assert "system(data)" in snippet
        assert '"dir "' not in snippet
        assert '"ls "' in snippet
        assert "POTENTIAL FLAW" not in snippet
        assert "OMITBAD" not in snippet
        assert "OMITGOOD" not in snippet
        assert not _FORBIDDEN_SHORTCUT_PATTERN.search(snippet)

    assert "fgets(" in vuln_code
    assert 'strcat(data, "*.*")' in safe_code
    assert normalized_code_hash(vuln_code) != normalized_code_hash(safe_code)


def test_generated_raft_dataset_zero_leakage_and_balance():
    assert RAFT_JSONL_PATH.exists(), f"Missing generated dataset at {RAFT_JSONL_PATH}"
    eval_cves, eval_hashes = load_eval_leakage_guards(EVAL_DATASET_PATH)

    records = []
    with open(RAFT_JSONL_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line))

    assert len(records) >= 1000
    vuln_count = sum(1 for r in records if r["ground_truth_vulnerable"] is True)
    safe_count = sum(1 for r in records if r["ground_truth_vulnerable"] is False)
    assert vuln_count == safe_count

    train_cves = {str(r["cve_id"]).upper() for r in records if str(r["cve_id"]).startswith("CVE-")}
    train_hashes = {r["code_hash"] for r in records}
    assert len(train_cves & eval_cves) == 0
    assert len(train_hashes & eval_hashes) == 0

    cwe78_records = [r for r in records if r["ground_truth_cwe"] == "CWE-78"]
    assert len(cwe78_records) >= 200

    for r in records:
        prompt = r["prompt"]
        assert "=== TARGET SOURCE CODE ===" in prompt
        assert "=== PREDICTED WEAKNESS HYPOTHESES (PREDICTOR HINTS) ===" in prompt
        assert "=== DEFENSIVE MITIGATION & GUARD ANALYSIS ===" in prompt
        assert "=== RETRIEVED HISTORICAL CVE EVIDENCE" in prompt
        if r["source"] == "juliet_sard":
            assert not _FORBIDDEN_SHORTCUT_PATTERN.search(r["source_code"])


def test_kaggle_notebook_structure_and_invariants():
    assert NOTEBOOK_PATH.exists(), f"Missing notebook at {NOTEBOOK_PATH}"
    nb = json.loads(NOTEBOOK_PATH.read_text(encoding="utf-8"))
    assert nb["nbformat"] == 4
    code_blob = "\n".join(
        "".join(cell.get("source", []))
        for cell in nb["cells"]
        if cell.get("cell_type") == "code"
    )
    assert "google.colab" not in code_blob
    assert "/kaggle/input/" in code_blob
    assert 'os.environ["HF_HOME"] = "/tmp/hf_cache"' in code_blob
    assert 'os.environ["CUDA_VISIBLE_DEVICES"] = "0"' in code_blob
    assert 'quantization_method="q4_k_m"' in code_blob
    assert 'save_pretrained_gguf' in code_blob
    assert "torch.cuda.empty_cache()" in code_blob
    assert "<|im_start|>" in code_blob
    assert "<|im_end|>" in code_blob
    assert "[TEACHER REFERENCE]" in code_blob
    assert "assert min_count >= 50" in code_blob
    assert '"q4_k_m" in p.name.lower()' in code_blob
    assert "{{- end }}" not in code_blob
    assert "{{ end }}" in code_blob

