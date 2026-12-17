#!/usr/bin/env python3
"""
Unit tests for opt-in RA-FT teacher distillation (`src/training/distill_raft_teacher.py`).
"""

import json
import sys
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.training.distill_raft_teacher import (
    build_teacher_prompt,
    distill_raft_dataset,
    validate_teacher_output,
)


def _sample_valid_json(is_vuln: bool, cwe_id: str = "CWE-78", cve_id: str = "CVE-2016-3714"):
    return {
        "source_code_observations": {"observed_sinks": ["system(cmd)"]},
        "guard_evaluation": {"guards_effective_and_complete": not is_vuln, "explanation": "Checked"},
        "vulnerability_analysis": {
            "root_cause": "Unvalidated shell input" if is_vuln else "Sanitized",
            "triggering_condition": "Metacharacters" if is_vuln else "none",
            "impact": "RCE" if is_vuln else "none",
        },
        "primary_cwe": {"cwe_id": cwe_id, "cwe_name": "OS Command Injection", "justification": "Code trace"},
        "retrieved_evidence_analysis": [{"cve_id": cve_id, "relevance_explanation": "Analogous"}],
        "remediation": {"general_strategy": "Filter metacharacters", "concrete_code_fixes": [], "safe_alternatives": []},
        "is_vulnerable": is_vuln,
        "confidence": 0.9,
        "limitations": "None",
    }


def test_teacher_prompt_and_validation():
    vuln_rec = {
        "id": "p1_vulnerable",
        "pair_id": "p1",
        "role": "vulnerable",
        "ground_truth_vulnerable": True,
        "ground_truth_cwe": "CWE-78",
        "source_code": "int run(char *h) { return system(h); }",
        "retrieved_cve_ids": ["CVE-2016-3714"],
        "prompt": "BASE_STUDENT_PROMPT",
    }
    safe_rec = {
        "id": "p1_patched",
        "pair_id": "p1",
        "role": "patched",
        "ground_truth_vulnerable": False,
        "ground_truth_cwe": "CWE-78",
        "source_code": "int run(char *h) { if (strpbrk(h, \";\")) return -1; return system(h); }",
        "retrieved_cve_ids": ["CVE-2016-3714"],
        "prompt": "BASE_STUDENT_PROMPT",
    }
    vuln_map = {"p1": vuln_rec["source_code"]}

    t_vuln = build_teacher_prompt(vuln_rec, vuln_map)
    t_safe = build_teacher_prompt(safe_rec, vuln_map)
    assert "[TEACHER REFERENCE]" in t_vuln
    assert "Fix Diff Cue" in t_safe
    assert "[TEACHER REFERENCE]" not in vuln_rec["prompt"]

    assert validate_teacher_output(_sample_valid_json(True), vuln_rec) is True
    assert validate_teacher_output(_sample_valid_json(False), vuln_rec) is False
    assert validate_teacher_output(_sample_valid_json(True, cve_id="CVE-9999-9999"), vuln_rec) is False

    leaked = _sample_valid_json(True)
    leaked["limitations"] = "As stated in [TEACHER REFERENCE] block"
    assert validate_teacher_output(leaked, vuln_rec) is False


def test_distill_raft_dataset_gemini_and_chatml(tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-dummy-key")
    raw_file = tmp_path / "raw.jsonl"
    out_file = tmp_path / "distilled.jsonl"
    chatml_file = tmp_path / "chatml.jsonl"

    records = [
        {
            "id": "p1_vulnerable",
            "pair_id": "p1",
            "role": "vulnerable",
            "source": "bigvul",
            "ground_truth_vulnerable": True,
            "ground_truth_cwe": "CWE-78",
            "source_code": "int run(char *h) { return system(h); }",
            "retrieved_cve_ids": ["CVE-2016-3714"],
            "prompt": "STUDENT_PROMPT_VULN",
        },
        {
            "id": "p1_patched",
            "pair_id": "p1",
            "role": "patched",
            "source": "bigvul",
            "ground_truth_vulnerable": False,
            "ground_truth_cwe": "CWE-78",
            "source_code": "int run(char *h) { if (strpbrk(h, \";\")) return -1; return system(h); }",
            "retrieved_cve_ids": ["CVE-2016-3714"],
            "prompt": "STUDENT_PROMPT_SAFE",
        },
    ]
    raw_file.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    def fake_gemini(prompt, model, temperature):
        is_v = 'Verified Status: VULNERABLE' in prompt
        return _sample_valid_json(is_v)

    with patch("src.training.distill_raft_teacher.call_gemini_reasoning", side_effect=fake_gemini):
        summary = distill_raft_dataset(
            raw_path=raw_file,
            output_path=out_file,
            teacher_backend="gemini",
            max_pairs=10,
            chatml_output_path=chatml_file,
        )

    assert summary["teacher_backend"] == "gemini"
    assert summary["total_distilled"] == 2
    assert summary["stats"]["accepted"] == 2
    assert summary["chatml_export"]["balanced_total"] == 2

    chatml_rows = [json.loads(l) for l in chatml_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(chatml_rows) == 2
    assert all("[TEACHER REFERENCE]" not in r["messages"][0]["content"] for r in chatml_rows)
