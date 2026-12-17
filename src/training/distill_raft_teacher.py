#!/usr/bin/env python3
"""
Opt-In RA-FT Teacher Distillation Module (Local Ollama or Opt-In Gemini Cloud).

Reads the zero-leakage contrastive dataset produced by `prepare_raft_dataset.py`
(`data/training/raft_raw_pairs.jsonl`), generates oracle-verified teacher JSON
reasoning traces using either local Ollama (default) or opt-in Gemini Cloud API
(`--teacher-backend gemini`), enforces strict schema + ground-truth + CVE
whitelist validation, and saves resumable distilled JSONL + optional balanced
ChatML records for QLoRA fine-tuning.

CLI:
    .venv/bin/python -m src.training.distill_raft_teacher --max-pairs 50 --teacher-backend ollama
    .venv/bin/python -m src.training.distill_raft_teacher --max-pairs 300 --teacher-backend gemini --chatml-output data/training/raft_chatml.jsonl
"""

import argparse
import difflib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.reasoning.knowledge_reasoning import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_OLLAMA_MODEL,
    GeminiReasoningError,
    OllamaReasoningError,
    call_gemini_reasoning,
    call_ollama_reasoning,
    get_gemini_api_key,
    parse_bool_safe,
)

DEFAULT_RAW_PATH = PROJECT_ROOT / "data" / "training" / "raft_raw_pairs.jsonl"
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "data" / "training" / "raft_distilled.jsonl"

REQUIRED_KEYS: Set[str] = {
    "source_code_observations",
    "guard_evaluation",
    "vulnerability_analysis",
    "primary_cwe",
    "retrieved_evidence_analysis",
    "remediation",
    "is_vulnerable",
    "confidence",
    "limitations",
}

LEAKED_ORACLE_PHRASES: Tuple[str, ...] = (
    "[teacher reference]",
    "verified status:",
    "reference block",
    "fix diff cue",
)

CWE_COMPAT_GROUPS: Dict[str, Set[str]] = {
    "CWE-78": {"CWE-78", "CWE-77", "CWE-88", "CWE-74"},
    "CWE-119": {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787", "CWE-126"},
    "CWE-120": {"CWE-120", "CWE-119", "CWE-121", "CWE-122", "CWE-787"},
    "CWE-125": {"CWE-125", "CWE-119", "CWE-126"},
    "CWE-787": {"CWE-787", "CWE-119", "CWE-120", "CWE-121", "CWE-122"},
    "CWE-416": {"CWE-416", "CWE-415", "CWE-119"},
    "CWE-476": {"CWE-476"},
    "CWE-190": {"CWE-190", "CWE-191", "CWE-119"},
    "CWE-134": {"CWE-134", "CWE-74"},
}


def select_stratified_pairs(
    raw_records: List[Dict[str, Any]],
    max_pairs: int = 300,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    """Select balanced vulnerable/patched pairs across all CWEs."""
    pair_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rec in raw_records:
        pair_groups[rec["pair_id"]].append(rec)

    cwe_to_pairs: Dict[str, List[str]] = defaultdict(list)
    for pid, items in pair_groups.items():
        if len(items) == 2:
            cwe_to_pairs[items[0]["ground_truth_cwe"]].append(pid)

    rng = random.Random(seed)
    selected_pids: List[str] = []
    for cwe in sorted(cwe_to_pairs.keys()):
        pids = sorted(cwe_to_pairs[cwe])
        rng.shuffle(pids)
        cap = 60 if cwe in ("CWE-78", "CWE-119") else 35
        selected_pids.extend(pids[:cap])

    rng.shuffle(selected_pids)
    selected_pids = selected_pids[:max_pairs]
    return [item for pid in selected_pids for item in pair_groups[pid]]


def build_teacher_prompt(
    record: Dict[str, Any],
    vuln_by_pair: Dict[str, str],
) -> str:
    """
    Append an oracle guidance hint for Stage-1 teacher distillation ONLY.
    The stored training `prompt` never contains this reference block.
    """
    if record["ground_truth_vulnerable"]:
        ref_block = (
            "\n\n[TEACHER REFERENCE]\n"
            'Verified Status: VULNERABLE ("is_vulnerable": true).\n'
            f"Confirmed Weakness: {record['ground_truth_cwe']}.\n"
            "Generate a strictly code-grounded JSON analysis explaining the flaw without mentioning this reference block."
        )
    else:
        vuln_code = vuln_by_pair.get(record["pair_id"], "")
        diff_lines = list(
            difflib.unified_diff(
                vuln_code.splitlines(),
                record["source_code"].splitlines(),
                lineterm="",
                n=1,
            )
        )
        diff_cue = "\n".join(diff_lines[2:22]) if len(diff_lines) > 2 else ""
        cue_section = f"\nFix Diff Cue (vulnerable -> patched):\n{diff_cue}" if diff_cue else ""
        ref_block = (
            "\n\n[TEACHER REFERENCE]\n"
            'Verified Status: SAFE / PATCHED ("is_vulnerable": false).\n'
            f"Mitigated Weakness Category: {record['ground_truth_cwe']}.{cue_section}\n"
            'Trace the defensive fix, bounds checks, or fixed constants visible in TARGET SOURCE CODE and generate a strictly code-grounded JSON analysis with "is_vulnerable": false without mentioning this reference block.'
        )
    return record["prompt"] + ref_block


def validate_teacher_output(parsed: Dict[str, Any], record: Dict[str, Any]) -> bool:
    """Enforce required schema, ground-truth label/CWE alignment, CVE whitelist, and no oracle leaks."""
    if not isinstance(parsed, dict) or not REQUIRED_KEYS.issubset(parsed.keys()):
        return False

    serialized_lower = json.dumps(parsed, ensure_ascii=False).lower()
    if any(phrase in serialized_lower for phrase in LEAKED_ORACLE_PHRASES):
        return False

    val = parse_bool_safe(parsed.get("is_vulnerable"), default=None)
    if val is None or val != bool(record["ground_truth_vulnerable"]):
        return False

    if record["ground_truth_vulnerable"]:
        pred_cwe = str((parsed.get("primary_cwe") or {}).get("cwe_id", "")).upper().strip()
        gt_cwe = str(record["ground_truth_cwe"]).upper().strip()
        allowed = CWE_COMPAT_GROUPS.get(gt_cwe, {gt_cwe})
        if pred_cwe not in allowed:
            return False

    allowed_cves = set(record.get("retrieved_cve_ids") or [])
    ev_list = parsed.get("retrieved_evidence_analysis") or []
    if isinstance(ev_list, list):
        for ev in ev_list:
            if isinstance(ev, dict):
                cve_id = ev.get("cve_id")
                if cve_id and allowed_cves and cve_id not in allowed_cves:
                    return False

    return True


def export_balanced_chatml(
    distilled_records: List[Dict[str, Any]],
    chatml_output_path: Path,
    seed: int = 42,
) -> Dict[str, Any]:
    """Balance vulnerable/patched examples 50/50 and write ChatML JSONL for QLoRA."""
    vuln_items = [r for r in distilled_records if r["ground_truth_vulnerable"]]
    safe_items = [r for r in distilled_records if not r["ground_truth_vulnerable"]]
    n_each = min(len(vuln_items), len(safe_items))

    rng = random.Random(seed)
    rng.shuffle(vuln_items)
    rng.shuffle(safe_items)
    balanced = vuln_items[:n_each] + safe_items[:n_each]
    rng.shuffle(balanced)

    chatml_output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(chatml_output_path, "w", encoding="utf-8") as f:
        for rec in balanced:
            row = {
                "id": rec["id"],
                "ground_truth_vulnerable": rec["ground_truth_vulnerable"],
                "ground_truth_cwe": rec["ground_truth_cwe"],
                "teacher_backend": rec.get("teacher_backend", "unknown"),
                "messages": [
                    {"role": "user", "content": rec["prompt"]},
                    {"role": "assistant", "content": rec["target_json"]},
                ],
            }
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    return {
        "chatml_path": str(chatml_output_path),
        "balanced_total": len(balanced),
        "vulnerable_count": n_each,
        "patched_count": n_each,
    }


def distill_raft_dataset(
    raw_path: Path = DEFAULT_RAW_PATH,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    teacher_backend: str = "ollama",
    teacher_model: Optional[str] = None,
    max_pairs: int = 300,
    temperature: float = 0.1,
    seed: int = 42,
    chatml_output_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Distill validated JSON reasoning traces using local Ollama (default) or opt-in Gemini Cloud.
    Resumes automatically from existing records in `output_path`.
    """
    if not raw_path.exists():
        raise FileNotFoundError(f"Raw RA-FT dataset not found at {raw_path}")

    if teacher_backend == "gemini" and not get_gemini_api_key():
        raise GeminiReasoningError(
            "GEMINI_API_KEY is required when --teacher-backend gemini is selected."
        )

    resolved_model = teacher_model or (
        DEFAULT_GEMINI_MODEL if teacher_backend == "gemini" else DEFAULT_OLLAMA_MODEL
    )

    with open(raw_path, "r", encoding="utf-8") as f:
        raw_records = [json.loads(line) for line in f if line.strip()]

    vuln_by_pair = {
        r["pair_id"]: r["source_code"]
        for r in raw_records
        if r.get("ground_truth_vulnerable")
    }
    distill_pool = select_stratified_pairs(raw_records, max_pairs=max_pairs, seed=seed)

    distilled_records: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    if output_path.exists():
        with open(output_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    obj = json.loads(line)
                    distilled_records.append(obj)
                    seen_ids.add(obj["id"])

    stats: Counter = Counter()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "a", encoding="utf-8") as out_f:
        for rec in distill_pool:
            if rec["id"] in seen_ids:
                stats["resumed_skipped"] += 1
                continue

            teacher_prompt = build_teacher_prompt(rec, vuln_by_pair)
            try:
                if teacher_backend == "gemini":
                    parsed = call_gemini_reasoning(
                        prompt=teacher_prompt,
                        model=resolved_model,
                        temperature=temperature,
                    )
                else:
                    parsed = call_ollama_reasoning(
                        prompt=teacher_prompt,
                        model=resolved_model,
                        temperature=temperature,
                    )
            except (OllamaReasoningError, GeminiReasoningError):
                stats["rejected_api_or_json"] += 1
                continue

            if not validate_teacher_output(parsed, rec):
                stats["rejected_validation"] += 1
                continue

            parsed["is_vulnerable"] = bool(rec["ground_truth_vulnerable"])
            item = {
                "id": rec["id"],
                "pair_id": rec["pair_id"],
                "role": rec["role"],
                "source": rec["source"],
                "ground_truth_vulnerable": rec["ground_truth_vulnerable"],
                "ground_truth_cwe": rec["ground_truth_cwe"],
                "teacher_backend": teacher_backend,
                "teacher_model": resolved_model,
                "prompt": rec["prompt"],
                "target_json": json.dumps(parsed, ensure_ascii=False, indent=2),
            }
            distilled_records.append(item)
            seen_ids.add(rec["id"])
            out_f.write(json.dumps(item, ensure_ascii=False) + "\n")
            out_f.flush()
            stats["accepted"] += 1

    summary: Dict[str, Any] = {
        "output_path": str(output_path),
        "teacher_backend": teacher_backend,
        "teacher_model": resolved_model,
        "pool_size": len(distill_pool),
        "total_distilled": len(distilled_records),
        "stats": dict(stats),
    }

    if chatml_output_path is not None and distilled_records:
        summary["chatml_export"] = export_balanced_chatml(
            distilled_records, chatml_output_path, seed=seed
        )

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Distill RA-FT teacher reasoning traces using local Ollama (default) or opt-in Gemini Cloud."
    )
    parser.add_argument("--raw-path", type=Path, default=DEFAULT_RAW_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument(
        "--teacher-backend",
        choices=["ollama", "gemini"],
        default="ollama",
        help="Teacher backend: local 'ollama' (default) or opt-in 'gemini' (requires GEMINI_API_KEY).",
    )
    parser.add_argument("--teacher-model", type=str, default=None)
    parser.add_argument("--max-pairs", type=int, default=300)
    parser.add_argument("--temperature", type=float, default=0.1)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--chatml-output", type=Path, default=None)
    args = parser.parse_args()

    summary = distill_raft_dataset(
        raw_path=args.raw_path,
        output_path=args.output,
        teacher_backend=args.teacher_backend,
        teacher_model=args.teacher_model,
        max_pairs=args.max_pairs,
        temperature=args.temperature,
        seed=args.seed,
        chatml_output_path=args.chatml_output,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
