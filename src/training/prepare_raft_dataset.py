#!/usr/bin/env python3
"""
RA-FT (Retrieval-Augmented Fine-Tuning) Dataset Preparation Module

Constructs a balanced, zero-leakage contrastive vulnerability dataset combining:
  1. Big-Vul (cleaned_bigvul_train-00000-of-00001.parquet) paired vulnerable/fixed
     functions across CWE-119, CWE-125, CWE-787, CWE-416, CWE-476, CWE-190,
     CWE-134, CWE-120, and CWE-78.
  2. Genuine Linux C CWE-78 (OS Command Injection) testcases from NIST Juliet
     (arichardson/juliet-test-suite-c), aggressively de-shortcutted BEFORE
     calling any analyzer or prompt builder (all C comments, #ifndef OMITBAD/
     OMITGOOD wrappers, and bad*/good* identifier names removed).

Every example is formatted via the exact production inference pipeline:
  predict_cwe_from_code -> analyze_mitigations -> retrieve_relevant_knowledge
  -> build_reasoning_prompt

Strict Zero Data Leakage assertions:
  - 0 CVE ID overlap with data/evaluation/dataset.jsonl
  - 0 whitespace-normalized SHA-256 code-hash overlap with dataset.jsonl
"""

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.analysis.predict_cwe import analyze_mitigations, predict_cwe_from_code
from src.reasoning.knowledge_reasoning import (
    build_reasoning_prompt,
    retrieve_relevant_knowledge,
)

DEFAULT_PARQUET_PATH = (
    PROJECT_ROOT / "data" / "raw" / "cleaned_bigvul_train-00000-of-00001.parquet"
)
DEFAULT_JULIET_DIR = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "juliet_cwe78_repo"
    / "testcases"
    / "CWE78_OS_Command_Injection"
)
DEFAULT_EVAL_DATASET = PROJECT_ROOT / "data" / "evaluation" / "dataset.jsonl"
DEFAULT_KB_PATH = (
    PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items_expanded.jsonl"
)
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "data" / "training" / "raft_raw_pairs.jsonl"

# Default target pair distribution (~560 balanced pairs = ~1,120 examples)
DEFAULT_CWE_TARGETS: Dict[str, int] = {
    "CWE-78": 110,   # ~6 Big-Vul + ~104 genuine Linux Juliet CWE-78 pairs
    "CWE-119": 150,
    "CWE-125": 80,
    "CWE-787": 60,
    "CWE-416": 60,
    "CWE-476": 50,
    "CWE-190": 50,
    "CWE-134": 13,
    "CWE-120": 6,
}

# Neutral function names rotated across cleaned Juliet pairs (identical for vul/safe pair)
NEUTRAL_FUNCTION_NAMES: List[str] = [
    "execute_service_command",
    "dispatch_host_task",
    "run_diagnostic_action",
    "process_operator_cmd",
    "handle_cli_request",
    "launch_worker_job",
    "invoke_system_helper",
    "run_maintenance_cmd",
    "forward_shell_task",
    "execute_remote_action",
    "process_command_buffer",
    "dispatch_utility_call",
]

# Self-contained single-file Juliet flow variants (avoid external global* symbols in 09-14 & split 51+)
SELF_CONTAINED_JULIET_VARIANTS: Set[str] = {
    "01", "02", "03", "04", "05", "06", "07", "08",
    "15", "16", "17", "18", "31", "32", "34", "41", "42", "44", "45",
}

_JULIET_MACRO_REPLACEMENTS: List[Tuple[str, str]] = [
    (r"\bSYSTEM\s*\(", "system("),
    (r"\bPOPEN\s*\(", "popen("),
    (r"\bPCLOSE\s*\(", "pclose("),
    (r"\bEXECL\s*\(", "execl("),
    (r"\bEXECLP\s*\(", "execlp("),
    (r"\bEXECVP\s*\(", "execvp("),
    (r"\bGETENV\s*\(", "getenv("),
    (r"\bCLOSE_SOCKET\s*\(", "close("),
    (r"\bSOCKET\b", "int"),
    (r"\bFULL_COMMAND\b", '"ls "'),
    (r"\bCOMMAND_INT_PATH\b", '"/bin/sh"'),
    (r"\bCOMMAND_INT\b", '"sh"'),
    (r"\bCOMMAND_ARG1\b", '"-c"'),
    (r"\bCOMMAND_ARG2\b", '"ls "'),
    (r"\bCOMMAND_ARG3\b", "data"),
    (r"\bENV_VARIABLE\b", '"APP_CMD_ARG"'),
    (r"\bTCP_PORT\b", "27015"),
    (r"\bIP_ADDRESS\b", '"127.0.0.1"'),
    (r"\bCHAR_ARRAY_SIZE\b", "100"),
    (r"\bFILENAME\b", '"/tmp/cmd_input.txt"'),
    (r"\bprintLine\s*\(", "puts("),
]

_FORBIDDEN_SHORTCUT_PATTERN = re.compile(
    r"(?:bad|good|goodg2b|omitbad|omitgood|flaw|benign|cwe78)",
    re.IGNORECASE,
)


def normalized_code_hash(code: str) -> str:
    """Compute SHA-256 over whitespace-stripped source code for clone detection."""
    compact = re.sub(r"\s+", "", str(code or ""))
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()


def strip_c_comments_safe(code: str) -> str:
    """
    Remove all /* ... */ and // ... comments from C source code while
    preserving comment-like sequences inside string and char literals.
    """
    out: List[str] = []
    i = 0
    n = len(code)
    in_str = False
    in_char = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(ch)
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue

        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            in_char = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _select_linux_ifdef_branches(code: str) -> str:
    """Resolve `#ifdef _WIN32 ... #else ... #endif` blocks by keeping only the Linux branch."""
    lines = code.splitlines()
    out: List[str] = []
    stack: List[Dict[str, Any]] = []

    for line in lines:
        stripped = line.strip()
        if re.match(r"^#\s*ifdef\s+_WIN32\b", stripped):
            stack.append({"kind": "win32", "in_else": False, "active": False})
            continue
        if re.match(r"^#\s*ifndef\s+_WIN32\b", stripped):
            stack.append({"kind": "not_win32", "in_else": False, "active": True})
            continue
        if re.match(r"^#\s*(ifdef|ifndef|if)\b", stripped):
            parent_active = all(item["active"] for item in stack)
            stack.append({"kind": "other", "in_else": False, "active": parent_active, "preserve": True})
            if parent_active:
                out.append(line)
            continue
        if re.match(r"^#\s*else\b", stripped) and stack:
            top = stack[-1]
            top["in_else"] = True
            if top["kind"] == "win32":
                top["active"] = True
                continue
            if top["kind"] == "not_win32":
                top["active"] = False
                continue
            if all(item["active"] for item in stack[:-1]):
                out.append(line)
            continue
        if re.match(r"^#\s*endif\b", stripped) and stack:
            top = stack.pop()
            if top.get("preserve") and all(item["active"] for item in stack):
                out.append(line)
            continue

        if all(item["active"] for item in stack):
            out.append(line)

    return "\n".join(out)


def _extract_ifdef_block(code: str, macro_name: str) -> str:
    """Extract the body of `#ifndef <macro_name> ... #endif` cleanly."""
    lines = code.splitlines()
    in_block = False
    depth = 0
    captured: List[str] = []

    for line in lines:
        stripped = line.strip()
        if not in_block:
            if re.match(rf"^#\s*ifndef\s+{re.escape(macro_name)}\b", stripped):
                in_block = True
                depth = 1
            continue

        if re.match(r"^#\s*(if|ifdef|ifndef)\b", stripped):
            depth += 1
            captured.append(line)
        elif re.match(r"^#\s*endif\b", stripped):
            depth -= 1
            if depth == 0:
                break
            captured.append(line)
        else:
            captured.append(line)

    return "\n".join(captured)


def _strip_good_wrapper_fn(block: str) -> str:
    """
    Remove `void CWE78_..._good() { goodG2B(); ... }` wrapper inside OMITGOOD
    and drop duplicate `goodG2B1()` if `goodG2B2()` exists so a single clean function remains.
    """
    cleaned = re.sub(
        r"\bvoid\s+CWE78_[^\s(]+\s*\(\s*\)\s*\{[^}]*\}",
        "",
        block,
        flags=re.DOTALL,
    )
    if re.search(r"\bgoodG2B1\s*\(", cleaned) and re.search(r"\bgoodG2B2\s*\(", cleaned):
        # Remove goodG2B1 (which contains dead-code `"Benign, fixed string"` branch) and keep goodG2B2
        cleaned = re.sub(
            r"static\s+void\s+goodG2B1\s*\(\s*\)\s*\{.*?\n\}",
            "",
            cleaned,
            flags=re.DOTALL,
        )
    return cleaned


def _neutralize_juliet_identifiers(code: str, neutral_fn_name: str) -> str:
    """Expand Juliet macros, remove shortcuts/dead-code cues, and neutralize all symbol names."""
    text = code

    # Replace dead-code benign literal before macro/comment cleanup
    text = text.replace('"Benign, fixed string"', '"noop"')

    # Expand Linux Juliet macros
    for pattern, replacement in _JULIET_MACRO_REPLACEMENTS:
        text = re.sub(pattern, replacement, text)

    # Neutralize Juliet CWE78_* auxiliary sinks and primary entry function names
    text = re.sub(
        r"\bCWE78_OS_Command_Injection__[A-Za-z0-9_]+_(?:bad|good)[A-Za-z0-9_]*Sink\b",
        "dispatch_exec_sink",
        text,
    )
    text = re.sub(
        r"\bCWE78_OS_Command_Injection__[A-Za-z0-9_]+_(?:bad|good)Data\b",
        "cmd_input_ptr",
        text,
    )
    text = re.sub(
        r"\bCWE78_OS_Command_Injection__[A-Za-z0-9_]+_structType\b",
        "cmd_context_t",
        text,
    )
    text = re.sub(
        r"\bCWE78_OS_Command_Injection__[A-Za-z0-9_]+_unionType\b",
        "cmd_payload_u",
        text,
    )
    text = re.sub(
        r"\bCWE78_OS_Command_Injection__[A-Za-z0-9_]+_(?:bad|good)\b",
        neutral_fn_name,
        text,
    )
    text = re.sub(
        r"\bCWE78_OS_Command_Injection__[A-Za-z0-9_]+\b",
        neutral_fn_name,
        text,
    )
    text = re.sub(r"\bgoodG2B[12]?\b", neutral_fn_name, text)
    # Match function linkage between vulnerable and safe versions
    text = re.sub(rf"\bstatic\s+void\s+{re.escape(neutral_fn_name)}\b", f"void {neutral_fn_name}", text)

    # Neutralize remaining auxiliary Juliet symbol names (sinks, static flags, structs, unions, buffers)
    ident_map = [
        (r"\b(?:bad|good(?:G2B[12]?)?)Sink\b", "dispatch_exec_sink"),
        (r"\b(?:bad|good(?:G2B[12]?)?)Static\b", "policy_flag"),
        (r"\bdata(?:Bad|Good)Buffer\b", "cmd_buffer"),
        (r"\bmyStruct\b", "cmd_ctx"),
        (r"\bmyUnion\b", "cmd_val"),
        (r"\bunionFirst\b", "primary_ptr"),
        (r"\bunionSecond\b", "secondary_ptr"),
        (r"\bstructFirst\b", "cmd_ptr"),
        (r"\bdata_buf\b", "cmd_buffer"),
        (r"\bdataBuffer\b", "cmd_buffer"),
    ]
    for pattern, replacement in ident_map:
        text = re.sub(pattern, replacement, text)

    # Strip any remaining `#include`, `#define`, or empty blank runs
    filtered_lines = [
        ln for ln in text.splitlines()
        if not re.match(r"^\s*#\s*(include|define|undef|pragma)\b", ln)
    ]
    text = "\n".join(filtered_lines)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text


def clean_juliet_c_pair(raw_source: str, neutral_fn_name: str) -> Optional[Tuple[str, str]]:
    """
    Parse and de-shortcut a genuine Juliet CWE-78 file into `(vuln_code, safe_code)`.
    Returns None if any shortcut leak or unresolved template artifact remains.
    """
    # 1. Strip all comments first so comments inside #ifdef blocks don't confuse anything
    no_comments = strip_c_comments_safe(raw_source)
    # 2. Keep only Linux branch of _WIN32 conditionals
    linux_only = _select_linux_ifdef_branches(no_comments)

    # 3. Extract OMITBAD and OMITGOOD blocks
    bad_block = _extract_ifdef_block(linux_only, "OMITBAD")
    good_block = _extract_ifdef_block(linux_only, "OMITGOOD")
    if not bad_block.strip() or not good_block.strip():
        return None

    good_block = _strip_good_wrapper_fn(good_block)

    # Grab any file-scope helper declarations above `#ifndef OMITBAD` (e.g. static flags/typedefs)
    preamble_raw = linux_only.split("#ifndef OMITBAD")[0]
    preamble_lines = [
        ln for ln in preamble_raw.splitlines()
        if not re.match(r"^\s*#\s*(include|define|undef|pragma)\b", ln)
        and ln.strip()
    ]
    # Keep helper typedefs/static vars only if referenced in the extracted block
    def _attach_needed_preamble(fn_block: str) -> str:
        kept = []
        for ln in preamble_lines:
            # Check for static var or typedef name usage
            if "static" in ln:
                m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=", ln)
                if m and re.search(rf"\b{re.escape(m.group(1))}\b", fn_block):
                    kept.append(ln)
            elif "typedef" in ln or "}" in ln or "{" in ln or "union" in ln or "struct" in ln:
                kept.append(ln)
        if kept:
            return "\n".join(kept) + "\n\n" + fn_block
        return fn_block

    # 4. Neutralize macros & identifiers
    vuln_clean = _neutralize_juliet_identifiers(_attach_needed_preamble(bad_block), neutral_fn_name)
    safe_clean = _neutralize_juliet_identifiers(_attach_needed_preamble(good_block), neutral_fn_name)

    # 5. Reject if any Windows/Juliet artifact or shortcut token survived
    for candidate in (vuln_clean, safe_clean):
        if not candidate or len(candidate) < 80 or len(candidate) > 3500:
            return None
        if _FORBIDDEN_SHORTCUT_PATTERN.search(candidate):
            return None
        if "globalReturns" in candidate or "globalTrue" in candidate or "globalFive" in candidate:
            return None
        if "static" in candidate and "void static" not in candidate:
            # Make sure static helper variables like staticTrue/staticFalse aren't unresolved
            if re.search(r"\bstatic(?:True|False|Five)\b", candidate):
                return None

    if normalized_code_hash(vuln_clean) == normalized_code_hash(safe_clean):
        return None

    return vuln_clean, safe_clean


def extract_juliet_cwe78_pairs(
    juliet_dir: Path,
    max_pairs: int = 104,
    eval_hashes: Optional[Set[str]] = None,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    """
    Load and de-shortcut genuine Linux C CWE-78 pairs from Juliet testcases.
    """
    if not juliet_dir.exists():
        return []

    eval_hashes = eval_hashes or set()
    candidates: List[Path] = []
    for p in sorted(juliet_dir.rglob("CWE78_OS_Command_Injection__char_*.c")):
        name = p.name
        if "w32" in name.lower():
            continue
        m = re.search(r"_(\d{2})\.c$", name)
        if not m or m.group(1) not in SELF_CONTAINED_JULIET_VARIANTS:
            continue
        candidates.append(p)

    rng = random.Random(seed)
    rng.shuffle(candidates)

    pairs: List[Dict[str, Any]] = []
    seen_pair_hashes: Set[Tuple[str, str]] = set()

    for idx, c_path in enumerate(candidates):
        if len(pairs) >= max_pairs:
            break
        raw_text = c_path.read_text(encoding="utf-8", errors="ignore")
        fn_name = NEUTRAL_FUNCTION_NAMES[idx % len(NEUTRAL_FUNCTION_NAMES)]
        cleaned = clean_juliet_c_pair(raw_text, neutral_fn_name=fn_name)
        if not cleaned:
            continue
        vuln_code, safe_code = cleaned
        h_v = normalized_code_hash(vuln_code)
        h_s = normalized_code_hash(safe_code)
        if h_v in eval_hashes or h_s in eval_hashes:
            continue
        if (h_v, h_s) in seen_pair_hashes:
            continue
        seen_pair_hashes.add((h_v, h_s))

        pairs.append({
            "pair_id": f"juliet_cwe78_{len(pairs) + 1:04d}",
            "source": "juliet_sard",
            "cwe_id": "CWE-78",
            "cve_id": f"JULIET-{c_path.stem}",
            "vuln_code": vuln_code,
            "safe_code": safe_code,
            "origin_file": c_path.name,
        })

    return pairs


def load_eval_leakage_guards(eval_dataset_path: Path) -> Tuple[Set[str], Set[str]]:
    """Return `(eval_cve_ids_upper, eval_normalized_code_hashes)` from dataset.jsonl."""
    if not eval_dataset_path.exists():
        raise FileNotFoundError(f"Evaluation dataset not found: {eval_dataset_path}")

    eval_cves: Set[str] = set()
    eval_hashes: Set[str] = set()
    with open(eval_dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            item = json.loads(s)
            cve = item.get("provenance", {}).get("original_cve") or item.get("cve_id")
            if cve:
                eval_cves.add(str(cve).strip().upper())
            code = item.get("source_code") or item.get("code") or item.get("func") or ""
            if code:
                eval_hashes.add(normalized_code_hash(code))

    return eval_cves, eval_hashes


def extract_bigvul_pairs(
    parquet_path: Path,
    cwe_targets: Dict[str, int],
    eval_cves: Set[str],
    eval_hashes: Set[str],
    min_chars: int = 80,
    max_chars: int = 3200,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    """
    Extract balanced, zero-leakage `(func, fixed_func)` pairs from Big-Vul training parquet.
    """
    if not parquet_path.exists():
        raise FileNotFoundError(f"Big-Vul training parquet not found: {parquet_path}")

    df = pd.read_parquet(parquet_path, columns=["CVE ID", "CWE ID", "func", "fixed_func", "vul"])
    v1 = df[df["vul"] == 1].copy()
    v1["cve_norm"] = v1["CVE ID"].astype(str).str.strip().str.upper()
    v1["cwe_norm"] = v1["CWE ID"].astype(str).str.strip().str.upper()

    # Filter out evaluation CVEs early
    v1 = v1[~v1["cve_norm"].isin(eval_cves)]
    v1 = v1[v1["func"].notna() & v1["fixed_func"].notna()]
    v1 = v1[
        v1["func"].str.len().between(min_chars, max_chars)
        & v1["fixed_func"].str.len().between(min_chars, max_chars)
    ]

    v1["h_func"] = v1["func"].map(normalized_code_hash)
    v1["h_fix"] = v1["fixed_func"].map(normalized_code_hash)

    # Filter out identical pairs and any normalized code hash matching evaluation dataset
    v1 = v1[
        (v1["h_func"] != v1["h_fix"])
        & ~v1["h_func"].isin(eval_hashes)
        & ~v1["h_fix"].isin(eval_hashes)
    ]

    pairs: List[Dict[str, Any]] = []
    seen_hashes: Set[str] = set()

    for cwe_id, target_count in cwe_targets.items():
        if target_count <= 0:
            continue
        sub = v1[v1["cwe_norm"] == cwe_id]
        if sub.empty:
            continue
        sub_shuffled = sub.sample(frac=1.0, random_state=seed)
        added = 0
        for _, row in sub_shuffled.iterrows():
            if added >= target_count:
                break
            h_v = row["h_func"]
            h_s = row["h_fix"]
            if h_v in seen_hashes or h_s in seen_hashes:
                continue
            seen_hashes.add(h_v)
            seen_hashes.add(h_s)
            pairs.append({
                "pair_id": f"bigvul_{cwe_id.lower().replace('-', '')}_{added + 1:04d}",
                "source": "bigvul_train",
                "cwe_id": cwe_id,
                "cve_id": row["cve_norm"],
                "vuln_code": str(row["func"]),
                "safe_code": str(row["fixed_func"]),
                "origin_file": "cleaned_bigvul_train",
            })
            added += 1

    return pairs


def build_raft_record(
    pair: Dict[str, Any],
    role: str,
    kb_path: Path,
    top_k: int = 5,
    boost_weight: float = 1.5,
) -> Dict[str, Any]:
    """
    Build one RA-FT training record using the exact production VulnSight pipeline:
      predict_cwe_from_code -> analyze_mitigations -> retrieve_relevant_knowledge -> build_reasoning_prompt
    """
    is_vuln = role == "vulnerable"
    code = pair["vuln_code"] if is_vuln else pair["safe_code"]

    predicted_cwes = predict_cwe_from_code(code, ".c")
    mitigation_analysis = analyze_mitigations(code, ".c", predicted_cwes=predicted_cwes)
    knowledge_items = retrieve_relevant_knowledge(
        cwe_or_predictions=predicted_cwes,
        kb_path=kb_path,
        source_code=code,
        top_k=top_k,
        cwe_boost_weight=boost_weight,
    )
    prompt = build_reasoning_prompt(
        source_code=code,
        predicted_cwes=predicted_cwes,
        knowledge_items=knowledge_items,
        mitigation_analysis=mitigation_analysis,
    )

    retrieved_cves = [k.get("cve_id") for k in knowledge_items if k.get("cve_id")]
    top_pred_cwe = predicted_cwes[0].get("cwe_id", "Unknown") if predicted_cwes else "Unknown"

    return {
        "id": f"{pair['pair_id']}_{role}",
        "pair_id": pair["pair_id"],
        "role": role,
        "source": pair["source"],
        "ground_truth_vulnerable": is_vuln,
        "ground_truth_cwe": pair["cwe_id"],
        "cve_id": pair["cve_id"],
        "code_hash": normalized_code_hash(code),
        "source_code": code,
        "paired_safe_code": pair["safe_code"] if is_vuln else "",
        "predicted_cwe_top1": top_pred_cwe,
        "ast_is_likely_patched": mitigation_analysis.get("is_likely_patched"),
        "ast_mitigation_score": mitigation_analysis.get("mitigation_score", 0.0),
        "retrieved_cve_ids": retrieved_cves,
        "prompt": prompt,
    }


def prepare_raft_dataset(
    parquet_path: Path = DEFAULT_PARQUET_PATH,
    juliet_dir: Path = DEFAULT_JULIET_DIR,
    eval_dataset_path: Path = DEFAULT_EVAL_DATASET,
    kb_path: Path = DEFAULT_KB_PATH,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    cwe_targets: Optional[Dict[str, int]] = None,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Build the complete zero-leakage contrastive RA-FT dataset and write it to JSONL.
    """
    targets = dict(cwe_targets or DEFAULT_CWE_TARGETS)
    eval_cves, eval_hashes = load_eval_leakage_guards(eval_dataset_path)

    # Big-Vul pairs (CWE-78 capped at whatever is genuinely available in Big-Vul, supplemented by Juliet)
    bigvul_targets = dict(targets)
    bigvul_pairs = extract_bigvul_pairs(
        parquet_path=parquet_path,
        cwe_targets=bigvul_targets,
        eval_cves=eval_cves,
        eval_hashes=eval_hashes,
        seed=seed,
    )

    bigvul_cwe78_count = sum(1 for p in bigvul_pairs if p["cwe_id"] == "CWE-78")
    juliet_needed = max(0, targets.get("CWE-78", 110) - bigvul_cwe78_count)
    juliet_pairs = extract_juliet_cwe78_pairs(
        juliet_dir=juliet_dir,
        max_pairs=juliet_needed,
        eval_hashes=eval_hashes,
        seed=seed,
    )

    all_pairs = bigvul_pairs + juliet_pairs
    rng = random.Random(seed)
    rng.shuffle(all_pairs)

    records: List[Dict[str, Any]] = []
    for pair in all_pairs:
        records.append(build_raft_record(pair, role="vulnerable", kb_path=kb_path))
        records.append(build_raft_record(pair, role="patched", kb_path=kb_path))

    # Strict Zero Data Leakage & De-shortcut Assertions
    train_cves = {str(r["cve_id"]).upper() for r in records if str(r["cve_id"]).startswith("CVE-")}
    train_hashes = {r["code_hash"] for r in records}
    cve_overlap = train_cves & eval_cves
    hash_overlap = train_hashes & eval_hashes

    assert len(cve_overlap) == 0, f"DATA LEAKAGE: overlapping CVEs detected: {cve_overlap}"
    assert len(hash_overlap) == 0, f"DATA LEAKAGE: overlapping code hashes detected: {len(hash_overlap)}"
    for r in records:
        if r["source"] == "juliet_sard":
            assert not _FORBIDDEN_SHORTCUT_PATTERN.search(r["source_code"]), (
                f"Shortcut identifier survived in {r['id']}"
            )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    cwe_counts = Counter(p["cwe_id"] for p in all_pairs)
    source_counts = Counter(p["source"] for p in all_pairs)

    return {
        "output_path": str(output_path),
        "total_pairs": len(all_pairs),
        "total_examples": len(records),
        "vulnerable_examples": sum(1 for r in records if r["ground_truth_vulnerable"]),
        "patched_examples": sum(1 for r in records if not r["ground_truth_vulnerable"]),
        "cve_overlap_count": len(cve_overlap),
        "code_hash_overlap_count": len(hash_overlap),
        "cwe_pair_counts": dict(sorted(cwe_counts.items())),
        "source_pair_counts": dict(source_counts),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare zero-leakage contrastive RA-FT dataset for VulnSight QLoRA training."
    )
    parser.add_argument("--parquet", type=Path, default=DEFAULT_PARQUET_PATH)
    parser.add_argument("--juliet-dir", type=Path, default=DEFAULT_JULIET_DIR)
    parser.add_argument("--eval-dataset", type=Path, default=DEFAULT_EVAL_DATASET)
    parser.add_argument("--kb-path", type=Path, default=DEFAULT_KB_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    summary = prepare_raft_dataset(
        parquet_path=args.parquet,
        juliet_dir=args.juliet_dir,
        eval_dataset_path=args.eval_dataset,
        kb_path=args.kb_path,
        output_path=args.output,
        seed=args.seed,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
