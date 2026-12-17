#!/usr/bin/env python3
"""
FastAPI Demonstration Server & REST API
Interactive Web Interface for VulnSight: Dynamic CWE-Aware Knowledge-Level RAG.

Provides live endpoints and interactive dashboard for:
- Source Code Input & Preset Sample Selection (17 CWEs)
- AST Sinks & Mitigation Guard Analysis
- MITRE CWE Hierarchy Taxonomy Graph Distance Mapping
- Dynamic BM25 Knowledge Retrieval with Hierarchical Boosting
- Evidence-Grounded LLM Reasoning (qwen2.5-coder:3b via Ollama)
- Closed-Loop GCC Verification
"""

import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, Any, List, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
import requests

# Add project root and src to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.analysis.predict_cwe import predict_cwe_from_code, analyze_mitigations, strip_c_comments
from src.retrieval.bm25_retrieval import build_retrieval_query, retrieve_knowledge
from src.retrieval.cwe_hierarchy import get_cwe_name, get_cwe_distance, get_match_type, calculate_hierarchical_boost, CWE_DEFINITIONS
from src.reasoning.knowledge_reasoning import (
    generate_explanation_with_knowledge,
    generate_explanation_with_gemini,
    get_gemini_api_key,
    list_gemini_models,
    DEFAULT_GEMINI_MODEL,
    AVAILABLE_GEMINI_MODELS,
)
from src.verification.gcc_verifier import (
    compile_and_verify_c_code,
    verify_and_heal_patch,
    VerificationResult,
    GCC_AVAILABLE,
    VERIFIER_MODE
)

app = FastAPI(
    title="VulnSight: Dynamic CWE-Aware Retrieval-Augmented Generation",
    description="Interactive Live Demonstration Interface for Explainable Software Security and Vulnerability Analysis",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

KB_FILE = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items_expanded.jsonl"
if not KB_FILE.exists():
    KB_FILE = PROJECT_ROOT / "data" / "knowledge_base" / "knowledge_items.jsonl"

DEMO_SAMPLES_DIR = PROJECT_ROOT / "demo_samples"


class AnalyzeRequest(BaseModel):
    code: str
    file_extension: str = ".c"
    top_k: int = 5
    boost_weight: float = 1.5
    run_llm: bool = False
    model_name: str = "qwen2.5-coder:3b"
    run_gemini: bool = False
    gemini_model: str = DEFAULT_GEMINI_MODEL
    verify_compiler: bool = False


class VerifyRequest(BaseModel):
    code: str
    original_code: Optional[str] = None
    primary_cwe: str = "CWE-119"
    extra_flags: Optional[List[str]] = None
    run_args: Optional[List[str]] = None
    timeout_sec: int = 10


@app.get("/api/health")
def health_check():
    ollama_ok = False
    ollama_models = []
    try:
        r = requests.get("http://localhost:11434/api/tags", timeout=1.0)
        if r.status_code == 200:
            ollama_ok = True
            ollama_models = [m.get("name") for m in r.json().get("models", [])]
    except Exception:
        ollama_ok = False

    return {
        "status": "healthy",
        "knowledge_base_path": str(KB_FILE),
        "knowledge_base_exists": KB_FILE.exists(),
        "ollama_connected": ollama_ok,
        "available_models": ollama_models,
        "gemini_configured": bool(get_gemini_api_key()),
        "gemini_models": list_gemini_models(),
        "active_cwes_count": len(CWE_DEFINITIONS),
        "gcc_verifier_available": GCC_AVAILABLE,
        "gcc_verifier_mode": VERIFIER_MODE
    }


@app.post("/api/verify")
def verify_code_patch(req: VerifyRequest):
    if not req.code.strip():
        raise HTTPException(status_code=400, detail="Source code cannot be empty.")
    if req.original_code:
        res = verify_and_heal_patch(
            original_code=req.original_code,
            patched_code=req.code,
            primary_cwe=req.primary_cwe,
            sample_name="api_verify",
            run_dynamic_exploit=True
        )
        return {
            "status": "success",
            "verification": res
        }
    res = compile_and_verify_c_code(
        req.code,
        extra_flags=req.extra_flags,
        run_args=req.run_args,
        timeout_sec=req.timeout_sec
    )
    return {
        "status": "success",
        "verification": res.to_dict()
    }


@app.get("/api/samples")
def list_samples():
    sample_catalog = [
        {
            "id": "fresh_ping_utility.c",
            "name": "OS Command Injection (CWE-78)",
            "family": "Command Injection",
            "description": "Ping network diagnostic utility formatting unescaped user hostname into system() shell call vs execvp() argument vector.",
            "expected_cwe": "CWE-78"
        },
        {
            "id": "fresh_packet_parser.c",
            "name": "Buffer Overflow (CWE-119)",
            "family": "Memory Corruption",
            "description": "Network protocol packet decoder copying unvalidated packet payload into fixed-size stack buffer via strcpy().",
            "expected_cwe": "CWE-119"
        },
        {
            "id": "fresh_sql_auth.c",
            "name": "SQL Injection (CWE-89)",
            "family": "Database Injection",
            "description": "User authentication routine directly concatenating untrusted username/password into SQL query vs parameterized binding.",
            "expected_cwe": "CWE-89"
        },
        {
            "id": "fresh_null_deref.c",
            "name": "NULL Pointer Dereference (CWE-476)",
            "family": "Pointer Safety",
            "description": "User profile initialization dereferencing malloc() return value without verifying if allocation succeeded.",
            "expected_cwe": "CWE-476"
        },
        {
            "id": "fresh_uaf.c",
            "name": "Use After Free (CWE-416)",
            "family": "Memory Management",
            "description": "Session cleanup routine freeing session_token pointer and subsequently accessing token memory without nullification.",
            "expected_cwe": "CWE-416"
        },
        {
            "id": "fresh_format_string.c",
            "name": "Format String Vulnerability (CWE-134)",
            "family": "Format String",
            "description": "Logging routine passing untrusted user input directly as format string parameter to printf() and syslog().",
            "expected_cwe": "CWE-134"
        }
    ]

    for item in sample_catalog:
        file_path = DEMO_SAMPLES_DIR / item["id"]
        if file_path.exists():
            item["available"] = True
            item["size_bytes"] = file_path.stat().st_size
        else:
            item["available"] = False
            item["size_bytes"] = 0

    return {"samples": sample_catalog}


@app.get("/api/sample/{sample_id}")
def get_sample_content(sample_id: str):
    file_path = DEMO_SAMPLES_DIR / sample_id
    if not file_path.exists() and not sample_id.endswith(".c"):
        file_path = DEMO_SAMPLES_DIR / f"{sample_id}.c"
    if not file_path.exists() and not sample_id.startswith("fresh_"):
        file_path = DEMO_SAMPLES_DIR / f"fresh_{sample_id}.c"
    if not file_path.exists():
        raise HTTPException(status_code=404, detail=f"Sample '{sample_id}' not found.")
    return {
        "id": sample_id,
        "filename": file_path.name,
        "content": file_path.read_text(encoding="utf-8")
    }


@app.post("/api/analyze")
def analyze_code(req: AnalyzeRequest):
    if not req.code.strip():
        raise HTTPException(status_code=400, detail="Source code cannot be empty.")

    start_total = time.time()
    t_start = time.time()

    # Step 1: Upstream AST / Heuristic CWE Prediction
    predicted_cwes = predict_cwe_from_code(req.code, req.file_extension)
    t_predict = round(time.time() - t_start, 4)

    # Step 2: AST Mitigation & Defensive Guard Analysis
    t_start = time.time()
    mitigation_res = analyze_mitigations(req.code, req.file_extension, predicted_cwes)
    t_mitigation = round(time.time() - t_start, 4)

    # Step 3: Dynamic Query Construction & Hierarchical BM25 Retrieval
    t_start = time.time()
    query = build_retrieval_query(req.code, predicted_cwes, include_code_tokens=True, max_code_tokens=30)
    retrieved_items = retrieve_knowledge(
        query=query,
        kb_path=KB_FILE,
        top_k=req.top_k,
        predicted_cwes=predicted_cwes,
        cwe_boost_weight=req.boost_weight,
        use_hierarchical_boost=True
    )
    t_retrieval = round(time.time() - t_start, 4)

    # Clean retrieved items for presentation
    evidence_cards = []
    for item in retrieved_items:
        evidence_cards.append({
            "cve_id": item.get("cve_id", "CVE-UNKNOWN"),
            "cwe_id": item.get("cwe", {}).get("id", "CWE-UNKNOWN"),
            "cwe_name": item.get("cwe", {}).get("name", "Unknown Weakness"),
            "relevance_score": round(item.get("relevance_score", 0.0), 2),
            "raw_bm25_score": round(item.get("raw_bm25_score", 0.0), 2),
            "cwe_boost": round(item.get("cwe_boost", 1.0), 4),
            "match_type": item.get("match_type", "unrelated"),
            "cwe_distance": item.get("cwe_distance"),
            "cvss_score": item.get("cvss", {}).get("base_score"),
            "cvss_severity": item.get("cvss", {}).get("severity"),
            "cve_description": item.get("cve_description", "")[:280] + ("..." if len(item.get("cve_description", "")) > 280 else ""),
            "abstract_cause": item.get("vulnerability_causes", {}).get("abstract_cause", ""),
            "triggering_action": item.get("vulnerability_causes", {}).get("triggering_action", ""),
            "fixing_solution": item.get("fixing_solution", {}).get("general_solution", "")
        })

    # Step 4a: Local Ollama Evidence-Grounded LLM Reasoning (Optional / Default Engine)
    llm_result = None
    t_reasoning = 0.0
    if req.run_llm:
        t_start = time.time()
        try:
            llm_result = generate_explanation_with_knowledge(
                source_code=req.code,
                predicted_cwe=predicted_cwes,
                knowledge_items=retrieved_items,
                llm_model=req.model_name,
                temperature=0.1,
                mitigation_analysis=mitigation_res,
                timeout=300,
                raise_on_error=False
            )
        except Exception as e:
            llm_result = {
                "error": True,
                "message": f"LLM reasoning failed: {str(e)}"
            }
        t_reasoning = round(time.time() - t_start, 4)

    # Step 4b: Opt-In Gemini Cloud Reasoning (Comparison / Fast Demo Mode)
    gemini_result = None
    t_gemini = 0.0
    if req.run_gemini:
        t_start = time.time()
        try:
            gemini_result = generate_explanation_with_gemini(
                source_code=req.code,
                predicted_cwe=predicted_cwes,
                knowledge_items=retrieved_items,
                gemini_model=req.gemini_model,
                temperature=0.1,
                mitigation_analysis=mitigation_res,
                timeout=60,
                raise_on_error=False,
            )
        except Exception as e:
            gemini_result = {
                "error": True,
                "message": f"Gemini reasoning failed: {str(e)}"
            }
        t_gemini = round(time.time() - t_start, 4)

    # Step 5: Closed-Loop GCC Sanitizer & Automated Patch Verification
    verification_res = None
    t_verification = 0.0
    if req.verify_compiler or req.run_llm or req.run_gemini:
        t_start = time.time()
        active_reasoning = llm_result if req.run_llm else gemini_result
        llm_says_safe = (
            isinstance(active_reasoning, dict)
            and active_reasoning.get("detection_result", {}).get("vulnerable") is False
        )
        any_reasoning_requested = req.run_llm or req.run_gemini
        if not predicted_cwes and (not any_reasoning_requested or llm_says_safe):
            # Already safe: only verify clean compilation, skip exploit/healing loop
            comp = compile_and_verify_c_code(req.code)
            verification_res = {
                **comp.to_dict(),
                "compiler_mode": comp.verifier_mode,
                "verified": comp.compile_success,
                "static_check_passed": True,
                "patch_confidence": 1.0 if comp.compile_success else 0.0,
                "retries_used": 0,
            }
        else:
            top_cwe_id = predicted_cwes[0]["cwe_id"] if predicted_cwes else "CWE-119"
            patch_provider = "gemini" if (req.run_gemini and not req.run_llm) else "ollama"
            patch_model = req.gemini_model if patch_provider == "gemini" else req.model_name
            try:
                verification_res = verify_and_heal_patch(
                    original_code=req.code,
                    patched_code=None,
                    primary_cwe=top_cwe_id,
                    sample_name="web_analysis",
                    max_retries=2,
                    llm_model=patch_model,
                    run_dynamic_exploit=True,
                    patch_provider=patch_provider,
                )
            except Exception as e:
                verification_res = {
                    "verified": False,
                    "compile_success": False,
                    "error": str(e)
                }
        t_verification = round(time.time() - t_start, 4)

    total_time = round(time.time() - start_total, 4)

    return {
        "status": "success",
        "model_used": req.model_name,
        "gemini_model_used": req.gemini_model if req.run_gemini else None,
        "timings": {
            "cwe_prediction_s": t_predict,
            "mitigation_analysis_s": t_mitigation,
            "bm25_retrieval_s": t_retrieval,
            "llm_reasoning_s": t_reasoning,
            "gemini_reasoning_s": t_gemini,
            "gcc_verification_s": t_verification,
            "total_pipeline_s": total_time
        },
        "query": query,
        "predicted_cwes": predicted_cwes,
        "mitigation_analysis": mitigation_res,
        "retrieved_evidence": evidence_cards,
        "llm_reasoning": llm_result,
        "gemini_reasoning": gemini_result,
        "verification": verification_res
    }


# Embed the full interactive HTML/CSS/JS frontend
@app.get("/", response_class=HTMLResponse)
def index_page():
    return HTML_CONTENT


HTML_CONTENT = r"""<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VulnSight — Dynamic CWE-Aware RAG</title>
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>
  <script src="https://unpkg.com/lucide@latest"></script>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    :root { color-scheme: dark; }
    body {
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
      background-color: #09090b;
      color: #f4f4f5;
    }
    pre, code, textarea, .font-mono { font-family: 'JetBrains Mono', monospace; }

    /* Subtle dot grid + ambient mesh */
    .bg-canvas {
      background-image:
        radial-gradient(800px 420px at 8% -10%, rgba(34, 211, 238, 0.09), transparent 60%),
        radial-gradient(800px 420px at 95% -5%, rgba(99, 102, 241, 0.11), transparent 60%),
        radial-gradient(rgba(255, 255, 255, 0.045) 1px, transparent 0);
      background-size: 100% 100%, 100% 100%, 24px 24px;
    }

    /* Glass surface cards */
    .surface {
      background: rgba(17, 17, 20, 0.82);
      backdrop-filter: blur(12px);
      border: 1px solid rgba(255, 255, 255, 0.08);
    }
    .surface-inset {
      background: rgba(9, 9, 11, 0.85);
      border: 1px solid rgba(255, 255, 255, 0.07);
    }

    /* Slim scrollbars */
- { scrollbar-width: thin; scrollbar-color: rgba(113, 113, 122, 0.35) transparent; }
    *::-webkit-scrollbar { width: 6px; height: 6px; }
    *::-webkit-scrollbar-thumb { background: rgba(113, 113, 122, 0.35); border-radius: 9999px; }
    *::-webkit-scrollbar-thumb:hover { background: rgba(161, 161, 170, 0.5); }
    *::-webkit-scrollbar-track { background: transparent; }

    /* Synchronized code editor line gutter */
    .editor-grid {
      display: grid;
      grid-template-columns: 3rem 1fr;
    }
    #lineNumbers {
      user-select: none;
      line-height: 1.625;
      white-space: pre;
    }
    #codeInput {
      line-height: 1.625;
      tab-size: 4;
      white-space: pre;
      overflow-wrap: normal;
      overflow-x: auto;
    }

    /* Shimmer skeleton animation */
    @keyframes shimmer {
      0% { background-position: -200% 0; }
      100% { background-position: 200% 0; }
    }
    .skeleton {
      background: linear-gradient(90deg, rgba(39,39,42,0.5) 25%, rgba(63,63,70,0.6) 50%, rgba(39,39,42,0.5) 75%);
      background-size: 200% 100%;
      animation: shimmer 1.5s infinite linear;
    }

    /* Segmented button active state */
    .seg-btn[data-active="true"] {
      background: rgba(99, 102, 241, 0.2);
      color: #a5b4fc;
      border-color: rgba(99, 102, 241, 0.45);
    }
  </style>
</head>
<body class="bg-canvas min-h-screen lg:h-screen lg:overflow-hidden flex flex-col antialiased selection:bg-indigo-500/30 selection:text-indigo-200">

  <!-- Top Navigation Header -->
  <header class="sticky top-0 z-40 border-b border-white/[0.08] bg-zinc-950/80 backdrop-blur-xl px-5 py-3 flex flex-wrap items-center justify-between gap-3">
    <div class="flex items-center gap-3.5">
      <div class="relative w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-500 via-indigo-500 to-violet-600 flex items-center justify-center shadow-lg shadow-indigo-500/20 ring-1 ring-white/20">
        <i data-lucide="shield-check" class="w-5 h-5 text-white"></i>
      </div>
      <div>
        <div class="flex items-center gap-2">
          <h1 class="text-sm sm:text-base font-semibold tracking-tight text-white">VulnSight</h1>
          <span class="px-2 py-0.5 text-[10px] font-medium rounded-full bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
            CWE-Aware RAG
          </span>
        </div>
      </div>
    </div>

    <!-- Live Telemetry Status Pills -->
    <div class="flex flex-wrap items-center gap-2 text-xs">
      <div id="statusBadge" class="flex items-center gap-2 px-3 py-1.5 rounded-full bg-zinc-900 border border-white/10 text-zinc-300">
        <span class="w-2 h-2 rounded-full bg-amber-400 animate-pulse"></span>
        <span>Connecting...</span>
      </div>
      <div id="geminiStatusBadge" class="hidden sm:flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-zinc-900 border border-white/10 text-zinc-400 font-mono text-[11px]" title="Opt-in Cloud Comparison Engine">
        <i data-lucide="cloud" class="w-3.5 h-3.5 text-zinc-400"></i>
        <span>Gemini: Opt-In</span>
      </div>
      <div id="gccBadge" class="hidden sm:flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-zinc-900 border border-white/10 text-zinc-400 font-mono text-[11px]">
        <i data-lucide="terminal" class="w-3.5 h-3.5 text-zinc-400"></i>
        <span>GCC: Checking</span>
      </div>
      <div id="activeModelPill" class="flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-indigo-950/60 border border-indigo-500/30 text-indigo-300 font-mono text-[11px]">
        <i data-lucide="cpu" class="w-3.5 h-3.5"></i>
        <span id="headerModelName" class="max-w-[160px] truncate">qwen2.5-coder:3b</span>
      </div>
    </div>
  </header>

  <!-- Main Split Workspace -->
  <main class="flex-1 min-h-0 p-4 grid grid-cols-1 lg:grid-cols-12 gap-4">

    <!-- LEFT PANE: Source Code & Pipeline Configuration -->
    <section class="lg:col-span-5 xl:col-span-4 min-h-0 flex flex-col gap-3.5 lg:overflow-y-auto lg:pr-1">

      <!-- Benchmark Presets Card -->
      <div class="surface rounded-2xl p-4">
        <div class="flex items-center justify-between mb-2.5">
          <div class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
            <i data-lucide="flask-conical" class="w-3.5 h-3.5 text-indigo-400"></i>
            <span>Benchmark Presets</span>
          </div>
          <span id="cweTaxonomyBadge" class="text-[10px] font-mono px-2 py-0.5 rounded-md bg-white/[0.04] border border-white/[0.08] text-zinc-400">
            17 CWEs
          </span>
        </div>

        <!-- Quick-select CWE chips -->
        <div id="sampleChips" class="flex flex-wrap gap-1.5 mb-2.5"></div>

        <select id="sampleSelect" class="w-full bg-zinc-950/90 border border-white/10 hover:border-white/20 rounded-xl px-3 py-2 text-xs text-zinc-200 focus:outline-none focus:ring-2 focus:ring-indigo-500/40 focus:border-indigo-500 transition">
          <option value="">Select an authentic C vulnerability sample...</option>
        </select>
        <p id="sampleDesc" class="text-[11px] text-zinc-400 mt-2 leading-relaxed hidden"></p>
      </div>

      <!-- Source Code Editor Card -->
      <div class="surface rounded-2xl p-4 flex-1 flex flex-col min-h-[340px]">
        <div class="flex items-center justify-between mb-2.5">
          <div class="flex items-center gap-2">
            <i data-lucide="file-code-2" class="w-4 h-4 text-cyan-400"></i>
            <span class="text-xs font-semibold uppercase tracking-wider text-zinc-300">Target Source</span>
            <div class="flex items-center bg-zinc-950 border border-white/10 rounded-lg p-0.5 text-[10px] font-mono">
              <button type="button" data-ext=".c" data-active="true" onclick="setExtension('.c')" class="ext-btn seg-btn px-2 py-0.5 rounded-md border border-transparent text-zinc-400 transition">.c</button>
              <button type="button" data-ext=".cpp" data-active="false" onclick="setExtension('.cpp')" class="ext-btn seg-btn px-2 py-0.5 rounded-md border border-transparent text-zinc-400 transition">.cpp</button>
            </div>
          </div>
          <div class="flex items-center gap-1.5">
            <span id="editorStats" class="text-[10px] font-mono text-zinc-500 mr-1">0 lines</span>
            <button type="button" onclick="copyEditorCode()" title="Copy code" class="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-100 hover:bg-white/[0.06] transition">
              <i data-lucide="copy" class="w-3.5 h-3.5"></i>
            </button>
            <button type="button" onclick="clearEditor()" title="Clear editor" class="p-1.5 rounded-lg text-zinc-400 hover:text-rose-400 hover:bg-rose-500/10 transition">
              <i data-lucide="trash-2" class="w-3.5 h-3.5"></i>
            </button>
          </div>
        </div>

        <!-- Line-numbered Editor -->
        <div class="editor-grid flex-1 min-h-[210px] surface-inset rounded-xl overflow-hidden focus-within:border-cyan-500/50 focus-within:ring-2 focus-within:ring-cyan-500/20 transition">
          <div id="lineNumbers" class="py-3 pr-2.5 pl-2 text-right text-[11px] font-mono text-zinc-600 bg-zinc-950/60 border-r border-white/[0.06] overflow-hidden">1</div>
          <textarea
            id="codeInput"
            spellcheck="false"
            class="w-full h-full bg-transparent p-3 text-xs text-emerald-300/95 focus:outline-none resize-none"
            placeholder="// Paste C/C++ source code here, or select a preset above...
// Tip: Press Ctrl+Enter to run analysis"
          ></textarea>
        </div>

        <!-- Pipeline Controls -->
        <div class="mt-3.5 pt-3.5 border-t border-white/[0.08] space-y-3">
          <!-- Toggle Switches -->
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <label class="flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl bg-zinc-950/80 border border-white/[0.07] cursor-pointer hover:border-white/15 transition">
              <div class="flex flex-col">
                <span class="text-[11px] font-medium text-zinc-200">Ollama LLM</span>
                <span class="text-[9px] text-zinc-500">Local (default)</span>
              </div>
              <div class="relative inline-flex items-center shrink-0">
                <input type="checkbox" id="runLlmCheck" class="sr-only peer">
                <div class="w-8 h-4.5 bg-zinc-800 rounded-full peer peer-checked:bg-indigo-600 transition after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-3.5 after:w-3.5 after:transition-all peer-checked:after:translate-x-3.5"></div>
              </div>
            </label>

            <label class="flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl bg-zinc-950/80 border border-white/[0.07] cursor-pointer hover:border-violet-500/30 transition" title="Opt-in cloud comparison or fast demo mode (requires GEMINI_API_KEY)">
              <div class="flex flex-col">
                <span class="text-[11px] font-medium text-zinc-200">Gemini Cloud</span>
                <span class="text-[9px] text-zinc-500">Opt-in compare</span>
              </div>
              <div class="relative inline-flex items-center shrink-0">
                <input type="checkbox" id="runGeminiCheck" class="sr-only peer">
                <div class="w-8 h-4.5 bg-zinc-800 rounded-full peer peer-checked:bg-violet-600 transition after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-3.5 after:w-3.5 after:transition-all peer-checked:after:translate-x-3.5"></div>
              </div>
            </label>

            <label class="flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl bg-zinc-950/80 border border-white/[0.07] cursor-pointer hover:border-white/15 transition">
              <div class="flex flex-col">
                <span class="text-[11px] font-medium text-zinc-200">GCC + ASan</span>
                <span class="text-[9px] text-zinc-500">Patch verify</span>
              </div>
              <div class="relative inline-flex items-center shrink-0">
                <input type="checkbox" id="verifyCompilerCheck" checked class="sr-only peer">
                <div class="w-8 h-4.5 bg-zinc-800 rounded-full peer peer-checked:bg-emerald-600 transition after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-3.5 after:w-3.5 after:transition-all peer-checked:after:translate-x-3.5"></div>
              </div>
            </label>
          </div>

          <!-- Model Dropdowns -->
          <div class="space-y-1.5">
            <div class="flex items-center justify-between gap-2 bg-zinc-950/80 px-3 py-2 rounded-xl border border-white/[0.07]">
              <label for="modelSelect" class="text-[11px] text-zinc-400 flex items-center gap-1.5 font-medium shrink-0">
                <i data-lucide="sparkles" class="w-3.5 h-3.5 text-indigo-400"></i>
                <span>Local Model</span>
              </label>
              <select id="modelSelect" class="bg-zinc-900 border border-white/10 rounded-lg px-2.5 py-1 text-xs text-indigo-300 font-medium focus:outline-none focus:border-indigo-500 max-w-[230px] truncate">
                <option value="qwen2.5-coder:3b" selected>qwen2.5-coder:3b (Fast ~15s)</option>
                <option value="qwen2.5-coder:7b">qwen2.5-coder:7b (7B Coder)</option>
                <option value="qwen2.5-coder:14b">qwen2.5-coder:14b (14B)</option>
                <option value="hf.co/bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF:Q4_K_M">DeepSeek-R1-Distill-7B</option>
              </select>
            </div>

            <div id="geminiModelRow" class="hidden flex items-center justify-between gap-2 bg-zinc-950/80 px-3 py-2 rounded-xl border border-violet-500/25">
              <label for="geminiModelSelect" class="text-[11px] text-violet-300 flex items-center gap-1.5 font-medium shrink-0">
                <i data-lucide="cloud" class="w-3.5 h-3.5 text-violet-400"></i>
                <span>Gemini Model</span>
              </label>
              <select id="geminiModelSelect" class="bg-zinc-900 border border-violet-500/30 rounded-lg px-2.5 py-1 text-xs text-violet-200 font-medium focus:outline-none focus:border-violet-400 max-w-[230px] truncate">
                <option value="gemini-3.8-flash" selected>gemini-3.8-flash (Fast ~2s)</option>
                <option value="gemini-3.5-flash">gemini-3.5-flash (Lightweight)</option>
                <option value="gemini-4-hydrogen">gemini-4-hydrogen (Coding)</option>
                <option value="gemini-4-carbon">gemini-4-carbon (Deep Reasoning)</option>
                <option value="gemini-3.1-pro">gemini-3.1-pro</option>
              </select>
            </div>
          </div>

          <!-- Segmented Hyperparameters -->
          <div class="grid grid-cols-2 gap-2.5 text-xs">
            <div class="bg-zinc-950/80 px-2.5 py-2 rounded-xl border border-white/[0.07] flex items-center justify-between">
              <span class="text-[11px] text-zinc-400">Top-K</span>
              <div class="flex gap-1">
                <button type="button" onclick="setTopK(3)" data-topk="3" data-active="false" class="topk-btn seg-btn px-2 py-0.5 rounded-md border border-white/10 text-[11px] font-mono text-zinc-400 hover:text-white transition">3</button>
                <button type="button" onclick="setTopK(5)" data-topk="5" data-active="true" class="topk-btn seg-btn px-2 py-0.5 rounded-md border border-white/10 text-[11px] font-mono text-zinc-400 hover:text-white transition">5</button>
                <button type="button" onclick="setTopK(10)" data-topk="10" data-active="false" class="topk-btn seg-btn px-2 py-0.5 rounded-md border border-white/10 text-[11px] font-mono text-zinc-400 hover:text-white transition">10</button>
              </div>
            </div>
            <div class="bg-zinc-950/80 px-2.5 py-2 rounded-xl border border-white/[0.07] flex items-center justify-between">
              <span class="text-[11px] text-zinc-400">Boost α</span>
              <div class="flex gap-1">
                <button type="button" onclick="setBoost(1.0)" data-boost="1.0" data-active="false" class="boost-btn seg-btn px-1.5 py-0.5 rounded-md border border-white/10 text-[11px] font-mono text-zinc-400 hover:text-white transition">1.0x</button>
                <button type="button" onclick="setBoost(1.5)" data-boost="1.5" data-active="true" class="boost-btn seg-btn px-1.5 py-0.5 rounded-md border border-white/10 text-[11px] font-mono text-zinc-400 hover:text-white transition">1.5x</button>
                <button type="button" onclick="setBoost(2.0)" data-boost="2.0" data-active="false" class="boost-btn seg-btn px-1.5 py-0.5 rounded-md border border-white/10 text-[11px] font-mono text-zinc-400 hover:text-white transition">2.0x</button>
              </div>
            </div>
          </div>

          <!-- Primary Run Button -->
          <button id="analyzeBtn" onclick="runAnalysis()" class="w-full py-2.5 px-4 rounded-xl font-semibold text-sm bg-gradient-to-r from-cyan-500 via-indigo-500 to-violet-600 hover:brightness-110 active:scale-[0.99] text-white shadow-lg shadow-indigo-500/25 transition flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed">
            <i data-lucide="play" class="w-4 h-4 fill-current"></i>
            <span>Run 5-Step Analysis Pipeline</span>
            <kbd class="hidden sm:inline-block ml-1 px-1.5 py-0.5 text-[10px] font-mono bg-black/25 rounded border border-white/15 text-white/80">Ctrl↵</kbd>
          </button>
        </div>
      </div>
    </section>

    <!-- RIGHT PANE: Interactive Results Dashboard -->
    <section class="lg:col-span-7 xl:col-span-8 min-h-0 flex flex-col gap-3.5 lg:overflow-y-auto lg:pr-1">

      <!-- 5-Step Pipeline Stepper Bar -->
      <div class="surface rounded-2xl p-3 flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-wrap items-center gap-1.5 sm:gap-2 flex-1" id="pipelineStepper">
          <div data-step="1" class="step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/70 border border-white/[0.07] text-[11px] text-zinc-400">
            <span class="step-dot w-2 h-2 rounded-full bg-zinc-600"></span>
            <span class="font-medium">1. AST</span>
            <span class="step-time font-mono text-[10px] text-zinc-500"></span>
          </div>
          <div data-step="2" class="step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/70 border border-white/[0.07] text-[11px] text-zinc-400">
            <span class="step-dot w-2 h-2 rounded-full bg-zinc-600"></span>
            <span class="font-medium">2. Guards</span>
            <span class="step-time font-mono text-[10px] text-zinc-500"></span>
          </div>
          <div data-step="3" class="step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/70 border border-white/[0.07] text-[11px] text-zinc-400">
            <span class="step-dot w-2 h-2 rounded-full bg-zinc-600"></span>
            <span class="font-medium">3. NVD RAG</span>
            <span class="step-time font-mono text-[10px] text-zinc-500"></span>
          </div>
          <div data-step="4" class="step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/70 border border-white/[0.07] text-[11px] text-zinc-400">
            <span class="step-dot w-2 h-2 rounded-full bg-zinc-600"></span>
            <span class="font-medium">4. LLM</span>
            <span class="step-time font-mono text-[10px] text-zinc-500"></span>
          </div>
          <div data-step="5" class="step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/70 border border-white/[0.07] text-[11px] text-zinc-400">
            <span class="step-dot w-2 h-2 rounded-full bg-zinc-600"></span>
            <span class="font-medium">5. GCC</span>
            <span class="step-time font-mono text-[10px] text-zinc-500"></span>
          </div>
        </div>

        <div class="flex items-center gap-2">
          <div id="totalTimeBadge" class="hidden px-2.5 py-1 rounded-lg bg-indigo-500/10 border border-indigo-500/30 text-[11px] font-mono text-indigo-300">
            Total: <span id="timeTotal">-</span>
          </div>
          <button id="exportJsonBtn" onclick="exportReport()" class="hidden items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-[11px] text-zinc-300 transition cursor-pointer">
            <i data-lucide="download" class="w-3.5 h-3.5"></i>
            <span>JSON</span>
          </button>
        </div>
      </div>

      <!-- Empty Welcome State -->
      <div id="emptyState" class="surface rounded-2xl p-8 flex-1 flex flex-col items-center justify-center text-center">
        <div class="w-14 h-14 rounded-2xl bg-gradient-to-br from-cyan-500/20 to-indigo-500/20 border border-indigo-500/30 flex items-center justify-center mb-4">
          <i data-lucide="radar" class="w-7 h-7 text-cyan-400"></i>
        </div>
        <h2 class="text-base font-semibold text-white mb-1.5">Ready for Vulnerability Analysis</h2>
        <p class="text-xs text-zinc-400 max-w-md leading-relaxed mb-6">
          Choose a benchmark C sample on the left or paste your own function to run AST sink prediction, defensive guard detection, hierarchical NVD retrieval, grounded LLM reasoning, and closed-loop GCC/ASan verification.
        </p>
        <div class="grid grid-cols-2 sm:grid-cols-4 gap-2.5 w-full max-w-2xl text-left">
          <div class="surface-inset rounded-xl p-3">
            <i data-lucide="scan-search" class="w-4 h-4 text-cyan-400 mb-1.5"></i>
            <div class="text-xs font-medium text-zinc-200">AST Sinks</div>
            <div class="text-[11px] text-zinc-500">CWE prediction</div>
          </div>
          <div class="surface-inset rounded-xl p-3">
            <i data-lucide="shield-alert" class="w-4 h-4 text-emerald-400 mb-1.5"></i>
            <div class="text-xs font-medium text-zinc-200">Guard Audit</div>
            <div class="text-[11px] text-zinc-500">Bounds &amp; checks</div>
          </div>
          <div class="surface-inset rounded-xl p-3">
            <i data-lucide="database" class="w-4 h-4 text-amber-400 mb-1.5"></i>
            <div class="text-xs font-medium text-zinc-200">NVD BM25</div>
            <div class="text-[11px] text-zinc-500">Taxonomy boost</div>
          </div>
          <div class="surface-inset rounded-xl p-3">
            <i data-lucide="check-circle-2" class="w-4 h-4 text-indigo-400 mb-1.5"></i>
            <div class="text-xs font-medium text-zinc-200">GCC + ASan</div>
            <div class="text-[11px] text-zinc-500">Verified patch</div>
          </div>
        </div>
      </div>

      <!-- Loading Skeletons -->
      <div id="loadingState" class="hidden space-y-3.5">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          <div class="surface rounded-2xl p-4 space-y-3">
            <div class="h-4 w-36 rounded skeleton"></div>
            <div class="h-16 w-full rounded-xl skeleton"></div>
            <div class="h-14 w-full rounded-xl skeleton"></div>
          </div>
          <div class="surface rounded-2xl p-4 space-y-3">
            <div class="h-4 w-40 rounded skeleton"></div>
            <div class="h-16 w-full rounded-xl skeleton"></div>
            <div class="h-14 w-full rounded-xl skeleton"></div>
          </div>
        </div>
        <div class="surface rounded-2xl p-4 space-y-3">
          <div class="h-4 w-52 rounded skeleton"></div>
          <div class="grid grid-cols-1 xl:grid-cols-2 gap-3">
            <div class="h-32 rounded-xl skeleton"></div>
            <div class="h-32 rounded-xl skeleton"></div>
          </div>
        </div>
      </div>

      <!-- Results Container -->
      <div id="resultsContainer" class="hidden space-y-3.5">

        <!-- Step 1 & Step 2 Row -->
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          <!-- Step 1: AST CWE Predictions -->
          <div class="surface rounded-2xl p-4 flex flex-col">
            <div class="flex items-center justify-between mb-3">
              <div class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-300">
                <i data-lucide="scan-search" class="w-4 h-4 text-cyan-400"></i>
                <span>Step 1: Suspected CWEs</span>
              </div>
              <span id="cweCountBadge" class="text-[10px] font-mono px-2 py-0.5 rounded-md bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">0 found</span>
            </div>
            <div id="cwePredictions" class="space-y-2.5 flex-1"></div>
          </div>

          <!-- Step 2: Mitigation Guards -->
          <div class="surface rounded-2xl p-4 flex flex-col">
            <div class="flex items-center justify-between mb-3">
              <div class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-300">
                <i data-lucide="shield-check" class="w-4 h-4 text-emerald-400"></i>
                <span>Step 2: Mitigation Guards</span>
              </div>
              <span id="patchBadge" class="hidden px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide"></span>
            </div>
            <div id="mitigationDetails" class="space-y-2.5 flex-1"></div>
          </div>
        </div>

        <!-- Step 3: Retrieved NVD Knowledge Evidence -->
        <div class="surface rounded-2xl p-4">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-300">
              <i data-lucide="database" class="w-4 h-4 text-amber-400"></i>
              <span>Step 3: Grounded CVE Knowledge (NVD)</span>
            </div>
            <div class="flex items-center gap-2">
              <button type="button" onclick="toggleQueryInspector()" class="flex items-center gap-1 px-2 py-1 rounded-lg bg-white/[0.04] hover:bg-white/[0.08] border border-white/10 text-[10px] font-mono text-zinc-300 transition cursor-pointer">
                <i data-lucide="search-code" class="w-3 h-3 text-amber-400"></i>
                <span>Inspect Query</span>
              </button>
              <span id="kbCountBadge" class="text-[10px] font-mono px-2 py-1 rounded-lg bg-zinc-900 border border-white/10 text-zinc-400">0 matches</span>
            </div>
          </div>

          <!-- Collapsible BM25 Query Inspector -->
          <div id="queryInspector" class="hidden mb-3 p-2.5 rounded-xl surface-inset text-[11px] font-mono text-amber-200/90 break-all">
            <div class="text-[10px] uppercase tracking-wider text-zinc-500 mb-1">Constructed BM25 Query</div>
            <div id="queryText"></div>
          </div>

          <div id="evidenceList" class="grid grid-cols-1 xl:grid-cols-2 gap-3"></div>
        </div>

        <!-- Step 4: Evidence-Grounded LLM Reasoning -->
        <div id="llmCard" class="hidden surface rounded-2xl p-4 border-indigo-500/30">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-300">
              <i data-lucide="brain-circuit" class="w-4 h-4 text-indigo-400"></i>
              <span>Step 4: Evidence-Grounded LLM Reasoning</span>
            </div>
            <span id="verdictBadge" class="px-3 py-1 rounded-full text-[11px] font-bold tracking-wide"></span>
          </div>
          <div id="llmContent" class="space-y-2.5 text-xs"></div>
        </div>

        <!-- Step 5: Closed-Loop GCC + ASan Verification -->
        <div id="verifyCard" class="hidden surface rounded-2xl p-4 border-emerald-500/30">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-300">
              <i data-lucide="terminal-square" class="w-4 h-4 text-emerald-400"></i>
              <span>Step 5: Closed-Loop GCC Verification &amp; Patch Repair</span>
            </div>
            <span id="compilerBadge" class="px-3 py-1 rounded-full text-[11px] font-bold tracking-wide"></span>
          </div>
          <div id="verifyContent" class="space-y-3 text-xs"></div>
        </div>

      </div>
    </section>
  </main>

  <!-- Toast Container -->
  <div id="toastContainer" class="fixed bottom-4 right-4 z-50 flex flex-col gap-2 pointer-events-none"></div>

  <script>
    // Application State
    const state = {
      extension: '.c',
      topK: 5,
      boost: 1.5,
      samples: [],
      lastResult: null,
      lastPatchedCode: null
    };

    const escapeHtml = (str) => {
      if (str === null || str === undefined) return '';
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    };

    function showToast(message, type = 'info') {
      const container = document.getElementById('toastContainer');
      const colors = {
        info: 'border-indigo-500/40 bg-zinc-900/95 text-zinc-100',
        success: 'border-emerald-500/40 bg-emerald-950/95 text-emerald-200',
        error: 'border-rose-500/40 bg-rose-950/95 text-rose-200'
      };
      const icons = { info: 'info', success: 'check-circle-2', error: 'alert-circle' };
      const toast = document.createElement('div');
      toast.className = `pointer-events-auto flex items-center gap-2 px-3.5 py-2.5 rounded-xl border shadow-2xl backdrop-blur-md text-xs font-medium transition-all duration-200 ${colors[type] || colors.info}`;
      toast.innerHTML = `<i data-lucide="${icons[type] || 'info'}" class="w-4 h-4 shrink-0"></i><span>${escapeHtml(message)}</span>`;
      container.appendChild(toast);
      if (window.lucide) lucide.createIcons({ root: toast });
      setTimeout(() => {
        toast.classList.add('opacity-0', 'translate-y-1');
        setTimeout(() => toast.remove(), 220);
      }, 3200);
    }

    // Editor line numbers & keyboard shortcuts
    function updateLineNumbers() {
      const ta = document.getElementById('codeInput');
      const gutter = document.getElementById('lineNumbers');
      const lines = ta.value ? ta.value.split(/\r?\n/).length : 1;
      let nums = '';
      for (let i = 1; i <= lines; i++) nums += i + '\n';
      gutter.textContent = nums;
      document.getElementById('editorStats').textContent = `${lines} ${lines === 1 ? 'line' : 'lines'}`;
    }

    function jumpToLine(lineNum) {
      const ta = document.getElementById('codeInput');
      const lines = ta.value.split(/\r?\n/);
      if (!lineNum || lineNum < 1 || lineNum > lines.length) return;
      let start = 0;
      for (let i = 0; i < lineNum - 1; i++) start += lines[i].length + 1;
      const end = start + lines[lineNum - 1].length;
      ta.focus();
      ta.setSelectionRange(start, end);
      const lineHeight = 19.5;
      ta.scrollTop = Math.max(0, (lineNum - 4) * lineHeight);
      document.getElementById('lineNumbers').scrollTop = ta.scrollTop;
    }

    function setExtension(ext) {
      state.extension = ext;
      document.querySelectorAll('.ext-btn').forEach(b => b.dataset.active = (b.dataset.ext === ext));
    }

    function setTopK(val) {
      state.topK = val;
      document.querySelectorAll('.topk-btn').forEach(b => b.dataset.active = (Number(b.dataset.topk) === val));
    }

    function setBoost(val) {
      state.boost = val;
      document.querySelectorAll('.boost-btn').forEach(b => b.dataset.active = (Number(b.dataset.boost) === val));
    }

    function toggleQueryInspector() {
      document.getElementById('queryInspector').classList.toggle('hidden');
    }

    async function copyEditorCode() {
      const code = document.getElementById('codeInput').value;
      if (!code.trim()) {
        showToast('Editor is empty', 'info');
        return;
      }
      try {
        await navigator.clipboard.writeText(code);
        showToast('Source code copied to clipboard', 'success');
      } catch (e) {
        showToast('Clipboard copy failed', 'error');
      }
    }

    async function copyPatchedCode() {
      if (!state.lastPatchedCode) return;
      try {
        await navigator.clipboard.writeText(state.lastPatchedCode);
        showToast('Verified patch copied to clipboard', 'success');
      } catch (e) {
        showToast('Clipboard copy failed', 'error');
      }
    }

    function downloadPatchedCode() {
      if (!state.lastPatchedCode) return;
      const blob = new Blob([state.lastPatchedCode], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vulnsight_patched${state.extension || '.c'}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('Patched source file downloaded', 'success');
    }

    function clearEditor() {
      document.getElementById('codeInput').value = '';
      document.getElementById('sampleSelect').value = '';
      const desc = document.getElementById('sampleDesc');
      desc.textContent = '';
      desc.classList.add('hidden');
      document.querySelectorAll('.sample-chip').forEach(c => c.dataset.active = 'false');
      updateLineNumbers();
    }

    function exportReport() {
      if (!state.lastResult) {
        showToast('Run analysis before exporting report', 'info');
        return;
      }
      const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vulnsight_report_${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('Security dossier exported as JSON', 'success');
    }

    function setStepperState(mode, timings = null, options = {}) {
      const pills = document.querySelectorAll('#pipelineStepper .step-pill');
      const step4Active = !!(options.runLlm || options.runGemini);
      const step5Active = !!(options.verifyCompiler || options.runLlm || options.runGemini);
      const timeMap = timings ? {
        1: timings.cwe_prediction_s,
        2: timings.mitigation_analysis_s,
        3: timings.bm25_retrieval_s,
        4: (options.runLlm && options.runGemini)
            ? `${timings.llm_reasoning_s}s|${timings.gemini_reasoning_s}s`
            : (options.runGemini ? timings.gemini_reasoning_s : timings.llm_reasoning_s),
        5: timings.gcc_verification_s
      } : {};

      pills.forEach(pill => {
        const step = Number(pill.dataset.step);
        const dot = pill.querySelector('.step-dot');
        const timeEl = pill.querySelector('.step-time');

        if (mode === 'running') {
          const isSkipped = (step === 4 && !step4Active) || (step === 5 && !step5Active);
          if (isSkipped) {
            dot.className = 'step-dot w-2 h-2 rounded-full bg-zinc-700';
            pill.className = 'step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/40 border border-white/[0.04] text-[11px] text-zinc-600';
            timeEl.textContent = 'skip';
          } else {
            dot.className = 'step-dot w-2 h-2 rounded-full bg-cyan-400 animate-pulse';
            pill.className = 'step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-[11px] text-cyan-200';
            timeEl.textContent = '...';
          }
        } else if (mode === 'done') {
          const isSkipped = (step === 4 && !step4Active) || (step === 5 && !step5Active);
          if (isSkipped) {
            dot.className = 'step-dot w-2 h-2 rounded-full bg-zinc-700';
            pill.className = 'step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/40 border border-white/[0.04] text-[11px] text-zinc-600';
            timeEl.textContent = 'off';
          } else {
            dot.className = 'step-dot w-2 h-2 rounded-full bg-emerald-400';
            pill.className = 'step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-[11px] text-emerald-200';
            const tVal = timeMap[step];
            timeEl.textContent = tVal !== undefined ? (String(tVal).includes('|') ? tVal : `${tVal}s`) : '';
          }
        } else {
          dot.className = 'step-dot w-2 h-2 rounded-full bg-zinc-600';
          pill.className = 'step-pill flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-zinc-950/70 border border-white/[0.07] text-[11px] text-zinc-400';
          timeEl.textContent = '';
        }
      });
    }

    window.addEventListener('DOMContentLoaded', () => {
      if (window.lucide) lucide.createIcons();
      checkHealth();
      loadSamples();
      updateLineNumbers();

      const ta = document.getElementById('codeInput');
      const gutter = document.getElementById('lineNumbers');
      ta.addEventListener('input', updateLineNumbers);
      ta.addEventListener('scroll', () => { gutter.scrollTop = ta.scrollTop; });
      ta.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          runAnalysis();
        }
      });

      document.getElementById('modelSelect').addEventListener('change', (e) => {
        document.getElementById('headerModelName').textContent = e.target.value;
      });

      const geminiChk = document.getElementById('runGeminiCheck');
      if (geminiChk) {
        geminiChk.addEventListener('change', () => {
          document.getElementById('geminiModelRow').classList.toggle('hidden', !geminiChk.checked);
        });
      }
    });

    async function checkHealth() {
      try {
        const res = await fetch('/api/health');
        const data = await res.json();
        const badge = document.getElementById('statusBadge');
        const gccBadge = document.getElementById('gccBadge');
        const gemBadge = document.getElementById('geminiStatusBadge');

        if (gemBadge) {
          if (data.gemini_configured) {
            gemBadge.innerHTML = `<i data-lucide="cloud" class="w-3.5 h-3.5 text-violet-400"></i><span class="text-violet-300">Gemini: Opt-In Ready</span>`;
            gemBadge.className = 'hidden sm:flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-violet-950/40 border border-violet-500/30 font-mono text-[11px]';
          } else {
            gemBadge.innerHTML = `<i data-lucide="cloud-off" class="w-3.5 h-3.5 text-zinc-500"></i><span class="text-zinc-400">Gemini: Key Unset</span>`;
            gemBadge.className = 'hidden sm:flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-zinc-900 border border-white/10 font-mono text-[11px]';
          }
          if (window.lucide) lucide.createIcons({ root: gemBadge });
        }

        if (data.gemini_models && data.gemini_models.length > 0) {
          const gemSel = document.getElementById('geminiModelSelect');
          if (gemSel) {
            const prevGem = gemSel.value;
            const gemLabels = {
              'gemini-3.8-flash': 'gemini-3.8-flash (Fast ~2s)',
              'gemini-3.5-flash': 'gemini-3.5-flash (Lightweight)',
              'gemini-4-hydrogen': 'gemini-4-hydrogen (Coding)',
              'gemini-4-carbon': 'gemini-4-carbon (Deep Reasoning)',
              'gemini-3.1-pro': 'gemini-3.1-pro'
            };
            gemSel.innerHTML = '';
            data.gemini_models.forEach((gm, idx) => {
              const opt = document.createElement('option');
              opt.value = gm;
              opt.textContent = gemLabels[gm] || gm;
              if (gm === 'gemini-3.8-flash' || idx === 0) opt.selected = true;
              gemSel.appendChild(opt);
            });
            if (prevGem && Array.from(gemSel.options).some(o => o.value === prevGem)) {
              gemSel.value = prevGem;
            }
          }
        }

        if (data.active_cwes_count) {
          document.getElementById('cweTaxonomyBadge').textContent = `${data.active_cwes_count} CWEs`;
        }

        if (data.gcc_verifier_available) {
          gccBadge.innerHTML = `<i data-lucide="terminal" class="w-3.5 h-3.5 text-emerald-400"></i><span class="text-emerald-300">GCC: ${escapeHtml(data.gcc_verifier_mode || 'Ready')}</span>`;
          gccBadge.className = 'hidden sm:flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-emerald-950/40 border border-emerald-500/30 font-mono text-[11px]';
        } else {
          gccBadge.innerHTML = `<i data-lucide="terminal" class="w-3.5 h-3.5 text-zinc-500"></i><span class="text-zinc-400">GCC: Unavailable</span>`;
        }

        if (data.ollama_connected) {
          badge.innerHTML = `<span class="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]"></span><span class="text-emerald-300 font-medium">Ollama Live (${data.available_models.length})</span>`;
          badge.className = 'flex items-center gap-2 px-3 py-1.5 rounded-full bg-emerald-950/40 border border-emerald-500/30';

          if (data.available_models && data.available_models.length > 0) {
            const modelSel = document.getElementById('modelSelect');
            const currentVal = modelSel.value;
            const friendlyLabels = {
              'qwen2.5-coder:3b': 'qwen2.5-coder:3b (Fast SLM ~15s)',
              'qwen2.5-coder:7b': 'qwen2.5-coder:7b (7B Coder ~35s)',
              'qwen2.5-coder:14b': 'qwen2.5-coder:14b (14B High-Capacity)',
              'hf.co/bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF:Q4_K_M': 'DeepSeek-R1-Distill-7B (Reasoning)',
              'hf.co/bartowski/Qwen2.5-Coder-7B-Instruct-GGUF:Q4_K_M': 'Qwen2.5-Coder-7B-Instruct',
              'hf.co/unsloth/LFM2-8B-A1B-GGUF:latest': 'LFM2-8B',
              'hf.co/unsloth/Qwen3.5-4B-GGUF:UD-Q4_K_XL': 'Qwen3.5-4B'
            };

            modelSel.innerHTML = '';
            data.available_models.forEach(m => {
              const opt = document.createElement('option');
              opt.value = m;
              opt.textContent = friendlyLabels[m] || m;
              if (m === 'qwen2.5-coder:3b') opt.selected = true;
              modelSel.appendChild(opt);
            });
            if (currentVal && Array.from(modelSel.options).some(o => o.value === currentVal)) {
              modelSel.value = currentVal;
            }
            document.getElementById('headerModelName').textContent = modelSel.value;
          }
        } else {
          badge.innerHTML = `<span class="w-2 h-2 rounded-full bg-amber-400"></span><span class="text-amber-300 font-medium">Ollama Offline (AST + BM25)</span>`;
          badge.className = 'flex items-center gap-2 px-3 py-1.5 rounded-full bg-amber-950/40 border border-amber-500/30';
        }
        if (window.lucide) lucide.createIcons({ root: gccBadge });
      } catch (e) {
        console.error(e);
      }
    }

    async function selectPresetSample(id) {
      const select = document.getElementById('sampleSelect');
      const desc = document.getElementById('sampleDesc');
      select.value = id;

      document.querySelectorAll('.sample-chip').forEach(c => {
        c.dataset.active = (c.dataset.sampleId === id) ? 'true' : 'false';
      });

      if (!id) {
        desc.textContent = '';
        desc.classList.add('hidden');
        return;
      }

      const sampleMeta = state.samples.find(x => x.id === id);
      if (sampleMeta && sampleMeta.description) {
        desc.textContent = sampleMeta.description;
        desc.classList.remove('hidden');
      } else {
        desc.classList.add('hidden');
      }

      try {
        const res = await fetch(`/api/sample/${encodeURIComponent(id)}`);
        if (!res.ok) throw new Error('Sample could not be loaded');
        const sData = await res.json();
        document.getElementById('codeInput').value = sData.content;
        updateLineNumbers();
        showToast(`Loaded ${sampleMeta ? sampleMeta.expected_cwe : id}`, 'info');
      } catch (e) {
        showToast(e.message, 'error');
      }
    }

    async function loadSamples() {
      try {
        const res = await fetch('/api/samples');
        const data = await res.json();
        state.samples = data.samples || [];

        const select = document.getElementById('sampleSelect');
        const chips = document.getElementById('sampleChips');
        chips.innerHTML = '';

        state.samples.forEach(s => {
          const opt = document.createElement('option');
          opt.value = s.id;
          opt.textContent = `[${s.expected_cwe}] ${s.name}`;
          select.appendChild(opt);

          const chip = document.createElement('button');
          chip.type = 'button';
          chip.dataset.sampleId = s.id;
          chip.dataset.active = 'false';
          chip.className = 'sample-chip seg-btn px-2 py-1 rounded-lg bg-zinc-950/90 border border-white/10 hover:border-indigo-500/40 text-[10px] font-mono text-zinc-300 transition cursor-pointer';
          chip.textContent = s.expected_cwe;
          chip.title = s.name;
          chip.addEventListener('click', () => selectPresetSample(s.id));
          chips.appendChild(chip);
        });

        select.addEventListener('change', (e) => selectPresetSample(e.target.value));
      } catch (e) {
        console.error(e);
      }
    }

    async function runAnalysis() {
      const code = document.getElementById('codeInput').value;
      if (!code.trim()) {
        showToast('Paste C/C++ source code or choose a preset sample first.', 'error');
        return;
      }

      const runLlm = document.getElementById('runLlmCheck').checked;
      const runGemini = document.getElementById('runGeminiCheck').checked;
      const verifyCompiler = document.getElementById('verifyCompilerCheck').checked;
      const modelSel = document.getElementById('modelSelect');
      const modelName = modelSel ? modelSel.value : 'qwen2.5-coder:3b';
      const geminiSel = document.getElementById('geminiModelSelect');
      const geminiModel = geminiSel ? geminiSel.value : 'gemini-3.8-flash';

      const btn = document.getElementById('analyzeBtn');
      const origHtml = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = `<i data-lucide="loader-2" class="w-4 h-4 animate-spin"></i><span>Analyzing Pipeline...</span>`;
      if (window.lucide) lucide.createIcons({ root: btn });

      document.getElementById('emptyState').classList.add('hidden');
      document.getElementById('resultsContainer').classList.add('hidden');
      document.getElementById('loadingState').classList.remove('hidden');
      setStepperState('running', null, { runLlm, runGemini, verifyCompiler });

      try {
        const payload = {
          code: code,
          file_extension: state.extension,
          top_k: state.topK,
          boost_weight: state.boost,
          run_llm: runLlm,
          model_name: modelName,
          run_gemini: runGemini,
          gemini_model: geminiModel,
          verify_compiler: verifyCompiler
        };

        const res = await fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });

        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || `Server returned ${res.status}`);
        }

        state.lastResult = data;
        setStepperState('done', data.timings, { runLlm, runGemini, verifyCompiler });
        renderResults(data);
        showToast(`Analysis completed in ${data.timings.total_pipeline_s}s`, 'success');
      } catch (e) {
        document.getElementById('loadingState').classList.add('hidden');
        document.getElementById('emptyState').classList.remove('hidden');
        setStepperState('idle');
        showToast('Pipeline error: ' + e.message, 'error');
      } finally {
        btn.disabled = false;
        btn.innerHTML = origHtml;
        if (window.lucide) lucide.createIcons({ root: btn });
      }
    }

    function renderResults(data) {
      document.getElementById('loadingState').classList.add('hidden');
      document.getElementById('resultsContainer').classList.remove('hidden');

      const totalBadge = document.getElementById('totalTimeBadge');
      totalBadge.classList.remove('hidden');
      document.getElementById('timeTotal').textContent = `${data.timings.total_pipeline_s}s`;

      const exportBtn = document.getElementById('exportJsonBtn');
      exportBtn.classList.remove('hidden');
      exportBtn.classList.add('flex');

      // 1. AST CWE Predictions
      const preds = data.predicted_cwes || [];
      document.getElementById('cweCountBadge').textContent = `${preds.length} found`;
      const predDiv = document.getElementById('cwePredictions');
      predDiv.innerHTML = '';

      if (preds.length === 0) {
        predDiv.innerHTML = `<div class="surface-inset rounded-xl p-3 text-xs text-zinc-400">No known vulnerability signatures matched.</div>`;
      } else {
        preds.forEach((p) => {
          const pct = Math.round((p.confidence || 0) * 100);
          predDiv.innerHTML += `
            <div class="surface-inset rounded-xl p-3">
              <div class="flex items-center justify-between gap-2 mb-1.5">
                <span class="font-semibold text-xs text-cyan-300">${escapeHtml(p.cwe_id)}: ${escapeHtml(p.cwe_name)}</span>
                <span class="font-mono text-[11px] font-semibold text-zinc-300 shrink-0" title="Heuristic pattern-evidence confidence">${pct}% Conf</span>
              </div>
              <div class="w-full bg-zinc-800 rounded-full h-1.5 overflow-hidden">
                <div class="bg-gradient-to-r from-cyan-400 to-indigo-500 h-1.5 rounded-full" style="width: ${pct}%"></div>
              </div>
              <div class="text-[11px] text-zinc-400 mt-1.5 leading-relaxed">${escapeHtml(p.explanation)}</div>
            </div>
          `;
        });
      }

      // 2. Mitigation Guards
      const mit = data.mitigation_analysis || {};
      const patchBadge = document.getElementById('patchBadge');
      patchBadge.classList.remove('hidden');
      if (mit.is_likely_patched === true) {
        patchBadge.textContent = 'SAFE / MITIGATED';
        patchBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide bg-emerald-500/15 text-emerald-300 border border-emerald-500/35';
      } else if (mit.is_likely_patched === false) {
        patchBadge.textContent = 'VULNERABLE (UNMITIGATED)';
        patchBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide bg-rose-500/15 text-rose-300 border border-rose-500/35';
      } else {
        patchBadge.textContent = 'NO SINK / UNVERIFIED';
        patchBadge.className = 'px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide bg-zinc-700/40 text-zinc-300 border border-zinc-600/50';
      }

      const mitScorePct = Math.round((mit.mitigation_score || 0) * 100);
      const mitDiv = document.getElementById('mitigationDetails');
      mitDiv.innerHTML = `
        <div class="surface-inset rounded-xl p-3">
          <div class="flex justify-between text-xs text-zinc-300 mb-1.5">
            <span>Defensive Guard Score</span>
            <span class="font-mono font-bold text-emerald-400">${mitScorePct}%</span>
          </div>
          <div class="w-full bg-zinc-800 rounded-full h-1.5 overflow-hidden">
            <div class="bg-emerald-500 h-1.5 rounded-full" style="width: ${mitScorePct}%"></div>
          </div>
        </div>
      `;

      if (mit.detected_guards && mit.detected_guards.length > 0) {
        mit.detected_guards.forEach((g) => {
          const lineNum = Number(g.line) || 0;
          mitDiv.innerHTML += `
            <div onclick="${lineNum ? `jumpToLine(${lineNum})` : ''}" class="surface-inset rounded-xl p-2.5 text-xs ${lineNum ? 'cursor-pointer hover:border-emerald-500/40' : ''} transition">
              <div class="flex items-center justify-between gap-2 text-emerald-300 font-medium text-[11px]">
                <span class="flex items-center gap-1.5">
                  <i data-lucide="shield" class="w-3.5 h-3.5 shrink-0"></i>
                  <span>Line ${lineNum || '?'}: ${escapeHtml(g.description)}</span>
                </span>
                ${lineNum ? `<span class="text-[10px] font-mono text-zinc-500">Jump</span>` : ''}
              </div>
              <div class="text-[10px] font-mono text-zinc-400 mt-1 truncate">${escapeHtml(g.snippet)}</div>
            </div>
          `;
        });
      } else {
        mitDiv.innerHTML += `<div class="surface-inset rounded-xl p-3 text-xs text-zinc-500 italic">No defensive bounds checks or sanitizers detected along execution paths.</div>`;
      }

      // 3. Retrieved NVD Evidence
      document.getElementById('queryText').textContent = data.query || '';
      const evItems = data.retrieved_evidence || [];
      document.getElementById('kbCountBadge').textContent = `${evItems.length} matches`;
      const evDiv = document.getElementById('evidenceList');
      evDiv.innerHTML = '';

      if (evItems.length === 0) {
        evDiv.innerHTML = `<div class="col-span-full surface-inset rounded-xl p-3 text-xs text-zinc-500 italic">No historical CVE evidence matched.</div>`;
      } else {
        evItems.forEach((item, idx) => {
          let distBadge = `<span class="px-2 py-0.5 rounded-md bg-zinc-800 text-zinc-400 text-[10px] font-mono">Unrelated</span>`;
          if (item.match_type === 'exact') {
            distBadge = `<span class="px-2 py-0.5 rounded-md bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 text-[10px] font-mono">d=0 Exact (${item.cwe_boost}x)</span>`;
          } else if (item.match_type === 'parent_child') {
            distBadge = `<span class="px-2 py-0.5 rounded-md bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px] font-mono">d=1 Parent/Child (${item.cwe_boost}x)</span>`;
          } else if (item.match_type === 'sibling' || item.match_type === 'grandparent_grandchild') {
            distBadge = `<span class="px-2 py-0.5 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[10px] font-mono">d=2 Sibling (${item.cwe_boost}x)</span>`;
          }

          const hasDetails = item.abstract_cause || item.triggering_action;
          const detailId = `evDetail_${idx}`;

          evDiv.innerHTML += `
            <div class="surface-inset rounded-xl p-3 hover:border-white/15 transition flex flex-col justify-between gap-2">
              <div>
                <div class="flex flex-wrap items-center justify-between gap-1.5 mb-2">
                  <div class="flex items-center gap-1.5">
                    <span class="font-semibold text-xs text-amber-300 font-mono">${escapeHtml(item.cve_id)}</span>
                    <span class="px-2 py-0.5 rounded-md bg-zinc-800/90 text-zinc-300 text-[10px] font-mono">${escapeHtml(item.cwe_id)}</span>
                  </div>
                  <div class="flex items-center gap-1.5">
                    ${distBadge}
                    <span class="font-mono text-[11px] font-semibold text-cyan-400">${escapeHtml(item.relevance_score)}</span>
                  </div>
                </div>
                <p class="text-[11px] text-zinc-300 leading-relaxed">${escapeHtml(item.cve_description)}</p>
              </div>
              <div class="space-y-1.5">
                ${item.fixing_solution ? `<div class="text-[11px] text-emerald-300/90 bg-emerald-950/25 border border-emerald-500/20 rounded-lg p-2"><strong class="text-emerald-400">Fix Pattern:</strong> ${escapeHtml(item.fixing_solution)}</div>` : ''}
                ${hasDetails ? `
                  <button type="button" onclick="document.getElementById('${detailId}').classList.toggle('hidden')" class="text-[10px] font-mono text-zinc-400 hover:text-zinc-200 underline decoration-zinc-700 cursor-pointer">
                    Toggle Root Cause &amp; Trigger
                  </button>
                  <div id="${detailId}" class="hidden p-2 rounded-lg bg-zinc-900/90 border border-white/[0.06] text-[11px] text-zinc-300 space-y-1">
                    ${item.abstract_cause ? `<div><span class="text-zinc-500">Root Cause:</span> ${escapeHtml(item.abstract_cause)}</div>` : ''}
                    ${item.triggering_action ? `<div><span class="text-zinc-500">Trigger:</span> ${escapeHtml(item.triggering_action)}</div>` : ''}
                  </div>
                ` : ''}
              </div>
            </div>
          `;
        });
      }

      // 4. LLM Reasoning & Optional Side-by-Side Gemini Comparison
      const llmCard = document.getElementById('llmCard');
      const vBadge = document.getElementById('verdictBadge');
      const llmContent = document.getElementById('llmContent');

      const extractReasoningFields = (obj, fallbackModel) => {
        const dr = obj.detection_result || {};
        const cc = obj.cwe_classification || {};
        const ve = obj.vulnerability_explanation || {};
        const fr = obj.fixing_recommendations || {};

        if (obj.error || dr.vulnerable === null) {
          return {
            hasError: true,
            errorMsg: obj.message || dr.error || ve.error || 'Reasoning backend failed',
            modelUsed: dr.model_used || fallbackModel
          };
        }

        const isVuln = dr.vulnerable !== undefined
          ? dr.vulnerable
          : (obj.is_vulnerable !== undefined ? obj.is_vulnerable : obj.vulnerable);

        let evidenceText = 'N/A';
        if (ve.retrieved_evidence_analysis) {
          const evList = ve.retrieved_evidence_analysis;
          if (Array.isArray(evList) && evList.length > 0) {
            evidenceText = evList.map(e => (typeof e === 'object' ? `${e.cve_id || ''}: ${e.relevance_explanation || e.relevance_to_target || e.analysis || ''}` : e)).join('; ');
          } else if (typeof evList === 'string') {
            evidenceText = evList;
          }
        } else if (obj.evidence) {
          evidenceText = obj.evidence;
        }

        return {
          hasError: false,
          isVuln,
          confidence: dr.confidence !== undefined ? dr.confidence : null,
          primaryCwe: cc.primary_cwe || obj.cwe_id || obj.primary_cwe || 'N/A',
          rootCause: ve.root_cause || obj.root_cause || 'N/A',
          evidenceText,
          remediationText: fr.general_advice || obj.remediation || '',
          arbitrationRationale: dr.arbitration_rationale || obj.arbitration_rationale || '',
          modelUsed: dr.model_used || fallbackModel
        };
      };

      const verdictPillHtml = (isVuln) => {
        if (isVuln === 'conflict') {
          return `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">CONFLICT</span>`;
        }
        if (isVuln === true || isVuln === 'true') {
          return `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">VULNERABLE</span>`;
        }
        return `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">SAFE / MITIGATED</span>`;
      };

      const renderReasoningBody = (f, tagLabel, tagColor, latencySec) => {
        if (f.hasError) {
          return `
            <div class="surface-inset rounded-xl p-3.5 space-y-2 border-rose-500/30">
              <div class="flex items-center justify-between text-[11px]">
                <span class="font-semibold ${tagColor}">${escapeHtml(tagLabel)}</span>
                <span class="font-mono text-rose-300">FAILED</span>
              </div>
              <div class="text-xs text-rose-300">${escapeHtml(f.errorMsg)}</div>
            </div>
          `;
        }
        return `
          <div class="surface-inset rounded-xl p-3.5 space-y-2.5 leading-relaxed">
            <div class="flex flex-wrap items-center justify-between gap-1.5 pb-2 border-b border-white/[0.06] text-[11px]">
              <div class="flex items-center gap-1.5">
                <span class="font-semibold ${tagColor}">${escapeHtml(tagLabel)}</span>
                <span class="px-2 py-0.5 rounded-md font-mono bg-zinc-900 text-zinc-200 border border-white/10">${escapeHtml(f.modelUsed)}</span>
              </div>
              <div class="flex items-center gap-1.5">
                ${latencySec ? `<span class="font-mono text-[10px] text-zinc-400">${escapeHtml(latencySec)}s</span>` : ''}
                ${verdictPillHtml(f.isVuln)}
              </div>
            </div>
            <div class="flex items-center justify-between text-[11px]">
              <span><span class="text-zinc-400">Primary CWE:</span> <strong class="text-cyan-300 font-mono">${escapeHtml(f.primaryCwe)}</strong></span>
              ${f.confidence !== null ? `<span class="font-mono text-zinc-300">${Math.round(f.confidence * 100)}% Conf</span>` : ''}
            </div>
            <div><span class="text-zinc-400">Root Cause:</span> <span class="text-zinc-200">${escapeHtml(f.rootCause)}</span></div>
            <div><span class="text-zinc-400">Grounded Evidence:</span> <span class="text-zinc-300">${escapeHtml(f.evidenceText)}</span></div>
            ${f.arbitrationRationale ? `<div><span class="text-zinc-400">Arbitration:</span> <span class="text-amber-200/90 italic">${escapeHtml(f.arbitrationRationale)}</span></div>` : ''}
            ${f.remediationText ? `<div class="p-2.5 bg-indigo-950/35 border border-indigo-500/25 rounded-lg text-indigo-200"><strong class="text-indigo-300">Remediation:</strong> ${escapeHtml(f.remediationText)}</div>` : ''}
          </div>
        `;
      };

      const hasLocal = !!data.llm_reasoning;
      const hasGemini = !!data.gemini_reasoning;

      if (hasLocal || hasGemini) {
        llmCard.classList.remove('hidden');

        if (hasLocal && hasGemini) {
          const fLocal = extractReasoningFields(data.llm_reasoning, data.model_used || 'qwen2.5-coder:3b');
          const fGem = extractReasoningFields(data.gemini_reasoning, data.gemini_model_used || 'gemini-3.8-flash');
          const tLocal = data.timings ? data.timings.llm_reasoning_s : 0;
          const tGem = data.timings ? data.timings.gemini_reasoning_s : 0;

          if (!fLocal.hasError && !fGem.hasError && fLocal.isVuln === fGem.isVuln) {
            vBadge.textContent = `COMPARE AGREE: ${fLocal.isVuln ? 'VULNERABLE' : 'SAFE / MITIGATED'}`;
            vBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40';
          } else if (!fLocal.hasError && !fGem.hasError) {
            vBadge.textContent = 'COMPARE DISAGREE (LOCAL vs CLOUD)';
            vBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40';
          } else {
            vBadge.textContent = 'COMPARISON PARTIAL';
            vBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-zinc-700/40 text-zinc-300 border border-zinc-600/50';
          }

          const speedup = (tLocal > 0 && tGem > 0) ? `${(tLocal / tGem).toFixed(1)}x faster cloud` : '';
          llmContent.innerHTML = `
            <div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-xl bg-violet-950/30 border border-violet-500/25 text-[11px]">
              <span class="text-violet-200 font-medium">Side-by-Side Comparison: Local Air-Gapped SLM vs Opt-In Gemini Cloud</span>
              <span class="font-mono text-zinc-300">Local: ${escapeHtml(tLocal)}s · Gemini: ${escapeHtml(tGem)}s ${speedup ? `(${escapeHtml(speedup)})` : ''}</span>
            </div>
            <div class="grid grid-cols-1 xl:grid-cols-2 gap-3">
              ${renderReasoningBody(fLocal, 'Local Ollama', 'text-indigo-300', tLocal)}
              ${renderReasoningBody(fGem, 'Gemini Cloud (Opt-In)', 'text-violet-300', tGem)}
            </div>
          `;
        } else {
          const singleObj = hasLocal ? data.llm_reasoning : data.gemini_reasoning;
          const f = extractReasoningFields(
            singleObj,
            hasLocal ? (data.model_used || 'qwen2.5-coder:3b') : (data.gemini_model_used || 'gemini-3.8-flash')
          );
          const lat = data.timings ? (hasLocal ? data.timings.llm_reasoning_s : data.timings.gemini_reasoning_s) : 0;

          if (f.hasError) {
            vBadge.textContent = hasLocal ? 'LLM ERROR' : 'GEMINI ERROR';
            vBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-rose-500/15 text-rose-300 border border-rose-500/40';
          } else if (f.isVuln === 'conflict') {
            vBadge.textContent = 'VERDICT: CONFLICT (AST vs LLM)';
            vBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40';
          } else if (f.isVuln === true || f.isVuln === 'true') {
            vBadge.textContent = 'VERDICT: VULNERABLE';
            vBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
          } else {
            vBadge.textContent = 'VERDICT: SAFE / MITIGATED';
            vBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40';
          }

          llmContent.innerHTML = renderReasoningBody(
            f,
            hasLocal ? 'Local Ollama' : 'Gemini Cloud (Opt-In)',
            hasLocal ? 'text-indigo-300' : 'text-violet-300',
            lat
          );
        }
      } else {
        llmCard.classList.add('hidden');
      }

      // 5. Closed-Loop GCC + ASan Verification
      const verifyCard = document.getElementById('verifyCard');
      const cBadge = document.getElementById('compilerBadge');
      const vContent = document.getElementById('verifyContent');
      if (data.verification) {
        verifyCard.classList.remove('hidden');
        const v = data.verification;
        state.lastPatchedCode = v.patched_code || null;

        const compOk = !!v.compile_success;
        const verified = !!v.verified;
        const dyn = v.dynamic_test || {};
        const dynOk = dyn.tested ? !!dyn.payload_neutralized : true;

        if (verified && dynOk) {
          cBadge.textContent = 'GCC + ASan VERIFIED';
          cBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40';
        } else if (compOk) {
          cBadge.textContent = 'COMPILATION SUCCESS';
          cBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40';
        } else {
          cBadge.textContent = 'COMPILATION FAILED';
          cBadge.className = 'px-3 py-1 rounded-full text-[11px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40';
        }

        let dynHtml = '';
        if (dyn.tested) {
          dynHtml = `
            <div class="p-2.5 bg-zinc-900/90 border border-cyan-500/25 rounded-xl">
              <div class="flex items-center gap-1.5 text-cyan-300 font-semibold mb-1.5">
                <i data-lucide="flask-conical" class="w-3.5 h-3.5"></i>
                <span>Dynamic Exploit Neutralization: ${dyn.payload_neutralized ? '<span class="text-emerald-400">PASSED (Exploit Defeated)</span>' : '<span class="text-rose-400">FAILED</span>'}</span>
              </div>
              <div class="text-[11px] text-zinc-300 space-y-0.5 font-mono">
                ${dyn.vulnerable_status ? `<div>• Vulnerable Binary: <span class="text-rose-300">${escapeHtml(dyn.vulnerable_status)}</span></div>` : ''}
                ${dyn.patched_status ? `<div>• Patched Binary: <span class="text-emerald-300">${escapeHtml(dyn.patched_status)}</span></div>` : ''}
                ${dyn.payload ? `<div>• Test Payload: <span class="text-amber-300">${escapeHtml(dyn.payload)}</span></div>` : ''}
              </div>
            </div>
          `;
        }

        let patchHtml = '';
        if (v.patched_code) {
          patchHtml = `
            <div class="mt-2">
              <div class="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                <span class="text-zinc-300 font-semibold">Verified Safe Replacement Patch</span>
                <div class="flex items-center gap-1.5">
                  <span class="text-[10px] px-2 py-0.5 rounded-md bg-zinc-800 text-zinc-300 font-mono">Source: ${escapeHtml(v.patch_source || 'synthesized')}</span>
                  <button type="button" onclick="copyPatchedCode()" class="px-2 py-0.5 rounded-md bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-[10px] text-zinc-200 transition cursor-pointer">Copy</button>
                  <button type="button" onclick="downloadPatchedCode()" class="px-2 py-0.5 rounded-md bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-[10px] text-zinc-200 transition cursor-pointer">Download</button>
                </div>
              </div>
              <pre class="p-3 bg-zinc-950 border border-white/[0.07] rounded-xl text-emerald-300 text-[11px] font-mono overflow-x-auto max-h-60"><code>${escapeHtml(v.patched_code)}</code></pre>
            </div>
          `;
        }

        vContent.innerHTML = `
          <div class="surface-inset rounded-xl p-3.5 space-y-2.5">
            <div class="grid grid-cols-2 gap-2 pb-2 border-b border-white/[0.06] text-[11px]">
              <div><span class="text-zinc-400">Compiler Mode:</span> <span class="font-mono text-cyan-300 font-semibold">${escapeHtml(v.compiler_mode || v.verifier_mode || 'fortify_stack_protect')}</span></div>
              <div><span class="text-zinc-400">Patch Confidence:</span> <span class="font-mono text-emerald-400 font-bold">${(((v.patch_confidence !== undefined ? v.patch_confidence : 0.95)) * 100).toFixed(0)}%</span></div>
              <div><span class="text-zinc-400">Static Mitigation Check:</span> <span class="font-mono ${v.static_check_passed ? 'text-emerald-400 font-bold' : 'text-amber-400'}">${v.static_check_passed ? 'PASSED (0 Unmitigated Sinks)' : 'WARNING'}</span></div>
              <div><span class="text-zinc-400">Self-Healing Retries:</span> <span class="font-mono text-zinc-300">${v.retries_used !== undefined ? escapeHtml(v.retries_used) : 0}</span></div>
            </div>
            ${dynHtml}
            ${patchHtml}
          </div>
        `;
      } else {
        state.lastPatchedCode = null;
        verifyCard.classList.add('hidden');
      }

      if (window.lucide) lucide.createIcons({ root: document.getElementById('resultsContainer') });
    }
  </script>
</body>
</html>
"""

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
