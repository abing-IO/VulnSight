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
from src.reasoning.knowledge_reasoning import generate_explanation_with_knowledge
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

    # Step 4: Evidence-Grounded LLM Reasoning (Optional / Live)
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

    # Step 5: Closed-Loop GCC Sanitizer & Automated Patch Verification (Optional / Live)
    verification_res = None
    t_verification = 0.0
    if req.verify_compiler or req.run_llm:
        t_start = time.time()
        top_cwe_id = predicted_cwes[0]["cwe_id"] if predicted_cwes else "CWE-119"
        try:
            verification_res = verify_and_heal_patch(
                original_code=req.code,
                patched_code=None,
                primary_cwe=top_cwe_id,
                sample_name="web_analysis",
                max_retries=2,
                llm_model=req.model_name,
                run_dynamic_exploit=True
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
        "timings": {
            "cwe_prediction_s": t_predict,
            "mitigation_analysis_s": t_mitigation,
            "bm25_retrieval_s": t_retrieval,
            "llm_reasoning_s": t_reasoning,
            "gcc_verification_s": t_verification,
            "total_pipeline_s": total_time
        },
        "query": query,
        "predicted_cwes": predicted_cwes,
        "mitigation_analysis": mitigation_res,
        "retrieved_evidence": evidence_cards,
        "llm_reasoning": llm_result,
        "verification": verification_res
    }


# Embed the full interactive HTML/CSS/JS frontend
@app.get("/", response_class=HTMLResponse)
def index_page():
    return HTML_CONTENT


HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VulnSight: Dynamic CWE-Aware RAG for Explainable Software Security</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500;600&family=Inter:wght@300;400;500;600;700&display=swap');
    body { font-family: 'Inter', sans-serif; }
    pre, code, textarea { font-family: 'Fira Code', monospace; }
    .bg-grid { background-image: radial-gradient(rgba(255, 255, 255, 0.07) 1px, transparent 0); background-size: 24px 24px; }
    /* Slim themed scrollbars */
    * { scrollbar-width: thin; scrollbar-color: #334155 transparent; }
    *::-webkit-scrollbar { width: 8px; height: 8px; }
    *::-webkit-scrollbar-thumb { background: #334155; border-radius: 9999px; }
    *::-webkit-scrollbar-thumb:hover { background: #475569; }
    *::-webkit-scrollbar-track { background: transparent; }
    /* Subtle ambient glow behind the dashboard */
    body::before { content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 0;
      background: radial-gradient(900px 500px at 10% -10%, rgba(34,211,238,0.10), transparent 60%),
                  radial-gradient(900px 500px at 100% 0%, rgba(99,102,241,0.12), transparent 60%); }
    header, main { position: relative; z-index: 1; }
    /* Keep evidence card headers tidy when shown in a 2-column grid */
    #evidenceList > div .flex.items-center.justify-between { flex-wrap: wrap; gap: 0.375rem; }
  </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen lg:h-screen lg:overflow-hidden flex flex-col bg-grid">
  <!-- Top Navigation Bar -->
  <header class="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-50 px-6 py-3 flex items-center justify-between">
    <div class="flex items-center space-x-4">
      <div class="w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-indigo-500/20">
        <i class="fa-solid fa-shield-halved text-white text-lg"></i>
      </div>
      <div>
        <h1 class="text-lg font-bold bg-gradient-to-r from-cyan-400 via-indigo-300 to-white bg-clip-text text-transparent">
          VulnSight: Dynamic CWE-Aware RAG
        </h1>
        <p class="text-xs text-slate-400">APJ Abdul Kalam Technological University &bull; Amal Jyothi College of Engineering</p>
      </div>
    </div>
    <div class="flex items-center space-x-3 text-xs">
      <div id="statusBadge" class="flex items-center space-x-2 px-3 py-1.5 rounded-full bg-slate-800 border border-slate-700">
        <span class="w-2 h-2 rounded-full bg-amber-400 animate-pulse"></span>
        <span class="text-slate-300">Connecting to Backend...</span>
      </div>
      <div class="px-3 py-1.5 rounded-full bg-indigo-950/70 border border-indigo-700/50 text-indigo-300 font-mono">
        qwen2.5-coder:3b
      </div>
    </div>
  </header>

  <!-- Main Content Layout -->
  <main class="flex-1 min-h-0 p-4 w-full grid grid-cols-1 lg:grid-cols-12 lg:grid-rows-1 gap-4">
    <!-- Left Column: Source Code & Controls (5 Cols) -->
    <div class="lg:col-span-4 min-h-0 flex flex-col space-y-4 lg:overflow-y-auto lg:pr-1">
      <!-- Preset Sample Loader Card -->
      <div class="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 shadow-xl">
        <div class="flex items-center justify-between mb-3">
          <label class="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center">
            <i class="fa-solid fa-folder-open mr-2 text-indigo-400"></i> Demonstration Presets
          </label>
          <span class="text-[10px] text-slate-500">17 CWE Taxonomy</span>
        </div>
        <select id="sampleSelect" class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-indigo-500">
          <option value="">-- Choose Authentic Benchmark Sample --</option>
        </select>
        <p id="sampleDesc" class="text-xs text-slate-400 mt-2 italic min-h-[1.5rem]"></p>
      </div>

      <!-- Code Editor Card -->
      <div class="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 shadow-xl flex-1 flex flex-col">
        <div class="flex items-center justify-between mb-2">
          <label class="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center">
            <i class="fa-solid fa-code mr-2 text-cyan-400"></i> C/C++ Target Source Code
          </label>
          <div class="flex items-center space-x-2 text-xs">
            <button onclick="clearEditor()" class="text-slate-500 hover:text-slate-300 transition">Clear</button>
          </div>
        </div>
        <textarea id="codeInput" class="w-full flex-1 min-h-[240px] bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs text-emerald-300 focus:outline-none focus:border-cyan-500 leading-relaxed resize-y" placeholder="// Paste C/C++ source code function here..."></textarea>

        <!-- Controls & Execution Options -->
        <div class="mt-4 pt-3 border-t border-slate-800 space-y-3">
          <div class="flex items-center justify-between text-xs">
            <label class="flex items-center space-x-2 text-slate-300 cursor-pointer">
              <input type="checkbox" id="runLlmCheck" class="rounded bg-slate-950 border-slate-700 text-indigo-600 focus:ring-0">
              <span>Execute Ollama Reasoning LLM</span>
            </label>
            <span class="text-slate-500 text-[11px]">(~12-60s)</span>
          </div>

          <!-- Reasoning Model Selection -->
          <div class="flex items-center justify-between text-xs bg-slate-950/80 p-2 rounded-xl border border-slate-800">
            <label for="modelSelect" class="text-slate-400 flex items-center space-x-1.5 font-medium">
              <i class="fa-solid fa-microchip text-indigo-400"></i>
              <span>Reasoning Model:</span>
            </label>
            <select id="modelSelect" class="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1 text-xs text-indigo-300 font-semibold focus:outline-none focus:border-indigo-500 max-w-[210px] truncate">
              <option value="qwen2.5-coder:3b" selected>qwen2.5-coder:3b (Fast ~15s)</option>
              <option value="qwen2.5-coder:7b">qwen2.5-coder:7b (7B Coder)</option>
              <option value="qwen2.5-coder:14b">qwen2.5-coder:14b (14B High-Capacity)</option>
              <option value="hf.co/bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF:Q4_K_M">DeepSeek-R1-Distill-7B (Reasoning)</option>
            </select>
          </div>

          <div class="grid grid-cols-2 gap-2 text-xs">
            <div>
              <span class="text-slate-400">Top-K CVEs:</span>
              <select id="topKSelect" class="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-slate-200 ml-1">
                <option value="3">3</option>
                <option value="5" selected>5</option>
                <option value="10">10</option>
              </select>
            </div>
            <div>
              <span class="text-slate-400">CWE Boost (&alpha;):</span>
              <select id="boostSelect" class="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-slate-200 ml-1">
                <option value="1.0">1.0x</option>
                <option value="1.5" selected>1.5x</option>
                <option value="2.0">2.0x</option>
              </select>
            </div>
          </div>

          <button id="analyzeBtn" onclick="runAnalysis()" class="w-full py-3 px-4 rounded-xl font-semibold text-sm bg-gradient-to-r from-cyan-500 via-indigo-600 to-purple-600 hover:from-cyan-400 hover:to-purple-500 text-white shadow-lg shadow-indigo-600/30 transition flex items-center justify-center space-x-2">
            <i class="fa-solid fa-play"></i>
            <span>Run Complete 5-Step Pipeline</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Right Column: Results & Evidence Dashboard (7 Cols) -->
    <div class="lg:col-span-8 min-h-0 flex flex-col space-y-4 lg:overflow-y-auto lg:pr-1">
      <!-- Pipeline Status Ribbon -->
      <div id="timingsRibbon" class="hidden bg-slate-900 border border-slate-800 rounded-xl p-3 grid grid-cols-4 gap-2 text-center text-xs">
        <div class="border-r border-slate-800">
          <div class="text-slate-500 text-[10px]">AST PREDICT</div>
          <div id="timePredict" class="font-mono text-cyan-400 font-semibold">-</div>
        </div>
        <div class="border-r border-slate-800">
          <div class="text-slate-500 text-[10px]">MITIGATION</div>
          <div id="timeMitigation" class="font-mono text-emerald-400 font-semibold">-</div>
        </div>
        <div class="border-r border-slate-800">
          <div class="text-slate-500 text-[10px]">BM25 RETRIEVAL</div>
          <div id="timeRetrieval" class="font-mono text-amber-400 font-semibold">-</div>
        </div>
        <div>
          <div class="text-slate-500 text-[10px]">TOTAL TIME</div>
          <div id="timeTotal" class="font-mono text-indigo-400 font-semibold">-</div>
        </div>
      </div>

      <!-- Step 1 & 2: AST Analysis & Defensive Mitigation -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <!-- AST CWE Predictor Card -->
        <div class="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 shadow-xl">
          <div class="flex items-center justify-between mb-2">
            <span class="text-xs font-semibold text-slate-400 uppercase tracking-wider flex items-center">
              <i class="fa-solid fa-magnifying-glass-chart text-cyan-400 mr-2"></i> Step 1: Suspected CWEs
            </span>
          </div>
          <div id="cwePredictions" class="space-y-2 mt-2">
            <div class="text-xs text-slate-500 italic">Run pipeline to inspect AST predictions...</div>
          </div>
        </div>

        <!-- Mitigation Analyzer Card -->
        <div class="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 shadow-xl">
          <div class="flex items-center justify-between mb-2">
            <span class="text-xs font-semibold text-slate-400 uppercase tracking-wider flex items-center">
              <i class="fa-solid fa-shield-virus text-emerald-400 mr-2"></i> Step 2: Mitigation Guards
            </span>
            <span id="patchBadge" class="hidden px-2 py-0.5 rounded text-[10px] font-bold"></span>
          </div>
          <div id="mitigationDetails" class="space-y-2 mt-2">
            <div class="text-xs text-slate-500 italic">Run pipeline to detect bounds & sanitizers...</div>
          </div>
        </div>
      </div>

      <!-- Step 3: Retrieved Knowledge Evidence Cards -->
      <div class="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 shadow-xl flex-1">
        <div class="flex items-center justify-between mb-3">
          <span class="text-xs font-semibold text-slate-400 uppercase tracking-wider flex items-center">
            <i class="fa-solid fa-database text-amber-400 mr-2"></i> Step 3: Grounded CVE Knowledge (NVD)
          </span>
          <span id="kbCountBadge" class="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-400">72 Curated CVEs</span>
        </div>
        <div id="evidenceList" class="grid grid-cols-1 xl:grid-cols-2 gap-3">
          <div class="col-span-full text-xs text-slate-500 italic">Retrieved historical CVE records will display here with taxonomic distance & boost multipliers...</div>
        </div>
      </div>

      <!-- Step 4: Evidence-Grounded LLM Verdict & Explanation -->
      <div id="llmCard" class="hidden bg-slate-900/90 border border-indigo-900/60 rounded-2xl p-4 shadow-xl">
        <div class="flex items-center justify-between mb-2">
          <span class="text-xs font-semibold text-indigo-300 uppercase tracking-wider flex items-center">
            <i class="fa-solid fa-brain text-indigo-400 mr-2"></i> Step 4: Evidence-Grounded Neutral Reasoning
          </span>
          <span id="verdictBadge" class="px-2.5 py-1 rounded-full text-xs font-bold"></span>
        </div>
        <div id="llmContent" class="space-y-2 text-xs"></div>
      </div>

      <!-- Step 5: Closed-Loop GCC + ASan Patch Verification -->
      <div id="verifyCard" class="hidden bg-slate-900/90 border border-emerald-900/60 rounded-2xl p-4 shadow-xl">
        <div class="flex items-center justify-between mb-2">
          <span class="text-xs font-semibold text-emerald-300 uppercase tracking-wider flex items-center">
            <i class="fa-solid fa-microchip text-emerald-400 mr-2"></i> Step 5: Closed-Loop GCC Verification & Patch Repair
          </span>
          <span id="compilerBadge" class="px-2.5 py-1 rounded-full text-xs font-bold"></span>
        </div>
        <div id="verifyContent" class="space-y-2 text-xs"></div>
      </div>
    </div>
  </main>

  <script>
    // Fetch initial health and preset samples
    window.addEventListener('DOMContentLoaded', async () => {
      checkHealth();
      loadSamples();
    });

    async function checkHealth() {
      try {
        const res = await fetch('/api/health');
        const data = await res.json();
        const badge = document.getElementById('statusBadge');
        if (data.ollama_connected) {
          badge.innerHTML = `<span class="w-2 h-2 rounded-full bg-emerald-400"></span><span class="text-emerald-300">Ollama Connected (${data.available_models.length} Models)</span>`;
          badge.className = "flex items-center space-x-2 px-3 py-1.5 rounded-full bg-emerald-950/40 border border-emerald-800/60";

          // Dynamically populate Reasoning Model dropdown with friendly labels
          if (data.available_models && data.available_models.length > 0) {
            const modelSel = document.getElementById('modelSelect');
            const currentVal = modelSel ? modelSel.value : 'qwen2.5-coder:3b';
            const friendlyLabels = {
              'qwen2.5-coder:3b': 'qwen2.5-coder:3b (Fast SLM ~15s)',
              'qwen2.5-coder:7b': 'qwen2.5-coder:7b (7B Coder ~35s)',
              'qwen2.5-coder:14b': 'qwen2.5-coder:14b (14B High-Capacity)',
              'hf.co/bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF:Q4_K_M': 'DeepSeek-R1-Distill-7B (Reasoning)',
              'hf.co/bartowski/Qwen2.5-Coder-7B-Instruct-GGUF:Q4_K_M': 'Qwen2.5-Coder-7B-Instruct',
              'hf.co/unsloth/LFM2-8B-A1B-GGUF:latest': 'LFM2-8B',
              'hf.co/unsloth/Qwen3.5-4B-GGUF:UD-Q4_K_XL': 'Qwen3.5-4B'
            };
            if (modelSel) {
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
            }
          }
        } else {
          badge.innerHTML = `<span class="w-2 h-2 rounded-full bg-amber-400"></span><span class="text-amber-300">Ollama Offline (AST & BM25 Active)</span>`;
          badge.className = "flex items-center space-x-2 px-3 py-1.5 rounded-full bg-amber-950/40 border border-amber-800/60";
        }
      } catch (e) {
        console.error(e);
      }
    }

    async function loadSamples() {
      try {
        const res = await fetch('/api/samples');
        const data = await res.json();
        const select = document.getElementById('sampleSelect');
        data.samples.forEach(s => {
          const opt = document.createElement('option');
          opt.value = s.id;
          opt.textContent = `[${s.expected_cwe}] ${s.name}`;
          select.appendChild(opt);
        });

        select.addEventListener('change', async (e) => {
          const id = e.target.value;
          if (!id) {
            document.getElementById('sampleDesc').textContent = '';
            return;
          }
          const s = data.samples.find(x => x.id === id);
          document.getElementById('sampleDesc').textContent = s ? s.description : '';
          const sRes = await fetch(`/api/sample/${id}`);
          const sData = await sRes.json();
          document.getElementById('codeInput').value = sData.content;
        });
      } catch (e) {
        console.error(e);
      }
    }

    function clearEditor() {
      document.getElementById('codeInput').value = '';
      document.getElementById('sampleSelect').value = '';
      document.getElementById('sampleDesc').textContent = '';
    }

    async function runAnalysis() {
      const code = document.getElementById('codeInput').value;
      if (!code.trim()) {
        alert("Please paste C/C++ source code or select a preset sample.");
        return;
      }

      const btn = document.getElementById('analyzeBtn');
      const origText = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-2"></i> Analyzing...`;

      try {
        const modelSel = document.getElementById('modelSelect');
        const payload = {
          code: code,
          file_extension: ".c",
          top_k: parseInt(document.getElementById('topKSelect').value),
          boost_weight: parseFloat(document.getElementById('boostSelect').value),
          run_llm: document.getElementById('runLlmCheck').checked,
          model_name: modelSel ? modelSel.value : "qwen2.5-coder:3b",
          verify_compiler: true
        };

        const res = await fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });

        const data = await res.json();
        renderResults(data);
      } catch (e) {
        alert("Error executing pipeline: " + e.message);
      } finally {
        btn.disabled = false;
        btn.innerHTML = origText;
      }
    }

    function renderResults(data) {
      // 1. Timings ribbon
      const ribbon = document.getElementById('timingsRibbon');
      ribbon.classList.remove('hidden');
      document.getElementById('timePredict').textContent = data.timings.cwe_prediction_s + 's';
      document.getElementById('timeMitigation').textContent = data.timings.mitigation_analysis_s + 's';
      document.getElementById('timeRetrieval').textContent = data.timings.bm25_retrieval_s + 's';
      document.getElementById('timeTotal').textContent = data.timings.total_pipeline_s + 's';

      // 2. AST Predictions
      const predDiv = document.getElementById('cwePredictions');
      predDiv.innerHTML = '';
      if (!data.predicted_cwes || data.predicted_cwes.length === 0) {
        predDiv.innerHTML = `<div class="text-xs text-slate-500">No known vulnerability signatures detected.</div>`;
      } else {
        data.predicted_cwes.forEach((p, idx) => {
          const pct = Math.round(p.confidence * 100);
          predDiv.innerHTML += `
            <div class="bg-slate-950 border border-slate-800 rounded-xl p-2.5">
              <div class="flex justify-between items-center mb-1">
                <span class="font-bold text-xs text-cyan-300">${p.cwe_id}: ${p.cwe_name}</span>
                <span class="font-mono text-xs font-semibold text-slate-300">${pct}% Conf</span>
              </div>
              <div class="w-full bg-slate-800 rounded-full h-1.5 overflow-hidden">
                <div class="bg-cyan-500 h-1.5 rounded-full" style="width: ${pct}%"></div>
              </div>
              <div class="text-[10px] text-slate-400 mt-1">${p.explanation}</div>
            </div>
          `;
        });
      }

      // 3. Mitigation Guards
      const mit = data.mitigation_analysis;
      const patchBadge = document.getElementById('patchBadge');
      patchBadge.classList.remove('hidden');
      if (mit.is_likely_patched) {
        patchBadge.textContent = "SAFE / MITIGATED";
        patchBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40";
      } else {
        patchBadge.textContent = "VULNERABLE (UNMITIGATED)";
        patchBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40";
      }

      const mitDiv = document.getElementById('mitigationDetails');
      mitDiv.innerHTML = `
        <div class="flex justify-between text-xs text-slate-300 mb-2">
          <span>Mitigation Score:</span>
          <span class="font-mono font-bold text-emerald-400">${(mit.mitigation_score * 100).toFixed(0)}%</span>
        </div>
      `;

      if (mit.detected_guards && mit.detected_guards.length > 0) {
        mit.detected_guards.forEach(g => {
          mitDiv.innerHTML += `
            <div class="bg-slate-950 border border-slate-800 rounded-lg p-2 text-xs">
              <div class="flex items-center space-x-1.5 text-emerald-300 font-semibold text-[11px]">
                <i class="fa-solid fa-shield-check"></i>
                <span>Line ${g.line || '?'}: ${g.description}</span>
              </div>
              <div class="text-[10px] font-mono text-slate-400 mt-0.5 truncate">${g.snippet}</div>
            </div>
          `;
        });
      } else {
        mitDiv.innerHTML += `<div class="text-xs text-slate-500 italic">No defensive bounds checks or sanitizers detected along execution paths.</div>`;
      }

      // 4. Retrieved CVEs
      const evDiv = document.getElementById('evidenceList');
      evDiv.innerHTML = '';
      if (!data.retrieved_evidence || data.retrieved_evidence.length === 0) {
        evDiv.innerHTML = `<div class="text-xs text-slate-500 italic">No historical CVE evidence matched.</div>`;
      } else {
        data.retrieved_evidence.forEach(item => {
          let distBadge = `<span class="px-2 py-0.5 rounded bg-slate-800 text-slate-400 text-[10px]">Unrelated</span>`;
          if (item.match_type === 'exact') {
            distBadge = `<span class="px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 text-[10px]">d=0 (Exact Match +150% Boost)</span>`;
          } else if (item.match_type === 'parent_child') {
            distBadge = `<span class="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 text-[10px]">d=1 (Parent-Child +75% Boost)</span>`;
          } else if (item.match_type === 'sibling' || item.match_type === 'grandparent_grandchild') {
            distBadge = `<span class="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 text-[10px]">d=2 (Sibling +37.5% Boost)</span>`;
          }

          evDiv.innerHTML += `
            <div class="bg-slate-950 border border-slate-800 rounded-xl p-3 hover:border-slate-700 transition">
              <div class="flex items-center justify-between mb-1.5">
                <div class="flex items-center space-x-2">
                  <span class="font-bold text-xs text-amber-300">${item.cve_id}</span>
                  <span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-mono">${item.cwe_id}</span>
                </div>
                <div class="flex items-center space-x-2">
                  ${distBadge}
                  <span class="font-mono text-xs font-bold text-cyan-400">Score: ${item.relevance_score}</span>
                </div>
              </div>
              <p class="text-xs text-slate-300 line-clamp-2">${item.cve_description}</p>
              ${item.fixing_solution ? `<div class="mt-2 text-[11px] text-emerald-400/90 bg-emerald-950/20 border border-emerald-900/30 rounded p-1.5"><strong>Historical Remediation:</strong> ${item.fixing_solution}</div>` : ''}
            </div>
          `;
        });
      }

      // 5. LLM Reasoning
      const llmCard = document.getElementById('llmCard');
      const vBadge = document.getElementById('verdictBadge');
      const llmContent = document.getElementById('llmContent');
      if (data.llm_reasoning) {
        llmCard.classList.remove('hidden');

        // Extract fields from nested schema or fallback to flat schema
        const isVuln = (data.llm_reasoning.detection_result && data.llm_reasoning.detection_result.vulnerable !== undefined)
          ? data.llm_reasoning.detection_result.vulnerable
          : (data.llm_reasoning.is_vulnerable !== undefined ? data.llm_reasoning.is_vulnerable : data.llm_reasoning.vulnerable);

        const primaryCwe = (data.llm_reasoning.cwe_classification && data.llm_reasoning.cwe_classification.primary_cwe)
          || data.llm_reasoning.cwe_id || data.llm_reasoning.primary_cwe || 'N/A';

        const rootCause = (data.llm_reasoning.vulnerability_explanation && data.llm_reasoning.vulnerability_explanation.root_cause)
          || data.llm_reasoning.root_cause || 'N/A';

        let evidenceText = 'N/A';
        if (data.llm_reasoning.vulnerability_explanation && data.llm_reasoning.vulnerability_explanation.retrieved_evidence_analysis) {
          const evList = data.llm_reasoning.vulnerability_explanation.retrieved_evidence_analysis;
          if (Array.isArray(evList) && evList.length > 0) {
            evidenceText = evList.map(e => (typeof e === 'object' ? `${e.cve_id || ''}: ${e.relevance_explanation || e.relevance_to_target || e.analysis || ''}` : e)).join('; ');
          } else if (typeof evList === 'string') {
            evidenceText = evList;
          }
        } else if (data.llm_reasoning.evidence) {
          evidenceText = data.llm_reasoning.evidence;
        }

        const remediationText = (data.llm_reasoning.fixing_recommendations && data.llm_reasoning.fixing_recommendations.general_advice)
          || data.llm_reasoning.remediation || '';

        const arbitrationRationale = (data.llm_reasoning.detection_result && data.llm_reasoning.detection_result.arbitration_rationale)
          || data.llm_reasoning.arbitration_rationale || '';

        const modelUsed = (data.llm_reasoning.detection_result && data.llm_reasoning.detection_result.model_used)
          || data.model_used || (document.getElementById('modelSelect') ? document.getElementById('modelSelect').value : 'qwen2.5-coder:3b');

        if (isVuln === "conflict") {
          vBadge.textContent = "VERDICT: CONFLICT (AST vs LLM)";
          vBadge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-amber-500/20 text-amber-300 border border-amber-500/50";
        } else if (isVuln === true || isVuln === "true") {
          vBadge.textContent = "VERDICT: VULNERABLE";
          vBadge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-rose-500/20 text-rose-300 border border-rose-500/50";
        } else {
          vBadge.textContent = "VERDICT: SAFE / MITIGATED";
          vBadge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/50";
        }

        llmContent.innerHTML = `
          <div class="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-2">
            <div class="flex items-center justify-between pb-1.5 border-b border-slate-800/80 text-[11px]">
              <span class="text-slate-400">Reasoning Model:</span>
              <span class="px-2 py-0.5 rounded font-mono bg-indigo-950 text-indigo-300 border border-indigo-800/60 font-semibold">${modelUsed}</span>
            </div>
            <div><span class="text-slate-400">Primary Weakness:</span> <strong class="text-cyan-300">${primaryCwe}</strong></div>
            <div><span class="text-slate-400">Root Cause:</span> <span class="text-slate-200">${rootCause}</span></div>
            <div><span class="text-slate-400">Grounded Evidence:</span> <span class="text-slate-300">${evidenceText}</span></div>
            ${arbitrationRationale ? `<div><span class="text-slate-400">Arbitration Rationale:</span> <span class="text-amber-200/90 text-xs italic">${arbitrationRationale}</span></div>` : ''}
            ${remediationText ? `<div class="p-2 bg-indigo-950/30 border border-indigo-800/40 rounded text-indigo-200"><strong class="text-indigo-400">Remediation:</strong> ${remediationText}</div>` : ''}
          </div>
        `;
      } else {
        llmCard.classList.add('hidden');
      }

      // 6. Step 5 Closed-Loop GCC Verification & Patch Repair
      const verifyCard = document.getElementById('verifyCard');
      const cBadge = document.getElementById('compilerBadge');
      const vContent = document.getElementById('verifyContent');
      if (data.verification) {
        verifyCard.classList.remove('hidden');
        const v = data.verification;
        const compOk = v.compile_success;
        const verified = v.verified;
        const dyn = v.dynamic_test || {};
        const dynOk = dyn.tested ? dyn.payload_neutralized : true;

        if (verified && dynOk) {
          cBadge.textContent = "🛡️ GCC + ASan VERIFIED";
          cBadge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/50";
        } else if (compOk) {
          cBadge.textContent = "COMPILATION SUCCESS";
          cBadge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/50";
        } else {
          cBadge.textContent = "COMPILATION FAILED";
          cBadge.className = "px-2.5 py-1 rounded-full text-xs font-bold bg-rose-500/20 text-rose-300 border border-rose-500/50";
        }

        let dynHtml = '';
        if (dyn.tested) {
          dynHtml = `
            <div class="p-2.5 bg-slate-950/80 border border-cyan-900/40 rounded-lg">
              <div class="flex items-center space-x-1.5 text-cyan-300 font-semibold mb-1">
                <i class="fa-solid fa-vial-circle-check"></i>
                <span>Dynamic Exploit Neutralization: ${dyn.payload_neutralized ? '<span class="text-emerald-400">PASSED (Exploit Defeated)</span>' : '<span class="text-rose-400">FAILED</span>'}</span>
              </div>
              <div class="text-[11px] text-slate-300 space-y-0.5 font-mono">
                ${dyn.vulnerable_status ? `<div>• Vulnerable Binary: <span class="text-rose-300">${dyn.vulnerable_status}</span></div>` : ''}
                ${dyn.patched_status ? `<div>• Patched Binary: <span class="text-emerald-300">${dyn.patched_status}</span></div>` : ''}
                ${dyn.payload ? `<div>• Test Payload: <span class="text-amber-300">${dyn.payload}</span></div>` : ''}
              </div>
            </div>
          `;
        }

        let patchHtml = '';
        if (v.patched_code) {
          patchHtml = `
            <div class="mt-2">
              <div class="flex items-center justify-between mb-1">
                <span class="text-slate-400 font-semibold">Verified Safe Replacement Patch:</span>
                <span class="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">Source: ${v.patch_source || 'synthesized'}</span>
              </div>
              <pre class="p-2.5 bg-slate-950 border border-slate-800 rounded-lg text-emerald-300 text-[11px] font-mono overflow-x-auto max-h-56"><code>${v.patched_code.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</code></pre>
            </div>
          `;
        }

        vContent.innerHTML = `
          <div class="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-2">
            <div class="grid grid-cols-2 gap-2 pb-1.5 border-b border-slate-800/80 text-[11px]">
              <div><span class="text-slate-400">Compiler Mode:</span> <span class="font-mono text-cyan-300 font-semibold">${v.compiler_mode || 'fortify_stack_protect'}</span></div>
              <div><span class="text-slate-400">Patch Confidence:</span> <span class="font-mono text-emerald-400 font-bold">${((v.patch_confidence || 0.95) * 100).toFixed(0)}%</span></div>
              <div><span class="text-slate-400">Static Mitigation Check:</span> <span class="font-mono ${v.static_check_passed ? 'text-emerald-400 font-bold' : 'text-amber-400'}">${v.static_check_passed ? 'PASSED (0 Unmitigated Sinks)' : 'WARNING'}</span></div>
              <div><span class="text-slate-400">Self-Healing Retries:</span> <span class="font-mono text-slate-300">${v.retries_used !== undefined ? v.retries_used : 0}</span></div>
            </div>
            ${dynHtml}
            ${patchHtml}
          </div>
        `;
      } else {
        verifyCard.classList.add('hidden');
      }
    }
  </script>
</body>
</html>
"""

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
