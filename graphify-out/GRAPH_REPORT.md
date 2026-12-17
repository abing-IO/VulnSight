# Graph Report - cve-cwe-rag  (2026-12-17)

## Corpus Check
- 82 files · ~142,717 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 602 nodes · 1059 edges · 34 communities (30 shown, 4 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 48 edges (avg confidence: 0.86)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `33e1b9b6`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- extract_knowledge.py
- knowledge_reasoning.py
- extract_cve_info
- predict_cwe_from_code
- fetch
- evaluate.py
- run_pipeline
- server.py
- run_step
- verify_and_heal_patch
- Forensic Analysis of Phase 2 Evaluation: Empirical Bottlenecks and Root-Cause Diagnostics
- retrieve_knowledge
- Phase 3.1 Technical Report: CWE Predictor Improvement & Retrieval Validation
- Phase 3.2 Controlled Evaluation Report: Full Empirical Assessment
- Phase 3.2 Post-Experiment Audit Report: Artifact Verification & Anomaly Investigation
- VulnSight: Dynamic CWE-Aware Retrieval-Augmented Generation for Explainable Software Security
- test_web_server.py
- Evaluation Dataset (Phase 1 Benchmark)
- prepare_raft_dataset.py
- Current State: Working End-to-End Pipeline
- fresh_sql_auth.c
- fresh_uaf.c
- fresh_packet_parser.c
- fresh_ping_utility.c
- AGENTS.md
- TestGccVerifier
- get_deterministic_fallback_patch
- gcc_verifier.py
- extract_evaluation_cves
- training/__init__.py

## God Nodes (most connected - your core abstractions)
1. `predict_cwe_from_code()` - 40 edges
2. `analyze_mitigations()` - 33 edges
3. `retrieve_knowledge()` - 28 edges
4. `build_retrieval_query()` - 21 edges
5. `verify_and_heal_patch()` - 20 edges
6. `call_ollama_reasoning()` - 19 edges
7. `run_cwe_rag_sample()` - 18 edges
8. `build_reasoning_prompt()` - 16 edges
9. `distill_raft_dataset()` - 16 edges
10. `compile_and_verify_c_code()` - 16 edges

## Surprising Connections (you probably didn't know these)
- `test_list_gemini_models_fallback_and_dynamic()` --calls--> `list_gemini_models()`  [INFERRED]
  tests/test_reasoning_llm.py → src/reasoning/knowledge_reasoning.py
- `test_synthesize_secure_patch_gemini_mocked()` --calls--> `synthesize_secure_patch()`  [INFERRED]
  tests/test_reasoning_llm.py → src/reasoning/knowledge_reasoning.py
- `test_load_knowledge_base_non_empty()` --calls--> `load_knowledge_base()`  [INFERRED]
  tests/test_cwe_retrieval.py → src/retrieval/bm25_retrieval.py
- `test_retrieval_with_cwe_filter()` --calls--> `retrieve_knowledge()`  [INFERRED]
  tests/test_cwe_retrieval.py → src/retrieval/bm25_retrieval.py
- `main()` --calls--> `predict_cwe_from_code()`  [INFERRED]
  simple_end_to_end.py → src/analysis/predict_cwe.py

## Import Cycles
- None detected.

## Communities (34 total, 4 thin omitted)

### Community 0 - "extract_knowledge.py"
Cohesion: 0.19
Nodes (15): call_ollama(), create_knowledge_extraction_prompt(), _ensure_string(), extract(), extract_knowledge_from_cves(), Any, command, Path (+7 more)

### Community 1 - "knowledge_reasoning.py"
Cohesion: 0.07
Nodes (58): RuntimeError, arbitrate_vulnerability_verdict(), _assemble_explanation(), _build_failed_explanation(), build_reasoning_prompt(), calculate_calibrated_confidence(), call_gemini_reasoning(), call_ollama_reasoning() (+50 more)

### Community 2 - "extract_cve_info"
Cohesion: 0.24
Nodes (11): extract_cve_info(), extract_cvss_info(), process(), process_cves(), Any, command, Path, Process raw CVE data and save structured version Args: input_path: Path to raw… (+3 more)

### Community 3 - "predict_cwe_from_code"
Cohesion: 0.07
Nodes (48): parametrize, analyze_file(), analyze_mitigations(), predict(), predict_cwe_from_code(), Any, command, Path (+40 more)

### Community 4 - "fetch"
Cohesion: 0.29
Nodes (9): fetch(), fetch_cves_by_cwe(), Any, command, Path, Save raw CVE data to JSON file, Fetch CVE data from NVD API for specified CWEs, Fetch CVE data for specific CWE IDs from NVD API Args: cwe_ids: List of CWE… (+1 more)

### Community 5 - "evaluate.py"
Cohesion: 0.10
Nodes (38): compute_rq1_cwe_metrics(), compute_rq2_retrieval_metrics(), compute_rq3_rq4_detection_metrics(), evaluate_system(), load_evaluation_dataset(), print_console_summary(), Any, Path (+30 more)

### Community 6 - "run_pipeline"
Cohesion: 0.32
Nodes (7): display_results(), command, Run a command and return success status Args: cmd: Command to run as list…, Display results in a formatted panel Args: step: Step name data: Data to…, Run the complete end-to-end pipeline: Source Code → CWE Prediction → CVEs →…, run_command(), run_pipeline()

### Community 7 - "server.py"
Cohesion: 0.21
Nodes (15): BaseModel, get, post, get_gemini_api_key(), list_gemini_models(), Resolve Gemini API key from explicit arg or GEMINI_API_KEY / GOOGLE_API_KEY env., Fetch active generateContent Gemini models when GEMINI_API_KEY is configured,…, analyze_code() (+7 more)

### Community 8 - "run_step"
Cohesion: 0.67
Nodes (3): main(), Run a command and return success, run_step()

### Community 9 - "verify_and_heal_patch"
Cohesion: 0.19
Nodes (12): main(), Run a command and return success, run_command(), extract_c_code_from_markdown(), Extract C source code from markdown fences (```c ... ``` or ``` ... ```)., Synthesize a clean, compilable, patched C implementation fixing the reported…, synthesize_secure_patch(), main() (+4 more)

### Community 10 - "Forensic Analysis of Phase 2 Evaluation: Empirical Bottlenecks and Root-Cause Diagnostics"
Cohesion: 0.05
Nodes (39): 10. Recommended Phase 3 Direction & Technical Priority, 11. Proposed Controlled Phase 3 Experiment (Phase 3.1), 12. Limitations, 1. Executive Summary, 2.1 Dataset Composition & Provenance, 2.2 Frozen Knowledge Base & Zero-Leakage Guarantee, 2.3 Evaluation Summary Metric Table (Phase 2 Baseline), 2. Phase 2 Experimental Setup & Ground-Truth Baseline (+31 more)

### Community 11 - "retrieve_knowledge"
Cohesion: 0.06
Nodes (60): main(), evaluate_retrieval_system(), is_relevant(), main(), print_comparison_tables(), Any, Path, Check if retrieved item CWE is relevant to ground truth. Args: retrieved_cwe:… (+52 more)

### Community 12 - "Phase 3.1 Technical Report: CWE Predictor Improvement & Retrieval Validation"
Cohesion: 0.08
Nodes (25): 1. Executive Summary, 2.1 The Length-Penalty Extinction Bug, 2.2 Missing Lexical Coverage, 2.3 False-Positive Cross-Contamination, 2. Forensic Analysis & Root Cause Identification, 3.1 Rational Saturating Confidence Model, 3.2 Expanded POSIX Execution & Command Patterns (CWE-78), 3.3 Enhanced Memory Buffer & Arithmetic Patterns (CWE-119) (+17 more)

### Community 13 - "Phase 3.2 Controlled Evaluation Report: Full Empirical Assessment"
Cohesion: 0.08
Nodes (23): 1. Executive Summary, 2. Experimental Setup & Controls, 3.1 RQ1: CWE Prediction Accuracy (Vulnerable Benchmark Samples), 3.2 RQ2: Retrieval Quality (Plain BM25 vs. CWE-Aware RAG), 3.3 RQ3 & RQ4: End-to-End Vulnerability Detection & Attribution, 3. Results Comparison: Phase 2 Baseline vs. Phase 3.1 Full Evaluation, 4. Detailed Pairwise Analysis (All 20 Pairs), 5.1 System Latencies Across Conditions (+15 more)

### Community 14 - "Phase 3.2 Post-Experiment Audit Report: Artifact Verification & Anomaly Investigation"
Cohesion: 0.08
Nodes (23): 1. Executive Summary, 2.1 Identification of Affected Samples, 2.2 Cross-Condition Comparison, 2.3 Root Cause of Truncation, 2.4 Quantification of Fallback Metric Distortion, 2. Audit Item 1: Forensic Audit of Malformed Responses, 3. Audit Item 2: Verification of the 120-Run Artifacts, 4.1 Observed Discrepancy (+15 more)

### Community 15 - "VulnSight: Dynamic CWE-Aware Retrieval-Augmented Generation for Explainable Software Security"
Cohesion: 0.18
Nodes (10): Architecture & 5-Step Pipeline, Dataset Note, Empirical Highlights, Getting Started, Installation, Key Technical Features, Prerequisites, Quick Usage (+2 more)

### Community 16 - "test_web_server.py"
Cohesion: 0.08
Nodes (24): Verify /api/analyze detects mitigation guards on patched code., Verify /api/verify endpoint compiles and verifies clean C code., Verify /api/verify rejects empty code with 400., Verify /api/analyze executes Step 5 closed-loop patch verification., Verify /api/verify with original_code executes verify_and_heal_patch., Verify /api/health reports opt-in Gemini configuration without leaking secrets., Verify the root endpoint serves the single-page HTML interface., Verify /api/analyze supports opt-in Gemini alongside local Ollama comparison. (+16 more)

### Community 17 - "Evaluation Dataset (Phase 1 Benchmark)"
Cohesion: 0.14
Nodes (13): 1. Overview & Purpose, 2. Dataset Composition & Scope, 3. Zero-Leakage Guarantee, 4. Complete Dataset Inventory & Provenance, 5. JSON Schema Specification, 6. How to Run the Verification Audit, A. CVE-ID Disjointness, B. Direct Content & Source-Code Disjointness (+5 more)

### Community 18 - "prepare_raft_dataset.py"
Cohesion: 0.09
Nodes (37): command, Path, Generate knowledge-augmented explanation for source code vulnerability using…, Dynamically retrieve relevant knowledge items using BM25 with CWE-aware…, reason(), retrieve_relevant_knowledge(), build_raft_record(), clean_juliet_c_pair() (+29 more)

### Community 19 - "Current State: Working End-to-End Pipeline"
Cohesion: 0.25
Nodes (7): Components Implemented:, Current Milestone Status:, Current State: Working End-to-End Pipeline, Demonstration Results:, Files Created:, Next Steps for Further Development:, Pipeline Implementation Summary

### Community 20 - "fresh_sql_auth.c"
Cohesion: 0.83
Nodes (3): authenticate_user_patched(), authenticate_user_vulnerable(), sqlite3

### Community 21 - "fresh_uaf.c"
Cohesion: 0.67
Nodes (3): cleanup_session_patched(), cleanup_session_vulnerable(), SessionContext

### Community 29 - "TestGccVerifier"
Cohesion: 0.12
Nodes (9): skipif, Verify self-healing retry loop recovers from an initial broken syntax patch., A bare function snippet without main() should be wrapped and verified clean., A complete program with main() returning 0 should pass verification., Code with invalid syntax should fail compilation and list errors., A binary that returns non-zero should not be verified., An infinite loop should trigger execution_timeout., Non-existent file should report failure cleanly. (+1 more)

### Community 30 - "get_deterministic_fallback_patch"
Cohesion: 0.17
Nodes (9): get_deterministic_fallback_patch(), Provide audited, compilable reference patches for standard benchmark samples…, Any, Perform dynamic exploit execution testing to prove exploit neutralization. For…, run_dynamic_exploit_test(), Verify that patched fresh_packet_parser.c passes AST post-patch check., Verify that patched fresh_ping_utility.c passes AST post-patch check., Verify dynamic 100-byte exploit payload crashes unpatched code and passes… (+1 more)

### Community 31 - "gcc_verifier.py"
Cohesion: 0.18
Nodes (13): _check_gcc_available(), compile_and_verify_c_code(), _probe_compiler_flags(), VulnSight Step 5: Closed-Loop GCC Sanitizer Patch Verifier. Compiles and runs a…, Return True if gcc is on PATH., Probe whether gcc supports -fsanitize=address,undefined or fall back to stack-…, Wrap a bare function body or full C source in a minimal main() harness so that…, Compile C source with GCC AddressSanitizer/UBSan or Fortify/Stack-Protector and… (+5 more)

### Community 32 - "extract_evaluation_cves"
Cohesion: 0.25
Nodes (9): Curated Library of Authentic C/C++ CVE Knowledge Records Spans all categories…, build_expanded_knowledge_base(), extract_evaluation_cves(), main(), Path, Construct the expanded zero-leakage knowledge base. Loads original 13 items…, CLI entrypoint for knowledge base expansion and verification., Extract all CVE identifiers present in the evaluation benchmark dataset. (+1 more)

## Knowledge Gaps
- **100 isolated node(s):** `graphify`, `Components Implemented:`, `Demonstration Results:`, `Files Created:`, `Next Steps for Further Development:` (+95 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **4 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `predict_cwe_from_code()` connect `predict_cwe_from_code` to `evaluate.py`, `server.py`, `verify_and_heal_patch`, `retrieve_knowledge`, `prepare_raft_dataset.py`, `gcc_verifier.py`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **Why does `analyze_mitigations()` connect `predict_cwe_from_code` to `knowledge_reasoning.py`, `evaluate.py`, `server.py`, `verify_and_heal_patch`, `retrieve_knowledge`, `prepare_raft_dataset.py`, `get_deterministic_fallback_patch`, `gcc_verifier.py`?**
  _High betweenness centrality (0.053) - this node is a cross-community bridge._
- **Why does `retrieve_knowledge()` connect `retrieve_knowledge` to `knowledge_reasoning.py`, `predict_cwe_from_code`, `evaluate.py`, `server.py`, `prepare_raft_dataset.py`?**
  _High betweenness centrality (0.049) - this node is a cross-community bridge._
- **Are the 17 inferred relationships involving `predict_cwe_from_code()` (e.g. with `main()` and `test_build_retrieval_query_incorporates_cwes_and_code()`) actually correct?**
  _`predict_cwe_from_code()` has 17 INFERRED edges - model-reasoned connections that need verification._
- **Are the 2 inferred relationships involving `retrieve_knowledge()` (e.g. with `test_retrieval_with_cwe_boosting()` and `test_retrieval_with_cwe_filter()`) actually correct?**
  _`retrieve_knowledge()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 3 inferred relationships involving `build_retrieval_query()` (e.g. with `main()` and `test_build_retrieval_query_incorporates_cwes_and_code()`) actually correct?**
  _`build_retrieval_query()` has 3 INFERRED edges - model-reasoned connections that need verification._
- **What connects `graphify`, `Components Implemented:`, `Demonstration Results:` to the rest of the system?**
  _100 weakly-connected nodes found - possible documentation gaps or missing edges._