# Graph Report - cve-cwe-rag  (2026-10-25)

## Corpus Check
- 76 files · ~136,628 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 507 nodes · 819 edges · 29 communities (26 shown, 3 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 39 edges (avg confidence: 0.86)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- extract_knowledge.py
- retrieve_knowledge
- extract_cve_info
- predict_cwe_from_code
- fetch
- evaluate.py
- run_pipeline
- run_command
- run_step
- server.py
- Forensic Analysis of Phase 2 Evaluation: Empirical Bottlenecks and Root-Cause Diagnostics
- test_cwe_hierarchy.py
- Phase 3.1 Technical Report: CWE Predictor Improvement & Retrieval Validation
- Phase 3.2 Controlled Evaluation Report: Full Empirical Assessment
- Phase 3.2 Post-Experiment Audit Report: Artifact Verification & Anomaly Investigation
- VulnSight: Dynamic CWE-Aware Retrieval-Augmented Generation for Explainable Software Security
- test_web_server.py
- Evaluation Dataset (Phase 1 Benchmark)
- extract_evaluation_cves
- Current State: Working End-to-End Pipeline
- fresh_sql_auth.c
- fresh_uaf.c
- fresh_packet_parser.c
- fresh_ping_utility.c
- AGENTS.md

## God Nodes (most connected - your core abstractions)
1. `predict_cwe_from_code()` - 34 edges
2. `retrieve_knowledge()` - 28 edges
3. `analyze_mitigations()` - 25 edges
4. `build_retrieval_query()` - 21 edges
5. `run_cwe_rag_sample()` - 18 edges
6. `call_ollama_reasoning()` - 16 edges
7. `compile_and_verify_c_code()` - 15 edges
8. `generate_explanation_with_knowledge()` - 14 edges
9. `build_reasoning_prompt()` - 13 edges
10. `normalize_cwe_id()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `test_predict_cwe_detects_patterns()` --calls--> `predict_cwe_from_code()`  [INFERRED]
  tests/test_cwe_retrieval.py → src/analysis/predict_cwe.py
- `main()` --calls--> `predict_cwe_from_code()`  [INFERRED]
  simple_end_to_end.py → src/analysis/predict_cwe.py
- `main()` --calls--> `generate_explanation_with_knowledge()`  [INFERRED]
  simple_end_to_end.py → src/reasoning/knowledge_reasoning.py
- `test_build_retrieval_query_incorporates_cwes_and_code()` --calls--> `predict_cwe_from_code()`  [INFERRED]
  tests/test_cwe_retrieval.py → src/analysis/predict_cwe.py
- `test_end_to_end_reasoning_integration()` --calls--> `predict_cwe_from_code()`  [INFERRED]
  tests/test_cwe_retrieval.py → src/analysis/predict_cwe.py

## Import Cycles
- None detected.

## Communities (29 total, 3 thin omitted)

### Community 0 - "extract_knowledge.py"
Cohesion: 0.19
Nodes (15): call_ollama(), create_knowledge_extraction_prompt(), _ensure_string(), extract(), extract_knowledge_from_cves(), Any, command, Path (+7 more)

### Community 1 - "retrieve_knowledge"
Cohesion: 0.09
Nodes (33): main(), command, Path, Dynamically retrieve relevant knowledge items using BM25 with CWE-aware…, Generate knowledge-augmented explanation for source code vulnerability using…, reason(), retrieve_relevant_knowledge(), BM25Okapi (+25 more)

### Community 2 - "extract_cve_info"
Cohesion: 0.24
Nodes (11): extract_cve_info(), extract_cvss_info(), process(), process_cves(), Any, command, Path, Process raw CVE data and save structured version Args: input_path: Path to raw… (+3 more)

### Community 3 - "predict_cwe_from_code"
Cohesion: 0.07
Nodes (46): parametrize, analyze_file(), analyze_mitigations(), predict(), predict_cwe_from_code(), Any, command, Path (+38 more)

### Community 4 - "fetch"
Cohesion: 0.29
Nodes (9): fetch(), fetch_cves_by_cwe(), Any, command, Path, Save raw CVE data to JSON file, Fetch CVE data from NVD API for specified CWEs, Fetch CVE data for specific CWE IDs from NVD API Args: cwe_ids: List of CWE… (+1 more)

### Community 5 - "evaluate.py"
Cohesion: 0.06
Nodes (64): RuntimeError, compute_rq1_cwe_metrics(), compute_rq2_retrieval_metrics(), compute_rq3_rq4_detection_metrics(), evaluate_system(), load_evaluation_dataset(), print_console_summary(), Any (+56 more)

### Community 6 - "run_pipeline"
Cohesion: 0.32
Nodes (7): display_results(), command, Run a command and return success status Args: cmd: Command to run as list…, Display results in a formatted panel Args: step: Step name data: Data to…, Run the complete end-to-end pipeline: Source Code → CWE Prediction → CVEs →…, run_command(), run_pipeline()

### Community 7 - "run_command"
Cohesion: 0.67
Nodes (3): main(), Run a command and return success, run_command()

### Community 8 - "run_step"
Cohesion: 0.67
Nodes (3): main(), Run a command and return success, run_step()

### Community 9 - "server.py"
Cohesion: 0.07
Nodes (35): BaseModel, get, post, skipif, _check_gcc_available(), compile_and_verify_c_code(), main(), _probe_compiler_flags() (+27 more)

### Community 10 - "Forensic Analysis of Phase 2 Evaluation: Empirical Bottlenecks and Root-Cause Diagnostics"
Cohesion: 0.05
Nodes (39): 10. Recommended Phase 3 Direction & Technical Priority, 11. Proposed Controlled Phase 3 Experiment (Phase 3.1), 12. Limitations, 1. Executive Summary, 2.1 Dataset Composition & Provenance, 2.2 Frozen Knowledge Base & Zero-Leakage Guarantee, 2.3 Evaluation Summary Metric Table (Phase 2 Baseline), 2. Phase 2 Experimental Setup & Ground-Truth Baseline (+31 more)

### Community 11 - "test_cwe_hierarchy.py"
Cohesion: 0.11
Nodes (31): evaluate_retrieval_system(), is_relevant(), main(), print_comparison_tables(), Any, Path, Check if retrieved item CWE is relevant to ground truth. Args: retrieved_cwe:…, Run retrieval evaluation across given samples for a specific configuration. (+23 more)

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
Cohesion: 0.08
Nodes (23): 1. Complete End-to-End Pipeline ✅, 2. Working Demonstration, 3. Literature Survey and Research Gap Analysis ✅, 4. Project Repository Setup ✅, Acknowledgments, Current Progress: Working Pipeline Components (60% Milestone), Getting Started, Important Notes (+15 more)

### Community 16 - "test_web_server.py"
Cohesion: 0.12
Nodes (16): Verify /api/analyze detects mitigation guards on patched code., Verify /api/verify endpoint compiles and verifies clean C code., Verify /api/verify rejects empty code with 400., Verify the root endpoint serves the single-page HTML interface., Verify /api/health returns valid system status and loaded KB count., Verify /api/samples returns registered C/C++ demo samples., Verify /api/sample/{id} returns the source code and metadata., Verify /api/analyze runs the deterministic 4-step pipeline in < 100ms without… (+8 more)

### Community 17 - "Evaluation Dataset (Phase 1 Benchmark)"
Cohesion: 0.14
Nodes (13): 1. Overview & Purpose, 2. Dataset Composition & Scope, 3. Zero-Leakage Guarantee, 4. Complete Dataset Inventory & Provenance, 5. JSON Schema Specification, 6. How to Run the Verification Audit, A. CVE-ID Disjointness, B. Direct Content & Source-Code Disjointness (+5 more)

### Community 18 - "extract_evaluation_cves"
Cohesion: 0.25
Nodes (9): Curated Library of Authentic C/C++ CVE Knowledge Records Spans all categories…, build_expanded_knowledge_base(), extract_evaluation_cves(), main(), Path, Construct the expanded zero-leakage knowledge base. Loads original 13 items…, CLI entrypoint for knowledge base expansion and verification., Extract all CVE identifiers present in the evaluation benchmark dataset. (+1 more)

### Community 19 - "Current State: Working End-to-End Pipeline"
Cohesion: 0.25
Nodes (7): Components Implemented:, Current Milestone Status:, Current State: Working End-to-End Pipeline, Demonstration Results:, Files Created:, Next Steps for Further Development:, Pipeline Implementation Summary

### Community 20 - "fresh_sql_auth.c"
Cohesion: 0.83
Nodes (3): authenticate_user_patched(), authenticate_user_vulnerable(), sqlite3

### Community 21 - "fresh_uaf.c"
Cohesion: 0.67
Nodes (3): cleanup_session_patched(), cleanup_session_vulnerable(), SessionContext

## Knowledge Gaps
- **111 isolated node(s):** `graphify`, `Components Implemented:`, `Demonstration Results:`, `Files Created:`, `Next Steps for Further Development:` (+106 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `retrieve_knowledge()` connect `retrieve_knowledge` to `server.py`, `test_cwe_hierarchy.py`, `evaluate.py`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Why does `predict_cwe_from_code()` connect `predict_cwe_from_code` to `retrieve_knowledge`, `test_cwe_hierarchy.py`, `evaluate.py`, `server.py`?**
  _High betweenness centrality (0.044) - this node is a cross-community bridge._
- **Are the 16 inferred relationships involving `predict_cwe_from_code()` (e.g. with `main()` and `test_build_retrieval_query_incorporates_cwes_and_code()`) actually correct?**
  _`predict_cwe_from_code()` has 16 INFERRED edges - model-reasoned connections that need verification._
- **Are the 2 inferred relationships involving `retrieve_knowledge()` (e.g. with `test_retrieval_with_cwe_boosting()` and `test_retrieval_with_cwe_filter()`) actually correct?**
  _`retrieve_knowledge()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 3 inferred relationships involving `build_retrieval_query()` (e.g. with `main()` and `test_build_retrieval_query_incorporates_cwes_and_code()`) actually correct?**
  _`build_retrieval_query()` has 3 INFERRED edges - model-reasoned connections that need verification._
- **What connects `graphify`, `Components Implemented:`, `Demonstration Results:` to the rest of the system?**
  _111 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `retrieve_knowledge` be split into smaller, more focused modules?**
  _Cohesion score 0.09191583610188261 - nodes in this community are weakly interconnected._