# VulnSight: Dynamic CWE-Aware Retrieval-Augmented Generation for Explainable Software Security

**VulnSight** is an end-to-end **dynamic CWE-aware Knowledge-Level Retrieval-Augmented Generation (RAG)** framework for explainable C/C++ vulnerability detection, evidence-grounded root cause analysis, and closed-loop automated patch verification using local Small Language Models (SLMs) via Ollama.

---

## Architecture & 5-Step Pipeline

```text
Source Code (.c / .cpp)
   │
   ▼  Step 1: AST & Mitigation Analysis (src/analysis/predict_cwe.py)
Tree-sitter C AST sink detection + contrastive defensive guard analysis
   │
   ▼  Step 2: Hierarchical CWE-Aware BM25 Retrieval (src/retrieval/)
MITRE CWE taxonomy distance decay boost + dynamic query expansion
   │
   ▼  Step 3: Zero-Leakage Vulnerability Knowledge Base (data/knowledge_base/)
72 curated CVE knowledge items (root cause, triggering action, fix pattern)
   │
   ▼  Step 4: Evidence-Grounded Local LLM Reasoning (src/reasoning/)
Ollama SLM reasoning (qwen2.5-coder:3b / 7b / 14b, DeepSeek-R1-Distill-7B, T=0.1)
   │
   ▼  Step 5: Closed-Loop Patch Verification (src/verification/gcc_verifier.py)
GCC compilation + ASan/Fortify checks + dynamic exploit neutralization + self-healing
```

---

## Repository Structure

```text
cve-cwe-rag/
├── complete_demo.py                 # End-to-end CLI pipeline demonstration
├── requirements.txt                 # Python dependencies
├── demo_samples/                    # Unseen C test samples (CWE-78, CWE-119, etc.)
├── docs/                            # Phase analysis & empirical audit reports
├── data/
│   ├── knowledge_base/              # Curated CVE knowledge bases (13 & 72 items)
│   ├── evaluation/                  # 40-sample Big-Vul benchmark & JSONL results
│   ├── processed/                   # Structured NVD CVE datasets
│   └── raw/                         # NVD JSON feeds (large Big-Vul CSV/Parquet excluded)
├── src/
│   ├── analysis/predict_cwe.py      # Tree-sitter AST CWE predictor & guard analyzer
│   ├── ingestion/fetch_nvd.py       # NVD API v2 CVE fetcher with rate-limit handling
│   ├── preprocessing/process_cve.py # Raw NVD JSON normalization & CVSS/CPE extraction
│   ├── knowledge/extract_knowledge.py
│   ├── knowledge_base/              # Zero-leakage KB curation & expansion scripts
│   ├── retrieval/
│   │   ├── cwe_hierarchy.py         # MITRE CWE parent-child-sibling distance engine
│   │   └── bm25_retrieval.py        # Dynamic BM25 + hierarchical CWE boost
│   ├── reasoning/knowledge_reasoning.py
│   ├── verification/gcc_verifier.py # GCC + ASan/Fortify patch verifier & repair loop
│   ├── evaluation/                  # Evaluation harnesses (vulnerable, patched, retrieval)
│   └── web/server.py                # FastAPI interactive dashboard & REST API
└── tests/                           # 84 unit & integration tests across 8 test suites
```

---

## Key Technical Features

1. **AST & Contrastive Mitigation Guard Analysis (`src/analysis/predict_cwe.py`)**
   - Combines `tree-sitter-c` AST structural queries with pattern matching to identify dangerous sinks and scope defensive guards (`snprintf`, bounds checks, whitelists, `NULL` checks) to their specific CWEs.
2. **MITRE CWE Hierarchical Graph Boosting (`src/retrieval/cwe_hierarchy.py`, `src/retrieval/bm25_retrieval.py`)**
   - Computes shortest-path distance $d$ in the MITRE CWE taxonomy and applies geometric decay boosting:
     $$\text{Boost} = 1.0 + \alpha \cdot \text{confidence} \cdot \gamma^d \quad (d \le d_{\max})$$
3. **Zero Data Leakage Knowledge Base (`data/knowledge_base/knowledge_items_expanded.jsonl`)**
   - 72 structured CVE knowledge items with enforced exclusion of all CVE IDs present in `data/evaluation/dataset.jsonl`.
4. **Local Evidence-Grounded LLM Reasoning (`src/reasoning/knowledge_reasoning.py`)**
   - Runs deterministically (`temperature=0.1`) on local Ollama models (`qwen2.5-coder:3b`, `7b`, `14b`, and `DeepSeek-R1-Distill-Qwen-7B` with `<think>` tag stripping and JSON fence peeling).
5. **Closed-Loop GCC Verification & Self-Healing (`src/verification/gcc_verifier.py`)**
   - Compiles candidate patches with GCC (`-fsanitize=address,undefined` or `-fstack-protector-strong -D_FORTIFY_SOURCE=2`), runs static post-patch sink verification and dynamic exploit neutralization tests, and feeds compiler diagnostics back into a self-healing retry loop.
6. **Interactive FastAPI Web Dashboard (`src/web/server.py`)**
   - Live single-page dark-mode interface featuring preset vulnerable C samples, AST mitigation inspection, MITRE hierarchy mapping, BM25 evidence retrieval, multi-model reasoning selection, and Step 5 GCC patch verification.

---

## Empirical Highlights

- **CWE Attribution (RQ1, 20 vulnerable Big-Vul samples)**: **95.0%** Top-1 accuracy (Macro-F1: **0.9737**).
- **Retrieval Quality (RQ2, 20 vulnerable samples on 72-item KB)**: **95.0%** HitRate@5 and **0.9500** MRR with Hierarchical CWE Boosting (vs. 0.8667 exact MRR for Plain BM25).
- **Patched Code False Positive Rate Reduction (RQ3/RQ4, 40-sample Big-Vul benchmark, `qwen2.5-coder:3b`)**: Patched FPR reduced from **90.0%** (Phase 3.1 baseline) to **20.0%** (80.0% True Negative Rate) in `data/evaluation/results/phase3_2/evaluation_summary.json`, with **100.0%** CWE attribution on true positives.
- **Automated Test Suite**: **84/84 tests passing** (`pytest tests/`).

---

## Getting Started

### Prerequisites
- Python 3.10+
- GCC (`gcc`) for Step 5 patch verification
- [Ollama](https://ollama.com/) running locally (`http://localhost:11434`) with a local code model, e.g.:
  ```bash
  ollama pull qwen2.5-coder:3b
  ```

### Installation

```bash
git clone git@github.com:abing-IO/VulnSight.git
cd VulnSight
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Quick Usage

1. **Run the Automated Test Suite**:
   ```bash
   pytest tests/ -v
   ```

2. **Run Standalone CWE & Mitigation Analysis**:
   ```bash
   python -m src.analysis.predict_cwe demo_samples/fresh_ping_utility.c
   python -m src.analysis.predict_cwe demo_samples/fresh_packet_parser.c
   ```

3. **Run the Full End-to-End CLI Pipeline** (requires Ollama running):
   ```bash
   python complete_demo.py demo_samples/fresh_ping_utility.c
   ```

4. **Launch the Interactive FastAPI Web Dashboard**:
   ```bash
   python -m src.web.server
   # Open http://localhost:8000 in your browser
   ```

---

## Dataset Note

Large raw Big-Vul CSV/Parquet dataset dumps (`data/raw/*.csv`, `data/raw/*.parquet`) are excluded from version control via `.gitignore` due to GitHub file size limits. The curated 40-sample benchmark (`data/evaluation/dataset.jsonl`), knowledge bases (`data/knowledge_base/`), and evaluation results (`data/evaluation/results/`) are included directly in the repository.
