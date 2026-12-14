# Graph Report - cve-cwe-rag  (2026-08-25)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 89 nodes · 122 edges · 9 communities
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 3 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- extract_knowledge.py
- retrieve_relevant_knowledge
- extract_cve_info
- analyze_file
- fetch
- search_knowledge_base
- run_pipeline
- run_command
- run_step

## God Nodes (most connected - your core abstractions)
1. `extract_knowledge_from_cves()` - 7 edges
2. `retrieve_relevant_knowledge()` - 7 edges
3. `reason()` - 6 edges
4. `analyze_file()` - 6 edges
5. `fetch()` - 6 edges
6. `search_knowledge_base()` - 6 edges
7. `extract()` - 5 edges
8. `validate_and_build_knowledge_item()` - 5 edges
9. `generate_explanation_with_knowledge()` - 5 edges
10. `load_knowledge_base()` - 5 edges

## Surprising Connections (you probably didn't know these)
- `main()` --calls--> `predict_cwe_from_code()`  [INFERRED]
  simple_end_to_end.py → src/analysis/predict_cwe.py
- `main()` --calls--> `generate_explanation_with_knowledge()`  [INFERRED]
  simple_end_to_end.py → src/reasoning/knowledge_reasoning.py
- `main()` --calls--> `retrieve_relevant_knowledge()`  [INFERRED]
  simple_end_to_end.py → src/reasoning/knowledge_reasoning.py

## Import Cycles
- None detected.

## Communities (9 total, 0 thin omitted)

### Community 0 - "extract_knowledge.py"
Cohesion: 0.19
Nodes (15): call_ollama(), create_knowledge_extraction_prompt(), _ensure_string(), extract(), extract_knowledge_from_cves(), Any, command, Path (+7 more)

### Community 1 - "retrieve_relevant_knowledge"
Cohesion: 0.24
Nodes (12): main(), generate_explanation_with_knowledge(), load_knowledge_base(), Any, command, Path, Load knowledge base from JSONL file Args: kb_path: Path to knowledge base JSONL…, Generate knowledge-augmented explanation for source code vulnerability (+4 more)

### Community 2 - "extract_cve_info"
Cohesion: 0.24
Nodes (11): extract_cve_info(), extract_cvss_info(), process(), process_cves(), Any, command, Path, Process raw CVE data and save structured version Args: input_path: Path to raw… (+3 more)

### Community 3 - "analyze_file"
Cohesion: 0.25
Nodes (9): analyze_file(), predict(), predict_cwe_from_code(), Any, command, Path, Predict likely CWE(s) from source code using rule-based matching Args:…, Analyze a source code file for potential CWEs Args: file_path: Path to source… (+1 more)

### Community 4 - "fetch"
Cohesion: 0.29
Nodes (9): fetch(), fetch_cves_by_cwe(), Any, command, Path, Save raw CVE data to JSON file, Fetch CVE data from NVD API for specified CWEs, Fetch CVE data for specific CWE IDs from NVD API Args: cwe_ids: List of CWE… (+1 more)

### Community 5 - "search_knowledge_base"
Cohesion: 0.31
Nodes (9): load_knowledge_base(), Any, command, Path, Search the vulnerability knowledge base using BM25 retrieval, Load knowledge base from JSONL file and prepare for BM25 Args: kb_path: Path to…, Search knowledge base using BM25 Args: query: Search query string kb_path: Path…, search() (+1 more)

### Community 6 - "run_pipeline"
Cohesion: 0.32
Nodes (7): display_results(), command, Run a command and return success status Args: cmd: Command to run as list…, Display results in a formatted panel Args: step: Step name data: Data to…, Run the complete end-to-end pipeline: Source Code → CWE Prediction → CVEs →…, run_command(), run_pipeline()

### Community 7 - "run_command"
Cohesion: 0.67
Nodes (3): main(), Run a command and return success, run_command()

### Community 8 - "run_step"
Cohesion: 0.67
Nodes (3): main(), Run a command and return success, run_step()

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `main()` connect `retrieve_relevant_knowledge` to `analyze_file`?**
  _High betweenness centrality (0.039) - this node is a cross-community bridge._
- **Why does `predict_cwe_from_code()` connect `analyze_file` to `retrieve_relevant_knowledge`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._