#!/usr/bin/env python3
"""
Simple End-to-End Pipeline Demo
Direct subprocess calls to avoid module import issues
"""

import json
import subprocess
import sys
from pathlib import Path

def run_step(description, command):
    """Run a command and return success"""
    print(f"\n{description}")
    print("-" * len(description))
    try:
        result = subprocess.run(command, capture_output=True, text=True, cwd=Path(__file__).parent)
        if result.returncode == 0:
            print("✓ SUCCESS")
            if result.stdout.strip():
                print(result.stdout)
            return True
        else:
            print("✗ FAILED")
            if result.stderr.strip():
                print(f"Error: {result.stderr}")
            return False
    except Exception as e:
        print(f"✗ EXCEPTION: {e}")
        return False

def main():
    if len(sys.argv) < 2:
        print("Usage: python simple_demo.py <source_code_file>")
        sys.exit(1)
    
    source_file = Path(sys.argv[1]).resolve()
    if not source_file.exists():
        print(f"Error: Source file '{source_file}' not found")
        sys.exit(1)
    
    print("=" * 60)
    print("END-TO-END VULNERABILITY ANALYSIS PIPELINE")
    print("Source Code → CWE Prediction → CVEs → Knowledge → Explanation")
    print("=" * 60)
    print(f"Analyzing: {source_file}")
    
    # Setup paths
    project_root = Path(__file__).parent
    data_raw = project_root / "data" / "raw"
    data_processed = project_root / "data" / "processed"
    data_kb = project_root / "data" / "knowledge_base"
    data_analysis = project_root / "data" / "analysis"
    data_reasoning = project_root / "data" / "reasoning"
    
    for directory in [data_raw, data_processed, data_kb, data_analysis, data_reasoning]:
        directory.mkdir(parents=True, exist_ok=True)
    
    # Step 1: CWE Prediction
    prediction_file = data_analysis / "cwe_prediction.json"
    step1_cmd = [
        sys.executable, "src/analysis/predict_cwe.py",
        "predict", str(source_file),
        "--top-k", "3",
        "--output-file", str(prediction_file)
    ]
    
    if not run_step("Step 1: CWE Prediction from Source Code", step1_cmd):
        print("\nPipeline failed at CWE prediction step")
        sys.exit(1)
    
    # Extract top predicted CWE
    try:
        with open(prediction_file, 'r') as f:
            pred_data = json.load(f)
        
        top_cwe = None
        if pred_data.get("top_prediction"):
            top_cwe = pred_data["top_prediction"]["cwe_id"]
        elif pred_data.get("predicted_cwes"):
            top_cwe = pred_data["predicted_cwes"][0]["cwe_id"]
        
        if not top_cwe:
            print("\nNo CWE predicted - cannot continue pipeline")
            sys.exit(1)
            
        print(f"\nPredicted CWE: {top_cwe}")
        
    except Exception as e:
        print(f"\nError reading prediction results: {e}")
        sys.exit(1)
    
    # Step 2: Fetch CVEs for Predicted CWE
    nvd_file = data_raw / f"nvd_cves_{top_cwe}.json"
    step2_cmd = [
        sys.executable, "-m", "src.ingestion.fetch_nvd",
        "--cwe-list", top_cwe,
        "--limit", "10",
        "--output", str(nvd_file)
    ]
    
    if not run_step(f"Step 2: Fetching CVEs for {top_cwe}", step2_cmd):
        print("\nWarning: NVD fetch failed - checking for existing data")
        # Check if we have existing data
        existing_files = list(data_raw.glob("nvd_cves_*.json"))
        if not existing_files:
            print("Error: No NVD data available")
            sys.exit(1)
        nvd_file = max(existing_files, key=lambda x: x.stat().st_mtime)
        print(f"Using existing data: {nvd_file.name}")
    
    # Step 3: Preprocess CVE Data
    processed_file = data_processed / f"structured_cves_{top_cwe}.json"
    step3_cmd = [
        sys.executable, "-m", "src.preprocessing.process_cve",
        "--input-file", str(nvd_file),
        "--output-file", str(processed_file)
    ]
    
    if not run_step("Step 3: Preprocessing CVE Data", step3_cmd):
        print("\nPipeline failed at preprocessing step")
        sys.exit(1)
    
    # Step 4: Construct Knowledge Base
    kb_file = data_kb / "knowledge_items.jsonl"
    step4_cmd = [
        sys.executable, "-m", "src.knowledge.extract_knowledge",
        "--input-file", str(processed_file),
        "--output-file", str(kb_file)
    ]
    
    if not run_step("Step 4: Constructing Knowledge Base", step4_cmd):
        print("\nPipeline failed at knowledge construction step")
        sys.exit(1)
    
    # Step 5: Generate Explanation
    explanation_file = data_reasoning / f"explanation_{source_file.stem}.json"
    step5_cmd = [
        sys.executable, "-m", "src.reasoning.knowledge_reasoning",
        "reason", str(source_file),
        "--cwe-prediction-file", str(prediction_file),
        "--knowledge-base", str(kb_file),
        "--output-file", str(explanation_file),
        "--top-k", "5"
    ]
    
    if not run_step("Step 5: Generating Knowledge-Augmented Explanation", step5_cmd):
        print("\nPipeline failed at reasoning step")
        sys.exit(1)
    
    # Final Results
    print("\n" + "=" * 60)
    print("PIPELINE COMPLETED SUCCESSFULLY")
    print("=" * 60)
    
    print(f"\nInput: {source_file}")
    print(f"Predicted CWE: {top_cwe}")
    print(f"Knowledge Base: {kb_file}")
    print(f"Final Explanation: {explanation_file}")
    
    # Show brief explanation
    try:
        with open(explanation_file, 'r') as f:
            explanation = json.load(f)
        
        print(f"\nExplanation Summary:")
        print(f"- Detection: {'VULNERABLE' if explanation.get('detection_result', {}).get('vulnerable') else 'SECURE'}")
        print(f"- Primary CWE: {explanation.get('cwe_classification', {}).get('primary_cwe', 'N/A')}")
        print(f"- Confidence: {explanation.get('detection_result', {}).get('confidence', 0):.3f}")
        print(f"- Knowledge Items Used: {explanation.get('knowledge_augmentation', {}).get('knowledge_items_used', 0)}")
        
    except Exception as e:
        print(f"\nCould not read explanation file: {e}")

if __name__ == "__main__":
    main()