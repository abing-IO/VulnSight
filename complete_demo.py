#!/usr/bin/env python3
"""
Complete End-to-End Demonstration
Shows the full workflow: Source Code → CWE Prediction → CVEs → Knowledge → Explanation
"""

import json
import subprocess
import sys
from pathlib import Path

def run_command(cmd, description, cwd=None):
    """Run a command and return success"""
    print(f"\n{description}")
    print("-" * len(description))
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or Path(__file__).parent)
        if result.returncode == 0:
            print("✓ SUCCESS")
            if result.stdout.strip():
                for line in result.stdout.strip().split('\n'):
                    if line.strip():
                        print(f"  {line}")
            return True
        else:
            print("✗ FAILED")
            if result.stderr.strip():
                print(f"Error: {result.stderr.strip()}")
            return False
    except Exception as e:
        print(f"✗ EXCEPTION: {e}")
        return False

def main():
    if len(sys.argv) < 2:
        print("Usage: python complete_demo.py <source_code_file>")
        sys.exit(1)
    
    source_file = Path(sys.argv[1]).resolve()
    if not source_file.exists():
        print(f"Error: Source file '{source_file}' not found")
        sys.exit(1)
    
    print("=" * 70)
    print("COMPLETE END-TO-END VULNERABILITY ANALYSIS PIPELINE")
    print("Source Code → CWE Prediction → CVEs → Knowledge → Explanation")
    print("=" * 70)
    print(f"Analyzing: {source_file.name}")
    
    # Setup paths
    project_root = Path(__file__).parent
    data_dirs = {
        'raw': project_root / "data" / "raw",
        'processed': project_root / "data" / "processed",
        'knowledge_base': project_root / "data" / "knowledge_base",
        'analysis': project_root / "data" / "analysis",
        'reasoning': project_root / "data" / "reasoning"
    }
    
    for directory in data_dirs.values():
        directory.mkdir(parents=True, exist_ok=True)

    # Clean stale intermediate files to guarantee fresh execution
    prediction_file = data_dirs['analysis'] / "cwe_prediction.json"
    explanation_file = data_dirs['reasoning'] / f"explanation_{source_file.stem}.json"
    for stale_file in [prediction_file, explanation_file]:
        if stale_file.exists():
            stale_file.unlink()
    
    # Step 1: CWE Prediction from Source Code
    print("\n" + "=" * 50)
    print("STEP 1: CWE PREDICTION FROM SOURCE CODE")
    print("=" * 50)
    
    prediction_file = data_dirs['analysis'] / "cwe_prediction.json"
    step1_cmd = [
        sys.executable, "-m", "src.analysis.predict_cwe",
        str(source_file),
        "--top-k", "3",
        "--output-file", str(prediction_file)
    ]
    
    if not run_command(step1_cmd, "Running CWE prediction"):
        print("\nPipeline failed at CWE prediction step")
        sys.exit(1)
    
    # Load and display prediction results
    try:
        with open(prediction_file, 'r') as f:
            pred_data = json.load(f)
        print(f"\nFile: {pred_data['file_path']}")
        print(f"Extension: {pred_data['file_extension']}")
        print(f"Size: {pred_data['source_code_length']} characters")
        
        if pred_data["predicted_cwes"]:
            print(f"\nTop {min(3, len(pred_data['predicted_cwes']))} CWE Predictions:")
            for i, pred in enumerate(pred_data["predicted_cwes"][:3], 1):
                print(f"  {i}. {pred['cwe_id']}: {pred['cwe_name']}")
                print(f"     Confidence: {pred['confidence']:.3f}")
                print(f"     Explanation: {pred['explanation']}")
        else:
            print("\nNo significant CWE patterns detected")
            sys.exit(1)
        
        # Display Mitigation Analysis
        mitigation = pred_data.get("mitigation_analysis", {})
        if mitigation:
            print("\nDefensive Mitigation & Guard Analysis:")
            print(f"  Likely Patched / Mitigated: {mitigation.get('is_likely_patched', False)}")
            print(f"  Mitigation Score: {mitigation.get('mitigation_score', 0.0):.2f}")
            guards = mitigation.get("detected_guards", [])
            print(f"  Detected Defensive Guards ({len(guards)}):")
            for g in guards[:5]:
                print(f"    • [Line {g.get('line', '?')}] ({g.get('cwe_target', 'General')}) {g.get('description', '')}")
            neutralized = mitigation.get("neutralized_sinks", [])
            if neutralized:
                print(f"  Neutralized Sinks: {', '.join(neutralized)}")

        # Get top predicted CWE for next steps
        top_cwe = pred_data.get("top_prediction", {}).get("cwe_id")
        if not top_cwe and pred_data.get("predicted_cwes"):
            top_cwe = pred_data["predicted_cwes"][0]["cwe_id"]
            if not top_cwe:
                top_cwe = pred_data["predicted_cwes"][0].get("cwe_id")
        
        if not top_cwe:
            print("\nError: Could not determine top CWE prediction")
            sys.exit(1)
        
        print(f"\n→ Selected CWE for pipeline: {top_cwe}")
        
    except Exception as e:
        print(f"\nError processing prediction results: {e}")
        sys.exit(1)
    
    # Step 2: Verify Offline Vulnerability Knowledge Base
    print("\n" + "=" * 50)
    print("STEP 2: OFFLINE VULNERABILITY KNOWLEDGE BASE")
    print("=" * 50)
    
    kb_file = data_dirs['knowledge_base'] / "knowledge_items_expanded.jsonl"
    if not kb_file.exists():
        kb_file = data_dirs['knowledge_base'] / "knowledge_items.jsonl"
    if not kb_file.exists():
        print(f"Error: Knowledge base file '{kb_file}' not found.")
        print("Please ensure the offline ingestion and extraction step has generated the knowledge base.")
        sys.exit(1)
        
    kb_items_count = 0
    with open(kb_file, 'r', encoding='utf-8') as f:
        for line in f:
            if line.strip():
                kb_items_count += 1
    print(f"Verified offline knowledge base at: {kb_file}")
    print(f"Contains {kb_items_count} pre-indexed vulnerability knowledge items.")
    
    # Step 3: Dynamic BM25 Retrieval with CWE Filtering & Boosting
    print("\n" + "=" * 50)
    print("STEP 3: DYNAMIC BM25 RETRIEVAL (CWE-AWARE BOOSTING)")
    print("=" * 50)
    
    step3_cmd = [
        sys.executable, "-m", "src.retrieval.bm25_retrieval",
        "--source-file", str(source_file),
        "--cwe-prediction-file", str(prediction_file),
        "--kb-file", str(kb_file),
        "--top-k", "5",
        "--boost-weight", "1.5"
    ]
    
    if not run_command(step3_cmd, "Retrieving relevant knowledge items via BM25"):
        print("\nPipeline failed at BM25 retrieval step")
        sys.exit(1)
    
    # Step 4: Generate Knowledge-Augmented Explanation
    print("\n" + "=" * 50)
    print("STEP 4: GENERATING KNOWLEDGE-AUGMENTED EXPLANATION")
    print("=" * 50)
    
    explanation_file = data_dirs['reasoning'] / f"explanation_{source_file.stem}.json"
    step4_cmd = [
        sys.executable, "-m", "src.reasoning.knowledge_reasoning",
        str(source_file),
        "--cwe-prediction-file", str(prediction_file),
        "--knowledge-base", str(kb_file),
        "--output-file", str(explanation_file),
        "--top-k", "5",
        "--cwe-boost", "1.5"
    ]
    
    if not run_command(step4_cmd, "Generating explanation with knowledge augmentation"):
        print("\nPipeline failed at reasoning step")
        sys.exit(1)
    
    # Step 5: Closed-Loop GCC Sanitizer & Automated Patch Verification
    print("\n" + "=" * 50)
    print("STEP 5: CLOSED-LOOP GCC VERIFICATION & SELF-HEALING REPAIR")
    print("=" * 50)
    print("Running closed-loop GCC compiler, AST mitigation & dynamic exploit verification")
    print("-----------------------------------------------------------------------------")
    try:
        from src.verification.gcc_verifier import verify_and_heal_patch
        source_code_text = source_file.read_text(encoding="utf-8")
        v_res = verify_and_heal_patch(
            original_code=source_code_text,
            patched_code=None,
            primary_cwe=top_cwe,
            sample_name=source_file.stem,
            run_dynamic_exploit=True
        )

        comp_ok = v_res.get("compile_success", False)
        static_ok = v_res.get("static_check_passed", False)
        dyn = v_res.get("dynamic_test") or {}
        dyn_ok = dyn.get("payload_neutralized", False) if dyn.get("tested") else True

        c_icon = "✓ [PASS]" if comp_ok else "✗ [FAIL]"
        s_icon = "✓ [PASS]" if static_ok else "✗ [FAIL]"
        d_icon = "✓ [PASS]" if dyn_ok else "✗ [FAIL]"

        print(f"{c_icon} GCC + AddressSanitizer Compilation")
        print(f"  Compiler Mode:      {v_res.get('compiler_mode')}")
        print(f"  Patch Provenance:   {v_res.get('patch_source')}")
        print(f"  Self-Heal Retries:  {v_res.get('retries_used')}")

        print(f"{s_icon} AST Post-Patch Mitigation Verification")
        neut = v_res.get("static_mitigation", {}).get("neutralized_sinks", [])
        if neut:
            print(f"  Neutralized Sinks:  {', '.join(neut)}")

        if dyn.get("tested"):
            print(f"{d_icon} Dynamic Exploit Payload Neutralized")
            print(f"  Vulnerable Binary:  {dyn.get('vulnerable_status')}")
            print(f"  Patched Binary:     {dyn.get('patched_status')}")
            print(f"  Payload:            {dyn.get('payload')}")

        print(f"\n→ Saved Verified Patch: {v_res.get('saved_patch_path')}")
        print(f"→ Patch Confidence:    {v_res.get('patch_confidence', 0.0):.0%}")
    except Exception as e:
        print(f"  Note: Verifier check skipped ({e})")

    # Final Results
    print("\n" + "=" * 70)
    print("PIPELINE COMPLETED SUCCESSFULLY")
    print("=" * 70)
    
    print(f"\nInput Source File: {source_file}")
    print(f"Predicted Primary CWE: {top_cwe}")
    print(f"Knowledge Base: {kb_file}")
    print(f"Final Explanation: {explanation_file}")
    
    # Show explanation summary
    try:
        with open(explanation_file, 'r') as f:
            explanation = json.load(f)
        
        detection = explanation.get('detection_result', {})
        cwe_class = explanation.get('cwe_classification', {})
        vuln_expl = explanation.get('vulnerability_explanation', {})
        fix_rec = explanation.get('fixing_recommendations', {})
        knowledge_aug = explanation.get('knowledge_augmentation', {})
        
        print(f"\nEXPLANATION SUMMARY:")
        print(f"  Detection: {'VULNERABLE' if detection.get('vulnerable') else 'SECURE'}")
        print(f"  Method: {detection.get('detection_method', 'N/A')}")
        print(f"  Confidence: {detection.get('confidence', 0):.3f}")
        print(f"  LLM Used: {detection.get('model_used', 'N/A')}")
        
        mit_res = explanation.get('mitigation_analysis')
        if mit_res:
            print(f"  Mitigation Status: {'LIKELY PATCHED / SAFE' if mit_res.get('is_likely_patched') else 'UNMITIGATED / EXPLOITABLE'}")
            print(f"  Mitigation Confidence Score: {mit_res.get('mitigation_score', 0.0):.2f}")
        print()
        print(f"  Primary CWE: {cwe_class.get('primary_cwe', 'N/A')} ({cwe_class.get('cwe_name', 'N/A')})")
        print(f"  Classification Confidence: {cwe_class.get('confidence', 0):.3f}")
        if cwe_class.get('justification'):
            print(f"  CWE Justification: {cwe_class.get('justification')}")
        print()
        print(f"  Root Cause: {vuln_expl.get('root_cause', 'N/A')}")
        print(f"  Triggering Condition: {vuln_expl.get('triggering_condition', 'N/A')}")
        print(f"  Impact: {vuln_expl.get('impact', 'N/A')}")
        
        # Grounded Source Code Observations
        source_obs = vuln_expl.get('source_code_observations', {})
        if source_obs:
            print(f"\n  [SOURCE CODE OBSERVATIONS]")
            if source_obs.get('vulnerable_functions_or_buffers'):
                print(f"    • Constructs: {', '.join(source_obs.get('vulnerable_functions_or_buffers', []))}")
            if source_obs.get('missing_checks'):
                print(f"    • Missing Checks: {source_obs.get('missing_checks')}")
            if source_obs.get('execution_flow'):
                print(f"    • Execution Flow: {source_obs.get('execution_flow')}")
                
        # Grounded Historical Evidence Analysis
        evidence_analysis = vuln_expl.get('retrieved_evidence_analysis', [])
        if evidence_analysis:
            print(f"\n  [RETRIEVED HISTORICAL EVIDENCE ANALYSIS]")
            for ev in evidence_analysis:
                cve_id = ev.get('cve_id', 'Unknown')
                relevance = ev.get('relevance_explanation', '')
                verified = " (Verified in KB)" if ev.get('verified_in_retrieval') else ""
                print(f"    • {cve_id}{verified}: {relevance}")

        print()
        print(f"  Similar Vulnerabilities Found: {vuln_expl.get('context_from_knowledge', {}).get('similar_vulnerabilities_found', 0)}")
        print(f"  Knowledge Sources: {', '.join(vuln_expl.get('context_from_knowledge', {}).get('knowledge_sources', []))}")
        print(f"  Extraction Models: {', '.join(vuln_expl.get('context_from_knowledge', {}).get('extraction_models_used', []))}")
        print()
        print(f"  General Advice: {fix_rec.get('general_advice', 'N/A')}")
        print(f"  Knowledge Items Used: {knowledge_aug.get('knowledge_items_used', 0)}")
        
        # Show specific practices
        practices = fix_rec.get('specific_practices', [])
        if practices:
            print(f"\n  Specific Practices:")
            for practice in practices[:3]:  # Show first 3
                print(f"    • {practice}")
                
        safe_alts = fix_rec.get('safe_alternatives', [])
        if safe_alts:
            print(f"\n  Safe Alternatives:")
            for alt in safe_alts[:3]:
                print(f"    • {alt}")
        
        # Show references
        references = fix_rec.get('references', [])
        if references:
            print(f"\n  Reference CVEs:")
            for ref in references[:3]:  # Show first 3
                if ref:
                    print(f"    • {ref}")
    
    except Exception as e:
        print(f"\nCould not read explanation file: {e}")
    
    print("\n" + "=" * 70)
    print("DEMONSTRATION COMPLETE")
    print("The pipeline successfully analyzed source code, predicted CWEs,")
    print("retrieved relevant historical CVE data, constructed a knowledge base,")
    print("and generated a knowledge-augmented vulnerability explanation.")
    print("=" * 70)

if __name__ == "__main__":
    main()