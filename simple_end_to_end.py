#!/usr/bin/env python3
"""
Simple End-to-End Demo using direct function calls
"""

import sys
import json
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent / 'src'))

# Import our components
from analysis.predict_cwe import predict_cwe_from_code
from retrieval.bm25_retrieval import build_retrieval_query
from reasoning.knowledge_reasoning import load_knowledge_base, retrieve_relevant_knowledge, generate_explanation_with_knowledge

def main():
    if len(sys.argv) < 2:
        print("Usage: python simple_end_to_end.py <source_code_file>")
        sys.exit(1)
    
    source_file = Path(sys.argv[1])
    if not source_file.exists():
        print(f"Error: Source file '{source_file}' not found")
        sys.exit(1)
    
    print("=" * 60)
    print("DYNAMIC END-TO-END DEMONSTRATION")
    print("Source Code → CWE Prediction → Dynamic BM25 Retrieval → Explanation")
    print("=" * 60)
    
    # Read source code
    source_code = source_file.read_text(encoding='utf-8')
    file_extension = source_file.suffix
    
    print(f"\nAnalyzing: {source_file}")
    print(f"File type: {file_extension}")
    print(f"Size: {len(source_code)} characters")
    
    # Step 1: CWE Prediction
    print("\n" + "-" * 40)
    print("STEP 1: CWE PREDICTION")
    print("-" * 40)
    
    predictions = predict_cwe_from_code(source_code, file_extension)
    
    if not predictions:
        print("No CWE predictions found")
        return
    
    print(f"Found {len(predictions)} potential CWE matches:")
    for i, pred in enumerate(predictions[:3], 1):
        print(f"{i}. {pred['cwe_id']}: {pred['cwe_name']}")
        print(f"   Confidence: {pred['confidence']:.3f}")
        print(f"   Explanation: {pred['explanation']}")
        print(f"   Patterns: {', '.join(pred.get('matched_patterns', []))}")
        print()
    
    # Step 2: Load offline knowledge base
    print("-" * 40)
    print("STEP 2: OFFLINE KNOWLEDGE BASE")
    print("-" * 40)
    
    kb_path = Path("data/knowledge_base/knowledge_items.jsonl")
    if not kb_path.exists():
        # Try relative to script dir
        kb_path = Path(__file__).parent / "data" / "knowledge_base" / "knowledge_items.jsonl"
        
    if not kb_path.exists():
        print(f"Error: Offline knowledge base not found at {kb_path}")
        sys.exit(1)
        
    knowledge_items, _ = load_knowledge_base(kb_path)
    print(f"Loaded {len(knowledge_items)} offline vulnerability knowledge items from: {kb_path}")
    
    # Step 3: Dynamic BM25 Knowledge Retrieval with CWE Filtering/Boosting
    print("-" * 40)
    print("STEP 3: DYNAMIC BM25 RETRIEVAL (CWE-AWARE)")
    print("-" * 40)
    
    query = build_retrieval_query(source_code, predictions)
    print(f"Generated Dynamic Query:\n  '{query[:90]}...'")
    
    relevant_knowledge = retrieve_relevant_knowledge(
        cwe_or_predictions=predictions,
        kb_path=kb_path,
        source_code=source_code,
        top_k=5,
        cwe_filter=False,
        cwe_boost_weight=1.5
    )
    
    print(f"\nRetrieved {len(relevant_knowledge)} knowledge items ranked by BM25 + CWE boost:")
    for item in relevant_knowledge:
        print(f"  • Rank {item.get('rank')}: {item.get('cve_id')} [{item.get('cwe', {}).get('id', 'N/A')}]")
        print(f"    Relevance: {item.get('relevance_score'):.4f} (Raw BM25: {item.get('raw_bm25_score'):.4f}, Boost: {item.get('cwe_boost'):.2f}x)")
        print(f"    Abstract Cause: {item.get('vulnerability_causes', {}).get('abstract_cause', 'N/A')[:80]}")
    
    # Step 4: Generate explanation
    print("\n" + "-" * 40)
    print("STEP 4: KNOWLEDGE-AUGMENTED EXPLANATION")
    print("-" * 40)
    
    explanation = generate_explanation_with_knowledge(
        source_code=source_code,
        predicted_cwe=predictions,
        knowledge_items=relevant_knowledge,
        raise_on_error=False
    )
    
    # Display explanation
    print("\nEXPLANATION RESULTS:")
    print("=" * 50)
    
    detection = explanation.get('detection_result', {})
    cwe_class = explanation.get('cwe_classification', {})
    vuln_expl = explanation.get('vulnerability_explanation', {})
    fix_rec = explanation.get('fixing_recommendations', {})
    knowledge_aug = explanation.get('knowledge_augmentation', {})
    
    print(f"DETECTION: {'VULNERABLE' if detection.get('vulnerable') else 'SECURE'}")
    print(f"Method: {detection.get('detection_method', 'N/A')}")
    print(f"Confidence: {detection.get('confidence', 0):.3f}")
    print()
    
    print(f"CWE CLASSIFICATION:")
    print(f"  Primary: {cwe_class.get('primary_cwe', 'N/A')} ({cwe_class.get('cwe_name', 'N/A')})")
    print(f"  Confidence: {cwe_class.get('confidence', 0):.3f}")
    if cwe_class.get('justification'):
        print(f"  Justification: {cwe_class.get('justification')}")
    print()
    
    print(f"VULNERABILITY EXPLANATION:")
    print(f"  Root Cause: {vuln_expl.get('root_cause', 'N/A')}")
    print(f"  Triggering Condition: {vuln_expl.get('triggering_condition', 'N/A')}")
    print(f"  Impact: {vuln_expl.get('impact', 'N/A')}")
    
    # Grounded Source Code Observations
    source_obs = vuln_expl.get('source_code_observations', {})
    if source_obs:
        print(f"\n[SOURCE CODE OBSERVATIONS]")
        if source_obs.get('vulnerable_functions_or_buffers'):
            print(f"  • Constructs: {', '.join(source_obs.get('vulnerable_functions_or_buffers', []))}")
        if source_obs.get('missing_checks'):
            print(f"  • Missing Checks: {source_obs.get('missing_checks')}")
        if source_obs.get('execution_flow'):
            print(f"  • Execution Flow: {source_obs.get('execution_flow')}")
            
    # Grounded Historical Evidence Analysis
    evidence_analysis = vuln_expl.get('retrieved_evidence_analysis', [])
    if evidence_analysis:
        print(f"\n[RETRIEVED HISTORICAL EVIDENCE ANALYSIS]")
        for ev in evidence_analysis:
            cve_id = ev.get('cve_id', 'Unknown')
            relevance = ev.get('relevance_explanation', '')
            verified = " (Verified in KB)" if ev.get('verified_in_retrieval') else ""
            print(f"  • {cve_id}{verified}: {relevance}")
    print()
    
    print(f"KNOWLEDGE AUGMENTATION:")
    print(f"  Similar Vulnerabilities Found: {vuln_expl.get('context_from_knowledge', {}).get('similar_vulnerabilities_found', 0)}")
    print(f"  Knowledge Sources: {', '.join(vuln_expl.get('context_from_knowledge', {}).get('knowledge_sources', []))}")
    print(f"  Knowledge Items Used: {knowledge_aug.get('knowledge_items_used', 0)}")
    print()
    
    print(f"FIXING RECOMMENDATIONS:")
    print(f"  General Advice: {fix_rec.get('general_advice', 'N/A')}")
    practices = fix_rec.get('specific_practices', [])
    if practices:
        print("  Specific Practices:")
        for practice in practices[:3]:
            print(f"    • {practice}")
    safe_alts = fix_rec.get('safe_alternatives', [])
    if safe_alts:
        print("  Safe Alternatives:")
        for alt in safe_alts[:3]:
            print(f"    • {alt}")
    
    # Save explanation
    output_path = Path("data/reasoning/demo_explanation.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(explanation, f, indent=2)
    
    print(f"\nExplanation saved to: {output_path}")
    print("\n" + "=" * 60)
    print("DEMONSTRATION COMPLETE")
    print("=" * 60)

if __name__ == "__main__":
    main()