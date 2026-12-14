#!/usr/bin/env python3
"""
Direct test of CWE prediction function
"""

import sys
sys.path.insert(0, '/home/abing/Disk E/projects/Final Year Project/cve-cwe-rag/src')

from analysis.predict_cwe import predict_cwe_from_code
import json

# Read the test file
with open('../test_vulnerable_code.c', 'r') as f:
    source_code = f.read()

# Get predictions
predictions = predict_cwe_from_code(source_code, '.c')

# Print results
print("CWE Predictions:")
print("=" * 50)
for i, pred in enumerate(predictions[:5], 1):
    print(f"{i}. {pred['cwe_id']}: {pred['cwe_name']}")
    print(f"   Confidence: {pred['confidence']:.3f}")
    print(f"   Explanation: {pred['explanation']}")
    print()

# Save to file
result = {
    "file_path": "../test_vulnerable_code.c",
    "file_extension": ".c",
    "source_code_length": len(source_code),
    "predicted_cwes": predictions,
    "top_prediction": predictions[0] if predictions else None,
}

with open('data/analysis/cwe_prediction_direct.json', 'w') as f:
    json.dump(result, f, indent=2)

print(f"Results saved to data/analysis/cwe_prediction_direct.json")