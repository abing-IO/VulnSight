#!/usr/bin/env python3
"""
LLM-based Knowledge Extraction Step
Creates vulnerability knowledge items from processed CVE data using an LLM (via Ollama).
Only derives knowledge fields; deterministic fields are set from input.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any
import typer
from tqdm import tqdm
import requests

app = typer.Typer()

# Ollama API configuration
OLLAMA_API_BASE = "http://localhost:11434/api/generate"
# Default model; can be overridden via CLI
DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:3b"


def call_ollama(prompt: str, model: str = DEFAULT_OLLAMA_MODEL, temperature: float = 0.1) -> str:
    """
    Call the Ollama API to generate a JSON response from the LLM.
    Requests formatted JSON output via the 'format' parameter.
    """
    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "format": "json",  # Request JSON-formatted output
        "options": {
            "temperature": temperature,
        }
    }
    try:
        response = requests.post(OLLAMA_API_BASE, json=payload, timeout=60)
        response.raise_for_status()
        result = response.json()
        # The 'response' field contains the JSON string when format="json" is used
        return result.get("response", "")
    except requests.exceptions.RequestException as e:
        typer.echo(f"Error calling Ollama API: {e}")
        raise  # Re-raise to fail clearly


def create_knowledge_extraction_prompt(cve_data: Dict[str, Any]) -> str:
    """
    Create a prompt for the LLM to derive knowledge fields from CVE data.
    The LLM should ONLY generate the derived knowledge fields (functional_semantics,
    vulnerability_causes, fixing_solution, code_samples, knowledge_abstraction, and
    metadata.tags + metadata.confidence_score).
    Determinitive fields (knowledge_id, cve_id, etc.) will be set from input.
    The LLM must distinguish between:
      - information directly supported by the provided CVE data
      - conservative inference from the provided description
      - insufficient evidence
    and mark insufficient evidence appropriately (empty string or a note string).
    """
    # Extract the relevant fields from cve_data for the prompt (for context only)
    cve_id = cve_data.get("cve_id", "")
    description = cve_data.get("description", "")
    references = cve_data.get("references", [])
    cvss = cve_data.get("cvss", {})
    cwe_info = cve_data.get("cwe", {})
    affected_products = cve_data.get("affected_products", [])

    # Build the prompt
    prompt = f"""
You are an expert in software vulnerability analysis. Your task is to derive structured vulnerability knowledge from the provided CVE record.
You must output a JSON object containing ONLY the following fields (which will be combined with deterministic fields from the input):
- functional_semantics (with abstract_purpose and detailed_behavior)
- vulnerability_causes (with triggering_action, abstract_cause, detailed_cause)
- fixing_solution (with general_solution, patch_description, code_change_pattern)
- code_samples (with vulnerable_code_snippet, patched_code_snippet, note)
- knowledge_abstraction (with abstraction_level and abstraction_notes)
- metadata (with tags and confidence_score)

You MUST NOT generate or modify any deterministic fields (knowledge_id, cve_id, cve_description, cve_references, cvss, cwe, affected_products, source, extraction_date, llm_model_used).
These will be set by the system from the input data.

Use ONLY the information provided in the CVE data. If information is not present or cannot be inferred with confidence, use an empty string or a note like "Insufficient evidence in provided CVE data to determine [field]".
Do not hallucinate or invent details that are not supported by the provided data.

For each section, distinguish between:
1. Information directly supported by the provided CVE data (e.g., explicit mentions in the description or references).
2. Conservative inference from the provided description (only if the description strongly implies something without explicit unsupported claims).
3. Insufficient evidence (when the data does not support a claim).

# KNOWLEDGE SCHEMA FOR DERIVED FIELDS
{{
  "functional_semantics": {{
    "abstract_purpose": "string - high-level summary of what the code intends to do",
    "detailed_behavior": "string - detailed description of the code's behavior and execution flow"
  }},
  "vulnerability_causes": {{
    "triggering_action": "string - the specific code action that triggers the vulnerability",
    "abstract_cause": "string - brief summary of the root cause",
    "detailed_cause": "string - detailed explanation of the vulnerability mechanism"
  }},
  "fixing_solution": {{
    "general_solution": "string - generalized description of how the vulnerability is fixed",
    "patch_description": "string - description of the specific patch applied (if available)",
    "code_change_pattern": "string - pattern of code change (e.g., 'added null check', 'removed unsafe function call')"
  }},
  "code_samples": {{
    "vulnerable_code_snippet": "string - representative vulnerable code (if available and shareable)",
    "patched_code_snippet": "string - representative patched code (if available and shareable),
    "note": "string - indicates if code samples are available, redacted, or unavailable"
  }},
  "knowledge_abstraction": {{
    "abstraction_level": "string - e.g., 'high', 'medium', 'low' indicating how generalized the knowledge is",
    "abstraction_notes": "string - notes on what was abstracted (e.g., 'variable names generalized', 'specific function calls replaced with generic patterns')"
  }},
  "metadata": {{
    "tags": ["string"] // additional keywords for retrieval,
    "confidence_score": "number (0.0-1.0) - confidence in extraction quality
  }}
}}

# CVE DATA FOR CONTEXT (DO NOT MODIFY THESE FIELDS)
CVE ID: {cve_id}
Description: {description}
References: {json.dumps(references)}
CVSS: {json.dumps(cvss)}
CWE: {json.dumps(cwe_info)}
Affected Products: {json.dumps(affected_products)}

# INSTRUCTIONS FOR DERIVED FIELDS
You MUST include ALL of the following fields in your JSON output. If a field cannot be determined, set its value to an empty string or a note as appropriate, but do not omit the field.

1. functional_semantics:
   - abstract_purpose: What is the high-level purpose of the affected component?
   - detailed_behavior: How does the component behave in normal operation? Focus on what the code does, not the vulnerability.
   - Base on description and references; if unclear, use insufficient evidence.

2. vulnerability_causes:
   - triggering_action: What specific action or input triggers the vulnerability?
   - abstract_cause: Brief root cause (e.g., "Missing bounds check").
   - detailed_cause: Explain the mechanism step-by-step using only what is supported.
   - If the description does not specify the exact mechanism, mark as insufficient evidence.

3. fixing_solution:
   - general_solution: How is this type of vulnerability generally fixed?
   - patch_description: If references indicate a specific patch, describe it concisely.
   - code_change_pattern: What is the typical code change (e.g., "added input validation")?
   - If patch details are unavailable, mark patch_description and code_change_pattern as insufficient evidence.

4. code_samples:
   - Only provide snippets if the references or description include shareable code.
   - Otherwise, set snippets to empty string and note: "Insufficient evidence in provided CVE data to determine code samples".

5. knowledge_abstraction:
   - abstraction_level: How generalized is the knowledge? (high, medium, low)
   - abstraction_notes: What was generalized (e.g., "variable names generalized")?

6. metadata:
   - tags: Extract relevant keywords from description, CWE, etc.
   - confidence_score: Your confidence in the extraction (0.0 to 1.0) based on the clarity and completeness of the source data.

# OUTPUT
Output ONLY the JSON object with the derived fields. Do not include any other text.
""".strip()

    return prompt


def _ensure_string(value: Any) -> str:
    """
    Convert a value to string for schema compliance.
    None -> empty string.
    String -> itself.
    Other types -> string representation (but we expect only string or null).
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    # For safety, convert to string (should not happen for our fields)
    return str(value)


def validate_and_build_knowledge_item(
    cve_data: Dict[str, Any],
    llm_output: Dict[str, Any],
    model: str
) -> Dict[str, Any]:
    """
    Validate the LLM output structure and build the full knowledge item.
    Overwrites deterministic fields from input and sets system metadata.
    """
    # Define expected structure of LLM output (derived fields)
    expected_derived = {
        "functional_semantics": dict,
        "vulnerability_causes": dict,
        "fixing_solution": dict,
        "code_samples": dict,
        "knowledge_abstraction": dict,
        "metadata": dict,
    }

    # Validate that LLM output is a dict and contains all expected keys
    if not isinstance(llm_output, dict):
        raise ValueError("LLM output is not a JSON object")

    missing_keys = [key for key in expected_derived if key not in llm_output]
    if missing_keys:
        # Include the LLM output in the error for debugging
        raise ValueError(f"LLM output missing required derived fields: {missing_keys}. LLM output: {json.dumps(llm_output)}")

    # Validate types of top-level fields
    for key, expected_type in expected_derived.items():
        if not isinstance(llm_output[key], expected_type):
            raise ValueError(
                f"LLM output field '{key}' has incorrect type. "
                f"Expected {expected_type.__name__}, got {type(llm_output[key]).__name__}"
            )

    # Validate nested structure and coerce null strings to empty strings
    # functional_semantics
    fs = llm_output["functional_semantics"]
    fs_abstract = _ensure_string(fs.get("abstract_purpose"))
    fs_detailed = _ensure_string(fs.get("detailed_behavior"))
    if not isinstance(fs_abstract, str) or not isinstance(fs_detailed, str):
        # This should not happen due to _ensure_string, but keep check
        raise ValueError("functional_semantics must contain abstract_purpose and detailed_behavior as strings")
    llm_output["functional_semantics"]["abstract_purpose"] = fs_abstract
    llm_output["functional_semantics"]["detailed_behavior"] = fs_detailed

    # vulnerability_causes
    vc = llm_output["vulnerability_causes"]
    vc_trigger = _ensure_string(vc.get("triggering_action"))
    vc_abstract = _ensure_string(vc.get("abstract_cause"))
    vc_detailed = _ensure_string(vc.get("detailed_cause"))
    if not isinstance(vc_trigger, str) or not isinstance(vc_abstract, str) or not isinstance(vc_detailed, str):
        raise ValueError("vulnerability_causes must contain triggering_action, abstract_cause, detailed_cause as strings")
    llm_output["vulnerability_causes"]["triggering_action"] = vc_trigger
    llm_output["vulnerability_causes"]["abstract_cause"] = vc_abstract
    llm_output["vulnerability_causes"]["detailed_cause"] = vc_detailed

    # fixing_solution
    fix = llm_output["fixing_solution"]
    fix_general = _ensure_string(fix.get("general_solution"))
    fix_patch = _ensure_string(fix.get("patch_description"))
    fix_pattern = _ensure_string(fix.get("code_change_pattern"))
    if not isinstance(fix_general, str) or not isinstance(fix_patch, str) or not isinstance(fix_pattern, str):
        raise ValueError("fixing_solution must contain general_solution, patch_description, code_change_pattern as strings")
    llm_output["fixing_solution"]["general_solution"] = fix_general
    llm_output["fixing_solution"]["patch_description"] = fix_patch
    llm_output["fixing_solution"]["code_change_pattern"] = fix_pattern

    # code_samples
    cs = llm_output["code_samples"]
    cs_vuln = _ensure_string(cs.get("vulnerable_code_snippet"))
    cs_patch = _ensure_string(cs.get("patched_code_snippet"))
    cs_note = _ensure_string(cs.get("note"))
    if not isinstance(cs_vuln, str) or not isinstance(cs_patch, str) or not isinstance(cs_note, str):
        raise ValueError("code_samples must contain vulnerable_code_snippet, patched_code_snippet, note as strings")
    llm_output["code_samples"]["vulnerable_code_snippet"] = cs_vuln
    llm_output["code_samples"]["patched_code_snippet"] = cs_patch
    llm_output["code_samples"]["note"] = cs_note

    # knowledge_abstraction
    ka = llm_output["knowledge_abstraction"]
    ka_level = _ensure_string(ka.get("abstraction_level"))
    ka_notes = _ensure_string(ka.get("abstraction_notes"))
    if not isinstance(ka_level, str) or not isinstance(ka_notes, str):
        raise ValueError("knowledge_abstraction must contain abstraction_level and abstraction_notes as strings")
    llm_output["knowledge_abstraction"]["abstraction_level"] = ka_level
    llm_output["knowledge_abstraction"]["abstraction_notes"] = ka_notes

    # metadata
    meta = llm_output["metadata"]
    tags = meta.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValueError("metadata.tags must be a list of strings")
    confidence = meta.get("confidence_score")
    if not isinstance(confidence, (int, float)) or not (0.0 <= float(confidence) <= 1.0):
        raise ValueError("metadata.confidence_score must be a number between 0.0 and 1.0")

    # Build the full knowledge item
    cve_id = cve_data["cve_id"]
    knowledge_item = {
        "knowledge_id": f"kb_{cve_id.lower()}",
        "cve_id": cve_id,
        "cve_description": cve_data["description"],
        "cve_references": cve_data["references"],
        "cvss": cve_data["cvss"],
        "cwe": cve_data["cwe"],
        "affected_products": cve_data["affected_products"],
        "functional_semantics": llm_output["functional_semantics"],
        "vulnerability_causes": llm_output["vulnerability_causes"],
        "fixing_solution": llm_output["fixing_solution"],
        "code_samples": llm_output["code_samples"],
        "knowledge_abstraction": llm_output["knowledge_abstraction"],
        "metadata": {
            "source": "NVD",
            "extraction_date": datetime.now(timezone.utc).isoformat(),
            "llm_model_used": model,
            "tags": tags,
            "confidence_score": float(confidence),
        }
    }

    return knowledge_item


def extract_knowledge_from_cves(input_path: Path, output_path: Path, model: str = DEFAULT_OLLAMA_MODEL) -> None:
    """
    Extract knowledge items from processed CVE data using an LLM and save as JSONL.
    """
    with open(input_path, 'r') as f:
        cves = json.load(f)

    knowledge_items = []
    for cve_data in tqdm(cves, desc="Creating knowledge items with LLM"):
        try:
            prompt = create_knowledge_extraction_prompt(cve_data)
            llm_response = call_ollama(prompt, model=model)

            # Parse the JSON response (should be valid JSON due to format="json")
            try:
                llm_output = json.loads(llm_response)
            except json.JSONDecodeError as e:
                typer.echo(f"Failed to parse LLM response as JSON: {e}")
                typer.echo(f"LLM response: {llm_response}")
                raise  # Fail clearly

            knowledge_item = validate_and_build_knowledge_item(cve_data, llm_output, model)
            knowledge_items.append(knowledge_item)
        except Exception as e:
            typer.echo(f"Failed to extract knowledge for CVE {cve_data.get('cve_id', 'unknown')}: {e}")
            # According to the user's request, we do NOT fall back to mock. We fail the entire process.
            raise  # Re-raise to stop the process

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        for item in knowledge_items:
            f.write(json.dumps(item) + '\n')

    typer.echo(f"Created {len(knowledge_items)} knowledge items and saved to {output_path}")


@app.command()
def extract(
    input_file: str = typer.Option("data/processed/structured_cves.json", help="Input processed CVE file"),
    output_file: str = typer.Option("data/knowledge_base/knowledge_items.jsonl", help="Output knowledge base JSONL file"),
    model: str = typer.Option(DEFAULT_OLLAMA_MODEL, help="Ollama model to use for extraction")
):
    """
    Create vulnerability knowledge items from processed CVE data using an LLM (via Ollama).
    """
    input_path = Path(input_file)
    output_path = Path(output_file)

    if not input_path.exists():
        typer.echo(f"Input file {input_path} does not exist")
        raise typer.Exit(1)

    extract_knowledge_from_cves(input_path, output_path, model=model)


if __name__ == "__main__":
    app()