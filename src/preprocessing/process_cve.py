#!/usr/bin/env python3
"""
CVE Data Preprocessing Script
Cleans and structures raw CVE data from NVD for knowledge base construction
"""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional
import typer
from tqdm import tqdm

app = typer.Typer()

# CVSS version mapping
CVSS_VERSION_MAP = {
    "cvssMetricV40": "4.0",
    "cvssMetricV31": "3.1", 
    "cvssMetricV30": "3.0",
    "cvssMetricV2": "2.0",
}

def extract_cvss_info(metrics: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract CVSS information from metrics
    
    Args:
        metrics: CVSS metrics from NVD CVE item
        
    Returns:
        Dictionary with CVSS information
    """
    cvss_data = {}
    
    # Try CVSS versions in order of preference: V4.0 > V3.1 > V3.0 > V2.0
    for version_key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if version_key in metrics and metrics[version_key]:
            metric = metrics[version_key][0]  # Take first metric
            cvss_data_raw = metric.get("cvssData", {})
            
            # Extract basic CVSS information
            cvss_data = {
                "version": CVSS_VERSION_MAP[version_key],
                "score": cvss_data_raw.get("baseScore", 0.0),
                "severity": metric.get(
                    "baseSeverity", 
                    cvss_data_raw.get("baseSeverity", "NONE")
                ),
                "vector_string": cvss_data_raw.get("vectorString", ""),
            }
            
            # Extract attack vector, complexity, privileges, etc. from vector string if available
            vector = cvss_data["vector_string"]
            if vector:
                # Parse CVSS vector string (simplified parsing)
                # Format: CVSS:3.x/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
                # For CVSS v2: AV:L/AC:L/Au:N/C:C/I:C/A:C
                vector_parts = vector.split("/")
                attributes = {}
                
                # Skip "CVSS:x.x" part
                for part in vector_parts[1:]:
                    if ":" in part:
                        key, value = part.split(":", 1)
                        # Map CVSS abbreviations to readable names
                        # Handle both v2 and v3.x/v4.0 formats
                        attr_map = {
                            # Common to all versions
                            "AV": "attack_vector",
                            "AC": "attack_complexity",
                            
                            # Version-specific
                            "PR": "privileges_required",  # v3.x/v4.0
                            "Au": "authentication",       # v2 only
                            "UI": "user_interaction",     # v3.x/v4.0
                            "S": "scope",                 # v3.x/v4.0
                            
                            # Impact metrics (same across versions)
                            "C": "confidentiality_impact",
                            "I": "integrity_impact",
                            "A": "availability_impact"
                        }
                        
                        if key in attr_map:
                            attributes[attr_map[key]] = value
                
                cvss_data["attributes"] = attributes
            
            break  # Use the first available version (highest priority)
    
    return cvss_data


def extract_cve_info(cve_item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Extract and structure relevant information from a NVD CVE item
    
    Args:
        cve_item: Raw CVE item from NVD API
        
    Returns:
        Structured CVE information dictionary or None if invalid
    """
    try:
        cve = cve_item.get("cve", {})
        if not cve:
            return None
            
        cve_id = cve.get("id")
        if not cve_id:
            return None
            
        # Extract description
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        
        # Extract references and deduplicate
        references = []
        for ref in cve.get("references", []):
            url = ref.get("url")
            if url:
                references.append(url)
        # Deduplicate while preserving order
        references = list(dict.fromkeys(references))
        
        # Extract CVSS information
        cvss_data = extract_cvss_info(cve.get("metrics", {}))
        
        # Extract CWE information (basic ID only - full CWE info will come from external source)
        cwe_info = {}
        weaknesses = cve.get("weaknesses", [])
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                if desc.get("lang") == "en":
                    cwe_id = desc.get("value")
                    if cwe_id and cwe_id.startswith("CWE-"):
                        cwe_info["id"] = cwe_id
                        break
            if cwe_info:
                break
        
        # Extract configuration (affected products) - improved CPE parsing
        configurations = cve.get("configurations", [])
        affected_products = []
        for config in configurations:
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    if cpe_match.get("vulnerable", False):
                        cpe_name = cpe_match.get("criteria", "")
                        if cpe_name:
                            # Parse CPE name: cpe:2.3:<part>:<vendor>:<product>:<version>:...
                            match = re.match(r'^cpe:2\.3:([^:]+):([^:]+):([^:]+)', cpe_name)
                            if match:
                                part, vendor, product = match.groups()
                                # Map part codes to readable names
                                part_map = {
                                    "a": "application",
                                    "h": "hardware", 
                                    "o": "operating system",
                                    "s": "storage/media",
                                    "l": "library"
                                }
                                part_name = part_map.get(part, part)
                                affected_products.append(f"{vendor}:{product} ({part_name})")
        
        # Deduplicate affected products
        affected_products = list(set(affected_products))[:10]  # Limit to top 10
        
        return {
            "cve_id": cve_id,
            "description": description,
            "references": references,
            "cvss": cvss_data,
            "cwe": {"id": cwe_info.get("id", "")} if cwe_info.get("id") else {},
            "affected_products": affected_products,
            "raw_cve": cve_item  # Keep original for reference
        }
        
    except Exception as e:
        print(f"Error processing CVE item: {e}")
        return None


def process_cves(input_path: Path, output_path: Path) -> None:
    """
    Process raw CVE data and save structured version
    
    Args:
        input_path: Path to raw CVE JSON file
        output_path: Path to save processed CVE data
    """
    with open(input_path, 'r') as f:
        data = json.load(f)
    
    # Handle both formats: direct list or NVD API response format
    if isinstance(data, dict) and "vulnerabilities" in data:
        cve_items = data["vulnerabilities"]
    elif isinstance(data, list):
        cve_items = data
    else:
        typer.echo("Unexpected input format")
        raise ValueError("Input data must be a list of CVE items or NVD API response format")
    
    processed_cves = []
    for cve_item in tqdm(cve_items, desc="Processing CVEs"):
        processed = extract_cve_info(cve_item)
        if processed:
            processed_cves.append(processed)
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(processed_cves, f, indent=2)
    
    typer.echo(f"Processed {len(processed_cves)} CVEs and saved to {output_path}")


@app.command()
def process(
    input_file: str = typer.Option("data/raw/nvd_cves.json", help="Input raw CVE file"),
    output_file: str = typer.Option("data/processed/structured_cves.json", help="Output processed CVE file")
):
    """
    Process raw CVE data from NVD into structured format
    """
    input_path = Path(input_file)
    output_path = Path(output_file)
    
    if not input_path.exists():
        typer.echo(f"Input file {input_path} does not exist")
        raise typer.Exit(1)
        
    process_cves(input_path, output_path)


if __name__ == "__main__":
    app()