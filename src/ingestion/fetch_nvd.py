#!/usr/bin/env python3
"""
NVD CVE Data Ingestion Script
Fetches CVE data from the National Vulnerability Database API
"""

import json
import time
import requests
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
import typer
from tqdm import tqdm

# NVD API configuration
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000  # Maximum allowed by NVD API
# NVD recommends 6 seconds between requests for unauthenticated access
# With API key, can be more frequent, but we'll be conservative
REQUEST_DELAY = 6.0  # Seconds between requests to respect rate limits
MAX_RETRIES = 3
BACKOFF_FACTOR = 2

app = typer.Typer()


def fetch_cves_by_cwe(
    cwe_ids: List[str],
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    limit: Optional[int] = None,
    per_cwe_limit: bool = False
) -> List[Dict[str, Any]]:
    """
    Fetch CVE data for specific CWE IDs from NVD API
    
    Args:
        cwe_ids: List of CWE identifiers (e.g., ["CWE-119", "CWE-125"])
        start_date: Start date in YYYY-MM-DD format (optional)
        end_date: End date in YYYY-MM-DD format (optional)
        limit: Maximum number of CVEs to fetch (total if per_cwe_limit=False, per CWE if True)
        per_cwe_limit: If True, limit applies per CWE; if False, limit is total across all CWEs
        
    Returns:
        List of CVE dictionaries from NVD API (deduplicated by cve_id)
    """
    all_cves = []
    seen_cve_ids: Set[str] = set()
    
    # Build date range parameters
    base_params = {}
    if start_date:
        base_params["pubStartDate"] = f"{start_date}T00:00:00.000"
    if end_date:
        base_params["pubEndDate"] = f"{end_date}T23:59:59.999"
    
    for cwe_id in cwe_ids:
        typer.echo(f"Fetching CVEs for {cwe_id}...")
        
        # Add CWE parameter
        params = base_params.copy()
        params["cweId"] = cwe_id
        
        start_index = 0
        total_results = None
        cves_for_this_cwe = 0
        
        while True:
            # Calculate how many more we can fetch
            if limit is not None:
                if per_cwe_limit:
                    remaining = limit - cves_for_this_cwe
                else:
                    remaining = limit - len(all_cves)
                
                if remaining <= 0:
                    break
                    
                params["resultsPerPage"] = min(RESULTS_PER_PAGE, remaining)
            else:
                params["resultsPerPage"] = RESULTS_PER_PAGE
                
            params["startIndex"] = start_index
            
            # Make request with retry logic
            success = False
            retries = 0
            
            while not success and retries < MAX_RETRIES:
                try:
                    response = requests.get(NVD_API_BASE, params=params, timeout=30)
                    
                    # Handle rate limiting
                    if response.status_code == 429:
                        typer.echo(f"  Rate limited for {cwe_id}, waiting longer...")
                        time.sleep(REQUEST_DELAY * BACKOFF_FACTOR ** retries)
                        retries += 1
                        continue
                    
                    response.raise_for_status()
                    data = response.json()
                    success = True
                    
                except requests.exceptions.RequestException as e:
                    typer.echo(f"Error fetching CVEs for {cwe_id} (attempt {retries+1}): {e}")
                    retries += 1
                    if retries < MAX_RETRIES:
                        time.sleep(REQUEST_DELAY * BACKOFF_FACTOR ** retries)
                    else:
                        typer.echo(f"Failed to fetch CVEs for {cwe_id} after {MAX_RETRIES} attempts")
                        return all_cves  # Return what we have so far
            
            if not success:
                break
                
            if total_results is None:
                total_results = data.get("totalResults", 0)
                typer.echo(f"  Found {total_results} total CVEs for {cwe_id}")
                
            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                break
                
            # Process and deduplicate vulnerabilities
            for vuln in vulnerabilities:
                cve_id = vuln.get("cve", {}).get("id")
                if cve_id and cve_id not in seen_cve_ids:
                    seen_cve_ids.add(cve_id)
                    all_cves.append(vuln)
                    
                    if per_cwe_limit:
                        cves_for_this_cwe += 1
                        
                    # Check if we've hit our limit
                    if limit is not None:
                        if per_cwe_limit and cves_for_this_cwe >= limit:
                            break
                        elif not per_cwe_limit and len(all_cves) >= limit:
                            break
            
            # Break if we've gotten all results for this CWE
            if start_index >= total_results:
                break
                
            # Break if we've hit our limit
            if limit is not None:
                if per_cwe_limit and cves_for_this_cwe >= limit:
                    break
                elif not per_cwe_limit and len(all_cves) >= limit:
                    break
                    
            start_index += len(vulnerabilities)
            
            # Respect rate limits
            time.sleep(REQUEST_DELAY)
            
        # Reset for next CWE
        if limit is not None and per_cwe_limit:
            # Limit was per CWE, so reset counter
            pass
            
        if limit is not None and not per_cwe_limit and len(all_cves) >= limit:
            break
            
    return all_cves


def save_cves_raw(cves: List[Dict[str, Any]], output_path: Path) -> None:
    """Save raw CVE data to JSON file"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as f:
        json.dump(cves, f, indent=2)
    typer.echo(f"Saved {len(cves)} raw CVEs to {output_path}")


@app.command()
def fetch(
    cwe_list: str = typer.Option("CWE-119,CWE-125,CWE-20,CWE-22,CWE-79", help="Comma-separated list of CWE IDs"),
    limit: Optional[int] = typer.Option(None, help="Maximum number of CVEs to fetch (total across all CWEs unless --per-cwe-limit is used)"),
    per_cwe_limit: bool = typer.Option(False, help="Apply limit per CWE instead of total"),
    output: str = typer.Option("data/raw/nvd_cves.json", help="Output file path"),
    days_back: Optional[int] = typer.Option(None, help="Number of days back from today to fetch"),
    start_date: Optional[str] = typer.Option(None, help="Start date (YYYY-MM-DD)"),
    end_date: Optional[str] = typer.Option(None, help="End date (YYYY-MM-DD)")
):
    """
    Fetch CVE data from NVD API for specified CWEs
    """
    # Parse CWE list
    cwe_ids = [cwe.strip() for cwe in cwe_list.split(",") if cwe.strip()]
    
    if not cwe_ids:
        typer.echo("Error: No valid CWE IDs provided")
        raise typer.Exit(1)
    
    # Calculate date range if days_back is provided
    if days_back is not None and not start_date:
        end_date_obj = datetime.now()
        start_date_obj = end_date_obj - timedelta(days=days_back)
        start_date = start_date_obj.strftime("%Y-%m-%d")
        end_date = end_date_obj.strftime("%Y-%m-%d")
    
    # Fetch CVEs
    cves = fetch_cves_by_cwe(cwe_ids, start_date, end_date, limit, per_cwe_limit)
    
    # Save results
    output_path = Path(output)
    save_cves_raw(cves, output_path)


if __name__ == "__main__":
    app()