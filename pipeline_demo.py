#!/usr/bin/env python3
"""
End-to-End Pipeline Demonstration
Shows the complete workflow: Source Code → CWE Prediction → CVEs → Knowledge → Explanation
"""

import json
import subprocess
import sys
from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import track

app = typer.Typer()
console = Console()


def run_command(cmd: list, description: str) -> bool:
    """
    Run a command and return success status
    
    Args:
        cmd: Command to run as list
        description: Description for progress display
        
    Returns:
        True if successful, False otherwise
    """
    try:
        console.print(f"[blue]{description}[/blue]")
        result = subprocess.run(
            cmd, 
            capture_output=True, 
            text=True,
            cwd=Path(__file__).parent.parent.parent
        )
        
        if result.returncode == 0:
            console.print(f"[green]✓ {description} completed[/green]")
            return True
        else:
            console.print(f"[red]✗ {description} failed[/red]")
            console.print(f"[red]Error: {result.stderr}[/red]")
            return False
    except Exception as e:
        console.print(f"[red]✗ {description} failed with exception: {e}[/red]")
        return False


def display_results(step: str, data: dict, is_final: bool = False):
    """
    Display results in a formatted panel
    
    Args:
        step: Step name
        data: Data to display
        is_final: Whether this is the final result
    """
    if is_final:
        title = f"[bold green]FINAL RESULT: {step}[/bold green]"
        border_style = "green"
    else:
        title = f"[bold blue]{step}[/bold blue]"
        border_style = "blue"
    
    # Format data for display
    if isinstance(data, dict):
        formatted_text = json.dumps(data, indent=2)
    else:
        formatted_text = str(data)
    
    console.print(Panel(formatted_text, title=title, border_style=border_style))


@app.command()
def run_pipeline(
    source_file: str = typer.Argument(..., help="Path to source code file to analyze"),
    limit_cves: int = typer.Option(10, help="Number of CVEs to fetch per predicted CWE"),
    top_k_knowledge: int = typer.Option(5, help="Number of knowledge items to retrieve"),
    skip_nvd_fetch: bool = typer.Option(False, help="Skip NVD fetching if data already exists")
):
    """
    Run the complete end-to-end pipeline:
    Source Code → CWE Prediction → CVEs → Knowledge → Explanation
    """
    source_path = Path(source_file)
    
    if not source_path.exists():
        console.print(f"[red]Error: Source file '{source_file}' not found[/red]")
        raise typer.Exit(1)
    
    # Set up paths
    project_root = Path(__file__).parent.parent.parent
    data_raw = project_root / "data" / "raw"
    data_processed = project_root / "data" / "processed"
    data_kb = project_root / "data" / "knowledge_base"
    data_analysis = project_root / "data" / "analysis"
    data_reasoning = project_root / "data" / "reasoning"
    
    # Create directories
    for dir_path in [data_raw, data_processed, data_kb, data_analysis, data_reasoning]:
        dir_path.mkdir(parents=True, exist_ok=True)
    
    # Define file paths
    predicted_cwe_file = data_analysis / "cwe_prediction.json"
    nvd_output_file = data_raw / f"nvd_cves_{source_path.stem}.json"
    processed_output_file = data_processed / f"structured_cves_{source_path.stem}.json"
    knowledge_base_file = data_kb / "knowledge_items.jsonl"
    explanation_file = data_reasoning / f"explanation_{source_path.stem}.json"
    
    console.print(Panel.fit(
        f"[bold]Starting End-to-End Vulnerability Analysis Pipeline[/bold]\n"
        f"Source file: {source_file}\n"
        f"Predicted CVEs limit: {limit_cves}\n"
        f"Top-K knowledge items: {top_k_knowledge}",
        title="Pipeline Configuration",
        border_style="cyan"
    ))
    
    # Step 1: CWE Prediction from Source Code
    console.print("\n[bold blue]Step 1: CWE Prediction from Source Code[/bold blue]")
    cmd1 = [
        sys.executable, "-m", "src.analysis.predict_cwe",
        "predict", str(source_path),
        "--top-k", "3"
    ]
    
    if not run_command(cmd1, "Running CWE prediction"):
        console.print("[red]Pipeline failed at CWE prediction step[/red]")
        raise typer.Exit(1)
    
    # Load and display prediction results
    if predicted_cwe_file.exists():
        with open(predicted_cwe_file, 'r') as f:
            prediction_data = json.load(f)
        display_results("CWE Prediction Results", prediction_data)
    
    # Step 2: Fetch CVEs for Predicted CWEs
    console.print("\n[bold blue]Step 2: Fetching CVEs for Predicted CWEs[/bold blue]")
    
    # Extract top predicted CWE
    top_cwe = None
    if prediction_data.get("top_prediction"):
        top_cwe = prediction_data["top_prediction"]["cwe_id"]
    elif prediction_data.get("predicted_cwes"):
        top_cwe = prediction_data["predicted_cwes"][0]["cwe_id"]
    
    if top_cwe and not skip_nvd_fetch:
        cmd2 = [
            sys.executable, "-m", "src.ingestion.fetch_nvd",
            "--cwe-list", top_cwe,
            "--limit", str(limit_cves),
            "--output", str(nvd_output_file)
        ]
        
        if not run_command(cmd2, f"Fetching CVEs for {top_cwe}"):
            console.print("[yellow]Warning: NVD fetch failed, continuing with existing data if available[/yellow]")
    elif not top_cwe:
        console.print("[yellow]Warning: No CWE predicted, skipping NVD fetch[/yellow]")
    
    # Step 3: Preprocess Raw CVE Data
    console.print("\n[bold blue]Step 3: Preprocessing CVE Data[/bold blue]")
    
    # Check if we have data to process
    input_file = nvd_output_file if nvd_output_file.exists() else None
    if not input_file:
        # Look for any existing processed data
        existing_files = list(data_raw.glob("nvd_cves_*.json"))
        if existing_files:
            input_file = max(existing_files, key=lambda x: x.stat().st_mtime)
            console.print(f"[yellow]Using existing NVD data: {input_file.name}[/yellow]")
        else:
            console.print("[red]Error: No NVD data available for processing[/red]")
            raise typer.Exit(1)
    
    cmd3 = [
        sys.executable, "-m", "src.preprocessing.process_cve",
        "--input-file", str(input_file),
        "--output-file", str(processed_output_file)
    ]
    
    if not run_command(cmd3, "Preprocessing CVE data"):
        console.print("[red]Pipeline failed at preprocessing step[/red]")
        raise typer.Exit(1)
    
    # Step 4: Construct Knowledge Base
    console.print("\n[bold blue]Step 4: Constructing Knowledge Base[/bold blue]")
    
    cmd4 = [
        sys.executable, "-m", "src.knowledge.extract_knowledge",
        "--input-file", str(processed_output_file),
        "--output-file", str(knowledge_base_file)
    ]
    
    if not run_command(cmd4, "Constructing knowledge base"):
        console.print("[red]Pipeline failed at knowledge construction step[/red]")
        raise typer.Exit(1)
    
    # Step 5: Generate Knowledge-Augmented Explanation
    console.print("\n[bold blue]Step 5: Generating Knowledge-Augmented Explanation[/bold blue]")
    
    cmd5 = [
        sys.executable, "-m", "src.reasoning.knowledge_reasoning",
        "reason", str(source_path),
        "--cwe-prediction-file", str(predicted_cwe_file),
        "--knowledge-base", str(knowledge_base_file),
        "--output-file", str(explanation_file),
        "--top-k", str(top_k_knowledge)
    ]
    
    if not run_command(cmd5, "Generating explanation"):
        console.print("[red]Pipeline failed at reasoning step[/red]")
        raise typer.Exit(1)
    
    # Load and display final explanation
    if explanation_file.exists():
        with open(explanation_file, 'r') as f:
            explanation_data = json.load(f)
        display_results("Final Vulnerability Explanation", explanation_data, is_final=True)
    
    # Show pipeline summary
    console.print("\n[bold green]Pipeline Completed Successfully![/bold green]")
    summary_table = Table(title="Pipeline Execution Summary")
    summary_table.add_column("Step", style="cyan")
    summary_table.add_column("Status", style="green")
    summary_table.add_column("Output File", style="yellow")
    
    steps = [
        ("CWE Prediction", "✓ Completed", predicted_cwe_file.name),
        ("NVD Fetch", "✓ Completed", nvd_output_file.name if nvd_output_file.exists() else "Skipped"),
        ("Preprocessing", "✓ Completed", processed_output_file.name),
        ("Knowledge Construction", "✓ Completed", knowledge_base_file.name),
        ("Reasoning & Explanation", "✓ Completed", explanation_file.name)
    ]
    
    for step, status, output in steps:
        summary_table.add_row(step, status, output)
    
    console.print(summary_table)
    
    # Final guidance
    console.print("\n[bold]Next Steps:[/bold]")
    console.print("1. Review the explanation in: " + str(explanation_file))
    console.print("2. Examine intermediate outputs in the data/ directory")
    console.print("3. For different source code, re-run with new file path")
    console.print("4. To skip NVD fetching (if data exists), use --skip-nvd-fetch flag")


if __name__ == "__main__":
    app()