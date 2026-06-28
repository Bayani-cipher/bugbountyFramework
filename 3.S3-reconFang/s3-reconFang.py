#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
s3-reconFang v2 - A Comprehensive S3 Bucket Reconnaissance Tool

This script discovers public, mis-configured, or take-over-able Amazon S3
buckets for a target domain.
"""

import argparse
import boto3
from botocore.exceptions import ClientError
from botocore import UNSIGNED
from botocore.client import Config
import sys
import os
import uuid
import json
import csv
import dns.resolver
import dns.exception
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# --- Rich Library Imports for Enhanced UI ---
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn, TimeRemainingColumn
from rich.table import Table

# --- Initial Setup ---
console = Console(color_system="auto")

# --- Wordlist and Name Generation (G1) ---
def generate_bucket_names(domain, wordlist_path=None, verbose=False):
    """
    Builds a list of candidate bucket names from a file and permutations.
    """
    console.print(f"[*] Generating potential bucket names for [cyan]{domain}[/cyan]...")
    
    base_words = {
        # original
        "dev", "prod", "uploads", "static", "assets", "test", "web", "www",
        # expanded
        "backup", "data", "logs", "media", "cdn", "api", "internal", "private",
        "archive", "files", "images", "cache", "store", "bucket", "release",
        "staging", "build", "deploy", "config", "secure",
    }
    if wordlist_path:
        try:
            with open(wordlist_path, 'r') as f:
                file_words = {line.strip() for line in f if line.strip()}
                base_words.update(file_words)
        except FileNotFoundError:
            console.print(f"[bold red]Error: Wordlist file not found at '{wordlist_path}'[/bold red]")
            console.print("[bold yellow]Warning: Continuing scan without custom wordlist.[/bold yellow]")

    parts = domain.split('.')
    sub = parts[0]

    regions = [
        "us-east-1", "us-east-2", "us-west-1", "us-west-2",
        "eu-west-1", "eu-west-2", "eu-central-1",
        "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-south-1",
        "ca-central-1", "sa-east-1",
    ]
    hash8 = hashlib.sha1(domain.encode()).hexdigest()[:8]

    permutations = set()

    # subdomain-level permutations
    for word in base_words:
        permutations.add(f"{word}-{sub}")
        permutations.add(f"{sub}-{word}")
        permutations.add(f"{word}.{domain}")

    # full-domain permutations (e.g. example.com-backup)
    for word in base_words:
        permutations.add(f"{domain}-{word}")
        permutations.add(f"{word}-{domain}")

    # numeric suffixes
    for i in range(1, 4):
        permutations.add(f"{sub}-{i}")
        permutations.add(f"{domain}-{i}")

    # region-suffixed names
    for region in regions:
        permutations.add(f"{sub}-{region}")
        permutations.add(f"{domain}-{region}")

    # bare names and hash fingerprint
    permutations.add(sub)
    permutations.add(domain)
    permutations.add(f"{sub}-{hash8}")

    console.print(f"[bold green][+][/bold green] Generated {len(permutations)} unique potential bucket names for [cyan]{domain}[/cyan].")
    if verbose:
        console.print(f"    [dim]- Sample generated names:[/dim] {list(permutations)[:5]}")
    return list(permutations)

# --- Detection Checks (G3, G4, G6) ---
_S3_CONFIG = Config(
    signature_version=UNSIGNED,
    connect_timeout=5,
    read_timeout=10,
    retries={"max_attempts": 1},
)

_DNS_RESOLVER = dns.resolver.Resolver()
_DNS_RESOLVER.lifetime = 5   # total query lifetime in seconds
_DNS_RESOLVER.timeout = 3    # per-nameserver timeout


def check_bucket(bucket_name, test_write, scope_file):
    """
    Performs all checks for a single bucket.
    """
    s3_client = boto3.client('s3', config=_S3_CONFIG)
    result = {
        "bucket": bucket_name, "exists": False, "listable": False,
        "writable": False, "takeover": False, "object_public": False,
        "region": None, "checked_at": datetime.utcnow().isoformat() + "Z"
    }

    # 1. Bucket Takeover Check (G3) - Corrected Logic
    is_cname_to_s3 = False
    try:
        # A true takeover requires a CNAME record on the bucket name itself pointing to S3.
        answers = _DNS_RESOLVER.resolve(bucket_name, 'CNAME')
        # Check if the CNAME's target is a known S3 endpoint pattern.
        is_cname_to_s3 = any('.s3.amazonaws.com' in str(r.target).lower() for r in answers)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers,
            dns.exception.Timeout, Exception):
        # Any DNS error means we cannot confirm a CNAME to S3.
        is_cname_to_s3 = False
    
    # 2. Existence and Region Check
    try:
        response = s3_client.get_bucket_location(Bucket=bucket_name)
        result["exists"] = True
        result["region"] = response.get('LocationConstraint', 'us-east-1') or 'us-east-1'
    except ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code == 'NoSuchBucket':
            # Only flag takeover if the bucket doesn't exist AND we found a CNAME pointing to S3.
            if is_cname_to_s3:
                result["takeover"] = True
            return result
        elif error_code == 'AccessDenied':
            result["exists"] = True
        else:
            return result

    # 3. Listable Check
    try:
        s3_client.list_objects_v2(Bucket=bucket_name, MaxKeys=1)
        result["listable"] = True
    except ClientError:
        result["listable"] = False

    # 4. Object-Level Public Exposure Check (G4)
    if not result["listable"]:
        common_objects = [
            # common web files
            "index.html", "robots.txt",
            # sensitive config / secrets
            ".env", "config.json", "secrets.json", "credentials.json",
            "credentials.csv", "aws_keys.txt", "secret.txt",
            # database dumps
            "backup.sql", "dump.sql", "database.sql", "db.sql",
            # archives
            "backup.zip", "public.zip", "data.zip", "export.zip",
        ]
        for obj in common_objects:
            try:
                s3_client.head_object(Bucket=bucket_name, Key=obj)
                result["object_public"] = True
                break
            except ClientError:
                continue

    # 5. Write Test (G6)
    if test_write:
        in_scope = True
        if scope_file:
            try:
                with open(scope_file, 'r') as f:
                    if bucket_name not in [line.strip() for line in f]:
                        in_scope = False
            except FileNotFoundError:
                in_scope = False

        if in_scope:
            s3_resource = boto3.resource('s3', config=_S3_CONFIG)
            test_file_name = f"pentest-write-check-{uuid.uuid4()}.txt"
            try:
                s3_resource.Object(bucket_name, test_file_name).put(Body=b"write-test")
                result["writable"] = True
                s3_resource.Object(bucket_name, test_file_name).delete()
            except ClientError:
                result["writable"] = False

    return result

# --- Reporter (G5) ---
def generate_reports(findings, domain, output_dir):
    """Generates console, JSON, and CSV reports inside output_dir."""
    console.print(f"\n[bold]--- Scan Results for [cyan]{domain}[/cyan] ---[/bold]")

    table = Table(show_header=True, header_style="bold magenta", box=None)
    table.add_column("Bucket Name", style="cyan")
    table.add_column("Exists", style="white")
    table.add_column("Listable", style="white")
    table.add_column("Writable", style="white")
    table.add_column("Takeover", style="white")
    table.add_column("Public Objects", style="white")

    for f in findings:
        table.add_row(
            f["bucket"],
            f"[bold green]Yes[/]" if f["exists"] else "[dim]No[/]",
            f"[bold yellow]Yes[/]" if f["listable"] else "[dim]No[/]",
            f"[bold red]Yes[/]" if f["writable"] else "[dim]No[/]",
            f"[bold red]Yes[/]" if f["takeover"] else "[dim]No[/]",
            f"[bold yellow]Yes[/]" if f["object_public"] else "[dim]No[/]"
        )
    console.print(table)

    json_path = os.path.join(output_dir, "findings.json")
    with open(json_path, 'w') as f:
        json.dump(findings, f, indent=2)
    console.print(f"\n[bold green]✓ JSON report saved to:[/] {json_path}")

    csv_path = os.path.join(output_dir, "findings.csv")
    with open(csv_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=findings[0].keys())
        writer.writeheader()
        writer.writerows(findings)
    console.print(f"[bold green]✓ CSV report saved to:[/] {csv_path}")

# --- Main Execution ---
def main():
    parser = argparse.ArgumentParser(
        description="s3-reconFang v2 - A Comprehensive S3 Bucket Reconnaissance Tool.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("target", help="Target domain OR path to a file with domains (one per line).")
    parser.add_argument("-w", "--wordlist", help="Path to a custom wordlist file for bucket names.")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of concurrent threads.")
    parser.add_argument("-o", "--output", default="s3_recon_results", help="Base directory to save output files.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output.")
    parser.add_argument("--test-write", action="store_true", help="[DANGEROUS] Enable write tests on buckets.")
    parser.add_argument("--scope-file", help="File containing a list of bucket names to limit write tests to.")
    parser.add_argument("--yes", action="store_true", help="Bypass interactive confirmation for write tests.")
    
    args = parser.parse_args()

    if args.test_write and not args.yes:
        console.print("[bold yellow]WARNING: You have enabled write tests (--test-write).[/]")
        if not console.input("This will attempt to upload and delete a file in discovered buckets. Are you sure? (y/N) ").lower().strip().startswith("y"):
            console.print("[bold red]Aborted by user.[/]")
            sys.exit(0)

    domains = []
    if os.path.isfile(args.target):
        console.print(f"[bold green]✓[/bold green] Target is a file. Reading domains from [cyan]{args.target}[/cyan]...")
        with open(args.target, 'r') as f:
            domains = [line.strip() for line in f if line.strip()]
        if not domains:
            console.print(f"[bold red]Error: The target file '{args.target}' is empty.[/bold red]")
            sys.exit(1)
    else:
        console.print(f"[bold green]✓[/bold green] Target is a single domain: [cyan]{args.target}[/cyan]")
        domains = [args.target]

    console.print(Panel(
        f"[bold]s3-reconFang v2 Started[/bold]\nTargets loaded: {len(domains)}",
        title="[bold red]s3-reconFang[/bold red]",
        subtitle="[cyan]by Bayani-cipher[/cyan]"
    ))

    for domain in domains:
        console.print(Panel(f"Scanning Target: [cyan]{domain}[/cyan]", style="bold blue"))

        # Create a timestamped output directory for this domain
        domain_slug = domain.replace('.', '_')
        timestamp = datetime.now().strftime('%Y%m%d%H%M%S')
        output_dir = os.path.join(args.output, f"{domain_slug}_{timestamp}")
        os.makedirs(output_dir, exist_ok=True)
        console.print(f"[*] Output will be saved in: [cyan]{output_dir}[/cyan]")

        potential_names = generate_bucket_names(domain, args.wordlist, args.verbose)

        # Write candidate names to file for auditability
        candidates_path = os.path.join(output_dir, "candidates.txt")
        with open(candidates_path, 'w') as f:
            f.write('\n'.join(sorted(potential_names)) + '\n')
        console.print(f"[dim][+] Candidate list saved to {candidates_path}[/dim]")

        domain_results = []

        console.print(f"\n[*] Starting to scan {len(potential_names)} potential buckets with {args.threads} threads...")

        with Progress(
            TextColumn("[cyan]{task.description}[/cyan]"), BarColumn(),
            TextColumn("[bold]({task.completed}/{task.total})[/bold]"), TimeRemainingColumn(),
            transient=True
        ) as progress:
            scan_task = progress.add_task(f"Scanning for {domain}", total=len(potential_names))
            with ThreadPoolExecutor(max_workers=args.threads) as executor:
                future_to_bucket = {executor.submit(check_bucket, name, args.test_write, args.scope_file): name for name in potential_names}
                for future in as_completed(future_to_bucket):
                    try:
                        result = future.result()
                        if result["exists"] or result["takeover"]:
                            domain_results.append(result)
                    except Exception as exc:
                        bucket_name = future_to_bucket[future]
                        console.print(f"\n[bold red]Error processing bucket {bucket_name}: {exc}[/bold red]")
                    finally:
                        progress.update(scan_task, advance=1)

        if domain_results:
            generate_reports(domain_results, domain, output_dir)
        else:
            console.print(f"\n[bold green]Scan complete for {domain}. No existing or takeover-able buckets found.[/bold green]")

        console.print("-" * 60)

    console.print("\n[bold]--- All Reconnaissance Complete ---[/bold]")

if __name__ == "__main__":
    main()