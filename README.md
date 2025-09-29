#!/usr/bin/env python3
"""
subenum.py - Simple Subdomain Enumeration Tool

Features:
 - DNS brute-force from a wordlist (file or built-in small list)
 - crt.sh Certificate Transparency lookups to find subdomains
 - Concurrent DNS resolution for speed
 - Saves results to a file and prints unique live subdomains

Usage:
    python3 subenum.py example.com --wordlist words.txt --outfile results.txt --threads 30

Dependencies:
    pip install requests dnspython
"""

import argparse
import concurrent.futures
import json
import re
import sys
import time
from typing import Set, List

import dns.resolver
import requests

# ----------------------------
# Configuration / defaults
# ----------------------------
DEFAULT_WORDS = [
    "www", "mail", "smtp", "webmail", "ns1", "ns2", "ftp", "api", "dev", "test",
    "vpn", "portal", "secure", "beta", "staging", "admin", "shop", "m", "mobile"
]
DNS_TIMEOUT = 3.0

# ----------------------------
# Helpers
# ----------------------------
def load_wordlist(path: str) -> List[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
            return words
    except Exception as e:
        print(f"[!] Could not read wordlist {path}: {e}. Falling back to default small wordlist.")
        return DEFAULT_WORDS

def query_dnssub(subdomain: str, record_types=("A", "AAAA", "CNAME")) -> bool:
    """
    Returns True if any record exists for subdomain (i.e., the subdomain resolves).
    """
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    resolver.timeout = DNS_TIMEOUT
    try:
        for rtype in record_types:
            try:
                answers = resolver.resolve(subdomain, rtype, raise_on_no_answer=False)
                if answers.rrset is not None:
                    return True
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
                continue
        return False
    except Exception:
        return False

def fetch_crtsh(domain: str) -> Set[str]:
    """
    Query crt.sh for the domain's certificate entries and extract common names / SANs.
    Returns a set of discovered subdomains.
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    found = set()
    try:
        resp = requests.get(url, timeout=10)
        if resp.status_code != 200:
            return found
        try:
            data = resp.json()
        except json.JSONDecodeError:
            # Sometimes crt.sh returns HTML if rate-limited
            return found
        for entry in data:
            name = entry.get("name_value", "")
            for part in name.splitlines():
                part = part.strip()
                # ignore wildcards
                part = part.lstrip("*.")
                if part and part.endswith(domain):
                    found.add(part)
    except Exception:
        pass
    return found

# ----------------------------
# Main logic
# ----------------------------
def brute_force(domain: str, words: List[str], threads: int = 20) -> Set[str]:
    candidates = [f"{w}.{domain}" for w in words]
    live = set()

    def worker(host):
        if query_dnssub(host):
            return host
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as exe:
        futures = {exe.submit(worker, host): host for host in candidates}
        for fut in concurrent.futures.as_completed(futures):
            host = futures[fut]
            try:
                res = fut.result()
                if res:
                    print(f"[+] {res}")
                    live.add(res)
            except Exception:
                pass
    return live

def merge_sets(*sets):
    out = set()
    for s in sets:
        out.update(s)
    return out

def sanitize_subdomains(subs: Set[str], domain: str) -> Set[str]:
    """Keep only subdomains that end with the target domain and remove duplicates."""
    cleaned = set()
    for s in subs:
        s = s.strip().rstrip(".")
        if s.endswith(domain):
            s = s.lstrip("*.")
            cleaned.add(s)
    return cleaned

def save_results(subs: Set[str], outfile: str):
    try:
        with open(outfile, "w", encoding="utf-8") as f:
            for s in sorted(subs):
                f.write(s + "\n")
        print(f"[i] Saved {len(subs)} results to {outfile}")
    except Exception as e:
        print(f"[!] Could not write to {outfile}: {e}")

def main():
    parser = argparse.ArgumentParser(description="Simple Subdomain Enumeration Tool")
    parser.add_argument("domain", help="Target domain (e.g., example.com)")
    parser.add_argument("--wordlist", "-w", help="Path to wordlist file (one word per line)")
    parser.add_argument("--outfile", "-o", default="subdomains.txt", help="File to write discovered subdomains")
    parser.add_argument("--threads", "-t", type=int, default=30, help="Number of threads for brute force")
    parser.add_argument("--no-crt", action="store_true", help="Skip crt.sh lookup")
    parser.add_argument("--no-brute", action="store_true", help="Skip wordlist brute force")
    args = parser.parse_args()

    domain = args.domain.strip().lower()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
        print("[!] Please provide a valid domain (e.g., example.com)")
        sys.exit(1)

    print(f"[i] Target: {domain}")
    start = time.time()

    # crt.sh lookup
    crt_subs = set()
    if not args.no_crt:
        print("[*] Querying crt.sh for certificate transparency records...")
        crt_subs = fetch_crtsh(domain)
        crt_subs = sanitize_subdomains(crt_subs, domain)
        print(f"[i] crt.sh discovered {len(crt_subs)} candidates")

    # wordlist brute-force
    brute_subs = set()
    if not args.no_brute:
        words = DEFAULT_WORDS
        if args.wordlist:
            words = load_wordlist(args.wordlist)
        print(f"[*] Starting brute-force with {len(words)} words and {args.threads} threads...")
        brute_subs = brute_force(domain, words, threads=args.threads)
        brute_subs = sanitize_subdomains(brute_subs, domain)
        print(f"[i] Brute-force discovered {len(brute_subs)} live subdomains")

    # Combine and final verify (to remove false positives)
    combined = merge_sets(crt_subs, brute_subs)
    print(f"[*] Verifying {len(combined)} unique candidates...")
    verified = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as exe:
        futures = {exe.submit(query_dnssub, sub): sub for sub in combined}
        for fut in concurrent.futures.as_completed(futures):
            sub = futures[fut]
            try:
                if fut.result():
                    verified.add(sub)
            except Exception:
                pass

    elapsed = time.time() - start
    print(f"\n=== Results ({len(verified)} live subdomains) ===")
    for s in sorted(verified):
        print(s)

    save_results(verified, args.outfile)
    print(f"[i] Done in {elapsed:.1f}s")

if __name__ == "__main__":
    # Safety reminder
    print("Warning: Only enumerate domains you own or have explicit permission to test.")
    main()# Subdomain-Enumeration-Tool-using-py
A simple Python tool for subdomain enumeration using DNS and crt.sh
