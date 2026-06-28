#!/usr/bin/env bash

set -uo pipefail

ROOT_DIR="$HOME/bugbounty/output"

# Argument parsing.
# Usage:
#   ai_bb_v3.0.sh <domain>
#   ai_bb_v3.0.sh <domain> --headers-file <path>
# The --headers-file flag is optional. If supplied, each line in the file
# (formatted "Name: value") is passed to BOTH nuclei invocations as -H flags.
# Discovery tools (subfinder, dnsx, httpx, katana, gau, waybackurls) remain
# unauthenticated — auth is not meaningful for passive / DNS-level tooling.
DOMAIN=""
HEADERS_FILE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --headers-file)
            HEADERS_FILE="${2:-}"
            shift 2
            ;;
        --headers-file=*)
            HEADERS_FILE="${1#*=}"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 <domain> [--headers-file <path>]"
            exit 0
            ;;
        *)
            if [[ -z "$DOMAIN" ]]; then
                DOMAIN="$1"
            else
                echo "[!] Unexpected argument: $1"
                exit 1
            fi
            shift
            ;;
    esac
done

if [[ -z "$DOMAIN" ]]; then
    read -rp "Enter an authorized root domain (example: example.com): " DOMAIN
fi

if [[ -z "$DOMAIN" ]]; then
    echo "[!] No domain entered. Exiting."
    exit 1
fi

# Build nuclei header flags from the headers file, if provided.
# Using a bash array so each "-H" + "Name: value" pair is its own argv element.
NUCLEI_HEADER_FLAGS=()
if [[ -n "$HEADERS_FILE" ]]; then
    if [[ -f "$HEADERS_FILE" ]]; then
        while IFS= read -r line; do
            # Skip blank lines and comments
            [[ -z "${line// }" ]] && continue
            [[ "$line" =~ ^# ]] && continue
            NUCLEI_HEADER_FLAGS+=("-H" "$line")
        done < "$HEADERS_FILE"
        echo "[*] Authenticated nuclei scan enabled: ${#NUCLEI_HEADER_FLAGS[@]} header arg(s) from $HEADERS_FILE"
    else
        echo "[!] --headers-file '$HEADERS_FILE' not found — nuclei will run unauthenticated."
    fi
fi

# Detect correct httpx command
HTTPX_CMD="httpx"
if command -v httpx-toolkit >/dev/null 2>&1; then
    HTTPX_CMD="httpx-toolkit"
fi

OUT_DIR="$ROOT_DIR/$DOMAIN"
LOG_DIR="$OUT_DIR/logs"

mkdir -p "$OUT_DIR" "$LOG_DIR"

SUBFINDER_OUT="$OUT_DIR/subfinder.txt"
DNSX_OUT="$OUT_DIR/dnsx.txt"
COMBINED_OUT="$OUT_DIR/all_subdomains.txt"
LIVE_OUT="$OUT_DIR/live_hosts.txt"
NUCLEI_OUT="$OUT_DIR/nuclei_results.txt"
NUCLEI_PARAMS_OUT="$OUT_DIR/nuclei_params_results.txt"
PASSIVE_URLS_OUT="$OUT_DIR/passive_urls.txt"
PARAM_URLS_OUT="$OUT_DIR/parameterized_urls.txt"
LIVE_PARAMS_OUT="$OUT_DIR/live_parameterized_urls.txt"

SUBFINDER_STDOUT_LOG="$LOG_DIR/subfinder_stdout.log"
SUBFINDER_STDERR_LOG="$LOG_DIR/subfinder_stderr.log"
DNSX_LOG="$LOG_DIR/dnsx_combined.log"
HTTPX_STDOUT_LOG="$LOG_DIR/httpx_stdout.log"
HTTPX_STDERR_LOG="$LOG_DIR/httpx_stderr.log"
NUCLEI_STDOUT_LOG="$LOG_DIR/nuclei_stdout.log"
NUCLEI_STDERR_LOG="$LOG_DIR/nuclei_stderr.log"
NUCLEI_PARAMS_STDOUT_LOG="$LOG_DIR/nuclei_params_stdout.log"
NUCLEI_PARAMS_STDERR_LOG="$LOG_DIR/nuclei_params_stderr.log"
PASSIVE_URLS_STDERR_LOG="$LOG_DIR/passive_urls_stderr.log"
KATANA_STDERR_LOG="$LOG_DIR/katana_stderr.log"
LIVE_PARAMS_STDERR_LOG="$LOG_DIR/live_params_stderr.log"

touch "$SUBFINDER_OUT" "$DNSX_OUT" "$COMBINED_OUT" "$LIVE_OUT" "$NUCLEI_OUT" "$NUCLEI_PARAMS_OUT" "$PASSIVE_URLS_OUT" "$PARAM_URLS_OUT" "$LIVE_PARAMS_OUT"

echo "[*] Target: $DOMAIN"
echo "[*] Using HTTPX command: $HTTPX_CMD"

echo "[*] Running subfinder..."
if subfinder -d "$DOMAIN" -silent -o "$SUBFINDER_OUT" >"$SUBFINDER_STDOUT_LOG" 2>"$SUBFINDER_STDERR_LOG"; then
    echo "[+] Subfinder completed."
else
    echo "[!] Subfinder failed. Check:"
    echo "    $SUBFINDER_STDERR_LOG"
fi

# dnsx wordlist — default to SecLists; swap for Assetnote best-dns-wordlist.txt for wider coverage
DNSX_WORDLIST="${DNSX_WORDLIST:-$HOME/wordlists/best-dns-wordlist.txt}"

echo "[*] Running dnsx (active brute-force, wordlist: $DNSX_WORDLIST)..."
if [[ ! -f "$DNSX_WORDLIST" ]]; then
    echo "[!] Wordlist not found: $DNSX_WORDLIST — skipping dnsx."
    touch "$DNSX_OUT"
elif ! command -v dnsx >/dev/null 2>&1; then
    echo "[!] dnsx not installed — skipping. Install: go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    touch "$DNSX_OUT"
else
    dnsx -d "$DOMAIN" -w "$DNSX_WORDLIST" -silent -o "$DNSX_OUT" 2>&1 | tee "$DNSX_LOG" || true
    DNSX_COUNT=$(wc -l < "$DNSX_OUT")
    echo "[+] dnsx completed. Subdomains found: $DNSX_COUNT"
fi
touch "$DNSX_OUT"

echo "[*] Combining results..."
> "$COMBINED_OUT"

for file in "$SUBFINDER_OUT" "$DNSX_OUT"; do
    if [[ -f "$file" && -s "$file" ]]; then
        cat "$file" >> "$COMBINED_OUT"
    fi
done

sort -u "$COMBINED_OUT" -o "$COMBINED_OUT"

if [[ ! -s "$COMBINED_OUT" ]]; then
    echo "[!] No subdomains found. Falling back to root domain: $DOMAIN"
    echo "$DOMAIN" > "$COMBINED_OUT"
fi

SUBDOMAIN_COUNT=$(wc -l < "$COMBINED_OUT")
echo "[+] Total unique subdomains found: $SUBDOMAIN_COUNT"

echo "[*] Probing live hosts with $HTTPX_CMD..."
if "$HTTPX_CMD" -l "$COMBINED_OUT" -sc -title -tech-detect -o "$LIVE_OUT" >"$HTTPX_STDOUT_LOG" 2>"$HTTPX_STDERR_LOG"; then
    echo "[+] $HTTPX_CMD completed."
else
    echo "[!] $HTTPX_CMD encountered an error. Check:"
    echo "    $HTTPX_STDERR_LOG"
fi

if [[ ! -s "$LIVE_OUT" ]]; then
    echo "[!] No live hosts found."
    exit 1
fi

LIVE_COUNT=$(wc -l < "$LIVE_OUT")
echo "[+] Live hosts found: $LIVE_COUNT"

echo "[*] Running nuclei..."
if nuclei -l "$LIVE_OUT" -tags cve,misconfig,exposure,takeover -severity medium,high,critical "${NUCLEI_HEADER_FLAGS[@]}" -o "$NUCLEI_OUT" >"$NUCLEI_STDOUT_LOG" 2>"$NUCLEI_STDERR_LOG"; then
    echo "[+] Nuclei completed."
else
    echo "[!] Nuclei encountered an error. Check:"
    echo "    $NUCLEI_STDERR_LOG"
fi

echo "[*] Collecting passive URLs (waybackurls + gau)..."
{
    if command -v waybackurls >/dev/null 2>&1; then
        cat "$LIVE_OUT" | sed 's|https\?://||' | sort -u | waybackurls
    fi
    if command -v gau >/dev/null 2>&1; then
        echo "$DOMAIN" | gau --subs
    fi
} 2>"$PASSIVE_URLS_STDERR_LOG" | sort -u > "$PASSIVE_URLS_OUT"

if [[ -s "$PASSIVE_URLS_OUT" ]]; then
    PASSIVE_COUNT=$(wc -l < "$PASSIVE_URLS_OUT")
    echo "[+] Passive URLs collected: $PASSIVE_COUNT"
else
    echo "[!] No passive URLs collected (waybackurls/gau may not be installed or returned nothing)."
fi

# --- Parameterized URL Discovery ---
echo "[*] Discovering parameterized URLs..."
> "$PARAM_URLS_OUT"

# Active crawl with katana against live hosts
if command -v katana >/dev/null 2>&1; then
    echo "[*] Running katana on live hosts..."
    while IFS= read -r host; do
        url=$(echo "$host" | awk '{print $1}')
        katana -u "$url" -silent 2>>"$KATANA_STDERR_LOG" | grep "?" >> "$PARAM_URLS_OUT" || true
    done < "$LIVE_OUT"
    echo "[+] Katana crawl completed."
else
    echo "[!] katana not found — skipping active crawl. Install: go install github.com/projectdiscovery/katana/cmd/katana@latest"
fi

# Passive parameterized URLs from waybackurls and gau
if [[ -s "$PASSIVE_URLS_OUT" ]]; then
    grep "?" "$PASSIVE_URLS_OUT" >> "$PARAM_URLS_OUT" || true
fi

# Deduplicate
sort -u "$PARAM_URLS_OUT" -o "$PARAM_URLS_OUT"

if [[ -s "$PARAM_URLS_OUT" ]]; then
    PARAM_COUNT=$(wc -l < "$PARAM_URLS_OUT")
    echo "[+] Unique parameterized URLs found: $PARAM_COUNT"

    echo "[*] Probing parameterized URLs for live targets..."
    if "$HTTPX_CMD" -l "$PARAM_URLS_OUT" -silent -o "$LIVE_PARAMS_OUT" 2>"$LIVE_PARAMS_STDERR_LOG"; then
        echo "[+] Live parameterized URL probe completed."
    else
        echo "[!] httpx probe on parameterized URLs encountered an error. Check:"
        echo "    $LIVE_PARAMS_STDERR_LOG"
    fi

    if [[ -s "$LIVE_PARAMS_OUT" ]]; then
        LIVE_PARAM_COUNT=$(wc -l < "$LIVE_PARAMS_OUT")
        echo "[+] Live parameterized URLs confirmed: $LIVE_PARAM_COUNT"
    else
        echo "[!] No live parameterized URLs confirmed."
    fi
else
    echo "[!] No parameterized URLs found."
fi

# --- Nuclei pass 2: web/parameter-focused scan against live parameterized URLs ---
if [[ -s "$LIVE_PARAMS_OUT" ]]; then
    echo "[*] Running nuclei (pass 2) against live parameterized URLs..."
    if nuclei -l "$LIVE_PARAMS_OUT" -tags xss,sqli,ssrf,redirect,lfi,rce,idor,exposure,fuzzing -severity medium,high,critical "${NUCLEI_HEADER_FLAGS[@]}" -o "$NUCLEI_PARAMS_OUT" >"$NUCLEI_PARAMS_STDOUT_LOG" 2>"$NUCLEI_PARAMS_STDERR_LOG"; then
        echo "[+] Nuclei pass 2 completed."
    else
        echo "[!] Nuclei pass 2 encountered an error. Check:"
        echo "    $NUCLEI_PARAMS_STDERR_LOG"
    fi
    NUCLEI_PARAMS_COUNT=$(wc -l < "$NUCLEI_PARAMS_OUT")
    echo "[+] Nuclei pass 2 findings: $NUCLEI_PARAMS_COUNT"
else
    echo "[!] Skipping nuclei pass 2 — no live parameterized URLs available."
fi

echo
echo "[+] Scan complete."
echo "    Output directory:          $OUT_DIR"
echo "    Subfinder results:         $SUBFINDER_OUT"
echo "    dnsx results:              $DNSX_OUT"
echo "    Combined results:          $COMBINED_OUT"
echo "    Live hosts:                $LIVE_OUT"
echo "    Nuclei results (hosts):    $NUCLEI_OUT"
echo "    Nuclei results (params):   $NUCLEI_PARAMS_OUT"
echo "    Passive URLs:              $PASSIVE_URLS_OUT"
echo "    Parameterized URLs:        $PARAM_URLS_OUT"
echo "    Live parameterized URLs:   $LIVE_PARAMS_OUT"
echo "    Logs directory:            $LOG_DIR"
