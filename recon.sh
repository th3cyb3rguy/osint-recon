#!/bin/bash
# OSINT RECON: passive-by-default recon for one domain.
# --active connects to target hosts. Only use it with authorization.
set -o pipefail
VERSION="1.1.0"

usage() { echo "Usage: $0 [--active] <domain> [output_dir]"; exit 1; }

ACTIVE=0; ARGS=()
for arg in "$@"; do
    case "$arg" in
        --active) ACTIVE=1 ;;
        -*) usage ;;
        *) ARGS+=("$arg") ;;
    esac
done
DOMAIN="${ARGS[0]}"
[[ "$DOMAIN" =~ ^([A-Za-z0-9-]+\.)+[A-Za-z0-9-]+$ && "$DOMAIN" != -* ]] || usage
RE="${DOMAIN//./\\.}"
OUT="${ARGS[1]:-./osint-recon-output}/$DOMAIN"
MODE=$([ "$ACTIVE" -eq 1 ] && echo ACTIVE || echo PASSIVE)

TOOLS=(subfinder waybackurls curl jq dig whois)
[ "$ACTIVE" -eq 1 ] && TOOLS+=(httpx subzy)
for t in "${TOOLS[@]}"; do
    command -v "$t" >/dev/null || { echo "[!] Missing tool: $t"; exit 1; }
done

mkdir -p "$OUT" && cd "$OUT" || exit 1
for f in subfinder.txt live_hosts.txt takeover.txt secrets.txt; do : > "$f"; done
ERRORS=()
fail() { ERRORS+=("$1"); echo "[!] $1"; }
step() { echo "[*] $1"; }
count() { grep -c . "$1" 2>/dev/null || true; }

echo "OSINT RECON v$VERSION | $DOMAIN | $MODE"

step "DNS and WHOIS"
MAIN_IP=$(dig +short A "$DOMAIN" | grep -E '^[0-9.]+$' | head -1)
whois "$DOMAIN" > whois.txt 2>&1 || fail "whois failed"
field() { grep -im1 "^ *$1:" whois.txt | cut -d: -f2- | tr -d '\r' | sed 's/^ *//'; }

step "Subdomains (subfinder + crt.sh)"
subfinder -d "$DOMAIN" -silent -o subfinder.txt >/dev/null 2>&1 || fail "subfinder failed"
CRT=$(curl -sf --max-time 25 "https://crt.sh/?q=%25.${DOMAIN}&output=json" | jq -r '.[].name_value') || fail "crt.sh failed"
{ cat subfinder.txt; echo "$CRT"; } | sed 's/^\*\.//; s/[[:space:]]//g' \
    | grep -iE "(^|\.)${RE}$" | sort -u > subdomains.txt

if [ "$ACTIVE" -eq 1 ] && [ -s subdomains.txt ]; then
    step "Live hosts (httpx)"
    httpx -silent -title -status-code -tech-detect -follow-redirects -ip \
        -l subdomains.txt -o live_hosts.txt >/dev/null 2>&1 || fail "httpx failed"

    step "Takeover check (subzy)"
    subzy run --targets subdomains.txt --vuln --hide_fails > subzy.log 2>&1 || fail "subzy failed"
    grep -vE '^\[ (\*|No|Yes|[0-9]+) \]|^$' subzy.log \
        | grep -iE 'vulnerable|takeover|CNAME|NXDOMAIN|fingerprint|dangling|claim|Not Found|NoSuchBucket|GitHub Pages site' > takeover.txt
fi

step "Geolocation (ip-api.com, plain HTTP)"
IPS=$({ echo "$MAIN_IP"; grep -oE '\[[0-9]+(\.[0-9]+){3}\]' live_hosts.txt | tr -d '[]'; } | grep . | sort -u)
: > ip_geolocation.txt
if [ -n "$IPS" ]; then
    # Free tier: 100 IPs per request, 15 requests per minute
    echo "$IPS" | xargs -n 100 | while read -r chunk; do
        tr ' ' '\n' <<< "$chunk" | jq -R . | jq -sc . \
            | curl -sf --max-time 15 -d @- "http://ip-api.com/batch?fields=query,city,regionName,country,isp,as" \
            | jq -r '.[] | [.query, .city, .regionName, .country, .isp, .as] | map(. // "Unknown") | join(" | ")' \
            || exit 1
        sleep 4
    done > ip_geolocation.txt || fail "geolocation failed"
fi

step "JavaScript secrets"
WAYBACK=$(echo "$DOMAIN" | waybackurls) || fail "waybackurls failed"
# Keep only JS hosted on the target domain
grep -Ei '\.js([?#].*)?$' <<< "$WAYBACK" \
    | grep -iE "^https?://([^/?#@]*\.)?${RE}(:[0-9]+)?([/?#]|$)" | sort -u > js_files.txt

KEYS='api_key|apikey|api_secret|secret|password|passwd|token|private_key|access_key|authorization'
PATTERN=".{0,30}(${KEYS})['\"]?[[:space:]]*[:=][[:space:]]*['\"][a-zA-Z0-9+/_-]{8,}['\"]"
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
NOT_SCANNED=0
while read -r url; do
    # Passive mode reads the Wayback copy, so the target is never contacted
    opts=(); src="$url"
    [ "$ACTIVE" -eq 0 ] && { opts=(-L); src="https://web.archive.org/web/2id_/$url"; }
    if ! curl -sfg "${opts[@]}" --max-time 20 -o "$TMP" "$src"; then
        NOT_SCANNED=$((NOT_SCANNED + 1)); continue
    fi
    grep -aiEo "$PATTERN" "$TMP" | sed "s|^|$url: |" >> secrets.txt
done < js_files.txt
[ "$NOT_SCANNED" -gt 0 ] && fail "$NOT_SCANNED JS file(s) not scanned"

if [ -s takeover.txt ] || [ -s secrets.txt ]; then STATUS="REVIEW REQUIRED"
elif [ ${#ERRORS[@]} -gt 0 ]; then STATUS="INCOMPLETE"
else STATUS="NO FINDINGS"; fi

active_only() { if [ "$ACTIVE" -eq 1 ]; then count "$1"; else echo "not run (passive)"; fi; }
{
    echo
    echo "Target          : $DOMAIN ($MODE)"
    echo "Main IP         : ${MAIN_IP:-unresolved}"
    for f in "Registrar" "Registrant Organization" "Creation Date" "Registry Expiry Date"; do
        v=$(field "$f"); echo "$f: ${v:-redacted/unknown}"
    done
    echo "Subdomains      : $(count subdomains.txt)"
    echo "Live hosts      : $(active_only live_hosts.txt)"
    echo "Takeovers       : $(active_only takeover.txt)"
    echo "JS files        : $(count js_files.txt)"
    echo "Secret matches  : $(count secrets.txt)"
    [ ${#ERRORS[@]} -gt 0 ] && printf 'Error           : %s\n' "${ERRORS[@]}"
    echo "Status          : $STATUS"
} | tee summary.txt
echo "Results in $OUT"
