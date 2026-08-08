#!/bin/bash

# ============================================================
# OSINT RECON
# Passive OSINT RECON Script
# OSINT RECON is an open-source project.
# ============================================================

# ============================================================
# Application Setup
# ============================================================
APP_VERSION="1.0.0"

# ============================================================
# Banner
# Displays the OSINT RECON startup banner
# ============================================================
print_banner() {
    if command -v toilet &> /dev/null; then
        toilet -f future -F metal -F border "OSINT RECON"
    else
        echo -e "\033[1;36mOSINT RECON\033[0m"
    fi
    echo -e "\033[1;36mOSINT RECON v${APP_VERSION}\033[0m"
    echo -e "\033[37mPassive OSINT RECON Script\033[0m"
    echo ""
}

set -o pipefail

DOMAIN="$1"
CUSTOM_OUTPUT_DIR="$2"
START_TIME=$(date +%s)

if [ -z "$DOMAIN" ]; then
    echo "Usage: $0 <domain> [output_dir]"
    echo "Example: $0 example.com"
    echo "Example: $0 example.com /home/user/recon-output"
    echo ""
    echo "  domain      Target domain to scan (required)"
    echo "  output_dir  Base directory for results (optional — skips the prompt below)"
    exit 1
fi

if [ -z "$CUSTOM_OUTPUT_DIR" ]; then
    DEFAULT_OUTPUT_DIR="./osint-recon-output"
    read -rp "Where should results be saved? [${DEFAULT_OUTPUT_DIR}]: " CUSTOM_OUTPUT_DIR
    CUSTOM_OUTPUT_DIR="${CUSTOM_OUTPUT_DIR:-$DEFAULT_OUTPUT_DIR}"
fi

OUTPUT_DIR="${CUSTOM_OUTPUT_DIR%/}/${DOMAIN}"
TARGET_INFO_FILE="$OUTPUT_DIR/target_info.txt"
WHOIS_FILE="$OUTPUT_DIR/whois.txt"
GEO_FILE="$OUTPUT_DIR/ip_geolocation.txt"
SUBFINDER_FILE="$OUTPUT_DIR/subfinder.txt"
CRT_FILE="$OUTPUT_DIR/crtsh.txt"
SUBS_FILE="$OUTPUT_DIR/subdomains.txt"
LIVE_FILE="$OUTPUT_DIR/live_hosts.txt"
VULN_FILE="$OUTPUT_DIR/takeover_vuln.txt"
SUBZY_RAW_FILE="$OUTPUT_DIR/takeover_subzy_raw.log"
JS_FILE="$OUTPUT_DIR/js_files.txt"
SECRETS_FILE="$OUTPUT_DIR/secrets.txt"
SECRETS_CLEAN="$OUTPUT_DIR/secrets_clean.txt"
DEDUP_FILE="$OUTPUT_DIR/secrets_unique.txt"
SUMMARY_FILE="$OUTPUT_DIR/summary.txt"
LOG_FILE="$OUTPUT_DIR/recon.log"

# ============================================================
# COLORS
# ============================================================

if [ -t 1 ]; then
    BOLD="\033[1m"
    GREEN="\033[32m"
    YELLOW="\033[33m"
    RED="\033[31m"
    BLUE="\033[34m"
    CYAN="\033[36m"
    RESET="\033[0m"
else
    BOLD=""
    GREEN=""
    YELLOW=""
    RED=""
    BLUE=""
    CYAN=""
    RESET=""
fi

OK="${GREEN}✓${RESET}"
WARN="${YELLOW}⚠${RESET}"
BAD="${RED}✗${RESET}"

# ============================================================
# HELPERS
# ============================================================

print_line() {
    echo "══════════════════════════════════════════════════════════════════"
}

count_file_lines() {
    local file="$1"
    if [ -s "$file" ]; then
        wc -l < "$file" | tr -d ' '
    else
        echo 0
    fi
}

format_duration() {
    local seconds="$1"
    local mins=$((seconds / 60))
    local secs=$((seconds % 60))
    printf "%02dm %02ds" "$mins" "$secs"
}

log() {
    echo "$*" | tee -a "$LOG_FILE"
}

# ============================================================
# CHECKS
# ============================================================

TOOLS=(subfinder httpx subzy waybackurls curl jq dig whois)
for tool in "${TOOLS[@]}"; do
    if ! command -v "$tool" &> /dev/null; then
        echo "[!] Missing tool: $tool — please install it before running"
        exit 1
    fi
done

mkdir -p "$OUTPUT_DIR"
: > "$LOG_FILE"

print_banner
print_line
echo "  recon.sh — starting passive OSINT recon on $DOMAIN"
echo "  Output directory: $OUTPUT_DIR"
print_line
echo ""

# ============================================================
# TARGET INFO — PASSIVE DNS RESOLUTION
# ============================================================

log "[*] Resolving $DOMAIN..."

MAIN_IP=$(dig +short A "$DOMAIN" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)

if [ -n "$MAIN_IP" ]; then
    log "[+] Main IP: $MAIN_IP"
else
    log "[!] Could not resolve $DOMAIN to an IPv4 address"
fi
log ""

# ============================================================
# WHOIS LOOKUP
# ============================================================

log "[*] Running WHOIS lookup..."

whois "$DOMAIN" > "$WHOIS_FILE" 2>&1

get_whois_field() {
    local pattern="$1"
    grep -im1 -E "$pattern" "$WHOIS_FILE" | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '\r' | sed -E 's/[[:space:]]*$//'
}

WHOIS_REGISTRAR=$(get_whois_field '^Registrar:')
WHOIS_ORG=$(get_whois_field '^Registrant Organi[sz]ation:')
WHOIS_STREET=$(get_whois_field '^Registrant Street:')
WHOIS_CITY=$(get_whois_field '^Registrant City:')
WHOIS_STATE=$(get_whois_field '^Registrant State/Province:')
WHOIS_POSTAL=$(get_whois_field '^Registrant Postal Code:')
WHOIS_COUNTRY=$(get_whois_field '^Registrant Country:')
WHOIS_PHONE=$(get_whois_field '^Registrant Phone:')
WHOIS_CREATED=$(get_whois_field '^(Creation Date|Created On|Domain Registration Date):')
WHOIS_EXPIRES=$(get_whois_field '^(Registry Expiry Date|Expiration Date|Registrar Registration Expiration Date):')

WHOIS_ADDRESS=""
for part in "$WHOIS_STREET" "$WHOIS_CITY" "$WHOIS_STATE" "$WHOIS_POSTAL" "$WHOIS_COUNTRY"; do
    if [ -n "$part" ]; then
        WHOIS_ADDRESS="${WHOIS_ADDRESS}${WHOIS_ADDRESS:+, }${part}"
    fi
done

if [ -n "$WHOIS_ORG" ] || [ -n "$WHOIS_REGISTRAR" ]; then
    log "[+] Registrar: ${WHOIS_REGISTRAR:-Unknown}"
    log "[+] Registrant Org: ${WHOIS_ORG:-Redacted/Unknown}"
else
    log "[!] WHOIS data unavailable or fully redacted for this domain"
fi
log ""

# ============================================================
# STEP 1 — SUBDOMAIN ENUMERATION WITH SUBFINDER
# ============================================================

log "[*] ${BOLD}${CYAN}STEP 1/5${RESET} — Enumerating subdomains with subfinder..."
subfinder -d "$DOMAIN" -silent -o "$SUBFINDER_FILE" >> "$LOG_FILE" 2>&1
SUBFINDER_COUNT=$(count_file_lines "$SUBFINDER_FILE")
log "[+] subfinder found $SUBFINDER_COUNT subdomain(s) -> $SUBFINDER_FILE"
log ""

# ============================================================
# STEP 2 — CERTIFICATE TRANSPARENCY WITH CRT.SH
# ============================================================

log "[*] ${BOLD}${CYAN}STEP 2/5${RESET} — Enumerating certificate transparency entries with crt.sh..."

: > "$CRT_FILE"
CRT_RESPONSE=$(curl -sk --max-time 25 "https://crt.sh/?q=%25.${DOMAIN}&output=json")

if echo "$CRT_RESPONSE" | jq empty >/dev/null 2>&1; then
    echo "$CRT_RESPONSE" \
        | jq -r '.[].name_value' 2>/dev/null \
        | sed 's/\*\.//g' \
        | tr '\r' '\n' \
        | tr '\n' '\n' \
        | grep -iE "(^|\\.)${DOMAIN}$" \
        | sort -u > "$CRT_FILE"
else
    log "[!] crt.sh did not return valid JSON or timed out. Continuing without crt.sh results."
fi

CRT_COUNT=$(count_file_lines "$CRT_FILE")
log "[+] crt.sh found $CRT_COUNT unique entr$( [ "$CRT_COUNT" -eq 1 ] && echo "y" || echo "ies" ) -> $CRT_FILE"
log ""

# ============================================================
# MERGE SUBDOMAINS
# ============================================================

log "[*] Merging and deduplicating enumeration results..."
cat "$SUBFINDER_FILE" "$CRT_FILE" 2>/dev/null \
    | sed 's/^\*\.//g' \
    | sed 's/[[:space:]]//g' \
    | grep -iE "(^|\\.)${DOMAIN}$" \
    | sort -u > "$SUBS_FILE"

UNIQUE_COUNT=$(count_file_lines "$SUBS_FILE")
SUB_COUNT="$UNIQUE_COUNT"
log "[+] Unique subdomains: $SUB_COUNT -> $SUBS_FILE"
log ""

# ============================================================
# STEP 3 — FIND LIVE HOSTS
# ============================================================

log "[*] ${BOLD}${CYAN}STEP 3/5${RESET} — Checking which subdomains are live with httpx..."

if [ "$SUB_COUNT" -gt 0 ]; then
    httpx -silent -title -status-code -tech-detect -follow-redirects -ip \
        -l "$SUBS_FILE" -o "$LIVE_FILE" >> "$LOG_FILE" 2>&1
else
    : > "$LIVE_FILE"
fi

LIVE_COUNT=$(count_file_lines "$LIVE_FILE")
log "[+] Found $LIVE_COUNT live host(s) -> $LIVE_FILE"
log ""

# ============================================================
# PASSIVE BATCH IP GEOLOCATION
# ============================================================

log "[*] Gathering passive geolocation for discovered IPs..."

: > "$GEO_FILE"

# Build "ip|host" pairs: one line per live host, IP pulled from httpx's -ip output.
HOST_IP_PAIRS_FILE="$OUTPUT_DIR/.host_ip_pairs.tmp"
: > "$HOST_IP_PAIRS_FILE"

if [ -s "$LIVE_FILE" ]; then
    while IFS= read -r line; do
        HOST=$(echo "$line" | awk '{print $1}')
        IP=$(echo "$line" | grep -oE '\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\]' | tr -d '[]' | head -1)
        if [ -n "$IP" ]; then
            echo "${IP}|${HOST}" >> "$HOST_IP_PAIRS_FILE"
        fi
    done < "$LIVE_FILE"
fi

if [ -n "$MAIN_IP" ]; then
    echo "${MAIN_IP}|${DOMAIN}" >> "$HOST_IP_PAIRS_FILE"
fi

UNIQUE_IPS=($(cut -d'|' -f1 "$HOST_IP_PAIRS_FILE" | sort -u))
UNIQUE_IP_COUNT=${#UNIQUE_IPS[@]}

GEO_CITY=""
GEO_REGION=""
GEO_COUNTRY=""
GEO_ISP=""
GEO_ASN=""

if [ "$UNIQUE_IP_COUNT" -gt 0 ]; then
    BATCH_RESULTS_FILE="$OUTPUT_DIR/.batch_results.tmp"
    : > "$BATCH_RESULTS_FILE"

    CHUNK_SIZE=100
    TOTAL_CHUNKS=$(( (UNIQUE_IP_COUNT + CHUNK_SIZE - 1) / CHUNK_SIZE ))
    CHUNK_NUM=0

    for ((i=0; i<UNIQUE_IP_COUNT; i+=CHUNK_SIZE)); do
        CHUNK_NUM=$((CHUNK_NUM + 1))
        CHUNK=("${UNIQUE_IPS[@]:i:CHUNK_SIZE}")

        BATCH_BODY=$(printf '%s\n' "${CHUNK[@]}" | jq -R . | jq -s '[.[] | {query: .}]')

        RETRY=0
        while true; do
            HTTP_CODE=$(curl -sk --max-time 15 -o "$OUTPUT_DIR/.batch_chunk.tmp" -w "%{http_code}" \
                -X POST "http://ip-api.com/batch?fields=query,status,city,regionName,country,isp,as" \
                -H "Content-Type: application/json" \
                -d "$BATCH_BODY")

            if [ "$HTTP_CODE" = "429" ] && [ "$RETRY" -lt 2 ]; then
                RETRY=$((RETRY + 1))
                log "[!] Rate limited by ip-api.com, waiting 60s before retry ($RETRY/2)..."
                sleep 60
                continue
            fi
            break
        done

        if [ "$HTTP_CODE" = "200" ]; then
            jq -c '.[]' "$OUTPUT_DIR/.batch_chunk.tmp" >> "$BATCH_RESULTS_FILE" 2>/dev/null
        else
            log "[!] Geolocation batch request $CHUNK_NUM/$TOTAL_CHUNKS failed (HTTP $HTTP_CODE)"
        fi

        # ip-api's free batch endpoint allows 15 req/min — pace ourselves if more chunks remain.
        if [ "$CHUNK_NUM" -lt "$TOTAL_CHUNKS" ]; then
            sleep 4
        fi
    done
    rm -f "$OUTPUT_DIR/.batch_chunk.tmp"

    {
        echo "IP Address       | Hostname(s)                    | City, Region, Country          | ISP / ASN"
        echo "------------------------------------------------------------------------------------------------------------"
    } > "$GEO_FILE"

    while IFS= read -r ip; do
        HOSTS=$(grep "^${ip}|" "$HOST_IP_PAIRS_FILE" | cut -d'|' -f2 | sort -u | paste -sd, -)
        RESULT=$(grep "\"query\":\"${ip}\"" "$BATCH_RESULTS_FILE" | head -1)

        if [ -n "$RESULT" ] && echo "$RESULT" | jq -e '.status == "success"' >/dev/null 2>&1; then
            CITY=$(echo "$RESULT" | jq -r '.city // "Unknown"')
            REGION=$(echo "$RESULT" | jq -r '.regionName // "Unknown"')
            COUNTRY=$(echo "$RESULT" | jq -r '.country // "Unknown"')
            ISP=$(echo "$RESULT" | jq -r '.isp // "Unknown"')
            ASN=$(echo "$RESULT" | jq -r '.as // "Unknown"')
        else
            CITY="Unknown"; REGION="Unknown"; COUNTRY="Unknown"; ISP="Unknown"; ASN="Unknown"
        fi

        printf "%-17s | %-30s | %-30s | %s (%s)\n" \
            "$ip" "$HOSTS" "${CITY}, ${REGION}, ${COUNTRY}" "$ISP" "$ASN" >> "$GEO_FILE"

        if [ "$ip" = "$MAIN_IP" ]; then
            GEO_CITY="$CITY"; GEO_REGION="$REGION"; GEO_COUNTRY="$COUNTRY"
            GEO_ISP="$ISP"; GEO_ASN="$ASN"
        fi
    done < <(printf '%s\n' "${UNIQUE_IPS[@]}")

    rm -f "$BATCH_RESULTS_FILE"
    log "[+] Geolocated $UNIQUE_IP_COUNT unique IP(s) -> $GEO_FILE"
else
    log "[!] No resolvable IPs found to geolocate"
fi

rm -f "$HOST_IP_PAIRS_FILE"

{
    echo "Domain           : $DOMAIN"
    echo "Main IP          : ${MAIN_IP:-Unresolved}"
    echo "Registrar        : ${WHOIS_REGISTRAR:-Unknown}"
    echo "Registrant Org   : ${WHOIS_ORG:-Redacted/Unknown}"
    echo "Registered Address: ${WHOIS_ADDRESS:-Redacted/Unknown}"
    echo "Registrant Phone : ${WHOIS_PHONE:-Redacted/Unknown}"
    echo "Domain Created   : ${WHOIS_CREATED:-Unknown}"
    echo "Domain Expires   : ${WHOIS_EXPIRES:-Unknown}"
    echo "City             : ${GEO_CITY:-Unknown}"
    echo "Region           : ${GEO_REGION:-Unknown}"
    echo "Country          : ${GEO_COUNTRY:-Unknown}"
    echo "ISP              : ${GEO_ISP:-Unknown}"
    echo "ASN              : ${GEO_ASN:-Unknown}"
    echo "Unique Live IPs  : $UNIQUE_IP_COUNT"
} > "$TARGET_INFO_FILE"

log ""

# ============================================================
# STEP 4 — SUBDOMAIN TAKEOVER CHECK
# ============================================================

log "[*] ${BOLD}${CYAN}STEP 4/5${RESET} — Checking for subdomain takeovers with subzy..."

: > "$VULN_FILE"
: > "$SUBZY_RAW_FILE"

if [ "$SUB_COUNT" -gt 0 ]; then
    subzy run --targets "$SUBS_FILE" --vuln --hide_fails > "$SUBZY_RAW_FILE" 2>&1

    # Keep only actual-looking findings, not subzy banners/config lines.
    grep -vE '^\[ \* \]|^\[ No \]|^\[ Yes \]|^\[ [0-9]+ \]|^$' "$SUBZY_RAW_FILE" \
        | grep -Ei 'vulnerable|takeover|CNAME|NXDOMAIN|fingerprint|dangling|claim|Not Found|NoSuchBucket|There isn.t a GitHub Pages site here' \
        > "$VULN_FILE" || true
fi

VULN_COUNT=$(count_file_lines "$VULN_FILE")

if [ "$VULN_COUNT" -gt 0 ]; then
    log "[!!!] $VULN_COUNT potential takeover candidate(s) found:"
    sed 's/^/    - /' "$VULN_FILE" | tee -a "$LOG_FILE"
    log "[!!!] Review details -> $VULN_FILE"
else
    log "[-] No takeover candidates found"
fi
log ""

# ============================================================
# STEP 5 — JS SECRET SCANNING
# ============================================================

log "[*] ${BOLD}${CYAN}STEP 5/5${RESET} — Fetching JS files from Wayback Machine..."

echo "$DOMAIN" \
    | waybackurls 2>> "$LOG_FILE" \
    | grep -Ei '\.js([?#].*)?$' \
    | sort -u > "$JS_FILE"

JS_COUNT=$(count_file_lines "$JS_FILE")
log "[+] Found $JS_COUNT JS file(s). Scanning for possible secrets..."
log ""

: > "$SECRETS_FILE"
: > "$SECRETS_CLEAN"
: > "$DEDUP_FILE"

CHECKED=0
if [ "$JS_COUNT" -gt 0 ]; then
    while IFS= read -r url; do
        CHECKED=$((CHECKED + 1))
        printf "[*] Checking JS file %s/%s...\r" "$CHECKED" "$JS_COUNT"

        MATCHES=$(curl -sk --max-time 10 "$url" \
            | grep -iEo ".{0,30}(api_key|apikey|api_secret|secret|password|passwd|token|access_token|auth_token|private_key|client_secret|access_key|authorization)['\"]?[[:space:]]*[:=][[:space:]]*['\"][a-zA-Z0-9+/\-_]{8,}['\"]" || true)

        if [ -n "$MATCHES" ]; then
            echo "" | tee -a "$LOG_FILE"
            echo "[!] POTENTIAL SECRETS in $url" | tee -a "$SECRETS_FILE" "$LOG_FILE"
            echo "$MATCHES" | tee -a "$SECRETS_FILE" "$LOG_FILE"
            echo "---" | tee -a "$SECRETS_FILE" "$LOG_FILE"

            echo "# Source: $url" >> "$SECRETS_CLEAN"
            echo "$MATCHES" | while IFS= read -r match; do
                KEYWORD=$(echo "$match" | grep -iEo "(api_key|apikey|api_secret|secret|password|passwd|token|access_token|auth_token|private_key|client_secret|access_key|authorization)" | head -1)
                VALUE=$(echo "$match" | grep -iEo "['\"][a-zA-Z0-9+/\-_]{8,}['\"]" | tr -d "'\"" | head -1)
                if [ -n "$KEYWORD" ] && [ -n "$VALUE" ]; then
                    echo "  $KEYWORD: $VALUE" >> "$SECRETS_CLEAN"
                fi
            done
            echo "" >> "$SECRETS_CLEAN"
        fi
    done < "$JS_FILE"
    echo ""
fi

if [ -s "$SECRETS_FILE" ]; then
    SECRET_COUNT=$(grep -c "POTENTIAL SECRETS" "$SECRETS_FILE" || true)
    grep -v "^#" "$SECRETS_CLEAN" | grep -v "^$" | sort -u > "$DEDUP_FILE"
    DEDUP_COUNT=$(count_file_lines "$DEDUP_FILE")

    log "[!!!] Potential secrets found in $SECRET_COUNT JS file(s) -> $SECRETS_FILE"
    log "[+] $DEDUP_COUNT unique secret candidate(s) after deduplication -> $DEDUP_FILE"
else
    SECRET_COUNT=0
    DEDUP_COUNT=0
    log "[-] No obvious secrets found in JS files"
fi

# ============================================================
# SUMMARY
# ============================================================

END_TIME=$(date +%s)
ELAPSED=$((END_TIME - START_TIME))
DURATION=$(format_duration "$ELAPSED")

if [ "$VULN_COUNT" -gt 0 ] && [ "$SECRET_COUNT" -gt 0 ]; then
    OVERALL_STATUS="${RED}HIGH PRIORITY REVIEW${RESET}"
elif [ "$VULN_COUNT" -gt 0 ] || [ "$SECRET_COUNT" -gt 0 ]; then
    OVERALL_STATUS="${YELLOW}REVIEW REQUIRED${RESET}"
else
    OVERALL_STATUS="${GREEN}PASS${RESET}"
fi

TAKEOVER_DISPLAY="$VULN_COUNT"
SECRETS_DISPLAY="$SECRET_COUNT"

if [ "$VULN_COUNT" -eq 0 ]; then
    TAKEOVER_DISPLAY="${OK} None"
fi

if [ "$SECRET_COUNT" -eq 0 ]; then
    SECRETS_DISPLAY="${OK} None"
fi

{
echo ""
print_line
echo "                  Passive OSINT Recon Summary"
print_line
echo ""
printf "Target               : %s\n" "$DOMAIN"
printf "Output Directory     : %s\n" "$OUTPUT_DIR"
printf "Scan Duration        : %s\n" "$DURATION"
echo ""
printf "Registrar            : %s\n" "${WHOIS_REGISTRAR:-Unknown}"
printf "Registrant Org       : %s\n" "${WHOIS_ORG:-Redacted/Unknown}"
printf "Registrant Address   : %s\n" "${WHOIS_ADDRESS:-Redacted/Unknown}"
printf "Registrant Phone     : %s\n" "${WHOIS_PHONE:-Redacted/Unknown}"
echo ""
printf "Main IP Address      : %s\n" "${MAIN_IP:-Unresolved}"
printf "Geolocation          : %s\n" "${GEO_CITY:+${GEO_CITY}, }${GEO_REGION:+${GEO_REGION}, }${GEO_COUNTRY:-Unknown}"
printf "ISP / ASN            : %s\n" "${GEO_ISP:-Unknown}${GEO_ASN:+ (${GEO_ASN})}"
printf "Unique Live IPs      : %s (see ip_geolocation.txt)\n" "${UNIQUE_IP_COUNT:-0}"
echo ""
printf "Subfinder Results    : %s\n" "$SUBFINDER_COUNT"
printf "crt.sh Results       : %s\n" "$CRT_COUNT"
printf "Unique Subdomains    : %s\n" "$UNIQUE_COUNT"
printf "Live Hosts           : %s\n" "$LIVE_COUNT"
echo ""
printf "Takeover Candidates  : %b\n" "$TAKEOVER_DISPLAY"
printf "JavaScript Files     : %s\n" "$JS_COUNT"
printf "Secrets Found        : %b\n" "$SECRETS_DISPLAY"
echo ""
print_line
echo "Findings"
print_line
echo ""

if [ "$VULN_COUNT" -gt 0 ]; then
    printf "%b %s potential takeover candidate(s) detected.\n" "$WARN" "$VULN_COUNT"
else
    printf "%b No takeover candidates detected.\n" "$OK"
fi

if [ "$SECRET_COUNT" -gt 0 ]; then
    printf "%b %s JavaScript file(s) contain potential secrets.\n" "$WARN" "$SECRET_COUNT"
else
    printf "%b No JavaScript secrets detected.\n" "$OK"
fi

printf "%b %s live host(s) are responding.\n" "$OK" "$LIVE_COUNT"

echo ""
echo "Review"
echo "------"
if [ "$LIVE_COUNT" -gt 0 ]; then
    echo "• Review exposed services such as cpanel, webmail, webdisk, and mail."
    echo "• Verify TLS configuration and security headers on live hosts."
fi
if [ "$SUB_COUNT" -gt 0 ]; then
    echo "• Investigate unexpected or unknown subdomains."
fi
if [ "$VULN_COUNT" -gt 0 ]; then
    echo "• Manually verify takeover candidates before remediation."
fi
if [ "$SECRET_COUNT" -gt 0 ]; then
    echo "• Rotate exposed secrets after confirming they are valid."
fi
echo "• Run deeper scans only on assets you own or are authorized to test."

echo ""
echo "Results Saved"
echo "-------------"
echo "Files:"
echo "• target_info.txt"
echo "• whois.txt"
echo "• ip_geolocation.txt"
echo "• subdomains.txt"
echo "• live_hosts.txt"
echo "• takeover_vuln.txt"
echo "• takeover_subzy_raw.log"
echo "• js_files.txt"
echo "• secrets.txt"
echo "• summary.txt"
echo "• recon.log"

echo ""
printf "Overall Status       : %b\n" "$OVERALL_STATUS"
print_line
echo ""
} | tee "$SUMMARY_FILE"

echo "[*] All output saved to $OUTPUT_DIR"
echo "[*] Review summary at $SUMMARY_FILE"
echo ""
