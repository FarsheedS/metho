#!/usr/bin/env bash
#
# Metho — Automated Recon Pipeline
#
# Usage:
#   docker run --rm -it -v $(pwd)/results:/output metho [options]
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source all library scripts
source "${SCRIPT_DIR}/lib/utils.sh"
source "${SCRIPT_DIR}/lib/canonical_dns.sh"
source "${SCRIPT_DIR}/lib/classify.sh"
source "${SCRIPT_DIR}/lib/phase1.sh"
source "${SCRIPT_DIR}/lib/phase2.sh"
source "${SCRIPT_DIR}/lib/phase3.sh"
source "${SCRIPT_DIR}/lib/consolidate.sh"
source "${SCRIPT_DIR}/lib/results.sh"

# Parse CLI arguments
parse_args "$@"
validate_args

# Setup
validate_deps
setup_dirs
init_log

# Initialize the canonical DNS dataset
init_canonical_dns

# Load the ASN provider configuration for deterministic IP classification
load_asn_config

# Load the DNS resolver list: built-in static trickest list used as-is (no
# health-check — dnsx retries across the pool), a custom --resolvers FILE|URL
# health-checked before use. Sets RESOLVERS_FILE (used by all dnsx calls).
load_resolvers

# Banner
echo ""
echo -e "${CYAN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║        Metho — Recon Pipeline                    ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}"
echo ""
log_info "Domains:    ${DOMAINS:-<not set>}"
log_info "Domains file: ${DOMAINS_FILE:-<not set>}"
log_info "DNS mode:   ${DNS_MODE}"
if [[ "$DNS_MODE" == "doh" ]]; then
    log_info "DNS endpoints: ${DOH_ENDPOINTS:-${DOH_ENDPOINTS_DEFAULT}}"
fi
log_info "Auto mode:  ${AUTO}"
log_info "Output:     ${OUTPUT_DIR}"
log_info "Threads:    ${THREADS}"
log_info "HTTP rate:  ${RATE_LIMIT}/s (target-facing httpx/Katana aggregate)"
log_info "DNS rate:   ${DNSX_RATE_LIMIT}/s (resolver-facing dnsx aggregate)"
if (( ${NMAP_MAX_RATE:-0} > 0 )); then
    log_info "Scan rate:  naabu ${NAABU_RATE} pps, nmap max-rate ${NMAP_MAX_RATE} pps"
else
    log_info "Scan rate:  naabu ${NAABU_RATE} pps (nmap uncapped)"
fi
log_info "Parallel hosts (per-tool): ${PARALLEL_HOSTS}"
log_info "Parallel domains (Phase 1): ${PARALLEL_DOMAINS}"
if [[ "$PORT_SCAN" == true ]]; then
    log_info "Port scan:  true (naabu top ${NAABU_TOP_PORTS}, nmap -sV cap: top ${NMAP_TOP_PORTS} ports)"
else
    # Don't advertise an nmap cap that will never be applied — with port
    # scanning off, Phase 3 still runs classification and the ASN lookup, but
    # Stages 4a/4b never start.
    log_info "Port scan:  false (--no-port-scan — classification still runs)"
fi
if [[ "$SKIP_PERMUTATION" == true ]]; then
    log_info "Permutation: DISABLED (--skip-permutation)"
elif (( ${DNSGEN_SKIP_THRESHOLD:-0} > 0 )); then
    log_info "Permutation: dnsgen enabled (skip if > ${DNSGEN_SKIP_THRESHOLD} subdomains, max input ${DNSGEN_MAX_INPUT})"
else
    log_info "Permutation: dnsgen enabled (never skipped; max input ${DNSGEN_MAX_INPUT}, output cap ${DNSGEN_MAX_OUTPUT_BYTES} bytes)"
fi
# Stage budgets, surfaced because they are what truncates a run's coverage and
# the two that moved most (crawl, github-subdomains) were previously either
# declared inline at their call site or absent from this banner entirely.
log_info "Budgets:    domain ${DOMAIN_TIMEOUT}s, crawl ${CRAWL_STAGE_TIMEOUT}s, github ${GITHUB_SUBDOMAINS_TIMEOUT}s, cloud_enum ${CLOUD_ENUM_TIMEOUT}s"
log_info "Crawl caps: CeWL ${CEWL_MAX_HOSTS:-300}, Katana/SubDomainizer ${CRAWL_MAX_HOSTS:-300} hosts (0=unlimited)"
[[ "${CRAWL_SKIP_4XX:-1}" != "1" ]] && log_info "Crawl filter: 4xx/5xx/no-response hosts kept (--crawl-include-errors)"
[[ -n "${CLOUD_ENUM_ROOTS:-}" || -n "${CLOUD_ENUM_EXCLUDE_ROOTS:-}" ]] && log_info "Cloud_enum root policy: include=${CLOUD_ENUM_ROOTS:-all}, exclude=${CLOUD_ENUM_EXCLUDE_ROOTS:-none}"
[[ -n "${PORT_SCAN_ROOTS:-}" || -n "${PORT_SCAN_EXCLUDE_ROOTS:-}" ]] && log_info "Port-scan root policy: include=${PORT_SCAN_ROOTS:-all}, exclude=${PORT_SCAN_EXCLUDE_ROOTS:-none}"
[[ -n "$SUBFASTER_PROVIDER_CONFIG" ]] && log_info "Subfaster config: ${SUBFASTER_PROVIDER_CONFIG}"
[[ -n "$PASSIVE_PROXY" ]] && log_info "Passive proxy: ${PASSIVE_PROXY} (crt.name, GitHub, subfaster, waymore only — scanning stays direct)"
[[ -n "$ASN_CONFIG_FILE" ]] && log_info "ASN config: ${ASN_CONFIG_FILE}"
log_info "Waymore mode: ${WAYMORE_MODE}"
[[ -n "$CLOUD_ENUM_KEYWORDS" ]] && log_info "Cloud enum keywords: ${CLOUD_ENUM_KEYWORDS}"
echo ""

# ── Resolve root domains ────────────────────────────────────────────────────
ROOT_DOMAINS_FILE=$(resolve_domain_file "${OUTPUT_DIR}/root_domains.txt")

if [[ -z "$ROOT_DOMAINS_FILE" || ! -s "$ROOT_DOMAINS_FILE" ]]; then
    log_error "No root domains provided. Use --domains or --domains-file."
    exit 1
fi

log_success "Loaded $(wc -l < "$ROOT_DOMAINS_FILE") root domains"

# ── Phase 1: Subdomain Discovery ────────────────────────────────────────────
if ! should_skip_phase 1; then
    run_phase1 "$ROOT_DOMAINS_FILE"

    checkpoint "Phase 1 complete. Subdomains discovered for $(wc -l < "$ROOT_DOMAINS_FILE") domain(s)." || true
else
    log_info "Skipping Phase 1 (--skip-phase)"
fi

# ── Phase 2: Cloud Asset Discovery ─────────────────────────────────────────
if ! should_skip_phase 2; then
    # Phase 2 reads the canonical DNS dataset (Phase 1's source of truth) and
    # the root domains directly; the per-run intermediate lists that used to be
    # passed to it were never consumed by run_phase2, so they are no longer
    # built here.
    run_phase2 "$ROOT_DOMAINS_FILE"

    checkpoint "Phase 2 complete. Cloud assets: $(wc -l < "${OUTPUT_DIR}/phase2/final_cloud_assets.txt" 2>/dev/null || echo '?')" || true
else
    log_info "Skipping Phase 2 (--skip-phase / --skip-cloud)"
fi

# ── Phase 3: IP → Classification → Port Scan ────────────────────────────────
if ! should_skip_phase 3; then
    # Phase 3's late pass diffs against the probe ledger. When Phase 1 ran, its
    # merge already produced that ledger; with --skip-phase 1 it never runs, and
    # the ledger would be empty (setup_dirs deletes any stale copy), so the late
    # pass would re-probe every resolved host that stayed silent. Rebuild it from
    # whatever per-domain ledgers exist.
    if should_skip_phase 1; then
        merge_probe_ledgers || true
    fi
    run_phase3

    checkpoint "Phase 3 complete. IPs: $(wc -l < "${OUTPUT_DIR}/phase3/all_resolved_ips.txt" 2>/dev/null || echo '?') | ASNs: $(wc -l < "${OUTPUT_DIR}/phase3/asn_list.txt" 2>/dev/null || echo '?')" || true
else
    log_info "Skipping Phase 3 (--skip-phase)"
fi

# ── Final Consolidation ────────────────────────────────────────────────────
run_consolidation

# ── Per-Root-Domain Results ───────────────────────────────────────────────────
# Clean, concise per-root presentation layer sliced from the global datasets.
# Runs only after all discovery/DNS/HTTPX/cloud/classification/Nmap phases have
# completed. Does not re-run tools or duplicate raw artifacts.
generate_per_root_results

# ── Run completeness check ──────────────────────────────────────────────────
# A domain worker killed by its wall-clock watchdog leaves every later stage
# unrun for that domain. That used to be one [!] line buried in the log while
# the pipeline still announced success, so an operator reading only the tail
# would take a truncated domain for a covered one. Anything recorded here means
# the results are INCOMPLETE for the domains named.
TRUNCATIONS_FILE="${OUTPUT_DIR}/stage_truncations.txt"
if [[ -s "$TRUNCATIONS_FILE" ]]; then
    echo ""
    log_error "════════════════════════════════════════════════════════════════"
    log_error "  RUN INCOMPLETE — $(wc -l < "$TRUNCATIONS_FILE" | tr -d ' ') truncation(s) recorded"
    log_error "════════════════════════════════════════════════════════════════"
    while IFS=$'\t' read -r _td _tw _tdetail; do
        [[ -n "$_td" ]] || continue
        log_error "  ${_td}: ${_tw} — ${_tdetail}"
    done < "$TRUNCATIONS_FILE"
    log_error "  Results for those domains are LOWER BOUNDS, not coverage."
    log_error "  Details: ${TRUNCATIONS_FILE}"
    log_error "════════════════════════════════════════════════════════════════"
    echo ""
    log_warn "Recon pipeline finished, but WITH TRUNCATION — see the errors above."
else
    log_success "Recon pipeline complete!"
fi
log_info "Full log saved to ${OUTPUT_DIR}/recon.log"