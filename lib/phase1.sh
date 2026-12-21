#!/usr/bin/env bash
# Phase 1: Root Domains → All Subdomains
# For each root domain, discovers subdomains via passive enumeration,
# historical recon, DNS brute force, and web crawling.

# ── dnsgen ranking + byte cap (pure; unit-tested) ─────────────────────────────
# _dnsgen_rank_cap <permutations_file> <seeds_file> <byte_cap>
#
# Rewrites the permutations file in place with the most plausible candidates
# that fit `cap` bytes and prints how many were dropped. Ranking rewards what a
# permutation ADDS for a hunter:
#   * one new label on a seed (staging.mcdonalds.com, dev-api.mcdonalds.com):
#     the normal way subdomains are named — scored highest;
#   * a new label that shares a word with a seed label (dev-staging from
#     staging.mcdonalds.com) — ranked ABOVE an unrelated new label;
#   * a recombination of labels already seen in the seeds (staging.dev.mcdonalds.com)
#     — lower still, because those names are usually random;
#   * deeper names below them; shorter names above; ties alphabetical.
# Seed labels = labels of the seed hostnames plus the words inside them
# (split on "-" and digits) so "staging" matches a seed "staging-api".
_dnsgen_rank_cap() {
    local perm_file="$1" seeds_file="$2" cap="$3"
    local kept="${perm_file}.kept" dropped_file="${perm_file}.dropped"
    awk -v seeds_file="$seeds_file" '
        BEGIN {
            while ((getline sd < seeds_file) > 0) {
                sl = tolower(sd); n = split(sl, p, ".")
                for (i = 1; i <= n; i++) {
                    labels[p[i]] = 1
                    m = split(p[i], w, /[-0-9]+/)
                    for (j = 1; j <= m; j++) if (length(w[j]) >= 2) words[w[j]] = 1
                }
            }
            close(seeds_file)
        }
        {
            h = tolower($0); n = split(h, p, ".")
            novel = 0; novel_word = 0; recomb = 0
            for (i = 1; i <= n; i++) {
                if (p[i] in labels) { recomb++; continue }
                novel++
                m = split(p[i], w, /[-0-9]+/)
                for (j = 1; j <= m; j++) if (w[j] in words) { novel_word++; break }
            }
            if (novel == 1 && recomb > 0) sc = 1000 - (n * 5) + novel_word * 50
            else if (novel >= 1 && recomb >= 1) sc = 700 - (n * 5) + novel_word * 50
            else if (novel >= 1) sc = 500 - (n * 5)
            else sc = 200 - (n * 5) - recomb
            if (sc < 0) sc = 0
            printf "%06d\t%s\n", 9999 - sc, h
        }
    ' "$perm_file" | LC_ALL=C sort -t "$(printf '\t')" -k1,1n -k2,2 | cut -f2 \
        | awk -v cap="$cap" '
            BEGIN { b = 0; d = 0 }
            { if (b + length($0) + 1 > cap) { d++; next } print; b += length($0) + 1 }
            END { print d > "/dev/stderr" }
        ' > "$kept" 2> "$dropped_file"
    mv "$kept" "$perm_file"
    local dropped
    dropped=$(tr -d '[:space:]' < "$dropped_file"); rm -f "$dropped_file"
    printf '%s\n' "${dropped:-0}"
}

run_phase1() {
    local pdir="${OUTPUT_DIR}/phase1"
    mkdir -p "$pdir"
    CURRENT_PHASE=1

    local root_domains_file="$1"
    if [[ ! -s "$root_domains_file" ]]; then
        log_error "No root domains file provided for Phase 1"
        return 1
    fi

    local domain_count
    domain_count=$(wc -l < "$root_domains_file")
    log_info "═══ PHASE 1: Root Domains → Subdomains (${domain_count} domains) ═══"

    # Process domains in parallel. Each domain gets its own canonical_dns.tsv
    # and httpx_metadata.tsv (set in process_domain via CANONICAL_DNS_TSV /
    # HTTPX_META_TSV exports scoped to the subshell). After all domains
    # complete, merge_per_domain_dns combines them into the global TSV that
    # Phase 2 and Phase 3 consume.
    _process_domain_wrapper() {
        local _d="$1" _phase="${2:-all}" _cap="${DOMAIN_TIMEOUT:-7200}"
        local _saved_cwd="$PWD"
        # A worker subshell inherits the main shell's EXIT trap text (e.g. the
        # DoH proxy stop trap) via `trap -p EXIT`, even though it would not run
        # it itself. Stage 4 chains a worker-local EXIT trap; without clearing
        # the inherited one here, an abnormal worker exit would evaluate
        # `_doh_proxy_stop` inside the worker and kill the shared proxy.
        trap - EXIT
        if [[ "$_cap" -le 0 ]]; then
            # Subshell: process_domain cd's into the domain directory and must not
            # move the caller (the active-worker loop lists its queue by a path).
            ( process_domain "$_d" "$pdir" "$_phase" )
            cd "$_saved_cwd" 2>/dev/null || true
            return 0
        fi
        # Run the domain as a background job in THIS shell so it keeps every
        # sourced function (`timeout` cannot wrap a shell function), guarded by
        # a watchdog that TERMs then KILLs it if it outlives the cap. One stuck
        # domain can no longer gate the whole pool; partial results are kept.
        local _wd_grace="${METHO_WATCHDOG_GRACE:-10}"
        [[ "$_wd_grace" =~ ^[0-9]+$ ]] || _wd_grace=10
        local _wd_marker="${pdir}/.${_d}.watchdog_fired"
        rm -f "$_wd_marker" 2>/dev/null || true
        process_domain "$_d" "$pdir" "$_phase" &
        local _worker=$!
        # Kill the worker's whole process tree, not only the shell: background
        # stage jobs (CeWL, Stage-1 sources, crawl subshells) are descendants
        # and would otherwise keep running against the target after the
        # watchdog fired. The helper snapshots the tree before TERM so a
        # TERM-ignoring descendant is still reached by the KILL phase after
        # reparenting. The marker tells the parent the timeout fired, so the
        # watchdog is allowed to finish its escalation instead of being
        # cancelled the moment the worker shell exits.
        ( sleep "$_cap"; : > "$_wd_marker" 2>/dev/null || true; _metho_kill_tree_escalate "$_worker" "$_wd_grace" ) &
        local _watch=$!
        wait "$_worker" 2>/dev/null; local _rc=$?
        if [[ -e "$_wd_marker" ]]; then
            wait "$_watch" 2>/dev/null || true
        else
            kill -TERM "$_watch" 2>/dev/null || true
            wait "$_watch" 2>/dev/null || true
        fi
        rm -f "$_wd_marker" 2>/dev/null || true
        if [[ "$_rc" -gt 128 ]]; then
            # An ERROR, not a warning. The run continues and everything already
            # written is kept, but this domain is INCOMPLETE: it died wherever it
            # happened to be, so every stage after that point never ran. It was
            # logged as a single [!] line and then the run went on to report
            # success — on a real run that hid the loss of Katana, SubDomainizer
            # and Stage 7 for the larger of two domains.
            log_error "Domain $_d exceeded ${_cap}s wall-clock cap — worker KILLED, this domain is INCOMPLETE (partial results kept)"
            log_error "  Stages after the kill point never ran for $_d. Raise --domain-timeout, lower --cewl-max-hosts/--crawl-max-hosts, or use --skip-permutation."
            # Durable markers: the per-domain one for the operator, the run-level
            # one for the final summary.
            : > "${pdir}/${_d}.truncated" 2>/dev/null || true
            _record_truncation "$_d" "domain-watchdog" "killed at ${_cap}s"
        fi
        cd "$_saved_cwd" 2>/dev/null || true
        return 0
    }

    # --rate-limit is the aggregate budget against the TARGET's HTTP services.
    # Every active HTTP stage in a domain worker inherits one domain's share of
    # it, and the worker count is capped so each worker gets at least 1 req/s
    # (never a floor above the configured budget). DNS has its own aggregate
    # budget (DNSX_RATE_LIMIT) because public resolvers are not the target.
    local _workers="${PARALLEL_DOMAINS:-3}"
    local _budget="${RATE_LIMIT:-5}"
    local _dns_budget="${DNSX_RATE_LIMIT:-120}"
    # Passive (Stages 1-2) and active (Stages 3-7) pools. Each defaults to
    # --parallel-domains (the old behaviour: N full domain workers).
    local _p_workers="${PASSIVE_PARALLEL_DOMAINS:-$_workers}"
    local _a_workers="${ACTIVE_PARALLEL_DOMAINS:-$_workers}"
    local _pmax="${PASSIVE_PARALLEL_MAX:-16}"
    if (( _p_workers > _pmax )); then
        log_warn "PASSIVE_PARALLEL_DOMAINS=${_p_workers} exceeds PASSIVE_PARALLEL_MAX=${_pmax} — clamping (each passive worker runs subfaster, crt.name, GitHub, AXFR and Waymore with its own threads)"
        _p_workers=$_pmax
    fi
    (( _p_workers > domain_count )) && _p_workers=$domain_count
    (( _a_workers > domain_count )) && _a_workers=$domain_count
    (( _a_workers > _budget )) && _a_workers=$_budget
    (( _a_workers > _dns_budget )) && _a_workers=$_dns_budget
    (( _p_workers < 1 )) && _p_workers=1
    (( _a_workers < 1 )) && _a_workers=1
    # The target-facing and DNS budgets are shared among the ACTIVE workers:
    # passive sources are third-party APIs that carry their own caps.
    METHO_HTTPX_RATE=$(( _budget / _a_workers ))
    METHO_DNSX_RATE=$(( _dns_budget / _a_workers ))
    (( METHO_HTTPX_RATE < 1 )) && METHO_HTTPX_RATE=1
    (( METHO_DNSX_RATE < 1 )) && METHO_DNSX_RATE=1
    export METHO_HTTPX_RATE METHO_DNSX_RATE

    if [[ "$_p_workers" == "$_workers" && "$_a_workers" == "$_workers" ]]; then
        # Default: N full domain workers, each domain end to end.
        log_info "Processing ${domain_count} domains with ${_workers} parallel workers (per-worker target HTTP budget: ${METHO_HTTPX_RATE}/s, aggregate ${_budget}/s; per-worker dnsx: ${METHO_DNSX_RATE}/s, aggregate ${_dns_budget}/s)..."
        bounded_parallel "$_workers" "$root_domains_file" _process_domain_wrapper
    else
        # Split pipeline: passive phases run in a pool of _p_workers across
        # domains; every finished passive phase enqueues its domain for the
        # _a_workers active workers (1 = all active stages of all domains run
        # one domain at a time, in root-list order).
        log_info "Split pipeline: ${_p_workers} passive worker(s) (third-party sources, any number of domains) + ${_a_workers} active worker(s) per domain (target-facing: resolution, httpx, brute force, dnsgen, crawl) — per-worker target HTTP budget: ${METHO_HTTPX_RATE}/s, aggregate ${_budget}/s; per-worker dnsx: ${METHO_DNSX_RATE}/s, aggregate ${_dns_budget}/s"
        local _qroot
        _qroot=$(cd "$pdir" && pwd)                       # absolute: workers cd elsewhere
        local _qdir="${_qroot}/.active_queue" _qdone="${_qroot}/.passive_done"
        rm -rf "$_qdir"; mkdir -p "$_qdir"; rm -f "$_qdone"

        _active_worker_loop() {
            # This loop lives in its own background subshell for the whole run;
            # errexit is off inside it so one odd command cannot end the worker
            # (the per-domain work has its own watchdog and error handling).
            set +e
            local _slot="$1" _item _dom _work
            while true; do
                _item=$(ls "$_qdir" 2>/dev/null | grep -v '^\.' | head -1)
                if [[ -n "$_item" ]]; then
                    _work="${_qdir}/.work.${_slot}.${_item}"
                    if mv "${_qdir}/${_item}" "$_work" 2>/dev/null; then
                        _dom="${_item#*.}"
                        rm -f "$_work"
                        _process_domain_wrapper "$_dom" active || true
                    fi
                    continue
                fi
                [[ -f "$_qdone" ]] && break
                sleep 2
            done
        }
        _passive_worker() {
            local _d="$1" _idx
            _process_domain_wrapper "$_d" passive
            # Queue by line number in the domain file so the active pool keeps
            # the operator's order (contract roots first, as listed).
            _idx=$(grep -nxF -- "$_d" "$root_domains_file" 2>/dev/null | head -1 | cut -d: -f1)
            _idx=$(printf '%06d' "${_idx:-999999}")
            : > "${_qdir}/${_idx}.${_d}"
        }

        local -a _active_pids=()
        local _slot
        for (( _slot = 1; _slot <= _a_workers; _slot++ )); do
            _active_worker_loop "$_slot" &
            _active_pids+=("$!")
        done
        bounded_parallel "$_p_workers" "$root_domains_file" _passive_worker
        : > "$_qdone"
        for _pid in "${_active_pids[@]}"; do wait "$_pid" 2>/dev/null || true; done
        rm -rf "$_qdir" "$_qdone"
    fi

    # Surface incompleteness here, while the operator is still watching, rather
    # than leaving it as one buried [!] line. Everything downstream (Phase 2,
    # Phase 3, consolidation) reads these domains' data and cannot tell that
    # some of it was never collected.
    local _trunc_file="${OUTPUT_DIR}/stage_truncations.txt"
    if [[ -s "$_trunc_file" ]]; then
        log_error "Phase 1 finished with INCOMPLETE work:"
        while IFS=$'\t' read -r _td _tw _tdetail; do
            [[ -n "$_td" ]] || continue
            log_error "  ${_td}: ${_tw} — ${_tdetail}"
        done < "$_trunc_file"
        log_error "  Every count below is a LOWER BOUND for the domains listed above."
        log_error "  Re-run the affected domains with a larger --domain-timeout, or with"
        log_error "  --cewl-max-hosts/--crawl-max-hosts lowered, before trusting coverage."
    fi

    # The per-worker rate only applies while several Phase 1 domains run at
    # once. Clearing it restores the full --rate-limit for the single-threaded
    # probes later (Phase 3's late-window httpx pass), which share no budget
    # with anything else.
    unset METHO_HTTPX_RATE METHO_DNSX_RATE

    # Merge all per-domain canonical DNS TSVs into the global dataset
    merge_per_domain_dns
}

# Stage 1 passive source: subfaster (runs concurrently with the others; writes its own files)
_stage1_subfaster() {
    local domain="$1"
    # Subfaster (replaces Subfinder)
    if command -v subfaster &>/dev/null; then
        log_info "Running Subfaster..."
        local sf_opts=(-d "$domain" -silent -o subfaster_results.txt)
        if [[ -n "$SUBFASTER_PROVIDER_CONFIG" ]]; then
            # -all enables every source, including the API-keyed ones in the
            # provider config (binaryedge, chaos, github, virustotal, …).
            # Without -all, subfaster defaults to -fast (8 keyless sources)
            # and the configured API keys are silently unused.
            sf_opts+=(-all -provider-config "$SUBFASTER_PROVIDER_CONFIG")
        fi
        with_passive_proxy subfaster "${sf_opts[@]}" 2>/dev/null || true
        local sf_count=0
        [[ -s subfaster_results.txt ]] && sf_count=$(wc -l < subfaster_results.txt)
        log_success "Subfaster subdomains: $sf_count"
    else
        log_warn "Subfaster not found, skipping passive subdomain enumeration"
    fi
}

# Stage 1 passive source: crtname (runs concurrently with the others; writes its own files)
_stage1_crtname() {
    local domain="$1"
    # crt.name — Certificate Transparency
    crtname_query "$domain" crtname_results.txt crtname_raw.json
}

# Stage 1 passive source: github (runs concurrently with the others; writes its own files)
_stage1_github() {
    local domain="$1"
    # GitHub-subdomains — search GitHub code for subdomain references.
    # Unique source: developers commit config files, internal URLs, and
    # hostname references that no DNS/CT/archive source indexes.
    if command -v github-subdomains &>/dev/null; then
        local gh_token="${GITHUB_TOKEN:-}"
        # If no env var, try extracting tokens from the subfaster provider-config.
        # The config may use either bare YAML list items (github: [- ghp_xxx]) or
        # the subfinder key format (github: [{token: ghp_xxx}]). grep -oE extracts
        # just the token regardless of surrounding YAML structure. The || true
        # is critical: under set -e + pipefail, a grep with no matches exits 1
        # and would kill the pipeline before the empty-check below.
        if [[ -z "$gh_token" && -n "$SUBFASTER_PROVIDER_CONFIG" && -f "$SUBFASTER_PROVIDER_CONFIG" ]]; then
            gh_token=$(grep -oE '(ghp_|github_pat_)[A-Za-z0-9_]+' "$SUBFASTER_PROVIDER_CONFIG" 2>/dev/null \
                | sort -u | paste -sd, -) || true
        fi
        if [[ -n "$gh_token" ]]; then
            # Pre-flight token check: an expired/revoked PAT makes
            # github-subdomains silently return 0, which reads like "no results"
            # rather than "auth failed". Probe the first token so the real cause
            # is surfaced instead of a misleading "0 subdomains".
            local _gh_probe_tok="${gh_token%%,*}"
            local _gh_probe_code
            _gh_probe_code=$(with_passive_proxy curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
                -H "Authorization: token ${_gh_probe_tok}" \
                https://api.github.com/rate_limit 2>/dev/null || echo 000)
            if [[ "$_gh_probe_code" == "401" ]]; then
                log_warn "GitHub-subdomains skipped: token(s) invalid/expired (api.github.com returned HTTP 401). Regenerate the PAT(s) in the provider config."
            else
                [[ "$_gh_probe_code" != "200" ]] && log_warn "GitHub token pre-flight returned HTTP ${_gh_probe_code} (not 200) — running anyway"
                log_info "Running GitHub-subdomains..."
                local _gh_rc=0
                # Fallbacks here must match the declaration in lib/utils.sh.
                with_passive_proxy timeout "${GITHUB_SUBDOMAINS_TIMEOUT:-600}" github-subdomains \
                    -d "$domain" -t "$gh_token" -o github_subdomains.txt \
                    < /dev/null 2>/dev/null || _gh_rc=$?
                # A capped passive source is a partial subdomain list, and the
                # count below reads like a complete one. (github-subdomains
                # historically relied on the token being valid; a slow API is
                # the other way this source silently shrinks.)
                if _was_capped "$_gh_rc"; then
                    _record_truncation "$domain" "github-subdomains" "hit its ${GITHUB_SUBDOMAINS_TIMEOUT:-600}s cap — source coverage is partial"
                    log_warn "GitHub-subdomains was KILLED at its ${GITHUB_SUBDOMAINS_TIMEOUT:-600}s cap — the count below is a LOWER BOUND"
                fi
                local gh_count=0
                [[ -s github_subdomains.txt ]] && gh_count=$(wc -l < github_subdomains.txt)
                log_success "GitHub-subdomains: $gh_count subdomains"
            fi
        else
            log_skip "GitHub-subdomains skipped (set GITHUB_TOKEN env var or add github tokens to provider-config)"
        fi
    else
        log_warn "github-subdomains not found, skipping GitHub subdomain discovery"
    fi
}

# Stage 1 passive source: axfr (runs concurrently with the others; writes its own files)
_stage1_axfr() {
    local domain="$1"
    # DNS zone transfer (AXFR) — rarely permitted on modern targets, but
    # near-zero cost to attempt and a complete zone dump when it works.
    log_info "Attempting DNS zone transfer (AXFR)..."
    : > axfr_results.txt
    printf '%s\n' "$domain" > axfr_input.txt
    # AXFR is a TCP/53 conversation with the zone's authoritative server, so it
    # cannot ride the UDP DoH proxy: dnsx uses -r only to locate the NS, then
    # connects to it directly. Hand it a real address, not the local proxy.
    local _axfr_resolver
    _axfr_resolver=$(_direct_resolver_file)
    timeout 30 dnsx -silent -axfr -resp-only \
        -l axfr_input.txt \
        -r "${_axfr_resolver}" \
        -timeout "$(_dnsx_query_timeout)" \
        < /dev/null > axfr_results.txt 2>/dev/null || true
    if [[ -s axfr_results.txt ]]; then
        extract_domains axfr_results.txt axfr_all_domains.txt || true
        local escaped_domain="${domain//./\\.}"
        grep -E "(^|\.)${escaped_domain}$" axfr_all_domains.txt | sort -u > axfr_subdomains.txt || true
        local axfr_count=0
        [[ -s axfr_subdomains.txt ]] && axfr_count=$(wc -l < axfr_subdomains.txt)
        log_success "AXFR: $axfr_count in-scope subdomains from zone transfer"
    else
        log_info "AXFR: zone transfer not permitted (expected for most targets)"
    fi
}

# ── CeWL helpers (Stage 4) ─────────────────────────────────────────────────
# CeWL keeps the spider frontier and every collected word in RAM (it prints
# words only after the crawl finishes). On large doc/library sites a `-d 2`
# crawl can grow past the container's memory and get SIGKILLed by the kernel
# OOM killer — we watched this happen mid-run ("Killed" after ~2.5 min on a
# big docs host, far below the 600s timeout). CeWL itself has NO page-limit
# or memory flag (per the digininja/CeWL README the only crawl-size levers
# are -d, staying on-site, --exclude and --allowed), so we bound it from the
# outside:
#
#   * `ulimit -v` caps the cewl process's address space at CEWL_MEM_LIMIT_MB.
#     When Ruby hits it, cewl exits non-zero (NoMemoryError) instead of the
#     kernel OOM-killing it — and potentially destabilizing the Docker VM.
#   * On ANY failure (memory cap, timeout, crash) we retry the same host at
#     depth 1 — breadth across all live hosts matters more for wordlist
#     diversity than depth on one host, so we degrade gracefully instead of
#     losing the host's words entirely. CeWL only prints its wordlist after
#     the crawl completes, so a killed crawl appends nothing — no partial
#     junk reaches the wordlist.
#   * `< /dev/null` detaches cewl's stdin from the enclosing `while read`
#     loop (defence against the stdin-consumption bug class that
#     katana exhibited).
run_cewl() {
    local url="$1" depth="$2"
    (
        ulimit -v "$(( ${CEWL_MEM_LIMIT_MB:-1024} * 1024 ))" 2>/dev/null || true
        exec timeout "${CEWL_TIMEOUT:-600}" cewl "$url" \
            -d "$depth" -m 5 --with-numbers < /dev/null 2>/dev/null
    )
}

# CeWL output format (per digininja/CeWL cewl.rb): without -c/--count it
# prints one bare word per line. We deliberately do NOT pass -c — the count
# column is noise for ShuffleDNS brute force. `--with-numbers` keeps
# alphanumeric tokens like `iso9001`/`s3` that the source would otherwise
# strip. The awk chain re-filters defensively: CeWL writes connection
# errors to STDOUT (not STDERR) when not in -v mode, and the second awk
# drops anything that isn't a clean 3–20 char token containing at least one
# letter. (The letter floor used to be >= 2, which silently dropped
# valuable labels like mx1, db2, s3x — pure-digit strings are still
# dropped; leading-digit tokens are removed later by the post-filter.)
cewl_filter() {
    awk 'length >= 3 && length <= 20' | \
    awk '{ orig=$0; if (match($0, /^[a-zA-Z0-9_-]{3,20}$/) && gsub(/[a-zA-Z]/, "&") >= 1) print orig }' | \
    tr '[:upper:]' '[:lower:]'
}

# ── Stage 4 brute-force helpers ─────────────────────────────────────────────
# One dnsx -d/-w brute-force pass. Extracted so the main pass (base wordlist)
# and the incremental CeWL-word pass share the same cap sizing, truncation
# record and killed-writer salvage instead of duplicating them. <out_file> is
# written by dnsx (-o) and also receives in-domain hostnames salvaged from the
# debug log when the writer was killed before flushing.
_dnsx_brute_pass() { # <domain> <wordlist> <out_file> <debug_log> <truncation_stage>
    local domain="$1" wordlist="$2" out="$3" bf_log="$4" stage="${5:-dnsx-bruteforce}"
    local n_words=0
    n_words=$(wc -l < "$wordlist" 2>/dev/null | tr -d '[:space:]')
    [[ "$n_words" =~ ^[0-9]+$ ]] || n_words=0

    log_info "Running dnsx brute force on ${n_words} words against $domain..."
    : > "$bf_log"
    local bruteforce_exit=0
    local _bf_timeout="${BRUTEFORCE_TIMEOUT:-900}"
    local _bf_scaled
    _bf_scaled=$(_dnsx_scaled_cap "$n_words")
    (( _bf_scaled > _bf_timeout )) && _bf_timeout=$_bf_scaled
    timeout "$_bf_timeout" dnsx \
        -d "$domain" \
        -w "$wordlist" \
        -r "${RESOLVERS_FILE:-/opt/scripts/wordlists/resolvers.txt}" \
        -timeout "$(_dnsx_query_timeout)" \
        -auto-wildcard \
        -duc -silent \
        -t "$(_dnsx_threads)" \
        -rl "$(_dnsx_rate_limit)" \
        -o "$out" \
        >> "$bf_log" 2>&1 || bruteforce_exit=$?

    if _was_capped "$bruteforce_exit"; then
        _record_truncation "$domain" "$stage" "hit its ${_bf_timeout}s cap — brute-force coverage is partial"
        log_warn "dnsx bruteforce was KILLED at its ${_bf_timeout}s cap — coverage is PARTIAL (see ${bf_log})"
        tail -5 "$bf_log" 2>/dev/null | sed 's/^/    /'
    fi
    # Salvage hits dnsx printed before it was killed. `-o` is buffered, so a
    # capped run left found names in the debug log (stdout) while the output
    # file was empty — on a real run two roots lost their only brute hits that
    # way. Keep only lines that are a hostname of THIS domain (dnsx -silent
    # prints bare names; warnings carry brackets/spaces).
    if [[ "$bruteforce_exit" -ne 0 && -s "$bf_log" ]]; then
        local _salvage="${bf_log}.hits"
        awk -v d="$domain" '
            { h = tolower($1); sub(/\.$/, "", h) }
            h ~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/ &&
            (h == tolower(d) || substr(h, length(h) - length(d)) == "." tolower(d)) { print h }
        ' "$bf_log" | sort -u > "$_salvage"
        if [[ -s "$_salvage" ]]; then
            local _before_n _after_n _salv_n
            [[ -f "$out" ]] || : > "$out"
            _before_n=$(wc -l < "$out" | tr -d ' ')
            cat "$_salvage" >> "$out"
            sort -u "$out" -o "$out" || true
            _after_n=$(wc -l < "$out" | tr -d ' ')
            _salv_n=$(( _after_n - _before_n ))
            (( _salv_n > 0 )) && log_info "dnsx bruteforce: salvaged ${_salv_n} hit(s) from the debug log that the killed writer had not flushed"
        fi
        rm -f "$_salvage"
    fi
    if [[ "$bruteforce_exit" -ne 0 ]] && ! _was_capped "$bruteforce_exit"; then
        log_warn "dnsx bruteforce exited with code ${bruteforce_exit} — see ${bf_log}"
        tail -5 "$bf_log" 2>/dev/null | sed 's/^/    /'
    fi
    return 0
}

# Per-host CeWL worker. Reads the pre-built per-domain host list; must run with
# cwd = per-domain directory (the worker subshells inherit it).
_stage4_cewl_one_host() {
    local url="$1" depth="${CEWL_DEPTH:-2}"
    local out="wordlists/.perhost/$(_safe_name "$url").txt"
    if ! run_cewl "$url" "$depth" | cewl_filter > "$out"; then
        log_warn "CeWL failed on $url at depth $depth -- retrying at depth 1"
        run_cewl "$url" 1 | cewl_filter > "$out" || rm -f "$out"
    fi
}

# Signal handler for the Stage-4 background CeWL worker: a killed domain
# worker must not leave the crawl running against the target. Uses a global
# PID slot (each domain worker is its own shell process) so the trap does not
# depend on local-variable scope.
_METHO_STAGE4_CEWL_PID=""
_METHO_STAGE4_PREV_EXIT_CMD=""
# Recover the command text from a `trap -p EXIT` line (for chaining a
# pre-existing EXIT trap on abnormal worker exit).
_stage4_extract_trap_cmd() { # <trap -p output>
    local raw="${1:-}" rest cmd
    [[ "$raw" == "trap -- "* ]] || return 0
    rest="${raw#trap -- }"
    [[ "$rest" == *" EXIT" ]] || return 0
    rest="${rest% EXIT}"
    if eval "set -- $rest" 2>/dev/null; then
        cmd="${1:-}"
        [[ -n "$cmd" ]] && printf '%s\n' "$cmd"
    fi
    return 0
}
_stage4_cewl_exit_cleanup() {
    if [[ -n "${_METHO_STAGE4_CEWL_PID:-}" ]]; then
        _metho_kill_tree_escalate "$_METHO_STAGE4_CEWL_PID" 2 2>/dev/null || true
        _METHO_STAGE4_CEWL_PID=""
    fi
    if [[ -n "${_METHO_STAGE4_PREV_EXIT_CMD:-}" ]]; then
        local _prev="${_METHO_STAGE4_PREV_EXIT_CMD}"
        _METHO_STAGE4_PREV_EXIT_CMD=""
        eval "$_prev" 2>/dev/null || true
    fi
}
_stage4_cewl_on_signal() {
    _stage4_cewl_exit_cleanup
    exit 143
}

# Crawl live_subdomains_round1.txt and write wordlists/cewl_wordlist.txt. Runs
# as a background subshell while the base-wordlist brute pass executes, so the
# HTTP crawl overlaps the DNS sweep instead of blocking it.
_stage4_cewl_build() {
    local _cewl_tmpdir="wordlists/.perhost"
    mkdir -p "$_cewl_tmpdir"; rm -f "$_cewl_tmpdir"/*

    # Pre-filter hosts httpx already saw returning 4xx/5xx/no response before
    # the cap is spent on them (CRAWL_SKIP_4XX=0 restores old behaviour).
    local _crawlable="wordlists/.cewl_crawlable.txt"
    local _cf _cf_kept _cf_dropped
    _cf=$(_filter_crawlable_hosts live_subdomains_round1.txt "$_crawlable")
    _cf_kept="${_cf%% *}"; _cf_dropped="${_cf##* }"
    if [[ "${_cf_dropped:-0}" -gt 0 ]]; then
        log_info "CeWL: skipped ${_cf_dropped} non-crawlable host(s) (4xx/5xx/no response)"
    fi

    local _cewl_in="wordlists/.cewl_input.txt"
    local _cewl_counts
    _cewl_counts=$(_cap_crawl_hosts "$_crawlable" "${CEWL_MAX_HOSTS:-300}" "$_cewl_in" "CeWL")
    rm -f "$_crawlable"
    local _cewl_kept="${_cewl_counts%% *}" _cewl_all="${_cewl_counts##* }"

    log_info "CeWL: crawling ${_cewl_kept} of ${_cewl_all} hosts (depth ${CEWL_DEPTH:-2}, mem cap ${CEWL_MEM_LIMIT_MB:-1024}MB, ${PARALLEL_HOSTS:-5} in parallel, stage budget ${CRAWL_STAGE_TIMEOUT:-1800}s)..."
    METHO_STAGE_LABEL="CeWL" \
    METHO_STAGE_DEADLINE="$(_stage_deadline "${CRAWL_STAGE_TIMEOUT:-1800}")" \
        bounded_parallel "${PARALLEL_HOSTS:-5}" "$_cewl_in" _stage4_cewl_one_host
    rm -f "$_cewl_in"

    # Write to a temp file and rename atomically: a killed/early-exiting build
    # must never leave a partial or previous-run wordlist at the final path.
    local _cewl_out="wordlists/.cewl_wordlist.txt.new"
    cat "$_cewl_tmpdir"/*.txt 2>/dev/null | \
        awk 'length >= 3 && length <= 20' | \
        grep -E '^([a-z][a-z0-9_-]*[a-z0-9]|[a-z])$' | \
        sort -u > "$_cewl_out" || : > "$_cewl_out"
    mv -f "$_cewl_out" wordlists/cewl_wordlist.txt || : > wordlists/cewl_wordlist.txt
    rm -rf "$_cewl_tmpdir"
}

# Merge CeWL's words into the recorded wordlist and brute-force ONLY the words
# CeWL added beyond the base list (already-covered words are not resolved a
# second time). Hits append to shuffledns_results.txt.
_stage4_cewl_finalize() { # <domain>
    local domain="$1"
    if [[ ! -s wordlists/cewl_wordlist.txt ]]; then
        log_info "CeWL: no wordlist produced"
        return 0
    fi
    sort -u wordlists/custom_wordlist.txt > wordlists/.base_words.txt
    comm -13 wordlists/.base_words.txt <(sort -u wordlists/cewl_wordlist.txt) \
        > wordlists/cewl_only.txt || true
    cat wordlists/custom_wordlist.txt wordlists/cewl_wordlist.txt 2>/dev/null \
        | sort -u > wordlists/custom_wordlist.txt.new \
        && mv wordlists/custom_wordlist.txt.new wordlists/custom_wordlist.txt
    rm -f wordlists/.base_words.txt

    if [[ ! -s wordlists/cewl_only.txt ]]; then
        log_info "CeWL: no new words beyond the base wordlist"
        rm -f wordlists/cewl_only.txt
        return 0
    fi

    local _n
    _n=$(wc -l < wordlists/cewl_only.txt | tr -d '[:space:]')
    log_info "Wordlist size: $(wc -l < wordlists/custom_wordlist.txt | tr -d '[:space:]') unique words (base + CeWL)"
    log_info "CeWL: ${_n} word(s) beyond the base wordlist — running incremental brute force"
    if command -v dnsx &>/dev/null; then
        local _hits="wordlists/.cewl_brute_results.txt"
        rm -f "$_hits"
        _dnsx_brute_pass "$domain" wordlists/cewl_only.txt "$_hits" \
            bruteforce.cewl.debug.log "dnsx-bruteforce-cewl"
        if [[ -s "$_hits" ]]; then
            local _hn
            _hn=$(wc -l < "$_hits" | tr -d '[:space:]')
            cat "$_hits" >> shuffledns_results.txt
            log_success "Subdomains from CeWL-word brute force: ${_hn}"
        fi
        rm -f "$_hits"
    else
        log_warn "dnsx not found, skipping CeWL-word brute force"
    fi
    rm -f wordlists/cewl_only.txt
}

# Stage 4: wordlist build + CeWL + dnsx brute force. Must run with cwd =
# per-domain directory. Writes shuffledns_results.txt (sorted) and
# bruteforce.debug.log.
_stage4_brute_force() { # <domain> <dns_dead>
    local domain="$1" _dns_dead="${2:-0}"

    # Step 4a: Build the brute-force wordlist: bundled dictionary + optional
    # CeWL words from the live hosts.
    mkdir -p wordlists
    # Reused output directory: a stale CeWL wordlist from an earlier run must
    # never survive a background CeWL build that exits early and then be merged
    # and brute-forced as this run's words.
    rm -f wordlists/cewl_wordlist.txt wordlists/.cewl_wordlist.txt.new \
          wordlists/.cewl_crawlable.txt wordlists/.cewl_input.txt \
          wordlists/cewl_only.txt wordlists/.cewl_brute_results.txt \
          wordlists/.base_words.txt
    rm -rf wordlists/.perhost
    local _base_wordlist
    _base_wordlist=$(_base_subdomain_wordlist)
    : > wordlists/custom_wordlist.txt
    if [[ -n "$_base_wordlist" && -s "$_base_wordlist" ]]; then
        cp "$_base_wordlist" wordlists/custom_wordlist.txt
        log_info "Base subdomain wordlist: ${_base_wordlist} ($(wc -l < "$_base_wordlist" | tr -d ' ') words)"
    fi

    # CeWL crawls the live hosts over HTTP in the background while the base
    # wordlist is brute-forced, instead of blocking the brute pass. Its words
    # are merged and resolved incrementally afterwards, so coverage is the same
    # while the crawl overlaps the DNS sweep.
    local _cewl_bg_pid=""
    local _cewl_prev_exit_trap=""
    if [[ "$CRAWL_ENABLED" == "true" && "$CEWL_ENABLED" == "true" && "$BRUTEFORCE_ENABLED" == "true" && -s live_subdomains_round1.txt ]] && command -v cewl &>/dev/null; then
        log_warn "CeWL runs without a request-rate option — verify it stays within the program's limit"
        if [[ "$_dns_dead" == "1" ]]; then
            log_skip "CeWL skipped for $domain (DNS broken — its words cannot be brute-forced)"
        else
            ( _stage4_cewl_build ) &
            _cewl_bg_pid=$!
            _METHO_STAGE4_CEWL_PID="$_cewl_bg_pid"
            _cewl_prev_exit_trap=$(trap -p EXIT 2>/dev/null || true)
            _METHO_STAGE4_PREV_EXIT_CMD=""
            if [[ -n "$_cewl_prev_exit_trap" ]]; then
                _METHO_STAGE4_PREV_EXIT_CMD=$(_stage4_extract_trap_cmd "$_cewl_prev_exit_trap" || true)
            fi
            trap '_stage4_cewl_exit_cleanup' EXIT
            trap '_stage4_cewl_on_signal' TERM INT HUP
        fi
    fi

    # Fallback: use a minimal default wordlist if neither source produced anything
    if [[ ! -s wordlists/custom_wordlist.txt ]]; then
        log_warn "No bundled wordlist available, using minimal default wordlist"
        cat > wordlists/custom_wordlist.txt <<'WORDBASE'
www
mail
api
dev
staging
test
admin
portal
app
blog
shop
store
cdn
docs
git
ci
jenkins
vpn
remote
dashboard
intranet
internal
stg
uat
prod
preview
sandbox
demo
beta
alpha
old
new
backup
db
mysql
postgres
redis
elastic
grafana
kibana
monitor
status
health
metrics
log
logs
s3
assets
static
media
images
img
cdn
content
cms
wp
wordpress
drupal
joomla
api-gw
gateway
auth
login
sso
oauth
id
identity
account
accounts
user
users
profile
manage
manager
panel
control
cpanel
webmail
mx
smtp
imap
pop
ftp
ns1
ns2
dns
WORDBASE
    fi

    log_info "Wordlist size: $(wc -l < wordlists/custom_wordlist.txt) unique words"

    # Step 4b: dnsx brute force (replaces shuffledns — same wildcard detection,
    # faster, no massdns dependency). dnsx -auto-wildcard filters wildcard
    # subdomains (equivalent to shuffledns -sw). -t 500 for high throughput.
    if [[ "$BRUTEFORCE_ENABLED" != "true" ]]; then
        log_skip "Stage 4 brute-force skipped (--no-bruteforce)"
        : > shuffledns_results.txt
    elif [[ "$_dns_dead" == 1 ]]; then
        log_skip "Stage 4 brute-force skipped for $domain (DNS broken — see Stage 3)"
    elif command -v dnsx &>/dev/null; then
        if [[ ! -s ${RESOLVERS_FILE:-/opt/scripts/wordlists/resolvers.txt} ]]; then
            log_warn "resolvers file missing or empty: ${RESOLVERS_FILE:-/opt/scripts/wordlists/resolvers.txt} — dnsx bruteforce will fail"
        fi

        local bruteforce_log="bruteforce.debug.log"
        _dnsx_brute_pass "$domain" wordlists/custom_wordlist.txt \
            shuffledns_results.txt "$bruteforce_log" "dnsx-bruteforce"

        if [[ -s shuffledns_results.txt ]]; then
            local bf_count
            bf_count=$(wc -l < shuffledns_results.txt)
            log_success "Subdomains from brute force: ${bf_count} (see ${bruteforce_log})"
        elif [[ -s "$bruteforce_log" ]]; then
            log_info "dnsx bruteforce: no output file produced. Last log lines:"
            tail -3 "$bruteforce_log" 2>/dev/null | sed 's/^/    /'
        else
            log_info "dnsx bruteforce: no new subdomains found (no log entries captured)"
        fi
    else
        log_warn "dnsx not found, skipping brute force"
    fi

    # Wait for the CeWL crawl (started above) and resolve any words it added.
    if [[ -n "$_cewl_bg_pid" ]]; then
        local _cewl_rc=0
        wait "$_cewl_bg_pid" 2>/dev/null || _cewl_rc=$?
        _cewl_bg_pid=""
        _METHO_STAGE4_CEWL_PID=""
        _METHO_STAGE4_PREV_EXIT_CMD=""
        trap - TERM INT HUP
        if [[ -n "${_cewl_prev_exit_trap:-}" ]]; then
            eval "$_cewl_prev_exit_trap" 2>/dev/null || trap - EXIT
        else
            trap - EXIT
        fi
        if [[ "$_cewl_rc" -ne 0 ]]; then
            log_warn "CeWL background build exited with code ${_cewl_rc} — its words are not used"
            rm -f wordlists/cewl_wordlist.txt wordlists/.cewl_wordlist.txt.new 2>/dev/null || true
        else
            _stage4_cewl_finalize "$domain"
        fi
    fi

    # comm (Stage 5 below) requires BOTH inputs sorted. dnsx -o output is
    # NOT guaranteed sorted. Sorting it in place here fixes the
    # "comm: file 2 is not in sorted order" error.
    if [[ -s shuffledns_results.txt ]]; then
        sort -u shuffledns_results.txt -o shuffledns_results.txt || true
    fi
}

# process_domain <domain> <pdir> [all|passive|active]
#   all     the whole per-domain pipeline (default; unchanged behaviour)
#   passive Stages 1-2 only (passive enumeration + historical recon)
#   active  Stages 3-7 only, on what the passive phase already wrote
process_domain() {
    local domain="$1"
    local pdir="$2"
    local phase="${3:-all}"
    local ddir="${pdir}/${domain}"
    mkdir -p "$ddir"

    # Set when Stage 3 shows DNS is broken (fake-IP VPN / dead resolvers):
    # nothing resolves and every host is bogon/timeout. Gates the brute-force
    # and dnsgen stages, which would otherwise grind for many minutes on names
    # that cannot resolve.
    local _dns_dead=0

    log_info "────────────────────────────────────────────"
    log_info "Processing domain: $domain"
    log_info "────────────────────────────────────────────"

    cd "$ddir" || return 1

    # Per-domain canonical DNS dataset. Each parallel domain gets its own
    # canonical_dns.tsv and httpx_metadata.tsv in its per-domain directory.
    # After all domains complete, merge_per_domain_dns combines them into
    # the global TSV. These exports are scoped to this subshell (via
    # bounded_parallel), so the parent shell retains the global defaults
    # for Phase 2/3.
    export CANONICAL_DNS_TSV="${ddir}/canonical_dns.tsv"
    export HTTPX_META_TSV="${ddir}/httpx_metadata.tsv"
    # Per-domain probe ledger: every hostname this worker hands to httpx,
    # responders and silent hosts alike. merge_per_domain_dns folds these into
    # the global ledger Phase 3's late pass diffs against.
    #
    # Reset here, like the TSV below: both grow by appending/merging, so a
    # per-domain file left by an earlier run in a reused output directory would
    # carry its hosts into this run — and Phase 3 would then skip hosts that
    # were never probed. The TSV has always been reset at this point; these two
    # were not.
    export METHO_HTTPX_LEDGER="${ddir}/httpx_probed.txt"
    rm -f "$METHO_HTTPX_LEDGER" "$HTTPX_META_TSV"
    if [[ "$phase" != "active" ]]; then
        # Clear per-domain stage artifacts so --no-crawl / --no-bruteforce / missing
        # sources never ingest a previous run's files from a reused output dir.
        # Skipped in the active phase of a split run: it consumes what the
        # passive phase just wrote.
        rm -rf katana subdomainizer waymore_output
        rm -f subfaster_results.txt crtname_results.txt crtname_raw.json \
              github_subdomains.txt axfr_results.txt axfr_subdomains.txt \
              waymore_urls.txt waymore_all_domains.txt waymore_subdomains.txt \
              shuffledns_results.txt dnsgen_results.txt dnsgen_results.json \
              subdomainizer_subdomains.txt all_subdomains_round1.txt \
              all_subdomains_round2.txt all_subdomains_final.txt \
              live_subdomains_round1.txt live_subdomains_round2.txt live_subdomains_final.txt
        init_canonical_dns

        # Seed this domain's root into the per-domain canonical dataset so the
        # apex is not missed (previously done globally in run_phase1 for all
        # roots at once; now per-domain since each has its own TSV).
        printf '%s\n' "$domain" > .root_seed.txt
        canonical_dns_add_sources "root" .root_seed.txt "$domain"
    fi

    # Stages 1-2 (passive) are skipped for the active phase of a split run.
    if [[ "$phase" != "active" ]]; then

    # ── Stage 1: Passive Subdomain Enumeration ──────────────────────────────
    # The four passive sources are independent third-party lookups and write
    # different files: run them concurrently inside the domain worker. The
    # results are merged into the canonical dataset sequentially below.
    local -a _s1_pids=()
    _stage1_subfaster "$domain" & _s1_pids+=("$!")
    _stage1_crtname "$domain"   & _s1_pids+=("$!")
    _stage1_github "$domain"    & _s1_pids+=("$!")
    _stage1_axfr "$domain"      & _s1_pids+=("$!")
    local _s1_p
    for _s1_p in "${_s1_pids[@]}"; do wait "$_s1_p" 2>/dev/null || true; done

    # Add all Stage 1 discoveries to the canonical DNS dataset
    [[ -s subfaster_results.txt ]] && canonical_dns_add_sources "subfaster" "subfaster_results.txt" "$domain"
    [[ -s crtname_results.txt ]] && canonical_dns_add_sources "crt.name" "crtname_results.txt" "$domain"
    [[ -s github_subdomains.txt ]] && canonical_dns_add_sources "github" "github_subdomains.txt" "$domain"
    [[ -s axfr_subdomains.txt ]] && canonical_dns_add_sources "axfr" "axfr_subdomains.txt" "$domain"

    # ── Stage 2: Historical Recon (Waymore) ─────────────────────────────────
    # Waymore operates on ROOT DOMAINS ONLY — it fetches historical URLs and
    # responses from Wayback, CommonCrawl, OTX, URLScan, VirusTotal, etc.
    log_info "Stage 2: Historical reconnaissance (Waymore)"

    if command -v waymore &>/dev/null; then
        local wm_output_dir="${ddir}/waymore_output"
        mkdir -p "$wm_output_dir"
        local wm_urls="${ddir}/waymore_urls.txt"

        log_info "Running Waymore on root domain $domain (mode ${WAYMORE_MODE:-U})..."
        # < /dev/null detaches waymore's stdin from the enclosing `while read`
        # loop (phase1.sh:28). Without it, waymore drains the loop's input
        # file and only the FIRST root domain is ever processed — the rest are
        # silently consumed as waymore's stdin. This is the same bug class that
        # katana/cewl exhibited; they already carry < /dev/null guards.
        local _wm_rc=0
        with_passive_proxy timeout "${WAYMORE_TIMEOUT:-600}" waymore \
            -i "$domain" \
            -mode "${WAYMORE_MODE:-U}" \
            -oU "$wm_urls" \
            -oR "$wm_output_dir" \
            -t 30 -p 2 --verbose \
            < /dev/null 2>/dev/null || _wm_rc=$?
        # Waymore is the single largest subdomain source on most targets, so a
        # cap kill here is the difference between a complete historical sweep
        # and a partial one — and it otherwise shows up only as a smaller count.
        if _was_capped "$_wm_rc"; then
            _record_truncation "$domain" "waymore" "hit its ${WAYMORE_TIMEOUT:-600}s cap — historical URLs are partial"
            log_warn "Waymore was KILLED at its ${WAYMORE_TIMEOUT:-600}s cap — historical coverage is PARTIAL"
        fi

        if [[ -s "$wm_urls" ]]; then
            # Extract subdomains from URLs, filter to in-scope, deduplicate
            extract_domains "$wm_urls" waymore_all_domains.txt || true
            local escaped_domain="${domain//./\\.}"
            grep -E "(^|\.)${escaped_domain}$" waymore_all_domains.txt | sort -u > waymore_subdomains.txt || true

            local wm_count=0
            [[ -s waymore_subdomains.txt ]] && wm_count=$(wc -l < waymore_subdomains.txt)
            log_success "Waymore: found $wm_count in-scope subdomains from $(wc -l < "$wm_urls") URLs"

            # Add newly discovered subdomains to canonical DNS dataset
            [[ -s waymore_subdomains.txt ]] && canonical_dns_add_sources "waymore" "waymore_subdomains.txt" "$domain"
        else
            log_info "Waymore: no URLs discovered for $domain"
        fi
    else
        log_warn "Waymore not found, skipping historical reconnaissance"
    fi

    if [[ "$phase" == "passive" ]]; then
        # Split pipeline: the active pool takes this domain from here.
        cd "$pdir" || return 0
        return 0
    fi
    fi  # end of the passive-only block (Stages 1-2)

    # ── Stage 3: Consolidate + DNSx Canonical Resolution + HTTPx Round 1 ────
    log_info "Stage 3: Consolidating passive results + DNSx resolution + HTTPx Round 1"

    # Merge all discovered subdomains so far. ALL Stage-1 sources must be here:
    # this file drives the "passive enumeration" count, dnsgen's input, and
    # Stage 5's new-subdomains delta (comm -13). github and axfr results were
    # previously missing — they were in the canonical dataset but absent here,
    # so dnsgen never permuted them and Stage 5 miscounted them as
    # "new from brute force".
    cat \
        subfaster_results.txt \
        crtname_results.txt \
        github_subdomains.txt \
        axfr_subdomains.txt \
        waymore_subdomains.txt \
        2>/dev/null | sort -u > all_subdomains_round1.txt || true

    if [[ ! -s all_subdomains_round1.txt ]]; then
        # Passive sources can legitimately return nothing (new domain, no
        # GitHub token, CT outage). Active discovery must still run: the course
        # is explicit that brute force and permutations follow passive
        # enumeration, not replace it only when passive succeeded. Seed the
        # in-scope apex so Round 1 can still probe it and every later stage runs.
        log_warn "No subdomains found from passive enumeration for $domain — continuing with the root apex and active discovery"
        printf '%s\n' "$domain" > all_subdomains_round1.txt
    fi
    log_success "Subdomains from passive enumeration: $(wc -l < all_subdomains_round1.txt)"

    # Resolve all pending hostnames through DNSx into the canonical dataset
    canonical_dns_resolve_pending

    # Circuit breaker: if NOTHING resolved and every host is bogon/timeout,
    # DNS is broken (fake-IP VPN hijacking UDP/53 -> 198.18.x.x, or public
    # resolvers unreachable). Brute-force + dnsgen would then spend many
    # minutes resolving names that cannot resolve. Skip them for this
    # domain; passive results are already saved, so no data is lost.
    if [[ "${CANONICAL_LAST_RESOLVED:-0}" -eq 0 \
          && $(( ${CANONICAL_LAST_BOGON:-0} + ${CANONICAL_LAST_TIMEOUT:-0} )) -ge 5 ]]; then
        _dns_dead=1
        log_warn "DNS looks BROKEN for $domain: 0 resolved, ${CANONICAL_LAST_BOGON:-0} bogon / ${CANONICAL_LAST_TIMEOUT:-0} timeout (${CANONICAL_LAST_NO_RECORDS:-0} answered with no records, not counted)"
        log_warn "  Likely a fake-IP VPN hijacking UDP/53 (198.18.x.x) or blocked public resolvers."
        log_warn "  Skipping brute-force + dnsgen for $domain (cannot resolve). Fix DNS (disconnect VPN / use TCP resolvers) and re-run."
    fi

    # ── Settle confirmed NXDOMAINs NOW, before anything retries them ────
    # This pass used to run only at the top of Phase 3 — i.e. after Phase 1
    # Stage 7 AND Phase 3 Stage 1 had each re-ground the entire timeout
    # pile, spending the retry budget on names that were never going to
    # exist. Measured against one real 240-host sample of a timeout pile:
    # 84% NXDOMAIN, 10% SERVFAIL, 5% NODATA (name exists, has no address).
    #
    # Settling first turns a 16,178-host retry set into roughly 1,700 and
    # makes each dead name cost ONE query instead of three or four. That
    # is the whole point on a network where bulk DNS is the constrained
    # resource: the retry passes are what flood it.
    #
    # The rcode pass only promotes a host to "nxdomain" when the resolver
    # positively confirms it, so the conservative "timeout" label survives
    # for SERVFAIL and every other unconfirmed case. Nothing is written off
    # on a guess — which is why hoisting is safe where a blanket
    # "timeout means dead" assumption would not be.
    #
    # Skipped when the circuit breaker fired: with DNS dead the whole pile
    # is unaskable, and an rcode pass would confirm nothing.
    if [[ "${_dns_dead:-0}" != "1" ]]; then
        canonical_dns_label_nxdomain
    fi

    # Extract resolved hostnames for HTTPx probing. Scope to THIS domain
    # (the canonical dataset holds every domain processed so far) so a host
    # resolved under an earlier domain is not re-probed here — before this
    # filter, Round 1 re-probed all prior domains' hosts each iteration
    # (O(N²) overall). Only resolved hosts are probed, never the raw
    # candidate list.
    canonical_dns_extract_probeable \
        | grep -E "(^|\.)${domain//./\\.}$" > live_candidates_round1.txt || true

    if [[ -s live_candidates_round1.txt ]]; then
        httpx_probe live_candidates_round1.txt httpx_results_round1.json
        [[ -s httpx_results_round1.json ]] && jq -r '.url' httpx_results_round1.json | sort -u > live_subdomains_round1.txt || true
    else
        log_warn "No resolved subdomains to probe with HTTPx"
        : > live_subdomains_round1.txt
    fi

    # ── Stage 4: Brute Force with Custom Wordlist ──────────────────────────
    log_info "Stage 4: Brute force subdomain discovery"
    _stage4_brute_force "$domain" "$_dns_dead"

    # Add ShuffleDNS results to canonical DNS dataset
    [[ -s shuffledns_results.txt ]] && canonical_dns_add_sources "dnsx-brute" "shuffledns_results.txt" "$domain"

    # ── Stage 4b: Subdomain Permutation (dnsgen) ──────────────────────────
    # dnsgen takes discovered subdomains and generates permutations by
    # combining labels with common prefixes/suffixes and extracting words
    # from the existing subdomain names. E.g. dev.example.com → dev1,
    # dev-internal, dev-staging, qa-dev, prod-dev .example.com. The
    # permutations are then resolved with dnsx. This
    # finds subdomains that follow the target's naming patterns but appear
    # in no passive source, CT log, or archive.
    log_info "Stage 4b: Subdomain permutation (dnsgen)"

    if [[ "${SKIP_PERMUTATION:-false}" == true ]]; then
        log_skip "  dnsgen skipped (--skip-permutation): permutation brute force disabled"
        : > dnsgen_results.txt
    elif [[ "$_dns_dead" == 1 ]]; then
        log_skip "  dnsgen skipped for $domain (DNS broken — permutations cannot resolve)"
        : > dnsgen_results.txt
    elif command -v dnsgen &>/dev/null; then
        # Build input from all subdomains discovered so far (passive + brute).
        # Keep only valid hostname characters. This is a CHARSET guard, not a
        # defence against URL-encoding debris: "2Fapp.example.com" is perfectly
        # charset-valid, so this filter passes it, and a run did feed 37 such
        # names to dnsgen as seeds. The fix for those belongs upstream in
        # extract_domains (percent-decoding, including the double-encoded
        # %252F case) — a regex here cannot tell "2F" junk from a real hostname
        # like "2fa.id.aws.cps.vodafone.com", which was in the same run.
        cat all_subdomains_round1.txt shuffledns_results.txt 2>/dev/null \
            | grep -E '^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$' \
            | sort -u > dnsgen_input.txt || true

        # ── Volume control for large domains ─────────────────────────────
        # dnsgen (default mode) yields ~800-1100 permutations per input —
        # 500 inputs can produce up to ~561K candidates. Each candidate
        # costs one DNS query, and empirical yield on such corpora is ZERO
        # (38K permutations → 0 resolved on one target; 561K → hour+ of
        # sustained DNS that starved the host's network stack on another).
        # reconftw skips permutations entirely on large corpora for the same
        # reason. Two levers:
        #   DNSGEN_SKIP_THRESHOLD — above this many discovered subs, skip
        #       permutation entirely (large target: passive+brute coverage
        #       is already broad; permutation adds hours, finds nothing).
        #   DNSGEN_MAX_INPUT — for medium targets, cap the input set
        #       (resolved hosts prioritized: they reveal live naming
        #       patterns) and bound the candidate volume.
        # 0 disables the skip (a threshold of 0 would otherwise skip always)
        #
        # The two levers are ORDERED, not independent, and the lower one decides.
        # At the shipped defaults the skip fires at 100 while the cap only
        # applies above 500, so the cap branch below is unreachable — any input
        # large enough to need capping has already been skipped. It is retained
        # because it does fire in the two configurations where the cap is the
        # binding rule: DNSGEN_SKIP_THRESHOLD raised above DNSGEN_MAX_INPUT, and
        # DNSGEN_SKIP_THRESHOLD=0 (mapped to a huge number above, i.e. "never
        # skip"). What protects a SMALL domain is neither of these — it is
        # DNSGEN_MAX_OUTPUT_BYTES, because the explosion is per input (52 inputs
        # produced 40,362 candidates) and truncating the seed list cannot bound
        # it.
        local _dnsgen_skip="${DNSGEN_SKIP_THRESHOLD:-0}"
        [[ "$_dnsgen_skip" -eq 0 ]] && _dnsgen_skip=$((1<<62))
        local _dnsgen_max="${DNSGEN_MAX_INPUT:-200}"
        local _dnsgen_in_count=0
        [[ -s dnsgen_input.txt ]] && _dnsgen_in_count=$(wc -l < dnsgen_input.txt)

        if [[ "$_dnsgen_in_count" -gt "$_dnsgen_skip" ]]; then
            log_skip "  dnsgen skipped entirely: ${_dnsgen_in_count} subdomains exceed DNSGEN_SKIP_THRESHOLD=${_dnsgen_skip} (large target — permutations historically yield ~0 here and cost hours of DNS)"
            : > dnsgen_results.txt
        elif [[ -s dnsgen_input.txt && "$_dnsgen_max" -gt 0 && "$_dnsgen_in_count" -gt "$_dnsgen_max" ]]; then
            log_warn "  dnsgen input capped: $_dnsgen_in_count → $_dnsgen_max (resolved hosts prioritized)"
            local _tsv="${CANONICAL_DNS_TSV:-${OUTPUT_DIR}/canonical_dns.tsv}"
            # Extract resolved hostnames from canonical DNS, fall back to head
            if [[ -s "$_tsv" ]]; then
                awk -F'\t' 'NR>1 && $7=="resolved" {print $1}' "$_tsv" 2>/dev/null \
                    | sort -u > dnsgen_input.resolved.txt
            fi
            if [[ -s dnsgen_input.resolved.txt ]]; then
                head -n "$_dnsgen_max" dnsgen_input.resolved.txt > dnsgen_input.txt
                rm -f dnsgen_input.resolved.txt
            else
                head -n "$_dnsgen_max" dnsgen_input.txt > dnsgen_input.tmp
                mv dnsgen_input.tmp dnsgen_input.txt
            fi
        fi

        # _skipped flag: large-target skip leaves dnsgen_input.txt intact
        # (for the record) but must not trigger generation below.
        if [[ -s dnsgen_input.txt && "$_dnsgen_in_count" -le "$_dnsgen_skip" ]]; then
            log_info "  Generating permutations from $(wc -l < dnsgen_input.txt) subdomains..."

            # Default mode (no -f): includes the word-insertion permutator,
            # which is where permutation value is (dev→dev-staging,
            # api→api-internal neighbors). v2's -f "fast mode" only does
            # number mutations and port suffixes — a near-no-op for domains
            # without digits/ports in their subdomains (verified in E2E
            # testing: fast mode → 0 permutations).
            # The generator output is filtered to strict hostnames: dnsgen v2
            # logs (rich) go to STDOUT, not stderr — the "Generated N
            # variations" INFO line and spinner escapes would otherwise land in
            # the permutations file (verified empirically: 4 junk lines for a
            # 1-domain input). errexit is suspended around the call so its
            # non-zero exit is captured in _dg_rc (the capped check) instead of
            # aborting the worker.
            local _dg_prev_e=0 _dg_rc=0
            local _dg_cap="${DNSGEN_MAX_OUTPUT_BYTES:-524288}"
            local _dg_raw="dnsgen_permutations.raw"
            case $- in *e*) _dg_prev_e=1; set +e;; esac
            # The generator output is streamed in full: dnsgen emits names in a
            # fixed order (alphabetical in v2), so cutting the stream would keep
            # an alphabetical slice of the permutations. Rank the complete set,
            # then apply the byte cap to the ranked list: the cap bounds what
            # gets RESOLVED (the expensive part); what gets dropped is the least
            # plausible. DNSGEN_TIMEOUT still bounds the generation time.
            timeout "${DNSGEN_TIMEOUT:-120}" dnsgen dnsgen_input.txt \
                < /dev/null 2>/dev/null > "$_dg_raw"
            _dg_rc=$?
            [[ "$_dg_prev_e" == 1 ]] && set -e
            if _was_capped "$_dg_rc"; then
                _record_truncation "$domain" "dnsgen" "hit its ${DNSGEN_TIMEOUT:-120}s cap — permutations are partial"
                log_warn "dnsgen was KILLED at its ${DNSGEN_TIMEOUT:-120}s cap — the permutation set is PARTIAL"
                # A killed writer leaves a half-written last line: drop it before
                # the hostname filter, or a fragment like `am-prd2us-lb.rf` can
                # pass as a candidate.
                if [[ -s "$_dg_raw" ]]; then
                    sed '$ d' "$_dg_raw" > "${_dg_raw}.cut" 2>/dev/null && mv "${_dg_raw}.cut" "$_dg_raw" || rm -f "${_dg_raw}.cut"
                fi
            fi
            grep -E '^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$' \
                "$_dg_raw" | sort -u > dnsgen_permutations.txt || : > dnsgen_permutations.txt
            rm -f "$_dg_raw"

            # Drop names already in the canonical dataset BEFORE ranking/capping:
            # they would otherwise take cap slots and then be thrown away.
            # Skip permutations already present in the canonical dataset: resolving
            # them again returns the same answer and adds nothing.
            local _known_tsv="${CANONICAL_DNS_TSV:-${OUTPUT_DIR}/canonical_dns.tsv}"
            if [[ -s "$_known_tsv" ]]; then
                local _before_perm _after_perm
                _before_perm=$(wc -l < dnsgen_permutations.txt 2>/dev/null | tr -d ' ')
                awk -F'\t' 'FILENAME == ARGV[1] { if ($1 == "hostname" && $2 == "root_domain") next; if ($1 != "") known[tolower($1)] = 1; next }
                            { if (!(tolower($0) in known)) print }' "$_known_tsv" dnsgen_permutations.txt > dnsgen_permutations.new \
                    && mv dnsgen_permutations.new dnsgen_permutations.txt
                _after_perm=$(wc -l < dnsgen_permutations.txt 2>/dev/null | tr -d ' ')
                if [[ "${_before_perm:-0}" -gt "${_after_perm:-0}" ]]; then
                    log_info "  dnsgen: skipped $(( _before_perm - _after_perm )) permutation(s) already in the canonical dataset"
                fi
                log_info "  dnsgen: $(wc -l < dnsgen_permutations.txt 2>/dev/null | tr -d ' ') new permutation candidate(s) to resolve"
            fi

            # Rank and cap with the helper (unit-tested by tests/run_tests.sh).
            if [[ -s dnsgen_permutations.txt && "$(wc -c < dnsgen_permutations.txt | tr -d ' ')" -gt "$_dg_cap" ]]; then
                local _dg_dropped=""
                _dg_dropped=$(_dnsgen_rank_cap dnsgen_permutations.txt dnsgen_input.txt "$_dg_cap")
                if [[ "${_dg_dropped:-0}" -gt 0 ]]; then
                    _record_truncation "$domain" "dnsgen-output" "candidate list hit DNSGEN_MAX_OUTPUT_BYTES=${_dg_cap} — ${_dg_dropped} least-plausible permutation(s) were not resolved"
                    log_warn "dnsgen output hit its ${_dg_cap}-byte cap after ranking — ${_dg_dropped} least-plausible permutation(s) dropped"
                fi
            fi

            if [[ -s dnsgen_permutations.txt ]]; then
                local perm_count
                perm_count=$(wc -l < dnsgen_permutations.txt)
                log_info "  Generated $perm_count permutation candidates, resolving..."

                # Timeout scaled to the candidate count and the DNS rate, at 4
                # queries per name (A + AAAA + CNAME plus the wildcard-detection
                # probe). AAAA is included so IPv6-only permutations resolve.
                local _resolve_timeout
                _resolve_timeout=$(_dnsx_scaled_cap "$perm_count" 4)


                local _perm_rc=0
                # -auto-wildcard filters wildcard answers; -wd (the old flag)
                # returned NOTHING on a real run — 77/77 roots logged "no
                # permutations resolved". Only hosts that actually carry a
                # record count as resolved: dnsx also emits a line for a
                # NOERROR answer with no records, which is not a subdomain.
                timeout "$_resolve_timeout" dnsx \
                    -l dnsgen_permutations.txt \
                    -silent -auto-wildcard -wt 1 \
                    -a -aaaa -cname -json \
                    -r "${RESOLVERS_FILE:-/opt/scripts/wordlists/resolvers.txt}" \
                    -t "$(_dnsx_threads)" -timeout "$(_dnsx_query_timeout)" \
                    -rl "$(_dnsx_rate_limit)" \
                    < /dev/null 2>/dev/null > dnsgen_results.json || _perm_rc=$?
                if _was_capped "$_perm_rc"; then
                    _record_truncation "$domain" "dnsgen-resolve" "hit its ${_resolve_timeout}s cap over ${perm_count} candidates — results are partial"
                    log_warn "dnsgen resolution was KILLED at its ${_resolve_timeout}s cap — the permutation results are PARTIAL"
                fi

                if [[ -s dnsgen_results.json ]]; then
                    jq -r 'select(((.a // []) | length) > 0 or ((.aaaa // []) | length) > 0 or ((.cname // []) | length) > 0) | .host // empty' \
                        dnsgen_results.json 2>/dev/null | sort -u > dnsgen_results.txt || true
                    rm -f dnsgen_results.json
                else
                    : > dnsgen_results.txt
                    rm -f dnsgen_results.json
                fi

                if [[ -s dnsgen_results.txt ]]; then
                    local dnsgen_count
                    dnsgen_count=$(wc -l < dnsgen_results.txt)
                    log_success "dnsgen: $dnsgen_count subdomains resolved from permutations"
                else
                    log_info "dnsgen: no permutations resolved"
                    : > dnsgen_results.txt
                fi
            else
                log_info "dnsgen: no permutations generated"
                : > dnsgen_results.txt
            fi
        else
            if [[ "$_dnsgen_in_count" -gt "$_dnsgen_skip" ]]; then
                : > dnsgen_results.txt   # already skipped above; keep empty
            else
                log_info "dnsgen: no subdomains to permute"
                : > dnsgen_results.txt
            fi
        fi
    else
        log_warn "dnsgen not found, skipping subdomain permutation"
        : > dnsgen_results.txt
    fi

    # Add dnsgen results to canonical DNS dataset
    [[ -s dnsgen_results.txt ]] && canonical_dns_add_sources "dnsgen" "dnsgen_results.txt" "$domain"

    # ── Stage 5: Consolidate + DNSx Delta Resolution + HTTPx Round 2 ───────
    log_info "Stage 5: Consolidate + DNSx delta resolution + HTTPx Round 2"

    # Build the full set so far (round-1 passive + brute force + permutations).
    cat all_subdomains_round1.txt shuffledns_results.txt dnsgen_results.txt 2>/dev/null | \
        sort -u > all_subdomains_round2.txt || true

    # Compute ONLY the newly discovered subdomains from brute force + permutation
    # so we don't re-probe the entire round-1 set with HTTPx again.
    local new_only_subs=0
    : > new_subdomains_round2.txt
    if [[ -s all_subdomains_round1.txt ]]; then
        comm -13 all_subdomains_round1.txt all_subdomains_round2.txt \
            > new_subdomains_round2.txt || true
    elif [[ -s all_subdomains_round2.txt ]]; then
        cp all_subdomains_round2.txt new_subdomains_round2.txt
    fi
    [[ -s new_subdomains_round2.txt ]] && new_only_subs=$(wc -l < new_subdomains_round2.txt)
    log_success "New subdomains from brute force: $new_only_subs"

    # Resolve newly discovered hostnames through DNSx
    if [[ "$new_only_subs" -gt 0 ]]; then
        canonical_dns_resolve_pending

        # HTTPX Round 2 probes ONLY the brute-force additions that actually
        # resolved and belong to this domain. We intersect the resolved set
        # (which, globally, includes earlier domains' hosts) with this domain's
        # brute-force additions so no other-domain or unresolved label is probed.
        comm -12 \
            <(canonical_dns_extract_probeable | grep -E "(^|\.)${domain//./\\.}$" | sort -u) \
            <(sort -u new_subdomains_round2.txt) \
            > new_resolved_round2.txt || true

        if [[ -s new_resolved_round2.txt ]]; then
            httpx_probe new_resolved_round2.txt httpx_results_round2.json
        else
            log_info "Round 2: no brute-force subdomains resolved — nothing new to probe"
            : > httpx_results_round2.json
        fi

        if [[ -s httpx_results_round2.json ]]; then
            jq -r '.url' httpx_results_round2.json | sort -u > new_live_subdomains_round2.txt || true
        else
            : > new_live_subdomains_round2.txt
        fi

        cat live_subdomains_round1.txt new_live_subdomains_round2.txt 2>/dev/null | \
            sort -u > live_subdomains_round2.txt || true

        # Merge JSON for downstream consumers/debugging.
        cat httpx_results_round1.json httpx_results_round2.json 2>/dev/null \
            > httpx_results_round2.json.tmp || true
        mv -f httpx_results_round2.json.tmp httpx_results_round2.json
    else
        log_info "No new subdomains from brute force — skipping HTTPx Round 2 (reusing Round 1 results)"
        cp live_subdomains_round1.txt live_subdomains_round2.txt 2>/dev/null || : > live_subdomains_round2.txt
        cp httpx_results_round1.json httpx_results_round2.json 2>/dev/null || : > httpx_results_round2.json
    fi

    # ── Stage 6: Web Crawling + JavaScript Analysis ────────────────────────
    # Katana and Subdomainizer crawl the same hosts but write to separate
    # directories (katana/ vs subdomainizer/) with no data dependency between
    # them. Running them in parallel saves the full Subdomainizer time (~5 min
    # per domain). canonical_dns_add_sources calls are deferred to after both
    # complete to avoid concurrent TSV writes.
    log_info "Stage 6: Web Crawling & JavaScript Analysis (Katana + Subdomainizer in parallel)"

    # ── Katana (background subshell) ──────────────────────────────────────
    # Per https://github.com/projectdiscovery/katana README:
    #   -u URL       seed URL to crawl
    #   -d N         max depth (we use 3)
    #   -jc          parse endpoints from JS files (default off)
    #   -j           emit JSON Lines
    #   -timeout N   per-HTTP-request timeout (default 10s)
    #   -c N         concurrent fetchers per target
    #   -p N         concurrent input targets (1 — we iterate per-URL)
    #   -retry N     retries per failed request
    #   -rd N        per-request delay (politeness)
    #   -rl N        global rate-limit (req/s)
    #   -ct DURATION wall-clock cap for the whole crawl (s/m/h suffix)
    #   -ob -or      omit response body and raw request/response from JSONL
    #   -silent      suppress banner and progress
    (
    if [[ "$CRAWL_ENABLED" == "true" ]] && command -v katana &>/dev/null && [[ -s live_subdomains_round2.txt ]]; then
        mkdir -p katana
        : > katana/raw_output.jsonl
        local ka_tmp="katana/.perhost"
        mkdir -p "$ka_tmp"; rm -f "$ka_tmp"/*

        # Katana runs one process per host and PARALLEL_HOSTS host processes
        # at once, so its per-process -rl must be the domain budget divided by
        # the crawl concurrency. This keeps the aggregate at or below the
        # configured --rate-limit budget.
        local _ka_rate="${METHO_HTTPX_RATE:-${RATE_LIMIT:-5}}"
        local _ka_par="${PARALLEL_HOSTS:-5}"
        (( _ka_par > _ka_rate )) && _ka_par=$_ka_rate
        (( _ka_par < 1 )) && _ka_par=1
        local _ka_rl=$(( _ka_rate / _ka_par ))
        (( _ka_rl < 1 )) && _ka_rl=1
        # At low rates, concurrency itself would burst requests before the
        # rate limiter paces them. Keep concurrency <= the per-process rate.
        local _ka_conc=20
        (( _ka_conc > _ka_rl )) && _ka_conc=$_ka_rl
        (( _ka_conc < 1 )) && _ka_conc=1

        _katana_one_host() {
            local url="$1" tag
            tag="$(_safe_name "$url")"
            # Two caps, and the ORDER matters. Katana's own -ct makes it stop
            # and flush what it found; the external `timeout` is the backstop
            # for a process that hangs and ignores -ct. When -ct was 15m under
            # a 10m `timeout`, katana was SIGTERM'd mid-crawl every time and
            # -ct was dead config.
            timeout "${KATANA_TIMEOUT:-600}" katana -u "$url" -d 3 -jc -j \
                -ob -or \
                -timeout 30 -c "$_ka_conc" -p 1 \
                -retry 2 -rl "$_ka_rl" \
                -ct "${KATANA_CRAWL_DURATION:-9m}" \
                -silent \
                < /dev/null > "${ka_tmp}/${tag}.jsonl" 2>/dev/null || true
        }

        # Cap the crawl set and bound the stage. Katana gives each host up to
        # KATANA_TIMEOUT (600s), so the stage's worst case is linear in the host
        # count: at 4,371 live hosts and PARALLEL_HOSTS=5 that is ~30 hours,
        # which the per-domain watchdog ends long before the crawl finishes —
        # and it ends the stages after it too.
        local _ka_in="katana/.crawl_input.txt"
        local _ka_crawlable="katana/.crawlable.txt"
        local _ka_cf _ka_cf_dropped
        _ka_cf=$(_filter_crawlable_hosts live_subdomains_round2.txt "$_ka_crawlable")
        _ka_cf_dropped="${_ka_cf##* }"
        if [[ "${_ka_cf_dropped:-0}" -gt 0 ]]; then
            log_info "Katana: skipped ${_ka_cf_dropped} non-crawlable host(s) (4xx/5xx/no response)"
        fi
        local _ka_counts _ka_kept _ka_all
        _ka_counts=$(_cap_crawl_hosts "$_ka_crawlable" "${CRAWL_MAX_HOSTS:-300}" "$_ka_in" "Katana")
        rm -f "$_ka_crawlable"
        _ka_kept="${_ka_counts%% *}"; _ka_all="${_ka_counts##* }"

        log_info "Katana: crawling ${_ka_kept} of ${_ka_all} hosts (katana cap ${KATANA_CRAWL_DURATION:-9m}, rate ${_ka_rl}/s per process × ${_ka_par} parallel ≤ ${_ka_rate}/s, hard timeout ${KATANA_TIMEOUT:-600}s, stage budget ${CRAWL_STAGE_TIMEOUT:-1800}s)..."
        METHO_STAGE_LABEL="Katana" \
        METHO_STAGE_DEADLINE="$(_stage_deadline "${CRAWL_STAGE_TIMEOUT:-1800}")" \
            bounded_parallel "$_ka_par" "$_ka_in" _katana_one_host
        rm -f "$_ka_in"

        cat "$ka_tmp"/*.jsonl 2>/dev/null > katana/raw_output.jsonl || : > katana/raw_output.jsonl
        rm -f "$ka_tmp"/*.jsonl

        if [[ -s katana/raw_output.jsonl ]]; then
            local ka_lines ka_hosts_count
            ka_lines=$(wc -l < katana/raw_output.jsonl | tr -d ' ')
            ka_hosts_count="${_ka_kept:-0}"

            # Discovered URLs (preserve separately from hostnames)
            grep -oE 'https?://[^"'"'"' ]+' katana/raw_output.jsonl 2>/dev/null | \
                sort -u > katana/discovered_urls.txt || true

            # Discovered hosts (domain-level)
            extract_domains katana/raw_output.jsonl katana/all_domains.txt || true
            local escaped_domain="${domain//./\\.}"
            grep -E "(^|\.)${escaped_domain}$" katana/all_domains.txt | sort -u > katana/discovered_hosts.txt || true

            # JavaScript assets.
            #
            # Katana emits the `.javascript` array only under -jsl (jsluice); the
            # flags actually passed here are -jc -j, whose records carry exactly
            # {request,response,timestamp} or {error,request,timestamp}. So the
            # jq below matched nothing on a real run — 130,293 JSON lines, zero
            # records with a "javascript" key — and the stage reported
            # "0 JS assets across 21 hosts" while its own log line advertised JS
            # analysis. The jq is kept (correct the moment -jsl is enabled) and
            # the list is derived from what the crawl did collect: the .js URLs.
            {
                jq -r 'select(.javascript != null) | .javascript[]? | select(. != null)' katana/raw_output.jsonl 2>/dev/null
                grep -oiE 'https?://[^"'"'"' ]+\.js([?#][^"'"'"' ]*)?' katana/raw_output.jsonl 2>/dev/null
            } | sort -u > katana/javascript_assets.txt || true

            local ka_sub_count=0
            [[ -s katana/discovered_hosts.txt ]] && ka_sub_count=$(wc -l < katana/discovered_hosts.txt)
            log_success "Katana: ${ka_lines} JSON lines, ${ka_sub_count} in-scope subdomains, $(wc -l < katana/discovered_urls.txt 2>/dev/null || echo 0) URLs, $(wc -l < katana/javascript_assets.txt 2>/dev/null || echo 0) JS assets across ${ka_hosts_count} hosts"
        else
            # The CAPPED count, matching the stage header and the success
            # branch: reporting the uncapped list length here claimed 4,371
            # hosts were crawled when CRAWL_MAX_HOSTS had limited it to 300.
            log_info "Katana: scanned ${_ka_kept:-0} of ${_ka_all:-0} seeds, no output captured"
        fi
        rm -rf "$ka_tmp"
    else
        if [[ "$CRAWL_ENABLED" != "true" ]]; then
            log_skip "Katana skipped (--no-crawl)"
        elif ! command -v katana &>/dev/null; then
            log_warn "Katana not found, skipping web crawling"
        else
            log_skip "Katana skipped (no live hosts to crawl)"
        fi
    fi
    ) &
    local _katana_pid=$!

    # ── Subdomainizer (background subshell) ───────────────────────────────
    # Per https://github.com/nsonaniya2010/SubDomainizer:
    #   -u URL         target URL to scan for JS-loaded subdomains
    #   -o FILE        write results to FILE
    #   -k             --nossl — disable SSL verification
    # Each per-host scan is wrapped in `timeout` so a single slow/unreachable
    # URL can't stall the whole stage for hours.
    (
    if [[ "$SUBDOMAINIZER_ENABLED" == "true" && "$CRAWL_ENABLED" == "true" ]] && [[ -f /opt/tools/SubDomainizer/SubDomainizer.py ]] && [[ -s live_subdomains_round2.txt ]]; then
        log_warn "SubDomainizer runs without a request-rate option — verify it stays within the program's limit"
        mkdir -p subdomainizer
        : > subdomainizer/raw_output.txt
        : > subdomainizer/stdout.log

        _subdomainizer_one_host() {
            local url="$1"
            local out="subdomainizer/$(_safe_name "$url").txt"
            timeout "${SUBDOMAINIZER_TIMEOUT:-300}" python3 \
                /opt/tools/SubDomainizer/SubDomainizer.py \
                -u "$url" -k -o "$out" < /dev/null >> subdomainizer/stdout.log 2>&1 || true
            [[ -s "$out" ]] || rm -f "$out"
        }

        # Same cap and stage budget as Katana: SubDomainizer runs concurrently
        # with it against the same host list, so an uncapped pair doubles the
        # per-host cost of the stage while sharing one domain budget.
        local _sd_in="subdomainizer/.crawl_input.txt"
        local _sd_crawlable="subdomainizer/.crawlable.txt"
        local _sd_cf _sd_cf_dropped
        _sd_cf=$(_filter_crawlable_hosts live_subdomains_round2.txt "$_sd_crawlable")
        _sd_cf_dropped="${_sd_cf##* }"
        if [[ "${_sd_cf_dropped:-0}" -gt 0 ]]; then
            log_info "SubDomainizer: skipped ${_sd_cf_dropped} non-crawlable host(s) (4xx/5xx/no response)"
        fi
        local _sd_counts _sd_kept _sd_all
        _sd_counts=$(_cap_crawl_hosts "$_sd_crawlable" "${CRAWL_MAX_HOSTS:-300}" "$_sd_in" "SubDomainizer")
        rm -f "$_sd_crawlable"
        _sd_kept="${_sd_counts%% *}"; _sd_all="${_sd_counts##* }"

        log_info "Subdomainizer: scanning ${_sd_kept} of ${_sd_all} hosts (${PARALLEL_HOSTS:-5} in parallel, stage budget ${CRAWL_STAGE_TIMEOUT:-1800}s)..."
        METHO_STAGE_LABEL="SubDomainizer" \
        METHO_STAGE_DEADLINE="$(_stage_deadline "${CRAWL_STAGE_TIMEOUT:-1800}")" \
            bounded_parallel "${PARALLEL_HOSTS:-5}" "$_sd_in" _subdomainizer_one_host
        rm -f "$_sd_in"

        cat subdomainizer/*.txt 2>/dev/null > subdomainizer/raw_output.txt || : > subdomainizer/raw_output.txt

        if [[ -s subdomainizer/raw_output.txt ]] || [[ -s subdomainizer/stdout.log ]]; then
            local sd_hosts
            sd_hosts="${_sd_kept:-0}"
            {
                cat subdomainizer/raw_output.txt
                cat subdomainizer/stdout.log 2>/dev/null
            } > subdomainizer/.sd_combined.txt
            extract_domains subdomainizer/.sd_combined.txt subdomainizer/all_domains.txt
            local escaped_domain="${domain//./\\.}"
            grep -E "(^|\.)${escaped_domain}$" subdomainizer/all_domains.txt | sort -u > subdomainizer_subdomains.txt || true
            rm -f subdomainizer/.sd_combined.txt

            # Preserve JavaScript assets separately
            if [[ -s subdomainizer/stdout.log ]]; then
                grep -oE 'https?://[^"'"'"' \)]+\.js[^"'"'"' \)]*' subdomainizer/stdout.log 2>/dev/null | \
                    sort -u > subdomainizer/javascript_assets.txt || true
            fi

            local sd_count=0
            [[ -s subdomainizer_subdomains.txt ]] && sd_count=$(wc -l < subdomainizer_subdomains.txt)
            log_success "Subdomainizer subdomains (${sd_hosts} hosts scanned): $sd_count"
        else
            # Capped count, same reason as the Katana branch above.
            log_info "Subdomainizer: ran on ${_sd_kept:-0} of ${_sd_all:-0} hosts, nothing found"
        fi
    else
        if [[ "$SUBDOMAINIZER_ENABLED" != "true" ]]; then
            log_skip "SubDomainizer skipped (disabled via SUBDOMAINIZER_ENABLED=false)"
        elif [[ "$CRAWL_ENABLED" != "true" ]]; then
            log_skip "SubDomainizer skipped (--no-crawl)"
        else
            log_skip "SubDomainizer skipped (tool missing or no live hosts)"
        fi
    fi
    ) &
    local _sd_pid=$!

    # Wait for both Katana and Subdomainizer to complete
    wait "$_katana_pid" 2>/dev/null || true
    wait "$_sd_pid" 2>/dev/null || true

    # Merge results into canonical DNS (sequential — no concurrent TSV writes)
    [[ -s katana/discovered_hosts.txt ]] && canonical_dns_add_sources "katana" "katana/discovered_hosts.txt" "$domain"
    [[ -s subdomainizer_subdomains.txt ]] && canonical_dns_add_sources "subdomainizer" "subdomainizer_subdomains.txt" "$domain"

    # ── Stage 7: Final Consolidation + DNSx Delta + HTTPx Round 3 ──────────
    log_info "Stage 7: Final consolidation + DNSx delta resolution + HTTPx Round 3"

    cat \
        all_subdomains_round2.txt \
        katana/discovered_hosts.txt \
        subdomainizer_subdomains.txt \
        2>/dev/null | sort -u > all_subdomains_final.txt || true

    local total_subs=0
    [[ -s all_subdomains_final.txt ]] && total_subs=$(wc -l < all_subdomains_final.txt)
    log_success "Total unique subdomains for $domain: $total_subs"

    # Add any newly discovered subdomains from crawling to the canonical dataset
    [[ -s all_subdomains_final.txt ]] && canonical_dns_add_sources "final" "all_subdomains_final.txt" "$domain"

    # Settle NXDOMAINs found by Stages 4-6 (brute force, permutation, crawler)
    # BEFORE the timeout retry grinds them, for the same reason as the Stage 3
    # pass: a name proven dead must cost one query, not a retry. This only
    # sees rows still marked "timeout" — the Stage 3 pass already settled its
    # own pile and settled rows are excluded — so it costs one rcode pass over
    # the names added since, not a re-ask of anything already answered.
    #
    # Costs nothing when the pile is empty (the function returns before it
    # invokes dnsx), so a healthy corpus pays no extra queries. Gated on the
    # circuit breaker for the same reason as Stage 3: when DNS is dead the
    # whole pile is unaskable and a second pass would confirm nothing. Stages
    # 4-6 were skipped in that case too, so there is nothing new to settle —
    # an ungated call here would just repeat a pass that already came back
    # empty.
    if [[ "${_dns_dead:-0}" != "1" ]]; then
        canonical_dns_label_nxdomain
    fi

    # Resolve any remaining pending hostnames. Final pass: also retry hosts
    # lost to transient timeouts (only if DNS has worked this run — guarded
    # inside the function via METHO_DNS_WORKING).
    canonical_dns_resolve_pending include_timeouts

    # How many NAMES the crawling stages added since Round 2. Reported only —
    # this is not the Round 3 candidate set, which is the ledger delta below.
    # (It used to be written to new_subdomains_final.txt, where it was read once
    # for this log line and then overwritten by the delta; a leftover file whose
    # name suggests it drives probing is worse than no file.)
    local crawl_new=0
    if [[ -s all_subdomains_round2.txt && -s all_subdomains_final.txt ]]; then
        crawl_new=$(comm -13 all_subdomains_round2.txt all_subdomains_final.txt | wc -l | tr -d '[:space:]')
    fi
    log_info "New subdomains since Round 2 (from crawling): ${crawl_new:-0}"

    # Round 3's candidate set is "resolved for this domain AND never probed" —
    # a LEDGER question, not a discovery-order one.
    #
    # It used to be a name delta against the previous round's discovered set
    # (`comm -13`), which silently excluded every host whose NAME was already
    # known but which had never actually been probed. The timeout pile recovered
    # by the retry pass above is exactly that population: on a real run, 2,497
    # recovered names were unreachable from Phase 1 entirely and could only ever
    # be probed by Phase 3's late pass.
    canonical_dns_extract_probeable \
        | grep -E "(^|\.)${domain//./\\.}$" | sort -u > .r3_resolved.txt || true
    httpx_ledger_read | sort -u > .r3_probed.txt
    comm -23 .r3_resolved.txt .r3_probed.txt > new_resolved_final.txt || true
    rm -f .r3_resolved.txt .r3_probed.txt

    local r3_new=0
    [[ -s new_resolved_final.txt ]] && r3_new=$(wc -l < new_resolved_final.txt)

    if [[ "$r3_new" -gt 0 ]]; then
        log_info "HTTPX Round 3: $r3_new resolved host(s) never probed this run (crawl additions + timeout recoveries)"
        httpx_probe new_resolved_final.txt httpx_results_final.json
        if [[ -s httpx_results_final.json ]]; then
            jq -r '.url' httpx_results_final.json | sort -u > new_live_subdomains_final.txt || true
        else
            : > new_live_subdomains_final.txt
        fi
        cat live_subdomains_round2.txt new_live_subdomains_final.txt 2>/dev/null | \
            sort -u > live_subdomains_final.txt || true
        # Merge JSON for downstream/debug consumers.
        cat httpx_results_round2.json httpx_results_final.json 2>/dev/null \
            > httpx_results_final.json.tmp || true
        mv -f httpx_results_final.json.tmp httpx_results_final.json
    else
        log_info "Round 3: no unprobed resolved hosts remain — reusing Round 2 live results"
        cp live_subdomains_round2.txt live_subdomains_final.txt 2>/dev/null || : > live_subdomains_final.txt
        cp httpx_results_round2.json httpx_results_final.json 2>/dev/null || : > httpx_results_final.json
    fi

    local final_live=0
    [[ -s live_subdomains_final.txt ]] && final_live=$(wc -l < live_subdomains_final.txt)
    log_success "FINAL live web servers for $domain: $final_live"

    cd "$pdir" || return 1
}