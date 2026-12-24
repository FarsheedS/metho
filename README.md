# Metho — Automated Recon Pipeline

A Dockerized, fully automated reconnaissance pipeline for bug bounty hunting. Feed it root
domains and it maps the attack surface: subdomains, live web servers, cloud assets, ASNs,
IPs, and open ports. Inspired by the
[Ars0n Framework v2](https://github.com/R-s0n/ars0n-framework-v2) methodology.

## Tools

Passive: [Subfaster](https://github.com/melvinsh/subfaster), [crt.name](https://crt.name),
[GitHub-subdomains](https://github.com/gwen001/github-subdomains),
[Waymore](https://github.com/xnl-h4ck3r/waymore).
Active: [dnsgen](https://github.com/AlephNullSK/dnsgen),
[dnsx](https://github.com/projectdiscovery/dnsx), [httpx](https://github.com/projectdiscovery/httpx),
[Katana](https://github.com/projectdiscovery/katana), [CeWL](https://github.com/digininja/CeWL),
[SubDomainizer](https://github.com/nsonaniya2010/SubDomainizer),
[Cloud_Enum](https://github.com/initstring/cloud_enum),
[naabu](https://github.com/projectdiscovery/naabu), [nmap](https://github.com/nmap/nmap).

## Quick Start

```bash
# Build the image (native architecture; on Apple Silicon use docker build on the arm64 host)
docker build -t metho .

# From a comma-separated list
docker run --rm -it -v "$PWD/results:/output" metho \
  --domains "example.com,test.com" --auto

# From a file (one root domain per line), with provider keys
docker run --rm -it \
  -v "$PWD/results:/output" \
  -v "$PWD/domains.txt:/input/domains.txt:ro" \
  -v "$HOME/.config/metho/provider-config.yaml:/input/provider-config.yaml:ro" \
  metho --domains-file /input/domains.txt \
        --subfaster-config /input/provider-config.yaml \
        --rate-limit 5 --skip-cloud --no-port-scan --auto
```

> **Rate/scope:** `--rate-limit` is target-facing HTTP (httpx + Katana) and defaults to
> **100/s**; DNS has its own `--dns-rate-limit` (120/s); port scanning has
> `--port-scan-rate`. For a program capped at 5 req/s pass `--rate-limit 5`; where cloud
> brute-force or port scanning is not allowed pass `--skip-cloud --no-port-scan` and
> disable CeWL/SubDomainizer/cloud_enum (`CEWL_ENABLED=false`,
> `SUBDOMAINIZER_ENABLED=false`, `CLOUD_ENUM_ENABLED=false`). Those three have **no rate
> limiter**.

## Methodology (3 phases)

**Phase 1 — Root domains → subdomains** (per domain, `phase1/<root>/`):
1. passive enumeration (Subfaster, crt.name, GitHub-subdomains, AXFR)
2. historical URLs/subdomains (Waymore)
3. consolidate + dnsx resolution + httpx round 1
4. dnsx wordlist brute force (bundled 5,000 words) + concurrent CeWL word generation;
   dnsgen permutation brute force (Stage 4b, ranked before the byte cap)
5. consolidate + dnsx delta + httpx round 2
6. web crawl + JS analysis (Katana, SubDomainizer)
7. final consolidation + dnsx delta + httpx round 3

**Phase 2 — Cloud assets:** cloud DNS records (CNAME/MX/NS/TXT) from the canonical
dataset, Cloud_Enum bucket brute force, and cloud domains filtered from Phase 1 Katana
output. `--skip-cloud` skips this phase; `--cloud-enum-roots` /
`--cloud-enum-exclude-roots` narrow the keyword scope per root.

**Phase 3 — IP → classification → port scan:** resolve pending hosts, PTR lookups, ASN
lookup, deterministic IP classification (cdn/cloud/dedicated/unknown), naabu top-ports +
nmap `-sV`, and an httpx probe of hosts resolved late. Only `dedicated` IPs are
port-scanned by default (CDN, cloud and unclassified `unknown` IPs are excluded; a short
well-known-resolver denylist is always dropped). `NMAP_SCAN_UNKNOWN=1` opts unclassified
IPs back in; `NMAP_INCLUDE_CLOUD=1` opts cloud IPs in as well (it restores the old
non-CDN semantics, which includes unknown IPs; the denylist still applies). `--no-port-scan` skips the scan.

`canonical_dns.tsv` is the single hostname→DNS source of truth across phases
(statuses: `resolved`, `cname_only`, `nxdomain`, `no_records`, `timeout`, `bogon`,
`pending`). `--skip-phase {1,2,3}`, `--no-crawl`, `--no-bruteforce` and
`--skip-permutation` trim stages.

## Key flags (full list: `recon.sh --help`)

| Flag | Default | Notes |
|---|---|---|
| `--domains` / `--domains-file` | required (one) | root domains |
| `--auto` | off | skip interactive checkpoints |
| `--rate-limit N` | 100 | target-facing HTTP for httpx/Katana (divided across workers) |
| `--dns-rate-limit N` | 120 | dnsx queries/s to public resolvers |
| `--port-scan-rate N` | naabu 1000 | naabu pps / nmap max-rate |
| `--parallel-domains N` | 3 | Phase 1 workers (also `--passive-parallel-domains` / `--active-parallel-domains`) |
| `--parallel-hosts N` | 5 | hosts crawled in parallel per worker |
| `--httpx-threads N` | 150 (max 200) | httpx threads per process |
| `--dns-mode {udp,doh}` | doh | DoH via local proxy with endpoint probing + UDP fallback |
| `--resolvers FILE\|URL` | built-in pool | custom list is health-checked |
| `--proxy URL` | — | passive OSINT sources only; target DNS/HTTP/ports stay direct |
| `--subfaster-config FILE` | — | provider API keys (Shodan, Censys, …) |
| `--skip-cloud` / `--no-port-scan` / `--no-crawl` / `--no-bruteforce` | — | trim phases/stages |
| `--with-cewl` / `--with-subdomainizer` / `--with-cloud-enum` | on | env `*_ENABLED=false` to disable |
| `--crawl-max-hosts N` / `--cewl-max-hosts N` | 300 | crawl input is ranked before capping |
| `--cloud-enum-roots` / `--port-scan-roots` (+ `-exclude-roots`) | all | per-root scope for heavy stages |
| `--nmap-top-ports N` | 100 | bounds nmap `-sV` |
| `--domain-timeout N` | 14400 s | per-domain wall-clock cap |
| `--waymore-mode U\|B` | U | URLs only / URLs+responses |
| `--output DIR` | `/output` | results directory |

Tuning env vars (DoH proxy, DNS threads, crawl timeouts, watchdog, etc.) are documented in
the script comments and `lib/` headers; the defaults are sane.

## Output

```
results/
├── RECON_SUMMARY.txt             # counts + truncation summary
├── recon.log, doh_proxy.log
├── canonical_dns.tsv             # hostname → A/AAAA/CNAME/status/sources
├── httpx_metadata.tsv, httpx_probed.txt
├── stage_truncations.txt         # empty = complete run
├── phase1/<root>/…               # raw per-root stage artifacts
├── phase2/…, phase3/…            # cloud assets, IP classification, port scan
├── results/<root>/               # clean per-root: subdomains.txt, dns_records.tsv,
│                                 # live_hosts.tsv, ips.txt, ip_asn.tsv, nmap_results/,
│                                 # cloud_assets.txt, waymore_urls.txt
└── final/                        # consolidated: final_all_domains.txt,
    ├── final_live_web_servers.txt
    ├── final_httpx_metadata.json
    ├── final_discovered_urls.txt, final_javascript_assets.txt
    ├── final_cloud_assets.txt, final_asn_list.txt, final_network_ranges.txt
    ├── final_ip_addresses.txt, final_ip_classification.tsv
    ├── final_ip_port_pairs.txt, final_nmap_candidates.txt
    ├── final_domain_ip_map.txt
    └── final_takeover_candidates.txt  # cname_only hosts + dangling/unresolved/alive verdict
```

`final/` is what downstream tooling (e.g. triage) reads: `final_all_domains.txt`,
`final_live_web_servers.txt`, `httpx_metadata.tsv`, `final_waymore_urls.txt`,
`final_discovered_urls.txt`, `final_javascript_assets.txt`, `final_cloud_assets.txt`,
`final_ip_classification.tsv`, `final_ip_port_pairs.txt`, `final_takeover_candidates.txt`.

## Incomplete runs are reported, not hidden

If a per-domain watchdog, crawl cap, or port-sweep budget stops a stage early, the event
is appended to `stage_truncations.txt` and the run ends with an `RUN INCOMPLETE` block.
An absent/empty `stage_truncations.txt` means the run was complete. Raise the limit rather
than re-running blind: `--domain-timeout`, `--crawl-max-hosts`, `CRAWL_STAGE_TIMEOUT`,
`NAABU_TOTAL_TIMEOUT_MAX`.

## Troubleshooting (brief)

- **Most hosts `timeout`?** Check `nxdomain` first — a CT-derived corpus is legitimately
  half-dead. Only a large `timeout` pile plus a dead transport means loss; the log prints
  per-batch DNS health. Settle by hand with `dnsx` against 1.1.1.1; re-running Phase 3
  re-resolves from `canonical_dns.tsv` without repeating discovery.
- **DoH proxy issues?** `results/doh_proxy.log` shows endpoint probe / queries / answered /
  dropped. Add endpoints via `DOH_ENDPOINTS` or switch `--dns-mode udp`.
- **Everything in a reserved range?** `canonical_dns.tsv.bogon` records matched ranges —
  `198.18.0.0/15` is a VPN fake-IP view; `10/8`, `172.16/12`, `192.168/16`, `100.64/10`
  are usually genuine internal records, excluded from probing/scanning.
- **Port scan skipped?** ASN classification failed (both whois.cymru.com and Team Cymru
  DNS unreachable); the pipeline refuses to scan when ASN data is unavailable. When ASN
  data is only partial, IPs classified `unknown` are left out of the port scan by default
  (`NMAP_SCAN_UNKNOWN=1` includes them). DNS/HTTP/cloud results are unaffected.
- **Slow on Apple Silicon?** Build natively: `docker run --rm --entrypoint sh metho -c 'uname -m'`
  should print `aarch64`; `x86_64` means emulation.

## Build, architecture, tests

`Dockerfile` is multi-stage (Go binaries compiled in a builder stage; runtime
`debian:13-slim` with only interpreters + tools). It inherits the build host architecture
(no `--platform`), so build on the architecture you will run on.

`recon.sh` orchestrates `lib/phase1.sh`, `lib/phase2.sh`, `lib/phase3.sh`,
`lib/canonical_dns.sh`, `lib/consolidate.sh`, `lib/results.sh`; `lib/utils.sh` holds
logging/CLI/HTTP helpers, `lib/classify.sh` the deterministic IP/CDN/ASN classifier,
`config/asn_providers.sh` the editable provider lists.

Unit tests for pure functions (normalization, ccTLD-safe root matching, classification
priority, canonical-DNS lifecycle, cloud-domain filtering) live in `tests/run_tests.sh`:

```bash
docker run --rm --entrypoint bash -v "$PWD/tests:/opt/scripts/tests:ro" \
  metho /opt/scripts/tests/run_tests.sh
```

They also run in the GitHub build workflows.
