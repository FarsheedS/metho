# Wordlists

`subdomains.txt` — the default DNS brute-force wordlist (5,000 entries), vendored
from [SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/DNS/subdomains-top1million-5000.txt)
(MIT license). Override it with `--wordlist FILE` or the `SUBDOMAIN_WORDLIST`
environment variable.

`resolvers.txt` — the built-in public resolver pool used by `--dns-mode udp`
and as transport fallback. Override with `--resolvers FILE|URL`.
