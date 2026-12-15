# threat-diaries

Indicators of compromise (IOCs) and detection rules from my malware and threat research. Each case has a write-up on Medium; this repository holds the machine-readable material behind it so it can be imported straight into detection and threat-intelligence tooling.

## Layout

```
iocs/       per-case IOC lists: <slug>.csv, <slug>.stix2.json, <slug>.misp.json
yara/       per-case YARA rules: <slug>.yar
suricata/   per-case Suricata rules: <slug>.rules
sigma/      per-case Sigma rules: <slug>.yml
mitre/      per-case ATT&CK Navigator layers: <slug>.attack-layer.json
```

Case slugs follow `YYYY-MM-<short-name>`, so every file for a case shares the same prefix.

## Formats

| Format | File | Notes |
|---|---|---|
| CSV | `iocs/<slug>.csv` | Columns `type,value,description,first_seen,source`. Types: `sha256`, `md5`, `url`, `ip`, `ip:port`, `domain`, `imphash`, `vhash`, `ssdeep`, `tlsh`, `filename`, `user_agent`, `package`, `build_id`, `string`, `ja4h`. |
| STIX 2.1 | `iocs/<slug>.stix2.json` | Bundle with identity, malware (family), indicators (STIX, YARA and Suricata patterns), MITRE ATT&CK attack-patterns, relationships, a note with extra hunting artifacts and a report object. TLP:CLEAR. |
| MISP | `iocs/<slug>.misp.json` | Event in MISP core format: `file` objects (sha256/md5/filename), network attributes, YARA/Snort attributes, `tlp:clear`, `type:OSINT` and `mitre-attack-pattern` galaxy tags. Import via *Add Event > Import from MISP JSON*. |
| YARA | `yara/<slug>.yar` | |
| Suricata | `suricata/<slug>.rules` | Suricata 7+ syntax (sticky buffers); WebSocket rules need Suricata 8. SIDs in the `3026xxxxxx` range. |
| Sigma | `sigma/<slug>.yml` | Multi-document Sigma rules (process creation, network connection, proxy), checked with `sigma check`. |
| ATT&CK Navigator | `mitre/<slug>.attack-layer.json` | Layer 4.5 for [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (*Open Existing Layer > Upload from local*). Technique IDs and tactics validated against [attack-stix-data](https://github.com/mitre-attack/attack-stix-data); each technique carries a comment with the observed evidence. |

Network indicators are **not** defanged in the CSV, STIX and MISP files so they can be ingested as-is. They are defanged in this README.

## Cases

| Date | Case | Article | IOCs | Rules |
|---|---|---|---|---|
| 2026-12-11 | PyPI `compress-template` → obfuscated macOS loader → in-memory WebSocket backdoor (macOS WS Agent) | [Medium](https://medium.com/@seifreed/an-obfuscated-macos-backdoor-linked-to-a-malicious-pypi-package-bb9b4116e700) | [CSV](iocs/2026-12-pypi-compress-template-macos-ws-agent.csv) · [STIX 2.1](iocs/2026-12-pypi-compress-template-macos-ws-agent.stix2.json) · [MISP](iocs/2026-12-pypi-compress-template-macos-ws-agent.misp.json) | [YARA](yara/2026-12-pypi-compress-template-macos-ws-agent.yar) · [Suricata](suricata/2026-12-pypi-compress-template-macos-ws-agent.rules) · [Sigma](sigma/2026-12-pypi-compress-template-macos-ws-agent.yml) · [ATT&CK layer](mitre/2026-12-pypi-compress-template-macos-ws-agent.attack-layer.json) |
| 2026-12-12 | NemesIIS name collision: native IIS reconnaissance / fixed HTTPS beacon (IisHelper / get_path_sender) behind minimal .NET metadata | [Medium](https://medium.com/@seifreed/nemesiis-diaries-inside-the-iishelper-beacon-d46221911aef) | [CSV](iocs/2026-12-nemesiis-get-path-sender-iis-beacon.csv) · [STIX 2.1](iocs/2026-12-nemesiis-get-path-sender-iis-beacon.stix2.json) · [MISP](iocs/2026-12-nemesiis-get-path-sender-iis-beacon.misp.json) | [YARA](yara/2026-12-nemesiis-get-path-sender-iis-beacon.yar) · [Suricata](suricata/2026-12-nemesiis-get-path-sender-iis-beacon.rules) · [Sigma](sigma/2026-12-nemesiis-get-path-sender-iis-beacon.yml) · [ATT&CK layer](mitre/2026-12-nemesiis-get-path-sender-iis-beacon.attack-layer.json) |
| 2026-12-15 | Two paths, one DLL: a Rust loader masquerading as Defender `mpclient.dll` that RC4-stages VSHELL and hides a dormant HTTPS backdoor; cross-platform VSHELL (Windows/Linux/macOS) on C2 `92.38.178[.]53`. Additive to Volexity's StormBamboo report | [Medium](https://medium.com/@seifreed/reversing-a-vshell-loader-and-its-dormant-https-backdoor-71023fbbf35b) | [CSV](iocs/2026-12-stormbamboo-vshell-rust-loader.csv) · [STIX 2.1](iocs/2026-12-stormbamboo-vshell-rust-loader.stix2.json) · [MISP](iocs/2026-12-stormbamboo-vshell-rust-loader.misp.json) | [YARA](yara/2026-12-stormbamboo-vshell-rust-loader.yar) · [Suricata](suricata/2026-12-stormbamboo-vshell-rust-loader.rules) · [Sigma](sigma/2026-12-stormbamboo-vshell-rust-loader.yml) · [ATT&CK layer](mitre/2026-12-stormbamboo-vshell-rust-loader.attack-layer.json) |

## License

All IOCs and detection rules in this repository are released under the [MIT License](LICENSE): free to use, modify and redistribute, including in commercial products and threat intelligence feeds.

## Disclaimer

Indicators are provided as-is, for detection and research. Infrastructure is often shared or reassigned; review IPs and URLs before blocking them in production.
