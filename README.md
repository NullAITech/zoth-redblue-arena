# Zoth Red/Blue Team Wing (`zoth-redblue-arena` v1.1.0)

Browser-local **PE/ELF Binary Dissector**, live **Sigma & YARA Detection Forge**, **PCAP / Zeek Flow & Beacon Analyzer**, interactive **MITRE ATT&CK Coverage Matrix**, and **ZothOS Loopback Sandbox Sensor Bridge** (`127.0.0.1:8162`).

## What It Does
- **PE32/PE32+ & ELF32/ELF64 Static Binary Dissector** *(inspired by Church of Malware `SPECTRA` + Mandiant `CAPA`)*:
  - Parses DOS/COFF/Optional/Section/Import headers for Windows PE binaries and Program/Section headers (`PT_INTERP`, `PT_GNU_STACK`, `PT_GNU_RELRO`, `.shstrtab`) for Linux ELF binaries 100% locally in memory with zero uploads.
  - Computes exact Shannon entropy (`0.00–8.00 bits/byte`) per section, flags `RWX` / high-entropy packing anomalies, checks ASLR/DEP/CFG/PIE/NX/RELRO/StackCanary mitigations, extracts ASCII + UTF-16LE strings with automatic indicator tagging, maps CAPA-style behavioral capabilities to MITRE ATT&CK IDs, and persists analyst notes in `localStorage`.
- **Sigma & YARA Detection Forge**:
  - Evaluates real Sigma YAML rules (`|contains`, `|startswith`, `|endswith`, `|re`, `|all`, `1 of`, `all of`, `not`) against bundled or custom telemetry packs with TP/FP precision metrics.
  - Compiles Sigma rules deterministically into **Splunk SPL**, **Elastic KQL**, **Wazuh XML**, and **DuckDB/SQLite SQL**.
  - Compiles and scans YARA rules (`ascii`, `wide`, `nocase`, hex wildcard `{ 4C 8B D1 B8 ?? ?? 00 00 0F 05 }`, `$var at 0`, `N of (...)`) against the active dissected binary or custom payload with exact byte offsets.
- **PCAP / PCAPNG & Zeek Flow & Beacon Analyzer** *(inspired by ActiveCM `RITA` + `Zeek`)*:
  - Parses real binary libpcap (`.pcap`, LE/BE, microsecond & nanosecond), `.pcapng` (SHB + IDB + EPB), Zeek TSV (`#separator` / `#fields` `conn.log`/`dns.log`/`ssl.log`/`http.log`), and Zeek JSON/NDJSON logs strictly in browser memory.
  - Decodes Ethernet II (including 802.1Q VLAN), Linux SLL, Loopback, Raw IPv4/IPv6, TCP/UDP, inline wire-format **DNS QNAME + Shannon entropy**, **HTTP headers/UA/URI entropy**, and **TLS ClientHello SNI + pure-JS RFC 1321 MD5 JA3 fingerprints**.
  - Runs **RITA-style C2 beacon scoring** (inter-arrival CV, Bowley skewness, IQR tightness, and payload uniformity), flags DNS tunneling/DGA, asymmetric outbound exfiltration, and internal port sweeps, renders an interactive Beacon Periodicity Timeline canvas, and synthesizes one-click **Sigma Network YAML** and **Suricata SID** rules.
- **MITRE ATT&CK Red vs. Blue Coverage Matrix**:
  - 10-tactic × 30-technique live matrix merging Sigma rules, YARA rules, active binary capability hits (`BIN`), active PCAP/Zeek network detections (`NET`), and clickable Purple-Team outcomes (`Detected` / `Prevented` / `Missed`).
  - Exports valid **MITRE ATT&CK Navigator v4.5 JSON** layers in one click.
- **Local ZothOS Sandbox & Open-Source Stack Bridge (`:8162`)**:
  - Read-only loopback host probe showing installed analysis/defense binaries (`docker`, `nuclei`, `readelf`, `objdump`, `strings`, `file`, `ss`, `yara`/`yr`, `capa`, `falco`, `sliver`), Docker/Zoth Sentinel health, listening socket posture (`loopback` vs `tailnet` vs wildcard), curated 16-project Red/Purple/Blue open-source catalog, and isolated `internal: true` loopback `docker-compose.yml` templates.

## How It Works
- **Zero-Build Shared Engine**: `public/lib/engine.js`, `public/lib/netEngine.js`, and `public/lib/presets.js` are zero-dependency ES modules shared across the browser UI (`public/index.html` + `public/app.js`), the Node loopback API (`server.js`), the CLI/MCP entrypoint (`bin/zoth-redblue`), and Zoth Studio v2 (`/tools/zoth-redblue-arena`).
- **100% Open Access**: Zero paywalls, zero external sample uploads, dual theme (Obsidian Dark & Editorial Ivory Light). Optional support via [Buy Us a Coffee](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X) or Solana (`GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`).

## ZothOS CLI & MCP Commands
```bash
# Inspect CLI help or JSON overview
zoth-redblue --help
zoth-redblue --json

# Dissect any real local ELF/PE binary (e.g., /bin/ls) or synthetic specimen
zoth-redblue dissect /bin/ls --json
zoth-redblue dissect --specimen pe64-packed-beacon

# Analyze binary .pcap/.pcapng or Zeek TSV/JSON logs for C2 beacons, DNS tunnels & JA3
zoth-redblue pcap-analyze /path/to/capture.pcap --json
zoth-redblue pcap-analyze --specimen pcap-c2-beacon
zoth-redblue pcap-analyze --specimen zeek-dns-tunnel --json

# Test and compile Sigma YAML rules
zoth-redblue sigma-test --rule sigma-powershell-encoded --json
zoth-redblue sigma-compile --rule sigma-linux-revshell --target splunk
zoth-redblue sigma-compile --rule sigma-linux-shadow-cred --target wazuh

# Run YARA byte-offset scans
zoth-redblue yara-scan --rule yara-pe-syscall-evasion --specimen pe64-packed-beacon --json
zoth-redblue yara-scan --rule yara-elf-ptrace-loader --file /bin/ls --json

# Compute MITRE ATT&CK coverage & Navigator v4.5 layer
zoth-redblue matrix --navigator --json

# Probe local ZothOS sandbox sensors & generate loopback lab compose
zoth-redblue sandbox-status --json
zoth-redblue sandbox-compose --profile purple-loopback-lab

# Start standalone loopback workstation & REST API (127.0.0.1:8162)
zoth-redblue serve --port 8162

# Start 7-tool JSON-RPC 2.0 stdio MCP server
zoth-redblue mcp
```

## REST API (`127.0.0.1:8162`)
- `GET /health`
- `GET /api/sandbox/inventory`
- `GET /api/sandbox/telemetry`
- `GET /api/sandbox/compose?profile=purple-loopback-lab|caldera-purple|deception-canary`
- `GET /api/matrix`
- `GET /api/net/specimen?id=pcap-c2-beacon|zeek-dns-tunnel|pcap-benign-baseline`
- `POST /api/dissect` (`{ specimenId | base64 | localPath }`)
- `POST /api/net/analyze` (`{ specimenId | base64 | text | localPath }`)
- `POST /api/sigma/eval` (`{ yaml, events }`)
- `POST /api/sigma/transpile` (`{ yaml, target }`)
- `POST /api/yara/scan` (`{ rule, specimenId | base64 | text }`)

---
Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform (`https://github.com/NullAITech/zoth-redblue-arena` · `https://nullai.tech`).
