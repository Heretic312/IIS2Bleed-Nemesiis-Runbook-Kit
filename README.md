# IIS2Bleed-Nemesiis-detection-kit

[![validate](https://github.com/Heretic312/IIS2Bleed-Nemesiis-Runbook-Kit/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/Heretic312/IIS2Bleed-Nemesiis-Runbook-Kit/actions/workflows/validate.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Detection, hunting and triage content for three December-2026 IIS/ASP.NET vulnerabilities:

- **CVE-2026-142748 ("NemesIIS")** — a **critical (CVSS 9.8) unauthenticated RCE** in
  **ASP.NET on the .NET Framework** (classic `System.Web`, served by IIS). A crafted GET whose
  URL path smuggles Unicode quote / line-separator characters into server-side VB.NET code
  generation yields code execution as the IIS worker process. Reported by Searchlight Cyber.
- **CVE-2026-145705 ("IIS2Bleed")** — an **`http.sys` out-of-bounds read** (Microsoft:
  info-disclosure, CVSS 7.5) reachable over **HTTP/2 / HTTP/3**, which leaks `web.config` and
  thus the `machineKey`, enabling a **ViewState deserialization RCE** (Equixly: full-chain
  CVSS 9.8). See [`detections/CVE-2026-145705-IOCs.md`](detections/CVE-2026-145705-IOCs.md).
  Detections here are **derived from a third-party write-up** — verify against MSRC.
- **CVE-2026-105519** — a **critical unauthenticated IIS access-restriction bypass** (impact up
  to RCE, application-dependent), patched by Microsoft **out-of-band on 2026-12-10** because it
  is publicly disclosed and under active exploitation; **added to CISA KEV (federal deadline
  2026-12-13)**. Secondary analyses (Orca, watchTowr) now attribute it to **improper resolution of
  path equivalence (CWE-41)**, reachable on **ASP.NET Forms-auth endpoints with config-based access
  rules** — verify against MSRC. See
  [`detections/CVE-2026-105519-IOCs.md`](detections/CVE-2026-105519-IOCs.md). **Triage only —
  still no request-level IOCs published;** this module is patch/post-compromise guidance plus the
  reused behavioral backstop.

NemesIIS and IIS2Bleed were patched in Microsoft's **2026-12-08** update; NemesIIS public PoC and
in-the-wild exploitation reported 2026-12-09, **scaling to ~3,400 servers / ~3,000 orgs and, from
2026-12-12, ransomware on unpatchable Server 2012 R2** (Huntress). **CVE-2026-105519** was patched
out-of-band on **2026-12-10** (already exploited).

> **Patch first.** Install the December 2026 updates (.NET Framework for NemesIIS, the OS
> `http.sys` update for IIS2Bleed — builds/KBs in each `detections/CVE-*-IOCs.md`) and
> restart. **Exchange and SharePoint share the NemesIIS code path — patch them too.** For
> IIS2Bleed, **rotate the `machineKey`** if a leak can't be excluded. Everything here is
> supplementary: it finds exploitation and buys time; it does not replace the patch.

### CVE-2026-142748 (NemesIIS)

| Layer | What it catches | Files |
|---|---|---|
| **WAF / IDS** | The exploit's request-path artifacts: Unicode curly quotes / U+2028 breakout chars, the `WinSxS` `aspnet_webadmin` target, `/.../` three-dot traversal, cookieless-token smuggling, `\..\` traversal | `detections/waf-ids/` |
| **SIEM / EDR** | Those URI markers in IIS logs, the **TLS-proof** `w3wp.exe → shell/LOLBin` post-exploitation chain, and the `.NET` path-traversal error in the app log | `detections/siem-edr/` |
| **Host / DFIR** | Source-cited mechanics, request-marker table, affected products, fixed builds + per-OS KBs, patch verification, forensic artifacts | `detections/CVE-2026-142748-IOCs.md` |
| **Were we already hit?** | Retrospective compromise-assessment: a read-only (elevated) host-forensics sweep (`w3wp→vbc.exe`/shell, compile-cache assemblies + injected source, web shells, historical traversal errors) + a runbook; the log scanner flags marker hits by severity and notes 2xx for triage (status ≠ success) | `hunting/`, `tools/nemesiis_host_triage.ps1` |
| **Tools** | `iis_log_scan.py` (stdlib IIS-log scanner, JSONL + summary, tested), `nemesiis_host_triage.ps1` (host sweep), `check-patch.ps1` (read-only .NET build/KB check) | `tools/` |
| **Dashboards** | Sentinel workbook + Splunk dashboard: web markers, process chain, scanner hits | `dashboards/` |

### CVE-2026-145705 (IIS2Bleed) — *derived from a third-party write-up; verify on MSRC*

| Layer | What it catches | Files |
|---|---|---|
| **WAF / IDS** | Requests for the **8.3 short name of a `.config`** (`WEB~1.CON`) and the **anomalous unsatisfiable+open-ended `Range`** header (decrypted/proxy/HTTP-1.1 only — HTTP/2-3 to `http.sys` is encrypted) | `detections/waf-ids/suricata-iis2bleed.rules` |
| **SIEM / EDR** | The IIS-log **404-on-short-name → 206** correlation (the primary log signal), the short-name config request, and the **`http.sys 0x3B` bugcheck** (failed attempts) | `detections/siem-edr/sigma-iis2bleed.yml`, `sentinel-iis2bleed.kql`, `splunk-iis2bleed.spl` |
| **Host / DFIR** | Mechanics, dual severity, affected list + KBs, request chain, detection signals, mitigations | `detections/CVE-2026-145705-IOCs.md` |
| **Exposure** | Read-only (elevated) check: HTTP/2-3 enabled? `web.config` 8.3 short name? explicit `<machineKey>`? `runAllManagedModulesForAllRequests`? fixing KBs? → is the RCE chain reachable | `tools/check-iis2bleed-exposure.ps1` |

### CVE-2026-105519 (IIS access-restriction bypass) — *triage only; no public request IOCs yet*

| Layer | What it catches | Files |
|---|---|---|
| **Host / DFIR** | MSRC guidance, now corroborated by Orca/watchTowr (**CWE-41 path equivalence**, Forms-auth precondition, CISA KEV, affected KBs), the **`machineKey` exposure → rotation** post-compromise action, Microsoft Defender detection names, and the Azure Front Door interim-WAF note | `detections/CVE-2026-105519-IOCs.md` |
| **Network / WAF-IDS** | **Nothing yet** — Microsoft published no URL markers or log signatures. The only vendor perimeter control is a custom **Azure Front Door** WAF rule (apps already behind AFD). A Suricata ruleset will be added **when** request-level detail is published, not before | *(pending)* |
| **SIEM / EDR (behavioral)** | Reuses the NemesIIS **`w3wp.exe → shell / suspicious .NET assembly`** post-exploitation chain (provider-agnostic, TLS-proof) plus the Defender alert names | `detections/siem-edr/sentinel-nemesiis-process.kql`, `splunk-nemesiis-process.spl` |

> **Scope.** Defensive content. Deploy only on systems you own or are authorized to protect.
> The WAF/IDS rules also fire on authorized vulnerability scans — allow-list your scanners.

## Why these indicators are high-confidence

The exploit breaks out of generated VB.NET by smuggling characters that never appear in a
legitimate URL path: the **curly quotes U+201C/U+201D** and the **U+2028 line separator**
(as `%E2%80%9C`/`%E2%80%9D`/`%E2%80%A8`, raw UTF-8, or `%u201c`-style), and it targets a
fixed `WinSxS\...aspnet_webadmin...\default.aspx` path. Matching those is low-false-positive.
The traversal gadgets (`/.../ `, cookieless-token smuggling, `\..\`) are medium-confidence
and best combined. Microsoft's own Azure WAF rule `CVE2026142748` blocks the same character
family — deploy it too. Every indicator is cited to its source in
[`detections/CVE-2026-142748-IOCs.md`](detections/CVE-2026-142748-IOCs.md).

Because HTTPS hides the URI from a network sensor, the **`w3wp.exe → shell/LOLBin`** EDR rule
is the backstop that fires regardless of transport.

## Quickstart

**WAF / IDS**
```sh
# Suricata
sudo cp detections/waf-ids/suricata-nemesiis.rules /var/lib/suricata/rules/
sudo suricata -T -c /etc/suricata/suricata.yaml -S detections/waf-ids/suricata-nemesiis.rules
# ModSecurity (OWASP CRS): Include detections/waf-ids/modsecurity-nemesiis.conf (ships blocking)
```
Also deploy Microsoft's Azure WAF rule `CVE2026142748` if you front IIS with Azure.
With CrowdSec, the [`crowdsecurity/vpatch-CVE-2026-142748`](https://app.crowdsec.net/hub/author/crowdsecurity/waf-rules/vpatch-CVE-2026-142748) rule, based on the same Microsoft rule, ships in the virtual patching collection:
`cscli collections install crowdsecurity/appsec-virtual-patching`.

**SIEM / EDR**
```sh
pip install sigma-cli
sigma convert -t splunk -p sysmon detections/siem-edr/sigma-nemesiis-exploit.yml
```
Or paste the KQL into Sentinel Advanced Hunting and the SPL into Splunk (set your table /
index names). The `w3wp.exe` process rule is the one to turn into an alert first.

**Triage your logs**
```sh
python3 -I tools/iis_log_scan.py scan "C:\inetpub\logs\LogFiles\W3SVC1\*.log" > hits.jsonl
python3 -I tools/iis_log_scan.py summarize hits.jsonl
powershell -ExecutionPolicy Bypass -File tools/check-patch.ps1   # on each IIS host
```

## Were you already compromised?

Exploitation and scanning often predate your detection. To check whether a host was hit
*before* you patched, work through [`hunting/COMPROMISE-ASSESSMENT.md`](hunting/COMPROMISE-ASSESSMENT.md):

```sh
# 1. Scan ALL retained IIS logs. Any marker hit on an unpatched host = possible compromise.
python3 -I tools/iis_log_scan.py scan "C:\inetpub\logs\LogFiles\W3SVC*\*.log" > hits.jsonl
python3 -I tools/iis_log_scan.py summarize hits.jsonl     # flags 2xx hits (triage priority only)
```
```powershell
# 2. Sweep each IIS/Exchange/SharePoint host for persistent artifacts (read-only; run elevated)
powershell -ExecutionPolicy Bypass -File tools\nemesiis_host_triage.ps1 -Days 45 -JsonOut triage.json
```

**Do not use the HTTP status to judge success** — the injected code controls the response, so
a 2xx does not confirm success and a 404/500 does not clear the host. The status-independent
confirmation of *successful* exploitation is on the host: `w3wp.exe → vbc.exe` at request
time, new assemblies in the ASP.NET compile cache, or a web shell. (Note: generated `.vb`/`.cs`
source persists in `Temporary ASP.NET Files` only when ASP.NET `debug="true"`; on a default
production host, hunt the compiled `App_Web_*.dll`/`.compiled` artifacts instead.)

## WAF test cases

Each should return **403** with the ModSecurity rules active (replace the host). Use a lab
target you own; these are the *markers*, not a working exploit.
```sh
curl -s -o /dev/null -w '%{http_code}\n' "https://app.example.com/x/%E2%80%9Ctest%E2%80%9D/a.aspx"   # 990030
curl -s -o /dev/null -w '%{http_code}\n' "https://app.example.com/a/Windows/WinSxS/x_aspnet_webadmin_/default.aspx"  # 990031
curl -s -o /dev/null -w '%{http_code}\n' "https://app.example.com/.../.../a.aspx"                     # 990032
curl -s -o /dev/null -w '%{http_code}\n' -A 'Mozilla/5.0' "https://app.example.com/"                  # control: NOT 403
```

## False-positive tuning

| Rule | Benign trigger | Tuning |
|---|---|---|
| Suricata 9003001 / ModSec 990030 (quote breakout) | Essentially none — curly quotes/U+2028 in a URL path are not legitimate | Allow-list authorized scanners only |
| Suricata 9003002 / ModSec 990031 (`aspnet_webadmin`) | None in normal traffic | — |
| Suricata 9003003 / ModSec 990032 (`/.../`) | Rare odd clients | Keep; combine with 9003006 for highest confidence |
| Cookieless-token rules (9003004 / 990034) | Normal cookieless sessions (token alone) | Already require a smuggling artifact after the token |
| Sigma `w3wp.exe → shell` | Apps that legitimately shell out (health checks, admin consoles) | Allow-list exact (host + command line); never allow-list `cmd`/`powershell` broadly |
| `iis_log_scan.py` | Authorized scanners in the logs | Filter by source IP in `summarize` output |

## Validation

CI (`.github/workflows/validate.yml`): yamllint + YAML/Sigma checks, the scanner unit tests
plus a self-contained scan smoke test, dashboard parsing, PowerShell lint and WAF/IDS rule checks.
Every pull request and push to `main` also runs the offline IIS2Bleed regression suite on
Windows PowerShell 5.1 and PowerShell 7. The tests stub host dependencies and require no IIS installation.

Run the exposure tests from the repository root on Windows with both shells:

```powershell
powershell -NoProfile -File tools/tests/test-iis2bleed-exposure.ps1
pwsh -NoProfile -File tools/tests/test-iis2bleed-exposure.ps1
```

Run the scanner and Suricata checks locally:
```sh
python3 -I -m unittest discover -s tools/tests -v
sudo suricata -T -c /etc/suricata/suricata.yaml -S detections/waf-ids/suricata-nemesiis.rules
```

## Sources

Microsoft MSRC, Searchlight Cyber (primary research), Microsoft Azure WAF guidance, Akamai,
Picus, watchTowr — all linked in
[`detections/CVE-2026-142748-IOCs.md`](detections/CVE-2026-142748-IOCs.md). This kit is
independent defensive content and is not affiliated with or endorsed by Microsoft or the
researchers.

## License

[Apache License 2.0](LICENSE).
