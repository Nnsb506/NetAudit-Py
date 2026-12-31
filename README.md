# NetAudit-Py

> **DISCLAIMER — AUTHORIZED LAB ENVIRONMENTS ONLY**
>
> NetAudit-Py is intended strictly for education, defensive security assessment, and testing in isolated lab environments or networks for which you have explicit authorization. Do not scan public IP addresses, third-party systems, or networks outside your approved scope. You are responsible for obtaining permission and complying with applicable laws and organizational policies. The author assumes no liability for misuse, damage, service disruption, or unauthorized activity.

A Python-based network security audit orchestrator for Kali Linux. It coordinates established command-line tools, consolidates their output, and generates timestamped TXT, JSON, and HTML reports.

**Script version:** audit.py v1.3 · **Platform:** Kali Linux · **Language:** Python 3

## Overview

NetAudit-Py is a wrapper/orchestrator, not a replacement for the scanners it invokes. It combines host discovery, port and service enumeration, selected protocol checks, web technology identification, and vulnerability-template scanning into one workflow.

### Integrated tools

| Tool | Purpose |
|---|---|
| Nmap | Host discovery, TCP/UDP port scanning, service/version detection, OS guessing, selected NSE vulnerability checks |
| Nuclei | Template-based checks against discovered web services and URLs |
| WhatWeb | Web technology fingerprinting |
| Searchsploit | Local Exploit-DB lookup for detected product/version combinations |
| enum4linux-ng | SMB/NetBIOS enumeration with filtering intended to reduce false positives |
| snmpwalk | Checks the `public` community using SNMPv2c and SNMPv1 |
| LDAP RootDSE | Identifies LDAP RootDSE visibility and records it as informational |
| DNS AXFR | Checks for possible DNS zone-transfer exposure |

Tool availability affects coverage. Nmap is required for the main scan workflow; missing optional tools may cause their checks to be skipped. An incomplete installation can therefore produce incomplete results.

### Implementation highlights

- Accepts a single IP, CIDR range, comma-separated targets, or a target file.
- Uses `ThreadPoolExecutor` for concurrent host scans.
- Uses `@lru_cache` to avoid repeated Searchsploit lookups.
- Includes timeout and error handling for external commands.
- Uses a safe sorting key for mixed IP-address and hostname results.
- Excludes `[INFO]` observations from the total finding count while retaining them in detailed results.
- Generates HTML using `html.escape()` for report values.
- Produces timestamped TXT, JSON, and HTML reports.

## Lab environment

| System | Role | Lab address |
|---|---|---:|
| pfSense | Firewall / gateway | `192.168.10.1` |
| Windows Server 2022 | Domain Controller | `192.168.10.2` |
| Windows 10 | Client workstation | `192.168.10.3` |
| Kali Linux | Audit workstation | Scanner |

These are private addresses from the documented isolated lab.

## Lab assessment lifecycle

### 1. Initial assessment — before hardening

Command used:

```bash
sudo python3 audit.py 192.168.10.0/24 --mode fast --udp
```

The initial run identified three active devices. The pfSense host produced four report findings:

- High: default pfSense administrator credentials.
- High: exposed SNMP public community.
- Confirmed: SNMP response disclosed system information.
- Low: self-signed SSL certificate.

Windows Server 2022 had no counted vulnerability findings. An LDAP RootDSE observation was retained as `[INFO]`, since the lab assessment treated it as default Active Directory behavior rather than a confirmed vulnerability. Windows 10 had no counted findings.

![Before hardening: initial audit report](images/before-hardening.png)

### 2. Manual validation

The SNMP exposure was checked manually with `snmpwalk` and relevant OIDs to retrieve system and IP-related information. The default pfSense administrator credential finding was validated by signing in to the pfSense WebConfigurator in the isolated lab.

These were manual validation activities; NetAudit-Py does not automatically exploit findings.

### 3. Remediation and hardening

Changes applied to the pfSense lab gateway:

1. Replaced the default `admin` password with a stronger password.
2. Disabled the SNMP service.
3. Created an internal certificate authority named `Lab-Internal-CA`.
4. Issued and configured `pfSense-WebGUI-Cert` with Subject Alternative Names for `192.168.10.1` and `pfSense.home.arpa`.

### 4. Follow-up assessment — after hardening

The same scan command was run again. The follow-up report showed:

- The previous high-severity findings were no longer reported.
- SNMP and UDP/161 were no longer present in the scan results.
- The certificate observation changed from a self-signed certificate finding to an **Untrusted Root Certificate** finding.

The remaining low-severity observation is consistent with a lab-only internal CA that the scanner environment does not trust by default. It is not, by itself, proof that the certificate is misconfigured; trust depends on whether the relevant client or scanner trusts the internal CA.

![After hardening: follow-up audit report](images/after-hardening.png)

## Requirements

- Kali Linux or a compatible Linux environment.
- Python 3.
- Root privileges for the scan workflow.
- External tools: `nmap`, `nuclei`, `whatweb`, `searchsploit`, `enum4linux-ng`, and `snmpwalk`.

Example installation on Kali (package names and availability can vary by release):

```bash
sudo apt update
sudo apt install nmap nuclei whatweb exploitdb enum4linux-ng snmp
```

Verify tool availability:

```bash
python3 --version
nmap --version
nuclei -version
whatweb --version
searchsploit --help
enum4linux-ng --help
snmpwalk --version
```

The current script uses Python standard-library modules; no third-party Python packages are required.

## Usage

```bash
git clone https://github.com/Nnsb506/NetAudit-Py.git
cd NetAudit-Py
sudo python3 audit.py 192.168.10.0/24 --mode fast --udp
```

Other examples:

```bash
# Single host
sudo python3 audit.py 192.168.10.1

# CIDR range
sudo python3 audit.py 192.168.10.0/24 --mode fast

# Targets from a file (one target per line; comma-separated entries are supported)
sudo python3 audit.py --file targets.txt --mode standard

# Skip host discovery
sudo python3 audit.py 192.168.10.1 --pn
```

### Command-line options

| Option | Description |
|---|---|
| `target` | Optional IP, CIDR, or comma-separated target list |
| `--file FILE` | Read targets from a file |
| `--mode fast` | Fast scan profile |
| `--mode standard` | Standard scan profile (default) |
| `--mode full` | Full TCP port scan profile |
| `--udp` | Include selected UDP ports |
| `--pn` | Skip host discovery and scan supplied targets directly |
| `--no-vuln` | Skip vulnerability checks (Nmap vulnerability scripts, Nuclei, Searchsploit, SMB/LDAP/DNS/SNMP checks) |
| `--threads N` | Maximum concurrent target scans (default: 5) |
| `--timeout SECONDS` | Per-target scan timeout (default: 300) |
| `--stealth` | Use an alternate Nmap scan profile; this does not guarantee invisibility or bypass detection |

Reports are written to the current working directory:

```text
audit_report_<timestamp>.txt
audit_report_<timestamp>.json
audit_report_<timestamp>.html
```

Raw reports are intentionally excluded from version control because they may contain sensitive network information.

## Known Limitations

The following are intentional limitations of the current v1.3 lab-oriented implementation. They are documented for transparency and do not prevent the tool from serving its current learning and lab purpose.

- **SNMP over UDP:** The SNMP check is triggered when Nmap reports UDP/161 as `open`. If Nmap reports the port as `open|filtered` or another state, the SNMP walk may not be attempted even if the service is present.
- **Stealth scope:** The `--stealth` option changes Nmap's scan profile only. Other tools invoked during the workflow (such as Nuclei and WhatWeb) do not automatically inherit that profile or its timing settings.
- **Host discovery speed:** Host discovery uses an aggressive Nmap timing/rate configuration (`-T5`, `--min-rate 500`, and limited retries). This is suitable for the intended lab use but may miss hosts on slower, congested, or less responsive networks.
- **Automated findings:** Detection output needs context and may include false positives or findings that require manual validation. Searchsploit matches are potential leads, not proof that a target is vulnerable.
- **Tool and template coverage:** Results depend on the installed tool versions, their configuration, and the available Nuclei templates and Searchsploit database. Missing optional tools reduce scan coverage.

## العربية — نبذة مختصرة

NetAudit-Py أداة Python تعمل على Kali Linux لتنسيق عدة أدوات فحص شبكات وأمن، وتجميع نتائجها في تقارير TXT وJSON وHTML. يدعم السكربت فحص عنوان واحد أو نطاق CIDR أو قائمة أهداف، مع تنفيذ متوازٍ لبعض عمليات الفحص.

تم اختبار الأداة ضمن مختبر معزول يضم pfSense وWindows Server 2022 وWindows 10. شملت التجربة الفحص الأولي، والتحقق اليدوي من بعض النتائج، ثم تحصين pfSense وإعادة الفحص لمقارنة النتائج قبل المعالجة وبعدها.

**تنبيه:** الاستخدام للتعلم والفحص الدفاعي المصرّح به فقط. لا تفحص أي شبكة أو جهاز دون تصريح واضح.

## Disclaimer

This project is provided for educational and authorized defensive testing only. Only assess systems you own or have explicit permission to test. Never use it against public or third-party targets without authorization. You are solely responsible for your actions and for complying with applicable laws and policies.
