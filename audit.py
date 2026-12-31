import os
import re
import html
import argparse
import subprocess
import ipaddress
import xml.etree.ElementTree as ET
import json
import shutil
import socket
from datetime import datetime
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor, as_completed

def check_root():
    if os.geteuid() != 0:
        print("Run script as root")
        exit(1)

def get_local_ips():
    """يجلب عناوين الـ IP الخاصة بجهازك عشان نستثنيها تلقائياً"""
    local_ips = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            local_ips.add(info[4][0])
    except Exception:
        pass
    try:
        out = subprocess.check_output(['hostname', '-I'], text=True).strip()
        for ip in out.split():
            local_ips.add(ip.strip())
    except Exception:
        pass
    return local_ips

def add_vuln(host_dict, vuln_text):
    """يضيف الثغرة مع منع التكرار"""
    if vuln_text and vuln_text not in host_dict['vulnerabilities']:
        host_dict['vulnerabilities'].append(vuln_text)

def get_nuclei_templates_dir():
    """يبحث عن مسار قوالب Nuclei بمرونة (يدعم sudo وحساب kali)"""
    candidates = [
        "/home/kali/.local/nuclei-templates",
        os.path.expanduser("~/.local/nuclei-templates"),
        "/root/nuclei-templates",
        "/root/.local/nuclei-templates",
    ]
    for path in candidates:
        if os.path.isdir(path):
            return path
    return None

@lru_cache(maxsize=256)
def run_searchsploit(product, version):
    """يبحث في قاعدة Searchsploit المحلية عن ثغرات مرتبطة باسم وإصدار الخدمة (مع كاش للسرعة)"""
    if not shutil.which("searchsploit"):
        return []

    query = f"{product} {version}".strip()
    if not query or len(query) < 3:
        return []

    try:
        result = subprocess.run(
            ["searchsploit", "--json", query],
            capture_output=True,
            text=True,
            timeout=15
        )
        if result.returncode != 0 or not result.stdout.strip():
            return []

        data = json.loads(result.stdout)
        exploits = data.get("RESULTS_EXPLOIT", [])
        found = []
        for exp in exploits[:5]:
            title = exp.get("Title", "Unknown")
            path = exp.get("Path", "")
            found.append(f"{title} ({path})")
        return found
    except Exception:
        return []

def run_whatweb(ip, port, is_ssl=False):
    """يفحص خدمات الويب المفتوحة تلقائياً باستخدام WhatWeb"""
    if not shutil.which("whatweb"):
        return None
    scheme = "https" if is_ssl else "http"
    url = f"{scheme}://{ip}:{port}"
    try:
        result = subprocess.run(
            ["whatweb", "--color=never", "-a", "1", url],
            capture_output=True,
            text=True,
            timeout=20
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
        return None
    except Exception:
        return None

def extract_whatweb_techs(whatweb_output):
    """يستخرج اسم+إصدار التقنيات من مخرجات WhatWeb مثل JQuery[3.5.1]"""
    if not whatweb_output:
        return []
    matches = re.findall(r'([A-Za-z][A-Za-z0-9\-_]+)\[([0-9]+\.[0-9]+(?:\.[0-9]+)?)\]', whatweb_output)
    ignore = {"IP", "Country", "Title", "Cookies", "HttpOnly", "PasswordField", "Script", "Strict-Transport-Security", "UncommonHeaders", "X-Frame-Options", "HTTPServer"}
    techs = []
    for name, version in matches:
        if name not in ignore:
            pair = (name, version)
            if pair not in techs:
                techs.append(pair)
    return techs

def run_nuclei(target_url, timeout=300):
    """يفحص الثغرات الحديثة باستخدام Nuclei"""
    if not shutil.which("nuclei"):
        return []

    templates_dir = get_nuclei_templates_dir()
    cmd = ["nuclei", "-u", target_url, "-jsonl", "-silent", "-severity", "critical,high,medium,low"]
    if templates_dir:
        cmd.extend(["-t", templates_dir])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        found = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                info = data.get("info", {})
                name = info.get("name", "Unknown")
                severity = info.get("severity", "unknown").upper()
                template_id = data.get("template-id", "")
                matched = data.get("matched-at", target_url)
                found.append(f"[CONFIRMED][NUCLEI:{severity}] {name} ({template_id}) -> {matched}")
            except Exception:
                continue
        return found
    except Exception:
        return []

def run_smb_enum(ip):
    """فحص SMB/NetBIOS للويندوز باستخدام enum4linux-ng مع منع الإيجابيات الكاذبة"""
    findings = []
    if shutil.which("enum4linux-ng"):
        try:
            result = subprocess.run(
                ["enum4linux-ng", "-A", "-C", ip],
                capture_output=True,
                text=True,
                timeout=45
            )
            out = result.stdout
            for line in out.splitlines():
                low = line.lower()
                if (
                    ("null session" in low or "anonymous" in low)
                    and any(ok in low for ok in ["allowed", "success", "accessible"])
                    and not any(no in low for no in ["not allowed", "denied", "failed", "disabled", "no "])
                ):
                    findings.append(f"[CONFIRMED][SMB] Anonymous/Null session allowed on {ip}")
                if "smb1" in low and "enabled" in low and "not enabled" not in low:
                    findings.append(f"[CONFIRMED][SMB] SMBv1 appears enabled on {ip}")
                if "domain name:" in low or "netbios computer name:" in low:
                    findings.append(f"[INFO][SMB] {line.strip()}")
        except Exception:
            pass
    return findings

def run_ldap_check(ip):
    """فحص Anonymous LDAP على منفذ 389 (مصنف كـ INFO لأنه سلوك افتراضي في AD)"""
    if not shutil.which("nmap"):
        return []
    try:
        result = subprocess.run(
            ["nmap", "-p", "389", "--script", "ldap-rootdse", "-n", ip],
            capture_output=True,
            text=True,
            timeout=20
        )
        out = result.stdout
        if "namingContexts" in out or "defaultNamingContext" in out:
            return [f"[INFO][LDAP:389] Anonymous LDAP RootDSE accessible (default AD behavior) on {ip}"]
        return []
    except Exception:
        return []

def run_dns_axfr(ip):
    """فحص DNS Zone Transfer (AXFR) على منفذ 53"""
    if not shutil.which("nmap"):
        return []
    try:
        result = subprocess.run(
            ["nmap", "-p", "53", "--script", "dns-zone-transfer", "-n", ip],
            capture_output=True,
            text=True,
            timeout=20
        )
        if "AXFR" in result.stdout and "failed" not in result.stdout.lower() and "error" not in result.stdout.lower():
            return [f"[CONFIRMED][DNS:53] Possible DNS Zone Transfer (AXFR) enabled on {ip}"]
        return []
    except Exception:
        return []

def run_snmp_walk(ip):
    """فحص سريع لـ SNMPv1/v2c باستخدام community string: public"""
    if not shutil.which("snmpwalk"):
        return []
    try:
        result = subprocess.run(
            ["snmpwalk", "-v2c", "-c", "public", "-t", "2", "-r", "1", ip, "1.3.6.1.2.1.1.1.0"],
            capture_output=True,
            text=True,
            timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            sys_desc = result.stdout.strip().replace("\n", " ")[:120]
            return [f"[CONFIRMED][SNMP:161/udp] Public community string active -> {sys_desc}"]
        return []
    except Exception:
        return []

def parse_nmap_xml(xml_output, timeout=300):
    tree = ET.ElementTree(ET.fromstring(xml_output))
    root = tree.getroot()
    host = {}
    for elem in root.findall('host'):
        ip_elem = elem.find('address')
        status_elem = elem.find('status')
        if ip_elem is None or status_elem is None:
            continue
        ip = ip_elem.attrib['addr']
        status = status_elem.attrib['state']

        os_guess = None
        os_elem = elem.find('os')
        if os_elem is not None:
            osmatch = os_elem.find('osmatch')
            if osmatch is not None:
                os_guess = osmatch.attrib.get('name')

        host[ip] = {
            'status': status,
            'os_guess': os_guess,
            'open_ports': [],
            'services': {},
            'vulnerabilities': []
        }

        smb_checked = False
        ldap_checked = False
        dns_checked = False
        snmp_checked = False

        for port in elem.findall('ports/port'):
            port_id = port.attrib['portid']
            proto = port.attrib.get('protocol', 'tcp')
            port_label = f"{port_id}/{proto}" if proto == 'udp' else port_id

            state_elem = port.find('state')
            state = state_elem.attrib['state'] if state_elem is not None else ''
            if state == 'open':
                host[ip]['open_ports'].append(port_label)
                service_elem = port.find('service')
                svc_name = ''
                svc_tunnel = ''
                if service_elem is not None:
                    svc_info = dict(service_elem.attrib)
                    host[ip]['services'][port_label] = svc_info
                    svc_name = svc_info.get('name', '').lower()
                    svc_tunnel = svc_info.get('tunnel', '').lower()
                    product = svc_info.get('product', '')
                    version = svc_info.get('version', '')
                    if product and version:
                        exp_results = run_searchsploit(product, version)
                        for exp in exp_results:
                            add_vuln(host[ip], f"[POTENTIAL][SEARCHSPLOIT:{port_label}] {exp}")
                else:
                    host[ip]['services'][port_label] = {}

                # اكتشاف منافذ الويب ديناميكياً
                is_web = proto == 'tcp' and (port_id in ['80', '443', '8080', '8443'] or 'http' in svc_name)
                if is_web:
                    is_ssl = (port_id in ['443', '8443']) or ('ssl' in svc_tunnel) or ('https' in svc_name)
                    web_info = run_whatweb(ip, port_id, is_ssl=is_ssl)
                    if web_info:
                        host[ip]['services'][port_label]['whatweb'] = web_info
                        # ربط مخرجات WhatWeb بـ Searchsploit
                        for tech_name, tech_ver in extract_whatweb_techs(web_info):
                            for exp in run_searchsploit(tech_name, tech_ver):
                                add_vuln(host[ip], f"[POTENTIAL][WHATWEB-EXPLOIT:{port_label}] {tech_name} {tech_ver} -> {exp}")

                    scheme = "https" if is_ssl else "http"
                    url = f"{scheme}://{ip}:{port_id}"
                    nuclei_results = run_nuclei(url, timeout=timeout)
                    for n_vuln in nuclei_results:
                        add_vuln(host[ip], n_vuln)

                # فحوصات SMB / NetBIOS للويندوز
                if proto == 'tcp' and port_id in ['139', '445'] and not smb_checked:
                    smb_checked = True
                    for s_finding in run_smb_enum(ip):
                        add_vuln(host[ip], s_finding)

                # فحص Anonymous LDAP للـ DC
                if proto == 'tcp' and port_id == '389' and not ldap_checked:
                    ldap_checked = True
                    for l_finding in run_ldap_check(ip):
                        add_vuln(host[ip], l_finding)

                # فحص DNS AXFR
                if port_id == '53' and not dns_checked:
                    dns_checked = True
                    for d_finding in run_dns_axfr(ip):
                        add_vuln(host[ip], d_finding)

                # فحص SNMP walk
                if proto == 'udp' and port_id == '161' and not snmp_checked:
                    snmp_checked = True
                    for sn_finding in run_snmp_walk(ip):
                        add_vuln(host[ip], sn_finding)

                for script_elem in port.findall('script'):
                    script_id = script_elem.attrib.get('id', '')
                    output = script_elem.attrib.get('output', '').strip()
                    if output and re.search(r'(?<!NOT\s)VULNERABLE\b', output.upper()):
                        add_vuln(host[ip], f"[CONFIRMED][NMAP:{port_label}] {script_id}: {output}")

        for script_elem in elem.findall('hostscript/script'):
            script_id = script_elem.attrib.get('id', '')
            output = script_elem.attrib.get('output', '').strip()
            if output and re.search(r'(?<!NOT\s)VULNERABLE\b', output.upper()):
                add_vuln(host[ip], f"[CONFIRMED][NMAP:HOST] {script_id}: {output}")
    return host

def run_nmap(target, mode, no_vuln, pn, timeout, stealth, udp):
    options = ['nmap', '-oX', '-', '-sV', '-O', '-n']

    if mode in ['standard', 'full']:
        options.extend(['--version-intensity', '8'])

    if stealth:
        options.extend(['-sS', '-T2', '-f', '--source-port', '53', '--data-length', '100'])
    else:
        options.extend(['-sS', '-T4'])

    if udp:
        options.append('-sU')

    if pn:
        options.append('-Pn')

    if no_vuln:
        pass
    elif stealth:
        options.append('--script=banner,safe')
    else:
        options.append('--script=vuln')

    udp_ports = '53,69,123,137,161'
    if mode == 'fast':
        if udp:
            options.extend(['-p', f'T:21,22,23,25,53,80,88,110,135,139,143,389,443,445,3306,3389,8080,8443,U:{udp_ports}'])
        else:
            options.append('-F')
    elif mode == 'standard':
        if udp:
            options.extend(['-p', f'T:1-1000,U:{udp_ports}'])
        else:
            options.extend(['-p', '1-1000'])
    elif mode == 'full':
        if udp:
            options.extend(['-p', f'T:1-65535,U:{udp_ports}'])
        else:
            options.append('-p-')

    options.append(target)
    result = subprocess.run(options, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise Exception(f"nmap failed with return code {result.returncode}: {result.stderr}")
    return result.stdout

def generate_html_report(results, filename="audit_report.html"):
    """يولّد تقرير HTML احترافي وآمن (محمي بـ html.escape ويستثني INFO من عداد الثغرات)"""
    total = len(results)
    active = sum(1 for d in results.values() if d['status'] == 'up')
    vulns_total = sum(
        1 for d in results.values()
        for v in d['vulnerabilities']
        if not v.startswith("[INFO]")
    )

    rows = ""
    for ip, data in results.items():
        status = html.escape(str(data['status']))
        os_guess = html.escape(str(data['os_guess'] or 'Unknown'))
        ports = html.escape(", ".join(data['open_ports']) if data['open_ports'] else "None")
        vulns = data['vulnerabilities']
        vuln_count = sum(1 for v in vulns if not v.startswith("[INFO]"))

        services_list = []
        for port_label, svc in data.get('services', {}).items():
            p_lbl = html.escape(str(port_label))
            name = html.escape(str(svc.get('name', '')))
            product = html.escape(str(svc.get('product', '')))
            version = html.escape(str(svc.get('version', '')))
            svc_text = f"<strong>[{p_lbl}]</strong> {name}"
            if product or version:
                svc_text += f" ({product} {version})".replace(" )", ")")
            if 'whatweb' in svc:
                ww_safe = html.escape(str(svc['whatweb']))
                svc_text += f"<br><span style='color:#004d40;'><b>WhatWeb:</b> {ww_safe}</span>"
            services_list.append(svc_text)
        services_html = "<br>".join(services_list) if services_list else "None"

        row_color = "#ffe6e6" if vuln_count > 0 else ("#e6ffe6" if data['status'] == 'up' else "#f2f2f2")
        vuln_html = "<br>".join(html.escape(str(v)) for v in vulns) if vulns else "None"

        rows += f"""
        <tr style="background-color: {row_color};">
            <td><strong>{html.escape(str(ip))}</strong></td>
            <td>{status}</td>
            <td>{os_guess}</td>
            <td>{ports}</td>
            <td style="font-size: 0.85em;">{services_html}</td>
            <td><strong>{vuln_count}</strong></td>
            <td style="font-size: 0.85em;">{vuln_html}</td>
        </tr>
        """

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Network Audit Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 30px; background: #f9f9f9; color: #333; }}
        h1 {{ color: #1a237e; }}
        .summary {{ background: #fff; padding: 15px; border-radius: 8px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); margin-bottom: 20px; }}
        table {{ width: 100%; border-collapse: collapse; background: #fff; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
        th, td {{ padding: 12px; border: 1px solid #ddd; text-align: left; vertical-align: top; }}
        th {{ background-color: #1a237e; color: white; }}
    </style>
</head>
<body>
    <h1>Network Security Audit Report</h1>
    <div class="summary">
        <strong>Total Devices Scanned:</strong> {total} &nbsp;|&nbsp;
        <strong>Active Devices:</strong> {active} &nbsp;|&nbsp;
        <strong>Total Vulnerabilities:</strong> {vulns_total}
    </div>
    <table>
        <tr>
            <th>IP Address</th>
            <th>Status</th>
            <th>OS Guess</th>
            <th>Open Ports</th>
            <th>Services & Web Info</th>
            <th>Vuln Count</th>
            <th>Vulnerabilities Details</th>
        </tr>
        {rows}
    </table>
</body>
</html>"""

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html_doc)

def scan_target(target, mode, no_vuln, pn, timeout, stealth, udp):
    try:
        xml_output = run_nmap(target, mode, no_vuln, pn, timeout, stealth, udp)
        return parse_nmap_xml(xml_output, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"[!] Timeout expired for target {target}")
        return {target: {'status': 'timeout', 'os_guess': None, 'open_ports': [], 'services': {}, 'vulnerabilities': []}}
    except Exception as e:
        print(f"[!] Error scanning target {target}: {e}")
        return {target: {'status': 'error', 'os_guess': None, 'open_ports': [], 'services': {}, 'vulnerabilities': []}}

def discover_hosts(targets, exclude_self=True):
    """اكتشاف الأجهزة الشغالة بسرعة باستخدام nmap -sn"""
    if not targets:
        return []
    print(f"[*] Discovering live hosts across {len(targets)} target(s)...")
    try:
        result = subprocess.run(
            ['nmap', '-sn', '-n', '-T5', '--min-rate', '500', '--max-retries', '1',
             '-PE', '-PS22,80,443,135,139,445', '-oX', '-'] + targets,
            capture_output=True,
            text=True,
            timeout=60
        )
        if result.returncode != 0:
            print(f"[!] Discovery error: {result.stderr.strip()}")
            return []
        if not result.stdout.strip():
            return []
        root = ET.fromstring(result.stdout)
        local_ips = get_local_ips() if exclude_self else set()
        live = []
        for elem in root.findall('host'):
            status = elem.find('status')
            addr = elem.find('address')
            if status is not None and status.attrib.get('state') == 'up' and addr is not None:
                ip = addr.attrib['addr']
                if exclude_self and ip in local_ips:
                    print(f"[*] Skipping local host: {ip}")
                    continue
                live.append(ip)
        return live
    except Exception as e:
        print(f"[!] Discovery exception: {e}")
        return []

def sort_key(item):
    """مفتاح ترتيب آمن يمنع انهيار TypeError عند خلط IP مع أسماء نطاقات أو CIDR"""
    key = item[0]
    try:
        return (0, int(ipaddress.ip_address(key)), str(key))
    except ValueError:
        return (1, 0, str(key))

def main():
    parser = argparse.ArgumentParser(description="Authorized Host Audit Tool")
    parser.add_argument("target", nargs='?', help="IP address or network (CIDR)")
    parser.add_argument("--file", help="File containing list of targets, one per line")
    parser.add_argument("--mode", choices=['fast', 'standard', 'full'], default='standard', help="Scan mode (fast, standard, full)")
    parser.add_argument("--no-vuln", action='store_true', help="Skip vulnerability scan")
    parser.add_argument("--pn", action='store_true', help="Skip ping scan")
    parser.add_argument("--udp", action='store_true', help="Include 5 critical UDP ports scan (53,69,123,137,161)")
    parser.add_argument("--threads", type=int, default=5, help="Number of parallel scan threads (default: 5)")
    parser.add_argument("--timeout", type=int, default=300, help="Timeout in seconds per target")
    parser.add_argument("--stealth", action='store_true', help="Stealth mode")
    args = parser.parse_args()

    check_root()

    raw_targets = []
    if args.target:
        raw_targets.extend(p.strip() for p in args.target.split(',') if p.strip())
    if args.file:
        with open(args.file, 'r') as file:
            for line in file:
                raw_targets.extend(p.strip() for p in line.split(',') if p.strip())

    if args.pn:
        active_targets = raw_targets
    else:
        active_targets = discover_hosts(raw_targets, exclude_self=True)

    print(f"[+] Found {len(active_targets)} active host(s): {', '.join(active_targets) if active_targets else 'None'}")

    results = {}
    if active_targets:
        print(f"[*] Starting parallel scan using up to {args.threads} thread(s)...")
        completed = 0
        total_targets = len(active_targets)
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            future_to_ip = {
                executor.submit(scan_target, ip, args.mode, args.no_vuln, args.pn, args.timeout, args.stealth, args.udp): ip
                for ip in active_targets
            }
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                completed += 1
                try:
                    scan_data = future.result()
                    if scan_data:
                        results.update(scan_data)
                    else:
                        results[ip] = {
                            'status': 'down/unknown',
                            'os_guess': None,
                            'open_ports': [],
                            'services': {},
                            'vulnerabilities': []
                        }
                    print(f"[{completed}/{total_targets}] Finished scanning {ip}")
                except Exception as e:
                    print(f"[{completed}/{total_targets}] Error on {ip}: {e}")
                    results[ip] = {
                        'status': 'error',
                        'os_guess': None,
                        'open_ports': [],
                        'services': {},
                        'vulnerabilities': []
                    }

    results = dict(sorted(results.items(), key=sort_key))

    total_devices = len(results)
    active_devices = sum(1 for data in results.values() if data['status'] == 'up')
    total_vulnerabilities = sum(
        1 for data in results.values()
        for v in data['vulnerabilities']
        if not v.startswith("[INFO]")
    )

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    txt_file = f"audit_report_{timestamp}.txt"
    json_file = f"audit_report_{timestamp}.json"
    html_file = f"audit_report_{timestamp}.html"

    with open(txt_file, "w") as file:
        for device, data in results.items():
            status = data['status']
            os_guess = data['os_guess'] or 'Unknown'
            open_ports = len(data['open_ports'])
            vulns = sum(1 for v in data['vulnerabilities'] if not v.startswith("[INFO]"))
            file.write(f"{device}: {status} | OS: {os_guess} | Open Ports: {open_ports} | Vulns: {vulns}\n")

    with open(json_file, "w") as file:
        json.dump(results, file, indent=4)

    generate_html_report(results, filename=html_file)

    print(f"\nTotal devices scanned: {total_devices}")
    print(f"Active devices: {active_devices}")
    print(f"Total vulnerabilities: {total_vulnerabilities}")
    print(f"Reports saved as: {html_file}")

if __name__ == "__main__":
    main()