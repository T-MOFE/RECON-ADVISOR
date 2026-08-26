#!/usr/bin/env python3
"""
ReconAdvisor PRO v1.0 - Silent Execution Engine with Expanded Tool Details
"""

import socket
import sys
import os
import platform
import subprocess
import argparse
import json
import re
from datetime import datetime

class Colors:
    OKCYAN    = '\033[96m'
    OKBLUE    = '\033[94m'
    OKGREEN   = '\033[92m'
    ENDC      = '\033[0m'
    BOLD      = '\033[1m'
    BLUE_BOLD = '\033[1;34m'

PENTEST_MATRIX = {
    21: {
        "service": "FTP (File Transfer Protocol)",
        "category": "File Transfer / Storage",
        "risk": "HIGH",
        "cve_query": "ftp",
        "description": "Unencrypted file transfer protocol. Commonly exposed to credentials sniffing, active session hijacking, anonymous access misconfigurations, and brute-force attacks.",
        "usage_details": "Ensure anonymous access is explicitly disabled if sensitive data resides on the server. Always check for write permissions on exposed shares which could permit arbitrary file uploads.",
        "enum_cmd": "nmap -p 21 --script ftp-anon,ftp-bounce,ftp-libopie,ftp-proftpd-backdoor,ftp-vsftpd-backdoor,ftp-vuln* {TARGET} -oN ftp_audit.txt",
        "secondary_tools": [
            "hydra -l admin -P /usr/share/wordlists/rockyou.txt ftp://{TARGET} -e nsr -t 4",
            "wget -r ftp://{TARGET}/ --no-passive-ftp"
        ]
    },
    22: {
        "service": "SSH (Secure Shell)",
        "category": "Remote System Management",
        "risk": "MEDIUM",
        "cve_query": "openssh",
        "description": "Encrypted remote administration service. Vulnerabilities typically stem from outdated OpenSSH daemons, weak host key algorithms, or weak user password policies.",
        "usage_details": "Audit supported authentication methods (password vs. public key). Perform cipher suite auditing to identify legacy algorithms (e.g., 3DES, RC4) susceptible to cryptographic attacks.",
        "enum_cmd": "ssh-audit -v {TARGET}",
        "secondary_tools": [
            "nmap -p 22 --script ssh-auth-methods,ssh2-enum-algos,ssh-hostkey {TARGET} -oN ssh_audit.txt",
            "hydra -L /usr/share/wordlists/metasploit/common_users.txt -P /usr/share/wordlists/rockyou.txt ssh://{TARGET} -t 4"
        ]
    },
    23: {
        "service": "Telnet",
        "category": "Remote Management (Legacy)",
        "risk": "CRITICAL",
        "cve_query": "telnet",
        "description": "Cleartext terminal emulation protocol. Transmits administrative credentials, commands, and session data without encryption across the network wire.",
        "usage_details": "Flag immediately for deprecation. Intercept active traffic using packet analyzers (Wireshark/tcpdump) or attempt direct banner grabbing to identify hardware appliances.",
        "enum_cmd": "nmap -p 23 --script telnet-encryption,telnet-ntlm-info,banner {TARGET} -oN telnet_audit.txt",
        "secondary_tools": [
            "nc -vn -w 5 {TARGET} 23",
            "python3 -c 'import telnetlib; t=telnetlib.Telnet(\"{TARGET}\"); print(t.read_all())'"
        ]
    },
    25: {
        "service": "SMTP (Simple Mail Transfer)",
        "category": "Mail Infrastructure",
        "risk": "MEDIUM",
        "cve_query": "smtp",
        "description": "Message transfer agent protocol. Frequently exploited for valid system username enumeration (via VRFY/EXPN commands) and open-relay mail spoofing.",
        "usage_details": "Test for mail relay capabilities to prevent spam distribution vectors. Verify if internal user accounts can be confirmed via brute-force enumeration.",
        "enum_cmd": "nmap -p 25 --script smtp-enum-users,smtp-commands,smtp-open-relay,smtp-strangeport {TARGET} -oN smtp_audit.txt",
        "secondary_tools": [
            "smtp-user-enum -M VRFY -U /usr/share/wordlists/metasploit/unix_users.txt -t {TARGET}",
            "swaks --to user@{TARGET} --from attacker@test.com --server {TARGET}"
        ]
    },
    53: {
        "service": "DNS (Domain Name System)",
        "category": "Core Infrastructure",
        "risk": "MEDIUM",
        "cve_query": "dns",
        "description": "Name resolution infrastructure. Misconfigured DNS servers may allow full Zone Transfers (AXFR), exposing internal IP schemes, subdomains, and host records.",
        "enum_cmd": "nmap -p 53 --script dns-zone-transfer,dns-recursion,dns-nsid,dns-service-discovery {TARGET} -oN dns_audit.txt",
        "usage_details": "Attempt domain transfers across all identified nameservers. Check for recursive query availability, which can be weaponized in DNS amplification DDoS attacks.",
        "secondary_tools": [
            "dig axfr @{TARGET}",
            "dnsrecon -d {TARGET} -r 192.168.0.0/16"
        ]
    },
    80: {
        "service": "HTTP (Web Infrastructure)",
        "category": "Web Application Framework",
        "risk": "HIGH",
        "cve_query": "http_server",
        "description": "Cleartext web service. High vulnerability surface area including hidden directories, unpatched web application frameworks (CMS), SQLi, and XSS.",
        "usage_details": "Perform directory brute-forcing using standard wordlists to expose administrative endpoints, setup scripts, backup files (.bak/.old), and exposed API routes.",
        "enum_cmd": "gobuster dir -u http://{TARGET} -w {WORDLIST} -x php,html,txt,json -o gobuster_web_http.txt",
        "secondary_tools": [
            "nikto -h http://{TARGET} -Tuning 123b -o nikto_http.txt",
            "ffuf -u http://{TARGET}/FUZZ -w {WORDLIST} -mc 200,301,302",
            "whatweb -a 3 http://{TARGET}"
        ]
    },
    111: {
        "service": "RPCbind / Portmapper",
        "category": "Core Infrastructure",
        "risk": "MEDIUM",
        "cve_query": "rpcbind",
        "description": "Maps ONC RPC services to port numbers. Frequently leaks active UNIX services, running daemons, and internal NFS storage shares.",
        "usage_details": "Query rpcinfo to identify secondary dynamic ports bound to active services (like mountd, nfs, or status). Check if NFS volumes allow unauthenticated root mounting.",
        "enum_cmd": "nmap -p 111 --script rpcinfo,nfs-showmount,nfs-ls,nfs-statfs {TARGET} -oN rpc_audit.txt",
        "secondary_tools": [
            "showmount -e {TARGET}",
            "rpcinfo -p {TARGET}"
        ]
    },
    139: {
        "service": "NetBIOS-SSN",
        "category": "Windows Networking",
        "risk": "HIGH",
        "cve_query": "netbios",
        "description": "NetBIOS session protocol used for network hardware identification, workgroup details, user account enumeration, and legacy file sharing.",
        "usage_details": "Extract domain names, computer names, active MAC addresses, and listed SMB shares. Probe for null session connectivity to extract account policies.",
        "enum_cmd": "nmap -p 139 --script smb-enum-shares,smb-enum-users,smb-os-discovery {TARGET} -oN netbios_audit.txt",
        "secondary_tools": [
            "enum4linux-ng -A {TARGET} -oA enum4linux_results",
            "nbtscan -r {TARGET}"
        ]
    },
    443: {
        "service": "HTTPS (Encrypted Web)",
        "category": "Web Application Framework",
        "risk": "HIGH",
        "cve_query": "ssl_tls",
        "description": "Encrypted web application service. Weaknesses involve deprecated SSL/TLS protocols, expired/invalid certificates, and application-layer vulnerabilities.",
        "usage_details": "Audit SSL/TLS cipher suites for cryptographic flaws (POODLE, Heartbleed, BEAST). Run directory enumeration while enforcing certificate check suppression.",
        "enum_cmd": "testssl.sh --full https://{TARGET}",
        "secondary_tools": [
            "gobuster dir -k -u https://{TARGET} -w {WORDLIST} -o gobuster_web_https.txt",
            "nikto -h https://{TARGET} -ssl -o nikto_https.txt",
            "sslscan {TARGET}"
        ]
    },
    445: {
        "service": "SMB (Server Message Block)",
        "category": "Enterprise File Sharing",
        "risk": "CRITICAL",
        "cve_query": "smb",
        "description": "Primary Windows network sharing protocol. High-value attack vector for remote code execution (e.g., EternalBlue, MS17-010), privilege escalation, and Pass-the-Hash.",
        "usage_details": "Perform comprehensive share mapping (checking for readable/writable access). Scan specifically for critical OS-level remote code execution vulnerabilities.",
        "enum_cmd": "enum4linux-ng -A {TARGET} -oA enum4linux_results",
        "secondary_tools": [
            "nmap -p 445 --script smb-vuln*,smb-enum-shares,smb-enum-users,smb-security-mode {TARGET} -oN smb_audit.txt",
            "smbclient -L //{TARGET}/ -N",
            "crackmapexec smb {TARGET} -u '' -p '' --shares"
        ]
    },
    1433: {
        "service": "MSSQL (Microsoft SQL Server)",
        "category": "Database Infrastructure",
        "risk": "HIGH",
        "cve_query": "mssql",
        "description": "Relational database server. Frequently targeted for default `sa` credentials, unpatched database binaries, and direct system command execution via `xp_cmdshell`.",
        "usage_details": "Brute-force SQL accounts and check if database administrative permissions allow launching operating system commands via embedded stored procedures.",
        "enum_cmd": "nmap -p 1433 --script ms-sql-info,ms-sql-empty-password,ms-sql-xp-cmdshell,ms-sql-config {TARGET} -oN mssql_audit.txt",
        "secondary_tools": [
            "sqsh -S {TARGET} -U sa",
            "python3 mssqlclient.py sa@{TARGET} -windows-auth"
        ]
    },
    2222: {
        "service": "SSH-Alt (Non-Standard SSH)",
        "category": "Remote Management",
        "risk": "MEDIUM",
        "cve_query": "ssh",
        "description": "Alternative SSH port used to bypass basic port filtering or host containerized SSH jump instances.",
        "usage_details": "Verify host fingerprinting to ensure it matches core SSH policies. Perform standard banner grabbing and cryptographic auditing.",
        "enum_cmd": "ssh-audit -p 2222 {TARGET}",
        "secondary_tools": [
            "nmap -p 2222 -sC -sV {TARGET} -oN ssh_alt_audit.txt"
        ]
    },
    3306: {
        "service": "MySQL Database Server",
        "category": "Database Infrastructure",
        "risk": "HIGH",
        "cve_query": "mysql",
        "description": "Popular open-source database engine. Risks include unauthenticated root remote logins, default account access, and version-specific buffer overflows.",
        "usage_details": "Check if MySQL accepts remote non-localhost connections. Probe for anonymous or empty password settings on administrative accounts.",
        "enum_cmd": "nmap -p 3306 --script mysql-info,mysql-empty-password,mysql-databases,mysql-users {TARGET} -oN mysql_audit.txt",
        "secondary_tools": [
            "mysql -h {TARGET} -u root -p",
            "hydra -l root -P /usr/share/wordlists/rockyou.txt mysql://{TARGET}"
        ]
    },
    3389: {
        "service": "RDP (Remote Desktop Protocol)",
        "category": "Graphical Administration",
        "risk": "HIGH",
        "cve_query": "rdp",
        "description": "Microsoft Windows graphical desktop access. Targeted for credential brute-forcing, pass-the-hash attacks, and critical protocol exploits (e.g., BlueKeep / CVE-2019-0708).",
        "usage_details": "Verify if Network Level Authentication (NLA) is strictly enforced. Check for RDP encryption settings and test for known memory corruption CVEs.",
        "enum_cmd": "nmap -p 3389 --script rdp-enum-encryption,rdp-vuln-ms12-020,rdp-ntlm-info {TARGET} -oN rdp_audit.txt",
        "secondary_tools": [
            "xfreerdp /v:{TARGET} /u:administrator /cert:ignore",
            "crowbar -b rdp -s {TARGET}/32 -U users.txt -c passwords.txt"
        ]
    },
    8080: {
        "service": "HTTP-Proxy / Management Portal",
        "category": "Web Services / Middleware",
        "risk": "HIGH",
        "cve_query": "http_proxy",
        "description": "Alternative HTTP port commonly hosting application servers (Tomcat, Jenkins, GlassFish) or administrative management dashboards.",
        "usage_details": "Search for default vendor administrative credentials (e.g., tomcat:s3cret). Perform aggressive directory brute-forcing for exposed management interfaces.",
        "enum_cmd": "gobuster dir -u http://{TARGET}:8080 -w {WORDLIST} -x php,jsp,html,txt -o gobuster_8080.txt",
        "secondary_tools": [
            "nikto -h http://{TARGET}:8080 -o nikto_8080.txt",
            "ffuf -u http://{TARGET}:8080/FUZZ -w {WORDLIST}"
        ]
    }
}

def print_banner():
    banner = f"""
{Colors.OKCYAN}{Colors.BOLD}
  ██████╗ ███████╗██████╗ ███╗   ██╗██████╗  ██████╗ ██╗   ██╗██╗███████╗██████╗  ██████╗ 
  ██╔══██╗██╔════╝██╔════╝████╗  ██║██╔══██╗██╔═══██╗██║   ██║██║██╔════╝██╔══██╗██╔═══██╗
  ██████╔╝█████╗  ██║     ██╔██╗ ██║██████╔╝██║   ██║██║   ██║██║███████╗██║  ██║██║   ██║
  ██╔══██╗██╔══╝  ██║     ██║╚██╗██║██╔══██╗██║   ██║╚██╗ ██╔╝██║╚════██║██║  ██║██║   ██║
  ██║  ██║███████╗╚██████╗██║ ╚████║██║  ██║╚██████╔╝ ╚████╔╝ ██║███████║██████╔╝╚██████╔╝
  ╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═══╝╚═╝  ╚═╝ ╚═════╝   ╚═══╝  ╚═╝╚══════╝╚═════╝  ╚═════╝ 
{Colors.ENDC}{Colors.OKBLUE}      Automated Reconnaissance & Penetration Testing Vulnerability Engine v1.0 PRO
{Colors.ENDC}"""
    print(banner)

def get_ttl_and_os(host):
    param = '-n' if platform.system().lower() == 'windows' else '-c'
    try:
        res = subprocess.run(['ping', param, '1', host], capture_output=True, text=True, timeout=3)
        ttl_match = re.search(r'ttl=(\d+)', res.stdout, re.IGNORECASE)
        if ttl_match:
            ttl_val = int(ttl_match.group(1))
            if ttl_val <= 64:
                return f"Linux / Unix (TTL={ttl_val})"
            elif ttl_val <= 128:
                return f"Windows OS (TTL={ttl_val})"
            elif ttl_val <= 255:
                return f"Network Appliance / Cisco (TTL={ttl_val})"
    except Exception:
        pass
    return "Unknown OS / Ping Unresponsive"

def grab_banner(target, port):
    try:
        s = socket.socket()
        s.settimeout(1.2)
        s.connect((target, port))
        if port in [80, 8080]:
            s.send(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
        s.close()
        return banner.split('\n')[0] if banner else "No banner returned"
    except Exception:
        return "No banner returned"

def perform_socket_scan(target, ports):
    results = []
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.8)
        if s.connect_ex((target, port)) == 0:
            banner = grab_banner(target, port)
            results.append({"port": port, "banner": banner})
        s.close()
    return results

def run_nmap_silently(target, open_ports, nmap_file):
    if not open_ports:
        return False
    port_str = ",".join([str(p) for p in open_ports])
    cmd = ["nmap", "-sC", "-sV", "-p", port_str, target, "-oN", nmap_file]
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        return True
    except Exception:
        return False

def write_complete_report(target, os_info, findings, wordlist, report_file, nmap_file):
    lines = []
    lines.append("=" * 85)
    lines.append(" RECONADVISOR PRO - PENETRATION TESTING & VULNERABILITY ASSESSMENT REPORT")
    lines.append("=" * 85)
    lines.append(f"Target Host       : {target}")
    lines.append(f"Assessment Date   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append(f"OS Fingerprint    : {os_info}")
    lines.append("=" * 85 + "\n")

    if not findings:
        lines.append("[-] STATUS: No standard open pentesting ports identified on the target host.")
    else:
        if os.path.exists(nmap_file):
            lines.append("PHASE 1: AUTOMATED NMAP SCAN RESULTS")
            lines.append("-" * 85)
            with open(nmap_file, 'r') as f:
                lines.append(f.read())
            lines.append("-" * 85 + "\n")

        lines.append("PHASE 2: VULNERABILITY ADVISORY & RECOMMENDED PENTESTING TOOLKIT")
        lines.append("-" * 85)

        for item in findings:
            port = item["port"]
            banner = item["banner"]
            meta = PENTEST_MATRIX.get(port, {
                "service": "Custom Service",
                "category": "Unknown",
                "risk": "INFO",
                "cve_query": f"port_{port}",
                "description": "Unclassified service port.",
                "usage_details": "Perform standard banner grabbing and version enumeration.",
                "enum_cmd": f"nmap -p {port} -sC -sV {target}",
                "secondary_tools": []
            })

            lines.append(f"\n[+] PORT {port} | SERVICE: {meta['service']} | RISK LEVEL: [{meta['risk']}]")
            lines.append(f"    Service Category : {meta['category']}")
            lines.append(f"    Banner String    : {banner}")
            lines.append(f"    Risk Overview    : {meta['description']}")
            lines.append(f"    Operational Usage: {meta['usage_details']}")
            lines.append(f"    NVD Lookup Link  : https://nvd.nist.gov/vuln/search/results?query={meta['cve_query']}")
            lines.append("    Recommended Exploitation & Enumeration Toolkit:")
            
            # Formatting tool recommendations in Bold Blue ANSI string
            lines.append(f"      -> {Colors.BLUE_BOLD}Primary Cmd : {meta['enum_cmd'].format(TARGET=target, WORDLIST=wordlist)}{Colors.ENDC}")
            
            for st in meta["secondary_tools"]:
                lines.append(f"      -> {Colors.BLUE_BOLD}Secondary   : {st.format(TARGET=target, WORDLIST=wordlist)}{Colors.ENDC}")
            lines.append("-" * 85)

    with open(report_file, 'w') as f:
        f.write("\n".join(lines))

def main():
    print_banner()

    parser = argparse.ArgumentParser(description="ReconAdvisor PRO")
    parser.add_argument("target", nargs="?", help="Target IP address or domain hostname")
    parser.add_argument("-o", "--output", default="report.txt", help="Output report text file path")
    parser.add_argument("-w", "--wordlist", default="/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt", help="Custom wordlist path for web tools")

    args = parser.parse_args()

    target = args.target or input("Enter Target IP/Domain: ").strip()
    if not target:
        sys.exit("[-] Target required.")

    print(f"{Colors.OKBLUE}[*] Running background assessment on {target}... Please wait.{Colors.ENDC}")

    os_info = get_ttl_and_os(target)
    findings = perform_socket_scan(target, list(PENTEST_MATRIX.keys()))
    
    nmap_temp_file = "nmap_results.txt"
    open_ports = [item["port"] for item in findings]
    
    run_nmap_silently(target, open_ports, nmap_temp_file)
    write_complete_report(target, os_info, findings, args.wordlist, args.output, nmap_temp_file)

    print(f"{Colors.OKGREEN}[+] Scan complete! All results written to '{args.output}'.{Colors.ENDC}\n")

if __name__ == "__main__":
    main()
