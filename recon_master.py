#!/usr/bin/env python3
"""
Recon Master - Automated Reconnaissance Tool
Comprehensive subdomain enumeration, API discovery, and vulnerability detection
"""

import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import subprocess
import re
import socket
import ssl
import requests
from urllib.parse import urlparse, urljoin
import dns.resolver
from collections import defaultdict
import threading

class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

class ReconMaster:
    def __init__(self, domain, output_dir="recon_output"):
        self.domain = domain
        self.output_dir = output_dir
        self.subdomains = set()
        self.live_hosts = set()
        self.apis_found = []
        self.vulnerabilities = []
        self.technologies = {}
        self.ports_open = defaultdict(list)
        
        os.makedirs(output_dir, exist_ok=True)
        self.setup_logging()
    
    def setup_logging(self):
        self.log_file = f"{self.output_dir}/{self.domain}_recon_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    
    def log(self, message, color=Colors.OKBLUE):
        timestamp = datetime.now().strftime('%H:%M:%S')
        print(f"{color}[{timestamp}] {message}{Colors.ENDC}")
        with open(self.log_file, 'a') as f:
            f.write(f"[{timestamp}] {message}\n")
    
    # ============ SUBDOMAIN ENUMERATION ============
    
    def enumerate_subdomains_crtsh(self):
        """Certificate Transparency logs enumeration"""
        self.log(f"[+] Enumerating subdomains via crt.sh...", Colors.OKCYAN)
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name_value = entry.get('name_value', '')
                    subdomains = name_value.split('\n')
                    for subdomain in subdomains:
                        subdomain = subdomain.strip().lower()
                        if subdomain.endswith(self.domain):
                            self.subdomains.add(subdomain)
                self.log(f"    Found {len(self.subdomains)} unique subdomains from crt.sh", Colors.OKGREEN)
        except Exception as e:
            self.log(f"    Error with crt.sh: {str(e)}", Colors.WARNING)
    
    def enumerate_subdomains_dns_bruteforce(self):
        """DNS bruteforce with common subdomain wordlist"""
        self.log(f"[+] DNS bruteforce enumeration...", Colors.OKCYAN)
        
        common_subdomains = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
            'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test', 'ns',
            'blog', 'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn', 'ns3', 'mail2',
            'new', 'mysql', 'old', 'lists', 'support', 'mobile', 'mx', 'static', 'docs', 'beta',
            'shop', 'sql', 'secure', 'demo', 'cp', 'calendar', 'wiki', 'web', 'media', 'email',
            'images', 'img', 'www1', 'intranet', 'portal', 'video', 'sip', 'dns2', 'api', 'cdn',
            'stats', 'dns1', 'ns4', 'www3', 'dns', 'search', 'staging', 'server', 'mx1', 'chat',
            'wap', 'my', 'svn', 'mail1', 'sites', 'proxy', 'ads', 'host', 'crm', 'cms', 'backup',
            'mx2', 'lyncdiscover', 'info', 'apps', 'download', 'remote', 'db', 'forums', 'store',
            'relay', 'files', 'newsletter', 'app', 'live', 'owa', 'en', 'start', 'sms', 'office',
            'exchange', 'ipv4', 'pay', 'payment', 'register', 'api-gateway', 'gateway', 'sandbox',
            'internal', 'prod', 'production', 'uat', 'qa', 'testing', 'development', 'stage'
        ]
        
        def check_subdomain(sub):
            subdomain = f"{sub}.{self.domain}"
            try:
                answers = dns.resolver.resolve(subdomain, 'A')
                if answers:
                    self.subdomains.add(subdomain)
                    return subdomain
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(check_subdomain, sub) for sub in common_subdomains]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    self.log(f"    Found: {result}", Colors.OKGREEN)
    
    def enumerate_subdomains_virustotal(self):
        """VirusTotal subdomain enumeration (requires API key)"""
        self.log(f"[+] Checking VirusTotal (requires API key)...", Colors.OKCYAN)
        # Note: Requires VT API key - placeholder for implementation
        self.log(f"    Skipping (no API key configured)", Colors.WARNING)
    
    # ============ ACTIVE RECONNAISSANCE ============
    
    def check_live_hosts(self):
        """Check which subdomains are actually live"""
        self.log(f"[+] Checking live hosts ({len(self.subdomains)} subdomains)...", Colors.OKCYAN)
        
        def is_alive(subdomain):
            try:
                # Try HTTP/HTTPS
                for protocol in ['https', 'http']:
                    try:
                        url = f"{protocol}://{subdomain}"
                        response = requests.get(url, timeout=5, allow_redirects=True, verify=False)
                        if response.status_code < 500:
                            self.live_hosts.add(subdomain)
                            return (subdomain, protocol, response.status_code, len(response.content))
                    except:
                        continue
            except:
                pass
            return None
        
        with ThreadPoolExecutor(max_workers=30) as executor:
            futures = [executor.submit(is_alive, sub) for sub in self.subdomains]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    subdomain, protocol, status, size = result
                    self.log(f"    LIVE: {protocol}://{subdomain} [{status}] ({size} bytes)", Colors.OKGREEN)
    
    def port_scan(self):
        """Quick port scan on common ports"""
        self.log(f"[+] Port scanning live hosts...", Colors.OKCYAN)
        
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 5900, 8000, 8080, 8443, 8888, 9000]
        
        def scan_port(host, port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((host, port))
                sock.close()
                if result == 0:
                    self.ports_open[host].append(port)
                    return (host, port)
            except:
                pass
            return None
        
        for host in list(self.live_hosts)[:10]:  # Limit to first 10 hosts
            self.log(f"    Scanning {host}...", Colors.OKCYAN)
            with ThreadPoolExecutor(max_workers=20) as executor:
                futures = [executor.submit(scan_port, host, port) for port in common_ports]
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        h, p = result
                        self.log(f"      Port {p} OPEN on {h}", Colors.OKGREEN)
    
    # ============ API DISCOVERY ============
    
    def discover_apis(self):
        """Discover API endpoints"""
        self.log(f"[+] API Discovery...", Colors.OKCYAN)
        
        api_patterns = [
            '/api', '/api/v1', '/api/v2', '/api/v3',
            '/rest', '/rest/v1', '/rest/v2',
            '/graphql', '/gql',
            '/swagger', '/swagger.json', '/swagger-ui',
            '/api-docs', '/docs', '/documentation',
            '/openapi.json', '/api/swagger.json',
            '/.well-known/openapi',
            '/v1', '/v2', '/v3',
            '/admin/api', '/public/api',
            '/mobile/api', '/internal/api'
        ]
        
        for host in list(self.live_hosts)[:10]:  # Limit to 10 hosts
            for protocol in ['https', 'http']:
                for pattern in api_patterns:
                    try:
                        url = f"{protocol}://{host}{pattern}"
                        response = requests.get(url, timeout=5, allow_redirects=False, verify=False)
                        if response.status_code in [200, 301, 302, 401, 403]:
                            api_info = {
                                'url': url,
                                'status': response.status_code,
                                'content_type': response.headers.get('Content-Type', ''),
                                'size': len(response.content)
                            }
                            self.apis_found.append(api_info)
                            self.log(f"    API FOUND: {url} [{response.status_code}]", Colors.OKGREEN)
                            
                            # Check for Swagger/OpenAPI
                            if 'json' in response.headers.get('Content-Type', ''):
                                try:
                                    api_spec = response.json()
                                    if 'swagger' in api_spec or 'openapi' in api_spec:
                                        self.log(f"      OpenAPI/Swagger spec detected!", Colors.WARNING)
                                except:
                                    pass
                    except:
                        pass
    
    # ============ VULNERABILITY SCANNING ============
    
    def check_common_vulns(self):
        """Check for common vulnerabilities"""
        self.log(f"[+] Vulnerability Scanning...", Colors.OKCYAN)
        
        for host in list(self.live_hosts)[:10]:
            for protocol in ['https', 'http']:
                base_url = f"{protocol}://{host}"
                
                # Check for common files
                common_files = [
                    '/.git/HEAD', '/.env', '/.git/config',
                    '/phpinfo.php', '/info.php',
                    '/admin', '/login', '/dashboard',
                    '/backup', '/backup.zip', '/backup.sql',
                    '/.aws/credentials', '/.ssh/id_rsa',
                    '/config.php', '/configuration.php',
                    '/web.config', '/crossdomain.xml',
                    '/robots.txt', '/sitemap.xml'
                ]
                
                for file_path in common_files:
                    try:
                        url = urljoin(base_url, file_path)
                        response = requests.get(url, timeout=5, verify=False, allow_redirects=False)
                        
                        if response.status_code == 200:
                            vuln = {
                                'type': 'Exposed File',
                                'url': url,
                                'severity': 'HIGH' if any(x in file_path for x in ['.git', '.env', 'backup', '.aws', '.ssh']) else 'MEDIUM',
                                'description': f'Exposed sensitive file: {file_path}'
                            }
                            self.vulnerabilities.append(vuln)
                            self.log(f"    VULN: {vuln['description']} at {url}", Colors.FAIL)
                    except:
                        pass
                
                # Check security headers
                try:
                    response = requests.get(base_url, timeout=5, verify=False)
                    headers = response.headers
                    
                    missing_headers = []
                    if 'X-Frame-Options' not in headers:
                        missing_headers.append('X-Frame-Options')
                    if 'X-Content-Type-Options' not in headers:
                        missing_headers.append('X-Content-Type-Options')
                    if 'Strict-Transport-Security' not in headers and protocol == 'https':
                        missing_headers.append('Strict-Transport-Security')
                    if 'Content-Security-Policy' not in headers:
                        missing_headers.append('Content-Security-Policy')
                    
                    if missing_headers:
                        vuln = {
                            'type': 'Missing Security Headers',
                            'url': base_url,
                            'severity': 'LOW',
                            'description': f'Missing headers: {", ".join(missing_headers)}'
                        }
                        self.vulnerabilities.append(vuln)
                        self.log(f"    INFO: Missing security headers on {base_url}", Colors.WARNING)
                except:
                    pass
    
    def technology_detection(self):
        """Detect technologies used"""
        self.log(f"[+] Technology Detection...", Colors.OKCYAN)
        
        for host in list(self.live_hosts)[:10]:
            for protocol in ['https', 'http']:
                try:
                    url = f"{protocol}://{host}"
                    response = requests.get(url, timeout=5, verify=False)
                    
                    tech = []
                    headers = response.headers
                    content = response.text[:5000]  # First 5KB
                    
                    # Server detection
                    if 'Server' in headers:
                        tech.append(f"Server: {headers['Server']}")
                    
                    # Framework detection
                    if 'X-Powered-By' in headers:
                        tech.append(f"Powered-By: {headers['X-Powered-By']}")
                    
                    # CMS detection
                    if 'wp-content' in content or 'wp-includes' in content:
                        tech.append('WordPress')
                    if 'Joomla' in content:
                        tech.append('Joomla')
                    if 'Drupal' in content:
                        tech.append('Drupal')
                    
                    # JavaScript frameworks
                    if 'react' in content.lower():
                        tech.append('React')
                    if 'angular' in content.lower():
                        tech.append('Angular')
                    if 'vue' in content.lower():
                        tech.append('Vue.js')
                    
                    if tech:
                        self.technologies[host] = tech
                        self.log(f"    {host}: {', '.join(tech)}", Colors.OKGREEN)
                except:
                    pass
    
    # ============ REPORTING ============
    
    def generate_report(self):
        """Generate comprehensive report"""
        self.log(f"[+] Generating reports...", Colors.OKCYAN)
        
        report = {
            'domain': self.domain,
            'timestamp': datetime.now().isoformat(),
            'summary': {
                'subdomains_found': len(self.subdomains),
                'live_hosts': len(self.live_hosts),
                'apis_discovered': len(self.apis_found),
                'vulnerabilities': len(self.vulnerabilities)
            },
            'subdomains': list(self.subdomains),
            'live_hosts': list(self.live_hosts),
            'open_ports': dict(self.ports_open),
            'apis': self.apis_found,
            'vulnerabilities': self.vulnerabilities,
            'technologies': self.technologies
        }
        
        # JSON report
        json_file = f"{self.output_dir}/{self.domain}_report.json"
        with open(json_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Text report
        text_file = f"{self.output_dir}/{self.domain}_report.txt"
        with open(text_file, 'w') as f:
            f.write(f"{'='*80}\n")
            f.write(f"RECONNAISSANCE REPORT - {self.domain}\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"{'='*80}\n\n")
            
            f.write(f"SUMMARY\n")
            f.write(f"{'-'*80}\n")
            f.write(f"Total Subdomains: {len(self.subdomains)}\n")
            f.write(f"Live Hosts: {len(self.live_hosts)}\n")
            f.write(f"APIs Found: {len(self.apis_found)}\n")
            f.write(f"Vulnerabilities: {len(self.vulnerabilities)}\n\n")
            
            f.write(f"SUBDOMAINS\n")
            f.write(f"{'-'*80}\n")
            for sub in sorted(self.subdomains):
                f.write(f"  - {sub}\n")
            f.write(f"\n")
            
            f.write(f"LIVE HOSTS\n")
            f.write(f"{'-'*80}\n")
            for host in sorted(self.live_hosts):
                f.write(f"  - {host}\n")
                if host in self.ports_open:
                    f.write(f"    Open ports: {', '.join(map(str, self.ports_open[host]))}\n")
            f.write(f"\n")
            
            f.write(f"API ENDPOINTS\n")
            f.write(f"{'-'*80}\n")
            for api in self.apis_found:
                f.write(f"  - {api['url']} [{api['status']}]\n")
            f.write(f"\n")
            
            f.write(f"VULNERABILITIES\n")
            f.write(f"{'-'*80}\n")
            for vuln in self.vulnerabilities:
                f.write(f"  [{vuln['severity']}] {vuln['type']}\n")
                f.write(f"    URL: {vuln['url']}\n")
                f.write(f"    Description: {vuln['description']}\n\n")
        
        # Subdomain list
        subs_file = f"{self.output_dir}/{self.domain}_subdomains.txt"
        with open(subs_file, 'w') as f:
            for sub in sorted(self.subdomains):
                f.write(f"{sub}\n")
        
        self.log(f"\n{'='*80}", Colors.HEADER)
        self.log(f"SCAN COMPLETE!", Colors.OKGREEN)
        self.log(f"{'='*80}", Colors.HEADER)
        self.log(f"Subdomains found: {len(self.subdomains)}", Colors.OKGREEN)
        self.log(f"Live hosts: {len(self.live_hosts)}", Colors.OKGREEN)
        self.log(f"APIs discovered: {len(self.apis_found)}", Colors.OKGREEN)
        self.log(f"Vulnerabilities: {len(self.vulnerabilities)}", Colors.FAIL if self.vulnerabilities else Colors.OKGREEN)
        self.log(f"\nReports saved to:", Colors.OKCYAN)
        self.log(f"  - {json_file}", Colors.OKBLUE)
        self.log(f"  - {text_file}", Colors.OKBLUE)
        self.log(f"  - {subs_file}", Colors.OKBLUE)
        self.log(f"  - {self.log_file}", Colors.OKBLUE)
    
    def run(self):
        """Execute full reconnaissance"""
        self.log(f"\n{'='*80}", Colors.HEADER)
        self.log(f"RECON MASTER - Starting reconnaissance on {self.domain}", Colors.HEADER)
        self.log(f"{'='*80}\n", Colors.HEADER)
        
        start_time = time.time()
        
        # Subdomain enumeration
        self.enumerate_subdomains_crtsh()
        self.enumerate_subdomains_dns_bruteforce()
        
        # Active reconnaissance
        if self.subdomains:
            self.check_live_hosts()
        
        if self.live_hosts:
            self.port_scan()
            self.discover_apis()
            self.technology_detection()
            self.check_common_vulns()
        
        # Generate report
        self.generate_report()
        
        elapsed = time.time() - start_time
        self.log(f"\nTotal time: {elapsed:.2f} seconds", Colors.OKCYAN)

def main():
    # Disable SSL warnings
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    parser = argparse.ArgumentParser(
        description='Recon Master - Automated Reconnaissance Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python3 recon_master.py -d example.com
  python3 recon_master.py -d example.com -o my_recon_results
        '''
    )
    
    parser.add_argument('-d', '--domain', required=True, help='Target domain')
    parser.add_argument('-o', '--output', default='recon_output', help='Output directory (default: recon_output)')
    
    args = parser.parse_args()
    
    # Validate domain
    domain = args.domain.lower().strip()
    if domain.startswith('http'):
        domain = urlparse(domain).netloc
    
    print(f"""
{Colors.HEADER}
╦═╗╔═╗╔═╗╔═╗╔╗╔  ╔╦╗╔═╗╔═╗╔╦╗╔═╗╦═╗
╠╦╝║╣ ║  ║ ║║║║  ║║║╠═╣╚═╗ ║ ║╣ ╠╦╝
╩╚═╚═╝╚═╝╚═╝╝╚╝  ╩ ╩╩ ╩╚═╝ ╩ ╚═╝╩╚═
{Colors.ENDC}
Automated Reconnaissance & Vulnerability Scanner
Target: {Colors.OKGREEN}{domain}{Colors.ENDC}
    """)
    
    recon = ReconMaster(domain, args.output)
    recon.run()

if __name__ == '__main__':
    main()
