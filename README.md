# Recon Master - Automated Reconnaissance Tool

A powerful, automated reconnaissance tool for bug bounty hunters and security researchers. Discover subdomains, APIs, assets, and vulnerabilities automatically.

## 🎯 Features

### Subdomain Enumeration
- **Certificate Transparency Logs** (crt.sh)
- **DNS Bruteforce** with common subdomain wordlist
- **VirusTotal API** support (with API key)
- Deduplication and validation

### Active Reconnaissance
- **Live Host Detection** (HTTP/HTTPS probing)
- **Port Scanning** on common ports (21, 22, 80, 443, 3306, 8080, etc.)
- **Banner Grabbing** and service detection
- Response size and status code analysis

### API Discovery
- **REST API Endpoints** discovery
- **GraphQL** endpoint detection
- **Swagger/OpenAPI** documentation finder
- API versioning detection (v1, v2, v3)
- Multiple path patterns checked

### Vulnerability Scanning
- **Exposed Sensitive Files**
  - .git directories
  - .env files
  - Backup files (.zip, .sql)
  - AWS credentials
  - SSH keys
  - Configuration files
- **Security Headers Analysis**
  - X-Frame-Options
  - X-Content-Type-Options
  - Strict-Transport-Security
  - Content-Security-Policy
- **Common Admin Panels** detection

### Technology Detection
- Web servers (Apache, Nginx, IIS)
- CMS platforms (WordPress, Joomla, Drupal)
- JavaScript frameworks (React, Angular, Vue)
- Backend technologies (PHP, Node.js, Python)

## 📦 Installation

```bash
# Clone or download the tool
git clone <repo> # or download files

# Install dependencies
pip3 install -r requirements.txt

# Make executable (Linux/Mac)
chmod +x recon_master.py
```

## 🚀 Usage

### Basic Scan
```bash
python3 recon_master.py -d example.com
```

### Custom Output Directory
```bash
python3 recon_master.py -d example.com -o my_results
```

### Example Commands
```bash
# Scan a target domain
python3 recon_master.py -d hackerone.com

# Scan with custom output
python3 recon_master.py -d bugcrowd.com -o bugcrowd_recon

# Scan subdomain directly
python3 recon_master.py -d api.example.com
```

## 📊 Output Files

The tool generates multiple report formats:

1. **JSON Report** (`domain_report.json`)
   - Machine-readable format
   - Complete scan data
   - Easy to parse for automation

2. **Text Report** (`domain_report.txt`)
   - Human-readable format
   - Organized sections
   - Detailed findings

3. **Subdomain List** (`domain_subdomains.txt`)
   - One subdomain per line
   - Ready for further testing
   - Can be used with other tools

4. **Scan Log** (`domain_recon_TIMESTAMP.log`)
   - Timestamped events
   - Debugging information
   - Complete scan timeline

## 📋 Example Output

```
[10:15:23] [+] Enumerating subdomains via crt.sh...
[10:15:25]     Found 47 unique subdomains from crt.sh
[10:15:26] [+] DNS bruteforce enumeration...
[10:15:28]     Found: api.example.com
[10:15:29]     Found: dev.example.com
[10:15:30] [+] Checking live hosts (52 subdomains)...
[10:15:35]     LIVE: https://api.example.com [200] (12456 bytes)
[10:15:36] [+] API Discovery...
[10:15:38]     API FOUND: https://api.example.com/v1 [200]
[10:15:40]       OpenAPI/Swagger spec detected!
[10:15:42] [+] Vulnerability Scanning...
[10:15:45]     VULN: Exposed sensitive file: /.git/HEAD at https://dev.example.com/.git/HEAD
```

## 🎯 What Makes This Powerful?

### 1. **Multi-Source Enumeration**
- Combines passive (CT logs) and active (DNS) techniques
- Reduces false negatives
- Discovers hidden subdomains

### 2. **Intelligent Filtering**
- Only reports live hosts
- Validates findings
- Reduces noise

### 3. **Comprehensive Coverage**
- Checks 100+ API endpoint patterns
- Scans 19 common ports
- Tests 20+ sensitive file paths
- Analyzes security headers

### 4. **Fast & Concurrent**
- Multi-threaded execution
- Parallel subdomain checking
- Concurrent port scanning
- Optimized timeouts

### 5. **Bug Bounty Ready**
- Finds common vulnerabilities
- Discovers exposed secrets
- Identifies misconfigurations
- Detects API documentation

## 🔍 Common Findings

### High Severity
- ✅ Exposed .git directories
- ✅ AWS credentials in .aws/credentials
- ✅ SSH private keys
- ✅ Database backups
- ✅ Environment files (.env)

### Medium Severity
- ✅ Exposed admin panels
- ✅ phpinfo() pages
- ✅ Configuration files
- ✅ Backup archives
- ✅ API documentation

### Low/Info
- ✅ Missing security headers
- ✅ Technology fingerprints
- ✅ Verbose error messages
- ✅ Directory listings

## 🛠️ Advanced Usage

### Integration with Other Tools

```bash
# Use subdomain list with other tools
cat recon_output/example.com_subdomains.txt | httpx -silent

# Feed to nuclei for vulnerability scanning
nuclei -list recon_output/example.com_subdomains.txt

# Use with ffuf for directory bruteforce
ffuf -u https://FUZZ.example.com -w recon_output/example.com_subdomains.txt
```

### Automation Script
```bash
#!/bin/bash
domains=("example1.com" "example2.com" "example3.com")

for domain in "${domains[@]}"; do
    python3 recon_master.py -d "$domain" -o "results_$domain"
    echo "Completed: $domain"
done
```

## ⚠️ Legal Disclaimer

**IMPORTANT**: This tool is for educational and authorized security testing only.

- ✅ Only test domains you own or have explicit permission to test
- ✅ Respect rate limits and avoid aggressive scanning
- ✅ Follow bug bounty program rules and scope
- ❌ DO NOT use on systems without authorization
- ❌ Unauthorized testing may be illegal in your jurisdiction

## 🔧 Troubleshooting

### No Subdomains Found
- Check internet connection
- Try a well-known domain to test
- Certificate transparency may not have data for new domains

### SSL Errors
- Tool automatically disables SSL verification
- Check if firewall/proxy is interfering

### Timeout Errors
- Increase timeout values in code
- Reduce concurrent thread count
- Check network stability

### Permission Denied
```bash
# Make script executable
chmod +x recon_master.py

# Or run with python directly
python3 recon_master.py -d example.com
```

## 📈 Performance Tips

1. **For Large Scans**: Increase thread pool workers
2. **For Slow Networks**: Increase timeout values
3. **For Better Accuracy**: Add more subdomain wordlists
4. **For Faster Scans**: Reduce number of API patterns checked

## 🎓 Recommended Workflow

1. **Reconnaissance Phase**
   ```bash
   python3 recon_master.py -d target.com
   ```

2. **Review Output**
   - Check JSON report for structured data
   - Review vulnerabilities section
   - Examine API endpoints

3. **Deep Dive**
   - Manual testing of interesting endpoints
   - API fuzzing on discovered endpoints
   - Detailed vulnerability validation

4. **Documentation**
   - Use generated reports for bug reports
   - Include timestamps and evidence
   - Reference scan logs

## 🌟 Pro Tips

- Run during off-peak hours to avoid rate limiting
- Always test on bug bounty programs with recon in scope
- Combine with manual testing for best results
- Keep the tool updated for latest patterns
- Review and customize wordlists for your targets
- Use JSON output for custom data processing

## 📚 Resources to Complement This Tool

- **Subdomain Takeover**: Check discovered subdomains for takeover vulnerabilities
- **Port Analysis**: Deep dive into discovered open ports
- **API Testing**: Use Postman/Burp to test discovered APIs
- **Git Dumpers**: Extract .git directories if found
- **Nuclei**: Run vulnerability templates on discovered assets

## 🤝 Contributing

Suggestions for improvement:
- Additional enumeration sources
- More vulnerability checks
- Performance optimizations
- Better reporting formats

## 📜 License

Educational use only. Use responsibly and ethically.

---

**Happy Hunting! 🎯🐛**
