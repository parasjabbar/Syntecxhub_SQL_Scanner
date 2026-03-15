# SQL Injection Scanner

## 📌 Project Overview
A Python-based tool that scans web applications for SQL injection vulnerabilities. Developed during my cybersecurity internship at Syntecxhub.

## 🚀 Features
- Automated web crawling
- Form and URL parameter testing
- Multi-threaded scanning
- SQL error detection
- TXT & JSON reports
- Rate limiting

## 💻 Installation

pip install requests beautifulsoup4

🎯 Usage
python sql_scanner.py
Example:
Enter target URL: http://testphp.vulnweb.com
Enter threads (default 3): 3
Enter delay (default 1): 1

📊 Sample Output

===========================================
SCAN COMPLETED
===========================================
Total URLs scanned: 15
Vulnerabilities found: 3

Vulnerable endpoints:
  - http://testphp.vulnweb.com/artists.php (Parameter: artist)
  - http://testphp.vulnweb.com/product.php (Parameter: id)

⚙️ Requirements
Python 3.8+
requests
beautifulsoup4

⚠️ Legal
Educational purpose only. Test only on authorized targets (DVWA, testphp.vulnweb.com).


Internship: Syntecxhub
Author: Paras Jabbar





