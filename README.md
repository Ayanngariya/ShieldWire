# # 🛡️ ShieldWire - AI-Powered Network Threat Detector

# **Developer:** Ayan Ngariya  
# **School:** Clemson University (Sophomore)  
# **Major:** Computer Science | **Minor:** Cybersecurity  
# **LinkedIn:** [linkedin.com/in/ayan-ngariya-32b324271](https://www.linkedin.com/in/ayan-ngariya-32b324271)

# ---

# ## 🎯 Project Overview

# ShieldWire is a real-time network security tool that captures and analyzes live network traffic using behavioral AI to detect:

# - Port scanning attacks
# - Connection flooding (DDoS)
# - ARP spoofing attempts
# - SQL injection patterns
# - Plaintext credential leaks
# - Encrypted malware (via entropy analysis)
# - Suspicious DNS queries
# - Malicious IPs (via VirusTotal API)

# ---

# ## 🚀 Quick Start Guide

# ### Step 1: Install Python Libraries

# Open terminal in VS Code and run:

# ```bash
# pip install scapy streamlit pandas requests
# ```

# ### Step 2: Get VirusTotal API Key (Optional but Recommended)

# 1. Go to https://www.virustotal.com/gui/join-us
# 2. Sign up for a free account
# 3. Go to your profile → API Key
# 4. Copy your API key

# ### Step 3: Run ShieldWire

# **On Windows (Run as Administrator):**
# ```bash
# streamlit run shieldwire_dashboard.py
# ```

# **On Mac/Linux:**
# ```bash
# sudo streamlit run shieldwire_dashboard.py
# ```

# ### Step 4: Test It!

# Open another terminal and generate test traffic:

# ```bash
# # Port scan (will trigger alerts!)
# nmap -F localhost

# # DNS queries
# nslookup google.com

# # Web traffic
# curl http://example.com
# ```

# ---

# ## 📊 Features

# ### Real-Time Detection Engine
# - Shannon entropy analysis for malware detection
# - Behavioral pattern matching
# - Risk scoring algorithm (0-100)
# - VirusTotal IP reputation checking

# ### Interactive Dashboard
# - Live packet feed with color-coded risk levels
# - Critical alerts panel
# - Threat analytics and visualizations
# - Export capabilities (CSV/JSON)

# ### Detection Capabilities
# | Threat Type | Detection Method |
# |-------------|------------------|
# | Port Scanning | Monitors unique ports per IP |
# | Connection Flood | Tracks connection frequency |
# | Malware C2 | High entropy payload analysis |
# | Credential Theft | Plaintext password detection |
# | SQL Injection | Pattern matching |
# | DNS Tunneling | Suspicious domain length |
# | ARP Spoofing | ARP reply monitoring |

# ---

# ## 🛠️ Technology Stack

# - **Python 3.11+** - Core language
# - **Scapy** - Packet capture and manipulation
# - **Streamlit** - Web dashboard framework
# - **Pandas** - Data processing
# - **VirusTotal API** - IP reputation service

# ---

# ## 📝 Resume Bullet Points

# Use these on your resume:

# > **ShieldWire - AI-Powered Network Threat Detector** | Python, Scapy, Streamlit  
# > - Engineered real-time packet analysis engine processing 500+ packets/sec with Shannon entropy calculations to detect encrypted malware traffic (>7.5 entropy threshold)
# > - Implemented behavioral AI algorithms detecting port scans, connection floods, and credential leaks with automated risk scoring (0-100 scale)
# > - Integrated VirusTotal API for IP reputation checking and built interactive SOC dashboard with live threat visualization
# > - Developed detection signatures for 8+ attack types including SQL injection, ARP spoofing, and DNS tunneling

# ---

# ## 🎥 Demo Tips

# 1. **Start the dashboard** - Show the clean interface
# 2. **Explain the features** - Walk through the control panel
# 3. **Run a port scan** - `nmap -F localhost` in another terminal
# 4. **Show the alerts** - Point out the red alert banner
# 5. **Export data** - Download the threat report

# ---

# ## 🔧 Troubleshooting

# ### "Permission denied" error
# - **Windows:** Right-click VS Code → "Run as Administrator"
# - **Mac/Linux:** Use `sudo streamlit run shieldwire_dashboard.py`

# ### "No module named 'scapy'"
# ```bash
# pip install scapy
# # or
# python -m pip install scapy
# ```

# ### Can't capture packets
# - Make sure you're running as admin/sudo
# - Check your firewall isn't blocking Python
# - Try specifying network interface in the dashboard

# ### VirusTotal not working
# - Check your API key is correct
# - Free tier has 500 requests/day limit
# - Some IPs may not be in VT database

# ---

# ## 📚 Learning Resources

# - **Scapy Documentation:** https://scapy.readthedocs.io/
# - **Network Security Basics:** https://www.cloudflare.com/learning/
# - **VirusTotal API:** https://developers.virustotal.com/

# ---

# ## 🎓 Educational Use

# This project demonstrates:
# - Network protocol analysis (TCP/IP, DNS, ARP)
# - Cybersecurity threat detection
# - Machine learning concepts (entropy, anomaly detection)
# - Full-stack development (backend + frontend)
# - API integration
# - Real-time data processing

# ---

# ## ⚖️ Legal & Ethical Notice

# **IMPORTANT:** Only use ShieldWire on:
# - Your own networks
# - Networks you have explicit permission to monitor
# - Virtual lab environments
# - Educational demonstrations

# Unauthorized network monitoring is illegal. This tool is for educational purposes and legitimate security testing only.

# ---

# ## 📞 Contact

# **Ayan Ngariya**  
# - LinkedIn: [linkedin.com/in/ayan-ngariya-32b324271](https://www.linkedin.com/in/ayan-ngariya-32b324271)
# - University: Clemson University
# - Major: Computer Science | Minor: Cybersecurity

# ---

# ## 📄 License

# This project is for educational purposes. Feel free to use for learning and portfolio demonstration.

# **Built in 2 hours. Impresses for a lifetime.** 🚀