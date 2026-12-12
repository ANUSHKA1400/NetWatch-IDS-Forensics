# NetWatch-IDS-Forensics 🛡️📡

A full-stack **Network Intrusion Detection System (NIDS) & Post-Incident PCAP Forensics Platform** combining real-time packet sniffing, GeoIP regional threat mapping, signature/anomaly detection, and automated OS-level dynamic firewall rule generation.

![NetWatch IDS Radar Dashboard](./1.png)

---

## 🚀 Key Features

* **Dual-Mode Analysis Engine:** Supports both **Live Packet Sniffer Agent** monitoring and **Post-Incident PCAP Forensic Unpacking** (raw Ethernet, IPv4, and TCP header parsing).
* **GeoIP Regional Threat Mapping:** Tracks and visualizes attacker source locations and regional threat origins in real time.
* **HTTP Artifact & Credential Extraction:** Detects cleartext credential exposure (`password=`, `passwd=`), suspicious User-Agents, and targeted URIs.
* **Port Scan & Behavioral Anomaly Detection:** Tracks unique destination ports per source IP and triggers high-severity alerts when scan thresholds (`>15` ports) are breached.
* **Automated OS Shield & Firewall Response:** Dynamically generates ready-to-execute Linux `iptables` / OS firewall drop rules (`iptables -A INPUT -s <IP> -j DROP`) to isolate malicious IPs.
* **Interactive Web Radar UI & SIEM Telemetry:** Full-stack dashboard (`client/`) for live alert triage alongside structured JSON exports (`outputs/alerts.json`) ready for SIEM/SOAR ingestion.

---

## 🛠️ Tech Stack

* **Security & Forensics Backend:** Python (Raw Socket/Packet Parsing, Custom IDS Rule Engine, Dynamic Firewall Generator)
* **Web Dashboard & Visualization:** JavaScript / React, HTML5, CSS3, GeoIP Mapping
* **Telemetry & Rules:** Custom Signature Rules (`network_ids.rules`), JSON SIEM Logs

---

## 📁 Repository Layout

```text
NetWatch-IDS-Forensics/
├── client/                  # Interactive Web IDS Radar & GeoIP Threat Dashboard
├── core/
│   ├── __init__.py
│   ├── pcap_parser.py       # Raw Header Unpacker & HTTP Artifact Extractor
│   ├── ids_engine.py        # Signature, Port-Scan & Anomaly Threat Detector
│   └── firewall_gen.py      # Automated OS Shield & iptables Rule Generator
├── rules/
│   └── network_ids.rules    # Custom Attack & Payload Signatures
├── pcaps/                   # Sample Network Capture Files for Forensic Testing
├── outputs/
│   └── alerts.json          # Structured SIEM / SOAR Telemetry Log
└── 1.png                    # Web Radar Dashboard Preview
```

---

## ⚙️ Quick Start

1. **Clone the Repository**
   ```bash
   git clone https://github.com
   cd NetWatch-IDS-Forensics
   ```

2. **Run the Python Forensics & IDS Engine**
   ```bash
   python main.py
   ```

3. **Launch the Web Radar Client**
   ```bash
   cd client
   npm install
   npm start
   ```

---

## 👩‍💻 Author
**Anushka Mitra** — Cyber Security & VAPT Analyst | Application Security & Network Forensics  
* GitHub: [@ANUSHKA1400](https://github.com)

## ⚠️ Disclaimer
This tool is developed strictly for authorized network defense, digital forensics, and educational security research.
