# NetWatch-IDS-Forensics 🛡️📡

A dual-mode Python network security system combining **Post-Incident PCAP Forensics** and **IDS Radar Threat Detection** with automated Linux `iptables` dynamic firewall rule generation.

---

## 🚀 Features

* **PCAP Forensic Unpacker:** Parses raw Ethernet, IPv4, and TCP headers without third-party binary dependencies.
* **HTTP Artifact Extraction:** Detects cleartext credential exposure (`password=`, `passwd=`), user-agents, and requested URIs.
* **Port Scan Anomaly Detection:** Tracks unique destination ports per source IP and triggers alerts when threshold (>15 ports) is breached.
* **Automated Firewall Response:** Generates ready-to-execute `iptables -A INPUT -s <IP> -j DROP` commands for identified threat actors.
* **SIEM Telemetry Ready:** Exports structured alerts to JSON (`outputs/alerts.json`) for ingestion into SIEM & SOAR platforms.

---

## 📁 Repository Layout

```text
NetWatch-IDS-Forensics/
├── main.py                  # CLI Entry & Forensics Orchestrator
├── core/
│   ├── __init__.py
│   ├── pcap_parser.py       # Header Unpacker & Evidence Extractor
│   ├── ids_engine.py        # Signature & Anomaly Threat Detector
│   └── firewall_gen.py      # Dynamic iptables Rule Generator
├── rules/
│   └── network_ids.rules    # Custom Attack Signatures
└── outputs/
    └── alerts.json          # Formatted SIEM Telemetry Log