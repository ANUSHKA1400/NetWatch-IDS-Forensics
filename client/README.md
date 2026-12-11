# 🛡️ NetWatch — Automated PCAP Forensics & Dynamic Active IPS Platform

[![Python]([suspicious link removed])](https://python.org)
[![Node.js]([suspicious link removed])](https://nodejs.org)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![Tailwind CSS]([suspicious link removed])](https://tailwindcss.com)
[![Socket.io]([suspicious link removed])](https://socket.io)

**NetWatch** is an enterprise-grade Security Operations Center (SOC) dashboard and automated Incident Response (SOAR) platform. It combines deep packet capture (`.pcap`) binary parsing, frame-level forensic artifact extraction, real-time WebSockets SIEM telemetry streaming, and 1-click active OS firewall containment (`netsh` for Windows Defender Firewall / `iptables` for Linux).

---

## 🌟 Key Features

* **🔬 Binary PCAP Parsing & Forensic Dissection**: Frame-by-frame network payload inspection using Python and Scapy to identify unencrypted credential leaks, malicious endpoints, transport layer anomalies, and attack signatures down to the exact **Packet Frame Number**.
* **⚡ Real-Time SIEM Telemetry Gateway**: Express.js + Socket.io backend providing low-latency streaming of packet analysis logs and threat events directly to connected web clients.
* **📊 Modern Light-Themed SOC Dashboard UI/UX**: Built with React, Vite, and Tailwind CSS. Features executive threat metrics, severity breakdown bars, transport protocol volume metrics, and a live streaming Python execution terminal.
* **🛡️ Dynamic SOAR & Active IPS Containment**: 1-click elevated host mitigation that automatically generates and executes OS-level firewall rules (`netsh advfirewall` on Windows / `iptables` on Linux) to instantly drop malicious IP traffic.

---

## 🏗️ Architecture & Data Flow

```text
  ┌──────────────────────┐        ┌──────────────────────┐        ┌──────────────────────┐
  │  PCAP Network Dump   │        │  Python Engine Core  │        │  Node.js API Server  │
  │ (Wireshark Capture)  │ ────►  │ (Scapy Parser & IDS) │ ────►  │ (Express + WebSockets│
  └──────────────────────┘        └──────────────────────┘        └──────────────────────┘
                                                                             │
                                                                             ▼
  ┌──────────────────────┐        ┌──────────────────────┐        ┌──────────────────────┐
  │ Active OS Firewall   │        │  1-Click Enforcement │        │ React SOC Dashboard  │
  │ (netsh / iptables)   │ ◄────  │  (REST API Trigger)  │ ◄────  │ (Vite Client Port    │
  └──────────────────────┘        └──────────────────────┘        │         5173)        │
                                                                  └──────────────────────┘
📂 Project Directory Structure
NetWatch-IDS-Forensics/
├── client/                     # React + Vite SOC Frontend Dashboard
│   ├── src/
│   │   ├── App.jsx             # Main SOC Analytics & SOAR Interface (Light Theme)
│   │   ├── main.jsx            # React Entry Point
│   │   └── index.css           # Tailwind CSS Styling
│   ├── package.json
│   └── vite.config.js
├── core/                       # Security & Forensics Engine
│   ├── ids_engine.py           # IDS Signature & Forensics Rule Engine
│   ├── pcap_parser.py          # Scapy Binary PCAP Dissector
│   └── main.py                 # CLI Entry Point & Analysis Dispatcher
├── uploads/                    # Temporary PCAP File Storage
├── server.js                   # Node.js Express + Socket.io Gateway & SOAR API
├── package.json                # Root Node dependencies
└── README.md                   # System Documentation