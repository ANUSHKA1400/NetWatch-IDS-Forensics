import argparse
import json
import os
import struct
import sys
from core.pcap_parser import PacketParser
from core.ids_engine import IDSEngine
from core.firewall_gen import FirewallGenerator

def main():
    parser = argparse.ArgumentParser(description="NetWatch-IDS-Forensics CLI Engine")
    parser.add_argument("--pcap", type=str, help="Path to PCAP file for forensic analysis")
    parser.add_argument("--output", type=str, default="outputs/alerts.json", help="Path for SIEM JSON output")
    args = parser.parse_args()

    print("[*] NetWatch IDS & Forensics Engine Initialized")
    ids = IDSEngine()

    if args.pcap:
        if not os.path.exists(args.pcap):
            print(f"[-] Error: File '{args.pcap}' not found.")
            sys.exit(1)
            
        with open(args.pcap, "rb") as f:
            global_header = f.read(24)
            if len(global_header) < 24:
                print("[-] Invalid PCAP file header.")
                sys.exit(1)
            
            while True:
                packet_header = f.read(16)
                if not packet_header or len(packet_header) < 16:
                    break
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack('IIII', packet_header)
                packet_data = f.read(incl_len)

                try:
                    eth_proto, ip_data = PacketParser.parse_ethernet_frame(packet_data)
                    if eth_proto == 8: # IPv4
                        ip_info = PacketParser.parse_ipv4_header(ip_data)
                        if ip_info['protocol'] == 6: # TCP
                            tcp_info = PacketParser.parse_tcp_header(ip_info['payload'])
                            http_artifacts = PacketParser.extract_http_artifacts(tcp_info['payload'])
                            ids.inspect_packet(ip_info, tcp_info, http_artifacts)
                except Exception:
                    continue

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(ids.alerts, f, indent=2)

    print(f"[+] Analysis complete. {len(ids.alerts)} alert(s) generated.")
    print(f"[+] SIEM Telemetry saved to: {args.output}")

    firewall_cmds = FirewallGenerator.generate_iptables_rules(ids.alerts)
    if firewall_cmds:
        print("\n[!] Dynamic Linux Firewall Defense Rules (iptables):")
        for cmd in firewall_cmds:
            print(f"  {cmd}")

if __name__ == "__main__":
    main()