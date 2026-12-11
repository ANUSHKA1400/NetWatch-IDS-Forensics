import argparse
import json
import os
import platform
import struct
import subprocess
import sys
from core.firewall_gen import FirewallGenerator
from core.ids_engine import IDSEngine
from core.pcap_parser import PacketParser


def execute_firewall_block(ip):
  """Executes native OS firewall rule (netsh for Windows, iptables for Linux)."""
  is_windows = platform.system() == 'Windows'

  if is_windows:
    # Windows Defender Firewall Command
    cmd = (
        f'netsh advfirewall firewall add rule name="NetWatch Block {ip}"'
        f' dir=in action=block remoteip={ip}'
    )
  else:
    # Linux iptables Command
    cmd = f'sudo iptables -A INPUT -s {ip} -j DROP'

  print(f'  [*] Executing ({platform.system()}): {cmd}')
  res = subprocess.run(cmd, shell=True, capture_output=True, text=True)

  if res.returncode == 0:
    print(f'  [SUCCESS] Successfully blocked IP: {ip}')
  else:
    if is_windows:
      print(
          '  [!] Notice: Windows Firewall modification requires running'
          ' PowerShell AS ADMINISTRATOR.'
      )
    print(f'  [-] Output: {res.stderr.strip() or res.stdout.strip()}')


def main():
  parser = argparse.ArgumentParser(
      description='NetWatch-IDS-Forensics Engine (IPS & Active SOAR)'
  )
  parser.add_argument(
      '--pcap', type=str, help='Path to PCAP file for forensic analysis'
  )
  parser.add_argument(
      '--output',
      type=str,
      default='outputs/alerts.json',
      help='Path for SIEM JSON output',
  )
  parser.add_argument(
      '--auto-block',
      action='store_true',
      help=(
          'Actively execute firewall rules to block offending IPs immediately'
      ),
  )
  args = parser.parse_args()

  print('[*] NetWatch IDS & Forensics Engine Initialized')
  ids = IDSEngine()

  frame_num = 0
  if args.pcap:
    if not os.path.exists(args.pcap):
      print(f"[-] Error: File '{args.pcap}' not found.")
      sys.exit(1)

    with open(args.pcap, 'rb') as f:
      global_header = f.read(24)
      if len(global_header) < 24:
        print('[-] Invalid PCAP file header.')
        sys.exit(1)

      while True:
        packet_header = f.read(16)
        if not packet_header or len(packet_header) < 16:
          break

        frame_num += 1
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            'IIII', packet_header
        )
        packet_data = f.read(incl_len)

        try:
          eth_proto, ip_data = PacketParser.parse_ethernet_frame(packet_data)
          if eth_proto == 8:  # IPv4
            ip_info = PacketParser.parse_ipv4_header(ip_data)
            if ip_info['protocol'] == 6:  # TCP
              tcp_info = PacketParser.parse_tcp_header(ip_info['payload'])
              http_artifacts = PacketParser.extract_http_artifacts(
                  tcp_info['payload']
              )

              # Attach frame number & timestamp context
              ip_info['frame_num'] = frame_num
              ip_info['ts_sec'] = ts_sec

              # Inspect packet with complete location context
              ids.inspect_packet(ip_info, tcp_info, http_artifacts)
        except Exception:
          continue

  # Ensure output directory exists
  os.makedirs(os.path.dirname(args.output), exist_ok=True)

  # Save JSON SIEM Telemetry
  with open(args.output, 'w') as f:
    json.dump(ids.alerts, f, indent=2)

  print(
      f'[+] Analysis complete. {len(ids.alerts)} alert(s) generated across'
      f' {frame_num} analyzed packet frames.'
  )
  print(f'[+] SIEM Telemetry saved to: {args.output}')

  # Generate & Print dynamic defense rules
  firewall_cmds = FirewallGenerator.generate_iptables_rules(ids.alerts)
  if firewall_cmds:
    print('\n[!] Dynamic Defense Rules (iptables):')
    for cmd in firewall_cmds:
      print(f'  {cmd}')

  # Active IPS / SOAR Enforcement Mode
  if args.auto_block:  # <--- Accessing argparse property via underscore
    print('\n[🛡️ IPS ACTIVE ENFORCEMENT] Executing firewall blocks...')
    for alert in ids.alerts:
      src_ip = alert.get('src_ip')
      if src_ip:
        execute_firewall_block(src_ip)


if __name__ == '__main__':
  main()