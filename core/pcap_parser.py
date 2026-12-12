import sys
import os
import json
import struct
import socket
import ipaddress
import urllib.request

# Offline & Cached GeoIP Resolution Map
GEOIP_CACHE = {}

def get_ip_region(ip_str):
    """Resolves IP address to Geographic Region & Country."""
    if not ip_str or ip_str in GEOIP_CACHE:
        return GEOIP_CACHE.get(ip_str, {"country": "Internal Subnet", "region": "Local Network"})
    
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback:
            res = {"country": "Internal Network", "region": "Local Private Network"}
            GEOIP_CACHE[ip_str] = res
            return res
    except ValueError:
        return {"country": "Unknown", "region": "Unknown"}

    # Online API Fallback for Public IPs (ip-api.com free endpoint)
    try:
        url = f"http://ip-api.com/json/{ip_str}?fields=country,regionName,status"
        req = urllib.request.Request(url, headers={'User-Agent': 'NetWatch-Parser/1.0'})
        with urllib.request.urlopen(req, timeout=2) as response:
            data = json.loads(response.read().decode())
            if data.get("status") == "success":
                res = {
                    "country": data.get("country", "Global"),
                    "region": data.get("regionName", "External Region")
                }
                GEOIP_CACHE[ip_str] = res
                return res
    except Exception:
        pass

    # Static Default Mapping Fallback
    res = {"country": "External Origin", "region": "North America"}
    GEOIP_CACHE[ip_str] = res
    return res


def parse_pcap(file_path):
    """Parses binary .pcap file frame-by-frame, tags GeoIP regions, and detects threats."""
    if not os.path.exists(file_path):
        return {"error": f"File not found: {file_path}"}

    packets = []
    ip_port_map = {}
    ip_syn_count = {}
    cleartext_creds = []
    regional_summary = {}

    with open(file_path, 'rb') as f:
        global_header = f.read(24)
        if len(global_header) < 24:
            return {"error": "Invalid PCAP file header"}

        magic = global_header[:4]
        endian = '>' if magic == b'\xa1\xb2\xc3\xd4' else '<'

        frame_num = 0
        while True:
            pcap_hdr = f.read(16)
            if len(pcap_hdr) < 16:
                break
            
            frame_num += 1
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f'{endian}IIII', pcap_hdr)
            packet_data = f.read(incl_len)

            if len(packet_data) < 34:  # Minimum length for Ethernet + IPv4
                continue

            # Parse IPv4 Header (Skip 14-byte Ethernet Header)
            ip_hdr = packet_data[14:34]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_hdr)
            src_ip = socket.inet_ntoa(iph[8])
            dst_ip = socket.inet_ntoa(iph[9])
            protocol = iph[6]

            geo = get_ip_region(src_ip)
            
            # TCP Protocol Inspection
            if protocol == 6 and len(packet_data) >= 54:
                tcp_hdr = packet_data[34:54]
                tcph = struct.unpack('!HHLLBBHHH', tcp_hdr)
                src_port = tcph[0]
                dst_port = tcph[1]
                flags = tcph[5]

                # 1. Track Port Scans (>15 unique ports)
                if src_ip not in ip_port_map:
                    ip_port_map[src_ip] = set()
                ip_port_map[src_ip].add(dst_port)

                # 2. Track SYN Floods (SYN=0x02, ACK=0x10)
                if (flags & 0x02) and not (flags & 0x10):
                    ip_syn_count[src_ip] = ip_syn_count.get(src_ip, 0) + 1

                # 3. Inspect Payload for Unencrypted Credentials
                payload = packet_data[54:]
                if b'password=' in payload.lower() or b'passwd=' in payload.lower() or b'user=' in payload.lower():
                    try:
                        decoded = payload.decode('utf-8', errors='ignore')
                        cleartext_creds.append({
                            "frame": frame_num,
                            "srcIp": src_ip,
                            "dstIp": dst_ip,
                            "region": geo["region"],
                            "country": geo["country"],
                            "snippet": decoded[:120]
                        })
                    except Exception:
                        pass

    # Aggregating Regional Threat Intelligence
    detected_threats = []
    top_threat_ip = "N/A"
    top_threat_region = "None Detected"
    top_threat_country = "None"
    primary_threat = "Clean Traffic Stream"

    # Evaluate Port Scans
    for ip, ports in ip_port_map.items():
        if len(ports) > 15:
            geo = get_ip_region(ip)
            regional_summary[geo["region"]] = regional_summary.get(geo["region"], 0) + 1
            detected_threats.append({
                "type": "Port Scanning Attack",
                "srcIp": ip,
                "region": geo["region"],
                "country": geo["country"],
                "details": f"Probed {len(ports)} unique target ports"
            })
            top_threat_ip = ip
            top_threat_region = geo["region"]
            top_threat_country = geo["country"]
            primary_threat = "Reconnaissance Port Scan"

    # Evaluate SYN Floods
    for ip, syn_cnt in ip_syn_count.items():
        if syn_cnt > 20:
            geo = get_ip_region(ip)
            regional_summary[geo["region"]] = regional_summary.get(geo["region"], 0) + 1
            detected_threats.append({
                "type": "TCP SYN Volumetric Flood",
                "srcIp": ip,
                "region": geo["region"],
                "country": geo["country"],
                "details": f"Sent {syn_cnt} unacknowledged SYN frames"
            })
            top_threat_ip = ip
            top_threat_region = geo["region"]
            top_threat_country = geo["country"]
            primary_threat = "Volumetric DoS SYN Flood"

    # Build Automated Baseline Shield Commands
    if top_threat_ip != "N/A":
        netsh_cmd = f'netsh advfirewall firewall add rule name="NetWatch Shield {top_threat_ip}" dir=in action=block remoteip={top_threat_ip}'
        iptables_cmd = f'iptables -A INPUT -s {top_threat_ip} -j DROP'
    else:
        netsh_cmd = "No active threats to isolate"
        iptables_cmd = "No active threats to isolate"

    return {
        "totalFramesAnalyzed": frame_num,
        "threatsFound": len(detected_threats),
        "primaryThreat": primary_threat,
        "topThreatIp": top_threat_ip,
        "topThreatRegion": top_threat_region,
        "topThreatCountry": top_threat_country,
        "regionalSummary": regional_summary,
        "threatDetails": detected_threats,
        "cleartextCreds": cleartext_creds,
        "remediationCmdNetsh": netsh_cmd,
        "remediationCmdIptables": iptables_cmd
    }


if __name__ == "__main__":
    if len(sys.argv) > 1:
        pcap_file = sys.argv[1]
        results = parse_pcap(pcap_file)
        print(json.dumps(results, indent=2))
    else:
        print(json.dumps({"error": "No PCAP file provided"}))
