from collections import defaultdict
import datetime

class IDSEngine:
    """Detects signature breaches, port scans, SYN floods, and protocol anomalies with detailed location forensics."""

    def __init__(self, port_scan_threshold=15, syn_flood_threshold=50, on_alert_callback=None):
        self.port_scan_threshold = port_scan_threshold
        self.syn_flood_threshold = syn_flood_threshold
        self.ip_port_tracker = defaultdict(set)
        self.syn_packet_counter = defaultdict(int)
        self.port_scan_alerted = set()
        self.syn_flood_alerted = set()
        self.alerts = []
        self.on_alert_callback = on_alert_callback  # Real-time WebSocket/HTTP dispatcher callback

    def inspect_packet(self, ip_info, tcp_info, http_artifacts=None):
        src_ip = ip_info['src_ip']
        dest_ip = ip_info['dest_ip']
        src_port = tcp_info.get('src_port', 'N/A')
        dest_port = tcp_info.get('dest_port', 'N/A')
        frame_num = ip_info.get('frame_num', 'Live')
        flags = tcp_info.get('flags', '')

        # 1. Port Scan Anomaly Detection
        self.ip_port_tracker[src_ip].add(dest_port)
        if len(self.ip_port_tracker[src_ip]) > self.port_scan_threshold and src_ip not in self.port_scan_alerted:
            self.port_scan_alerted.add(src_ip)
            
            location_info = {
                "frame_number": frame_num,
                "protocol": "TCP",
                "src_port": src_port,
                "dest_port": dest_port,
                "details": f"Probed {len(self.ip_port_tracker[src_ip])} distinct destination ports."
            }
            
            self.create_alert(
                severity="HIGH",
                category="Port Scan / Reconnaissance",
                src_ip=src_ip,
                dest_ip=dest_ip,
                message=f"Reconnaissance detected: Host {src_ip} probed >{self.port_scan_threshold} unique ports.",
                location=location_info
            )

        # 2. TCP SYN Flood Anomaly Detection
        if flags == 'S' or 'SYN' in str(flags):
            self.syn_packet_counter[src_ip] += 1
            if self.syn_packet_counter[src_ip] > self.syn_flood_threshold and src_ip not in self.syn_flood_alerted:
                self.syn_flood_alerted.add(src_ip)
                
                location_info = {
                    "frame_number": frame_num,
                    "protocol": "TCP SYN",
                    "src_port": src_port,
                    "dest_port": dest_port,
                    "details": f"Exceeded threshold with {self.syn_packet_counter[src_ip]} SYN packets."
                }
                
                self.create_alert(
                    severity="CRITICAL",
                    category="TCP SYN Flood DoS",
                    src_ip=src_ip,
                    dest_ip=dest_ip,
                    message=f"DoS Threat: Host {src_ip} initiated potential SYN Flood (> {self.syn_flood_threshold} SYN requests).",
                    location=location_info
                )

        # 3. Cleartext Credential & HTTP Forensic Detection
        if http_artifacts and http_artifacts.get('cleartext_credential_leak'):
            uri = http_artifacts.get('uri', '')
            method = http_artifacts.get('method', 'POST')
            body_snippet = http_artifacts.get('body_snippet', 'Unencrypted credentials present in payload')

            endpoint_str = f"{method} {uri}".strip() if uri else method

            location_info = {
                "frame_number": frame_num,
                "protocol": "HTTP / TCP",
                "src_port": src_port,
                "dest_port": dest_port,
                "endpoint": endpoint_str,
                "evidence_snippet": body_snippet
            }

            endpoint_display = f" ({endpoint_str})" if endpoint_str else ""
            
            self.create_alert(
                severity="CRITICAL",
                category="Cleartext Credential Exposure",
                src_ip=src_ip,
                dest_ip=dest_ip,
                message=f"Unencrypted password payload transmitted in Packet Frame #{frame_num} to {dest_ip}:{dest_port}{endpoint_display}",
                location=location_info
            )

    def create_alert(self, severity, category, src_ip, dest_ip, message, location=None):
        alert = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "severity": severity,
            "category": category,
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "message": message,
            "location": location or {},
            "remediation_rule": f"sudo iptables -A INPUT -s {src_ip} -j DROP"
        }
        
        if alert not in self.alerts:
            self.alerts.append(alert)
            # Dispatch real-time alert via callback if attached
            if self.on_alert_callback:
                try:
                    self.on_alert_callback(alert)
                except Exception as err:
                    print(f"[-] Alert Callback Error: {err}")

        return alert