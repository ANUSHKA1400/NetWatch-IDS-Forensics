from collections import defaultdict
import datetime

class IDSEngine:
    """Detects signature breaches, port scans, and protocol anomalies."""

    def __init__(self, port_scan_threshold=15):
        self.port_scan_threshold = port_scan_threshold
        self.ip_port_tracker = defaultdict(set)
        self.alerts = []

    def inspect_packet(self, ip_info, tcp_info, http_artifacts=None):
        src_ip = ip_info['src_ip']
        dest_ip = ip_info['dest_ip']
        dest_port = tcp_info['dest_port']

        # 1. Port Scan Anomaly Detection
        self.ip_port_tracker[src_ip].add(dest_port)
        if len(self.ip_port_tracker[src_ip]) > self.port_scan_threshold:
            self.create_alert(
                severity="HIGH",
                category="Port Scan / Reconnaissance",
                src_ip=src_ip,
                dest_ip=dest_ip,
                message=f"IP {src_ip} probed >{self.port_scan_threshold} distinct ports."
            )

        # 2. HTTP Forensic & Signature Detection
        if http_artifacts and http_artifacts.get('cleartext_credential_leak'):
            self.create_alert(
                severity="CRITICAL",
                category="Cleartext Credential Exposure",
                src_ip=src_ip,
                dest_ip=dest_ip,
                message=f"Unencrypted password transmitted in HTTP payload to {dest_ip}:{dest_port}"
            )

    def create_alert(self, severity, category, src_ip, dest_ip, message):
        alert = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "severity": severity,
            "category": category,
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "message": message
        }
        if alert not in self.alerts:
            self.alerts.append(alert)
        return alert