import sys
import json
import urllib.request
from scapy.all import sniff, IP, TCP, Raw
from ids_engine import IDSEngine

# Central Node.js Server Webhook Endpoint
SERVER_URL = "http://localhost:5000/api/live-alert"

def send_alert_to_backend(alert):
    """Sends live-detected threat alerts directly to the Node.js backend."""
    try:
        data = json.dumps(alert).encode('utf-8')
        req = urllib.request.Request(
            SERVER_URL, 
            data=data, 
            headers={'Content-Type': 'application/json'}
        )
        with urllib.request.urlopen(req) as response:
            print(f"[+] Alert Dispatched to SOC Dashboard: {alert['category']} from {alert['src_ip']}")
    except Exception as err:
        print(f"[-] Failed to dispatch alert to backend: {err}")

# Initialize IDSEngine with real-time alert callback
engine = IDSEngine(
    port_scan_threshold=15, 
    syn_flood_threshold=50, 
    on_alert_callback=send_alert_to_backend
)

packet_counter = 0

def process_live_packet(packet):
    """Callback function executed on every intercepted raw packet."""
    global packet_counter
    packet_counter += 1

    if not packet.haslayer(IP):
        return

    ip_info = {
        'src_ip': packet[IP].src,
        'dest_ip': packet[IP].dst,
        'frame_num': f"Live-{packet_counter}"
    }

    tcp_info = {}
    if packet.haslayer(TCP):
        tcp_info = {
            'src_port': packet[TCP].sport,
            'dest_port': packet[TCP].dport,
            'flags': str(packet[TCP].flags)
        }

    http_artifacts = None
    if packet.haslayer(Raw):
        try:
            payload = packet[Raw].load.decode('utf-8', errors='ignore')
            
            # Inspect payload for potential HTTP cleartext credentials
            if any(kw in payload.upper() for kw in ['POST', 'GET', 'LOGIN', 'PASS', 'USER']):
                is_credential_leak = any(
                    k in payload.lower() 
                    for k in ['password=', 'pass=', 'pwd=', 'user=', 'username=']
                )
                
                # Extract basic method and target URI
                first_line = payload.split('\r\n')[0] if '\r\n' in payload else payload.split('\n')[0]
                parts = first_line.split(' ')
                method = parts[0] if len(parts) > 0 else 'POST'
                uri = parts[1] if len(parts) > 1 else '/'

                http_artifacts = {
                    'cleartext_credential_leak': is_credential_leak,
                    'method': method,
                    'uri': uri,
                    'body_snippet': payload[:100].strip()
                }
        except Exception:
            pass

    # Inspect packet through the rule engine
    engine.inspect_packet(ip_info, tcp_info, http_artifacts)

def start_sniffer(interface=None):
    print("=" * 65)
    print(" 🛡️  NETWATCH LIVE PACKET SNIFFING AGENT ACTIVE")
    print(" Monitoring live network traffic in real time...")
    print(" Press Ctrl+C to stop the agent.")
    print("=" * 65)

    # Sniff packets off the specified interface (or default active NIC if None)
    sniff(iface=interface, prn=process_live_packet, store=0)

if __name__ == '__main__':
    # Usage: python live_sniffer.py [interface_name]
    iface = sys.argv[1] if len(sys.argv) > 1 else None
    start_sniffer(iface)