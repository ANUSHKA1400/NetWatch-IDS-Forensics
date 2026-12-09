import os
import struct

def create_sample_pcap(filename="pcaps/sample_attack.pcap"):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    # Global PCAP Header (24 bytes)
    pcap_hdr = struct.pack('I HH I III', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)

    # Simulated raw packet: Ethernet + IPv4 + TCP + HTTP payload with cleartext password
    eth_hdr = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00' # IPv4
    ip_hdr = b'\x45\x00\x00\x50\x12\x34\x00\x00\x40\x06\x00\x00\xc0\xa8\x01\x69\x0a\x00\x00\x01' # TCP
    tcp_hdr = b'\xd4\x31\x00\x50\x00\x00\x00\x01\x00\x00\x00\x00\x50\x18\x04\x00\x00\x00\x00\x00' # Port 80
    payload = b'POST /login HTTP/1.1\r\nHost: target.local\r\nUser-Agent: Mozilla/5.0\r\n\r\nusername=admin&password=SuperSecret123!'

    packet_data = eth_hdr + ip_hdr + tcp_hdr + payload
    pkt_hdr = struct.pack('IIII', 1600000000, 0, len(packet_data), len(packet_data))

    with open(filename, 'wb') as f:
        f.write(pcap_hdr)
        f.write(pkt_hdr + packet_data)

    print(f"[+] Created sample attack PCAP: {filename}")

if __name__ == "__main__":
    create_sample_pcap()