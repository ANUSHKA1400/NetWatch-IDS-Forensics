import socket
import struct
import ipaddress
import re

class PacketParser:
    """Parses raw network packet bytes and extracts forensic artifacts."""

    @staticmethod
    def parse_ethernet_frame(data):
        dest_mac, src_mac, proto = struct.unpack('! 6s 6s H', data[:14])
        return socket.htons(proto), data[14:]

    @staticmethod
    def parse_ipv4_header(data):
        version_header_len = data[0]
        header_len = (version_header_len & 15) * 4
        ttl, proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
        return {
            'version': version_header_len >> 4,
            'header_len': header_len,
            'ttl': ttl,
            'protocol': proto,
            'src_ip': str(ipaddress.IPv4Address(src)),
            'dest_ip': str(ipaddress.IPv4Address(target)),
            'payload': data[header_len:]
        }

    @staticmethod
    def parse_tcp_header(data):
        src_port, dest_port, sequence, ack, offset_reserved_flags = struct.unpack('! H H L L H', data[:14])
        offset = (offset_reserved_flags >> 12) * 4
        flags = offset_reserved_flags & 0x01FF
        return {
            'src_port': src_port,
            'dest_port': dest_port,
            'seq': sequence,
            'ack': ack,
            'flags': {
                'SYN': bool(flags & 0x002),
                'ACK': bool(flags & 0x010),
                'FIN': bool(flags & 0x001),
                'RST': bool(flags & 0x004)
            },
            'payload': data[offset:]
        }

    @staticmethod
    def extract_http_artifacts(payload):
        """Extracts plain text HTTP credentials, user-agents, and URI paths."""
        try:
            text = payload.decode('utf-8', errors='ignore')
            artifacts = {}
            
            request_match = re.search(r'^(GET|POST|PUT|DELETE)\s+([^\s]+)\s+HTTP', text)
            if request_match:
                artifacts['method'] = request_match.group(1)
                artifacts['path'] = request_match.group(2)

            ua_match = re.search(r'User-Agent:\s*([^\r\n]+)', text, re.IGNORECASE)
            if ua_match:
                artifacts['user_agent'] = ua_match.group(1)

            if "password=" in text.lower() or "passwd=" in text.lower():
                artifacts['cleartext_credential_leak'] = True
                artifacts['body_snippet'] = text[:200]

            return artifacts if artifacts else None
        except Exception:
            return None