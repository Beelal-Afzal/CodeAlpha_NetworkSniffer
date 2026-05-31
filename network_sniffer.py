"""
Basic Network Sniffer — CodeAlpha Cybersecurity Internship
Task 1: Capture and analyze network traffic packets
Author: Bilal | National Textile University
"""

import socket
import struct
import textwrap
import sys
import datetime

# ─────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────
TAB1 = '\t - '
TAB2 = '\t\t - '
DATA_TAB = '\t\t\t\t'

PROTOCOL_MAP = {
    1:  'ICMP',
    6:  'TCP',
    17: 'UDP',
}

# ─────────────────────────────────────────────────────────────
# ETHERNET FRAME PARSER
# ─────────────────────────────────────────────────────────────
def parse_ethernet(raw_data):
    """Parse raw Ethernet frame and return MAC addresses, protocol, and payload."""
    dest_mac, src_mac, proto = struct.unpack('! 6s 6s H', raw_data[:14])
    return (
        format_mac(dest_mac),
        format_mac(src_mac),
        socket.htons(proto),
        raw_data[14:]
    )

def format_mac(mac_bytes):
    """Convert bytes to human-readable MAC address."""
    return ':'.join(f'{b:02x}' for b in mac_bytes).upper()

# ─────────────────────────────────────────────────────────────
# IPv4 PACKET PARSER
# ─────────────────────────────────────────────────────────────
def parse_ipv4(raw_data):
    """Parse IPv4 packet header."""
    version_header_len = raw_data[0]
    header_len = (version_header_len & 15) * 4
    ttl, proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', raw_data[:20])
    return (
        ttl,
        proto,
        format_ip(src),
        format_ip(target),
        raw_data[header_len:]
    )

def format_ip(ip_bytes):
    return '.'.join(map(str, ip_bytes))

# ─────────────────────────────────────────────────────────────
# TRANSPORT LAYER PARSERS
# ─────────────────────────────────────────────────────────────
def parse_tcp(raw_data):
    """Parse TCP segment."""
    src_port, dest_port, sequence, ack, offset_reserved_flags = struct.unpack(
        '! H H L L H', raw_data[:14]
    )
    offset = (offset_reserved_flags >> 12) * 4
    flag_urg = (offset_reserved_flags & 32) >> 5
    flag_ack = (offset_reserved_flags & 16) >> 4
    flag_psh = (offset_reserved_flags & 8) >> 3
    flag_rst = (offset_reserved_flags & 4) >> 2
    flag_syn = (offset_reserved_flags & 2) >> 1
    flag_fin = offset_reserved_flags & 1
    return {
        'src_port':  src_port,
        'dest_port': dest_port,
        'sequence':  sequence,
        'ack':       ack,
        'flags': {
            'URG': flag_urg, 'ACK': flag_ack, 'PSH': flag_psh,
            'RST': flag_rst, 'SYN': flag_syn, 'FIN': flag_fin
        },
        'data': raw_data[offset:]
    }

def parse_udp(raw_data):
    """Parse UDP datagram."""
    src_port, dest_port, length = struct.unpack('! H H 2x H', raw_data[:8])
    return {
        'src_port':  src_port,
        'dest_port': dest_port,
        'length':    length,
        'data':      raw_data[8:]
    }

def parse_icmp(raw_data):
    """Parse ICMP packet."""
    icmp_type, code, checksum = struct.unpack('! B B H', raw_data[:4])
    return {
        'type':     icmp_type,
        'code':     code,
        'checksum': checksum,
        'data':     raw_data[4:]
    }

# ─────────────────────────────────────────────────────────────
# DISPLAY HELPERS
# ─────────────────────────────────────────────────────────────
def format_data(prefix, string, size=80):
    """Wrap and indent long data strings."""
    size -= len(prefix)
    if isinstance(string, bytes):
        string = ''.join(
            r'\x{:02x}'.format(b) if (b < 32 or b > 126) else chr(b)
            for b in string
        )
    return '\n'.join(
        [prefix + line for line in textwrap.wrap(string, size)]
    )

def separator():
    print('=' * 70)

def timestamp():
    return datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')

# ─────────────────────────────────────────────────────────────
# PACKET STATS TRACKER
# ─────────────────────────────────────────────────────────────
class PacketStats:
    def __init__(self):
        self.total = 0
        self.counts = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'OTHER': 0}

    def record(self, proto_name):
        self.total += 1
        if proto_name in self.counts:
            self.counts[proto_name] += 1
        else:
            self.counts['OTHER'] += 1

    def display(self):
        print("\n" + "=" * 70)
        print("  PACKET CAPTURE SUMMARY")
        print("=" * 70)
        print(f"  Total Packets Captured : {self.total}")
        for proto, count in self.counts.items():
            pct = (count / self.total * 100) if self.total else 0
            bar = '█' * int(pct / 5)
            print(f"  {proto:<8}: {count:>5} packets  ({pct:5.1f}%)  {bar}")
        print("=" * 70)

# ─────────────────────────────────────────────────────────────
# MAIN SNIFFER LOOP
# ─────────────────────────────────────────────────────────────
def main():
    packet_count = 0
    max_packets  = 50   # change to 0 for unlimited
    stats = PacketStats()

    print("=" * 70)
    print("   CODEALPHA — BASIC NETWORK SNIFFER")
    print(f"   Started : {timestamp()}")
    print(f"   Capturing up to {max_packets} packets  (Ctrl+C to stop early)")
    print("=" * 70)

    try:
        # AF_PACKET captures all packets at the Ethernet level (Linux only)
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except PermissionError:
        print("\n[ERROR] Root/admin privileges required.")
        print("        Run with: sudo python3 network_sniffer.py")
        sys.exit(1)
    except OSError:
        # Fallback for non-Linux systems (Windows / macOS)
        print("[INFO] AF_PACKET not available. Falling back to TCP raw socket.")
        try:
            conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            conn.bind(("", 0))
        except PermissionError:
            print("[ERROR] Administrator privileges required on this OS.")
            sys.exit(1)

    try:
        while True:
            raw_data, addr = conn.recvfrom(65536)
            packet_count += 1

            separator()
            print(f"  Packet #{packet_count}  |  {timestamp()}")

            # ── Ethernet ──────────────────────────────────────
            try:
                dest_mac, src_mac, eth_proto, ip_data = parse_ethernet(raw_data)
                print(f"  [ETHERNET]")
                print(f"{TAB1}Dest MAC   : {dest_mac}")
                print(f"{TAB1}Source MAC : {src_mac}")
                print(f"{TAB1}Protocol   : {eth_proto}")
            except Exception:
                ip_data = raw_data  # fallback if not Ethernet

            # ── IPv4 ──────────────────────────────────────────
            if eth_proto == 8:   # IPv4
                ttl, proto, src_ip, target_ip, transport_data = parse_ipv4(ip_data)
                proto_name = PROTOCOL_MAP.get(proto, f'OTHER({proto})')
                stats.record(proto_name)

                print(f"  [IPv4]")
                print(f"{TAB1}Source IP  : {src_ip}")
                print(f"{TAB1}Target IP  : {target_ip}")
                print(f"{TAB1}Protocol   : {proto_name}  |  TTL: {ttl}")

                # ── TCP ───────────────────────────────────────
                if proto == 6:
                    tcp = parse_tcp(transport_data)
                    active_flags = [f for f, v in tcp['flags'].items() if v]
                    print(f"  [TCP]")
                    print(f"{TAB1}Src Port   : {tcp['src_port']}")
                    print(f"{TAB1}Dest Port  : {tcp['dest_port']}")
                    print(f"{TAB1}Sequence   : {tcp['sequence']}")
                    print(f"{TAB1}ACK        : {tcp['ack']}")
                    print(f"{TAB1}Flags      : {', '.join(active_flags) if active_flags else 'None'}")
                    if tcp['data']:
                        print(f"  [TCP DATA]")
                        print(format_data(DATA_TAB, tcp['data']))

                # ── UDP ───────────────────────────────────────
                elif proto == 17:
                    udp = parse_udp(transport_data)
                    print(f"  [UDP]")
                    print(f"{TAB1}Src Port   : {udp['src_port']}")
                    print(f"{TAB1}Dest Port  : {udp['dest_port']}")
                    print(f"{TAB1}Length     : {udp['length']} bytes")
                    if udp['data']:
                        print(f"  [UDP DATA]")
                        print(format_data(DATA_TAB, udp['data']))

                # ── ICMP ──────────────────────────────────────
                elif proto == 1:
                    icmp = parse_icmp(transport_data)
                    print(f"  [ICMP]")
                    print(f"{TAB1}Type       : {icmp['type']}")
                    print(f"{TAB1}Code       : {icmp['code']}")
                    print(f"{TAB1}Checksum   : {icmp['checksum']}")

            else:
                stats.record('OTHER')

            if max_packets and packet_count >= max_packets:
                print(f"\n[INFO] Reached {max_packets}-packet limit. Stopping.")
                break

    except KeyboardInterrupt:
        print("\n[INFO] Capture stopped by user.")
    finally:
        conn.close()
        stats.display()


if __name__ == '__main__':
    main()
