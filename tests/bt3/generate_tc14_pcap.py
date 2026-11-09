"""Create TEST/BT3/TC14/input.pcap: the PDF's directory-traversal example.

TCP 10.0.0.5:52133 -> 192.168.1.20:80: SYN, SYN/ACK, ACK, then an HTTP request
containing "../". Fixed timestamps keep the file reproducible.
"""

from pathlib import Path

from scapy.all import Ether, IP, Raw, TCP, wrpcap


OUTPUT = Path(__file__).resolve().parents[2] / "TEST" / "BT3" / "TC14" / "input.pcap"
START = 1_793_100_000  # 2026-10-27T11:20:00Z
REQUEST = b"GET /static/../../etc/passwd HTTP/1.1\r\nHost: web.test\r\n\r\n"


def tcp(src, sport, dst, dport, flags, seq, ack, payload=b""):
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    return packet / Raw(payload) if payload else packet


def packets():
    client, server = ("10.0.0.5", 52133), ("192.168.1.20", 80)
    result = [
        tcp(*client, *server, "S", 1000, 0),
        tcp(*server, *client, "SA", 5000, 1001),
        tcp(*client, *server, "A", 1001, 5001),
        tcp(*client, *server, "PA", 1001, 5001, REQUEST),
    ]
    for index, packet in enumerate(result):
        packet.time = START + index
    return result


if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(OUTPUT), packets())
    print(f"Created {OUTPUT.relative_to(OUTPUT.parents[3])} with {len(packets())} packets")
