"""Create TEST/BT3/TC08/input.pcap: three TCP flows for flow:to_server,established.

Flow A: full session 10.0.0.5:52133 <-> 192.168.1.20:80 (handshake, HTTP request,
HTTP response, FIN close). Flow B: capture starts mid-connection with an HTTP
request (role known, establishment unknown). Flow C: mid-connection non-HTTP
bytes (role unknown). Fixed timestamps keep the file reproducible.
"""

from pathlib import Path

from scapy.all import Ether, IP, Raw, TCP, wrpcap


OUTPUT = Path(__file__).resolve().parents[2] / "TEST" / "BT3" / "TC08" / "input.pcap"
START = 1_793_000_000  # 2026-10-26T07:33:20Z; any fixed value works.

REQUEST = b"GET /admin HTTP/1.1\r\nHost: web.test\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
LOGIN = b"GET /login HTTP/1.1\r\nHost: web.test\r\n\r\n"


def tcp(src, sport, dst, dport, flags, seq, ack, payload=b""):
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    return packet / Raw(payload) if payload else packet


def packets():
    c, s = ("10.0.0.5", 52133), ("192.168.1.20", 80)
    flow_a = [
        tcp(*c, *s, "S", 1000, 0),
        tcp(*s, *c, "SA", 5000, 1001),
        tcp(*c, *s, "A", 1001, 5001),
        tcp(*c, *s, "PA", 1001, 5001, REQUEST),
        tcp(*s, *c, "PA", 5001, 1001 + len(REQUEST), RESPONSE),
        tcp(*c, *s, "FA", 1001 + len(REQUEST), 5001 + len(RESPONSE)),
        tcp(*s, *c, "A", 5001 + len(RESPONSE), 1002 + len(REQUEST)),
        tcp(*s, *c, "FA", 5001 + len(RESPONSE), 1002 + len(REQUEST)),
        tcp(*c, *s, "A", 1002 + len(REQUEST), 5002 + len(RESPONSE)),
    ]
    b_client = ("10.0.0.6", 40000)
    flow_b = [
        tcp(*b_client, *s, "PA", 7000, 9000, LOGIN),
        tcp(*s, *b_client, "A", 9000, 7000 + len(LOGIN)),
    ]
    flow_c = [tcp("10.0.0.7", 41000, "192.168.1.30", 9000, "PA", 100, 200, b"\x01\x02hello")]
    result = flow_a + flow_b + flow_c
    for index, packet in enumerate(result):
        packet.time = START + index
    return result


if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(OUTPUT), packets())
    print(f"Created {OUTPUT.relative_to(OUTPUT.parents[3])} with {len(packets())} packets")
