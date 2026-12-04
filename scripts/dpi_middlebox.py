#!/usr/bin/env python3
"""Stateful DPI middlebox for the netns simulator.

Inspects only the first payload-carrying packet per TCP flow. If its TLS
ClientHello carries SNI containing 'blocked.example', the flow is marked blocked
and a TCP RST is sent to the client. Every later packet of that flow is dropped.
All other flows pass. There is no TCP reassembly and no packet coalescing: this
models a flow-classifying DPI that decides once, at the first payload packet.
"""
import argparse
import sys

try:
    from netfilterqueue import NetfilterQueue
    from scapy.all import IP, TCP, Raw, send
except ImportError as exc:  # pragma: no cover - depends on host packages
    print(f"MISSING_DEPENDENCY: {exc}")
    sys.exit(2)

BLOCKED = b"blocked.example"


def sni_from_payload(payload: bytes) -> bytes:
    """Extract the first SNI extension value from a TLS ClientHello."""
    if len(payload) < 5 or payload[0] != 0x16 or payload[5] != 0x01:
        return b""
    hello = payload[9:]
    if len(hello) < 34:
        return b""
    pos = 2 + 32  # legacy_version + random
    if pos >= len(hello):
        return b""
    sid_len = hello[pos]
    pos += 1 + sid_len
    if pos + 2 > len(hello):
        return b""
    cs_len = int.from_bytes(hello[pos : pos + 2], "big")
    pos += 2 + cs_len
    if pos >= len(hello):
        return b""
    comp_len = hello[pos]
    pos += 1 + comp_len
    if pos + 2 > len(hello):
        return b""
    ext_len = int.from_bytes(hello[pos : pos + 2], "big")
    pos += 2
    end = min(pos + ext_len, len(hello))
    while pos + 4 <= end:
        ext_type = int.from_bytes(hello[pos : pos + 2], "big")
        ext_size = int.from_bytes(hello[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + ext_size > end:
            break
        if ext_type == 0:
            data = hello[pos : pos + ext_size]
            if len(data) >= 5:
                name_len = int.from_bytes(data[3:5], "big")
                return data[5 : 5 + name_len]
        pos += ext_size
    return b""


def packet_from_payload(payload: bytes) -> IP | None:
    """NetfilterQueue.get_payload() returns raw bytes starting at the IP header."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) < 20:
        return None
    try:
        return IP(bytes(payload))
    except Exception:
        return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--queue", type=int, default=0)
    args = parser.parse_args()
    flows: dict[tuple[str, int, str, int], str] = {}

    def handle(packet):
        ip = packet_from_payload(packet.get_payload())
        if ip is None or TCP not in ip or Raw not in ip:
            packet.accept()
            return
        tcp = ip[TCP]
        key = (ip.src, tcp.sport, ip.dst, tcp.dport)
        state = flows.get(key)
        if state == "blocked":
            print(f"DROP flow={key} seq={tcp.seq} (already blocked)", flush=True)
            packet.drop()
            return
        if state == "allowed":
            print(
                f"ALLOW-EXISTING flow={key} seq={tcp.seq} payload={len(bytes(ip[Raw].load))}",
                flush=True,
            )
            packet.accept()
            return
        sni = sni_from_payload(bytes(ip[Raw].load))
        if BLOCKED in sni:
            flows[key] = "blocked"
            rst = (
                IP(src=ip.dst, dst=ip.src)
                / TCP(
                    sport=tcp.dport,
                    dport=tcp.sport,
                    flags="R",
                    seq=tcp.ack,
                    ack=tcp.seq + len(bytes(ip[Raw].load)),
                )
            )
            send(rst, verbose=False)
            print(f"RESET flow={key} seq={tcp.seq} sni={sni!r}", flush=True)
            packet.drop()
            return
        flows[key] = "allowed"
        print(f"ALLOW flow={key} seq={tcp.seq} sni={sni!r}", flush=True)
        packet.accept()

    queue = NetfilterQueue()
    queue.bind(args.queue, handle)
    print(f"middlebox ready queue={args.queue}", flush=True)
    try:
        queue.run()
    except KeyboardInterrupt:
        pass
    finally:
        queue.unbind()


if __name__ == "__main__":
    main()
