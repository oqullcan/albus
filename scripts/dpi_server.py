#!/usr/bin/env python3
"""Minimal TLS-listener stand-in for the DPI simulator.

It does not complete a handshake. It records the first bytes of each incoming
connection so the simulator can prove which ClientHello SNI values actually
reached the server. This is intentionally simpler than openssl s_server: in the
hosted runner tcpdump captures come back empty, while this log is reliable.
"""
import socket
import sys


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: dpi_server.py <port>", file=sys.stderr)
        sys.exit(2)
    port = int(sys.argv[1])
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(8)
    print(f"server ready port={port}", flush=True)
    try:
        while True:
            conn, addr = server.accept()
            try:
                data = conn.recv(16384)
                print(f"SNI_SEEN {addr[0]}:{addr[1]} {data.decode('latin1')!r}", flush=True)
            except OSError as exc:
                print(f"SNI_ERROR {addr[0]}:{addr[1]} {exc}", flush=True)
            finally:
                conn.close()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()


if __name__ == "__main__":
    main()
