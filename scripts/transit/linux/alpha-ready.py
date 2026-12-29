"""Verify one Alpha peer on a pair of already authenticated Linux TUNs."""

import argparse
import ipaddress
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

NFT = "/usr/sbin/nft"
READY = "inet alpha_transit ready4"
STAMP = struct.Struct("!Q")


def worker(primary, fast, peer):
    # All packet parsing runs without process capabilities or nft access.
    caps = Path("/proc/self/status").read_text().split("CapEff:")[1].split()[0]
    if os.geteuid() == 0 or int(caps, 16):
        raise SystemExit("worker still privileged")
    token = None
    issued = 0.0
    print("worker started without capabilities", file=sys.stderr, flush=True)
    while True:
        for sock in select.select([fast, primary], [], [])[0]:
            data, sender = sock.recvfrom(33)
            if sender != peer:
                continue
            now = time.monotonic()
            if data == b"\x01" and (not issued or now - issued >= 3):
                token = secrets.token_bytes(32)
                issued = now
                try:
                    fast.sendto(token, peer)
                except OSError:
                    token = None
            elif (
                sock is fast
                and token is not None
                and now - issued < 3
                and secrets.compare_digest(data, token)
            ):
                token = None
                os.write(1, STAMP.pack(time.monotonic_ns()))


def bind(args, dev, mark=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
    if mark:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    sock.bind((str(args.server), args.server_port))
    return sock


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--client", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--primary", default="pa-up")
    parser.add_argument("--fast", default="axfast")
    parser.add_argument("--server-port", type=int, default=25689)
    parser.add_argument("--client-port", type=int, default=25687)
    parser.add_argument("--mark", type=lambda value: int(value, 0), default=0x10000000)
    args = parser.parse_args()
    if os.geteuid() == 0 or not args.server.is_global or args.server.is_multicast:
        parser.error("non-root service and a unicast public local IPv4 required")
    if args.primary == args.fast or not args.mark or not 0 < args.client_port < 65536:
        parser.error("expected separate TUNs, valid port and nonzero route mark")
    if not 0 < args.server_port < 65536 or args.client.is_unspecified:
        parser.error("invalid client or listener")
    # The set belongs exclusively to this single peer. A batch is atomic.
    clear = f"flush set {READY}\n".encode()
    renew = clear + f"add element {READY} {{ {args.client} timeout 12s }}\n".encode()
    with bind(args, args.primary) as plain, bind(args, args.fast, args.mark) as fast:
        subprocess.run([NFT, "-f", "-"], input=clear, timeout=2, check=True)
        cmd = [
            "/usr/bin/setpriv",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
            "--pdeathsig",
            "TERM",
            sys.executable,
            "-IB",
            __file__,
            "receive",
            str(plain.fileno()),
            str(fast.fileno()),
            str(args.client),
            str(args.client_port),
        ]
        with subprocess.Popen(
            cmd, stdout=subprocess.PIPE, pass_fds=(plain.fileno(), fast.fileno())
        ) as child:
            reported = False
            try:
                while True:
                    msg = child.stdout.read(STAMP.size)
                    if not msg:
                        raise SystemExit("packet worker stopped")
                    age = time.monotonic_ns() - STAMP.unpack(msg)[0]
                    if 0 <= age < 1_000_000_000:
                        subprocess.run(
                            [NFT, "-f", "-"], input=renew, timeout=2, check=True
                        )
                        if not reported:
                            print("P1 confirmed", flush=True)
                            reported = True
            finally:
                child.terminate()


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "receive":
        worker(
            socket.socket(fileno=int(sys.argv[2])),
            socket.socket(fileno=int(sys.argv[3])),
            (sys.argv[4], int(sys.argv[5])),
        )
    else:
        main()
