"""Simulated attacks against the local lab gateway: python attack.py [scan|poll|write|malformed|badfc|all]"""
import argparse
import random
import socket
import struct
import time

# (function code, address, count or value); each list is one connection
ATTACKS = {
    "scan": [(3, 0, 1), (3, 1, 1)],
    "poll": [(3, 0, 4), (3, 0, 4)],
    "write": [(6, 3, 0)],        # try to switch the pump off
    "malformed": [(3, 100, 1)],  # read outside the register map
    "badfc": [(0x41, 0, 1)],     # last on purpose: raises the shared risk score past the threshold
}


def attack(name, port):
    # a non-127.0.0.1 source is untrusted by the gateway and has no history there (Linux loopback)
    source = f"127.0.0.{random.randint(2, 254)}"
    print(f"\n[{name}] from {source}")
    with socket.create_connection(("127.0.0.1", port), timeout=3, source_address=(source, 0)) as s:
        for tx, (fc, address, value) in enumerate(ATTACKS[name], 1):
            s.sendall(struct.pack(">HHHBBHH", tx, 0, 6, 1, fc, address, value))
            print(f"  sent fc={fc} addr={address} data={value} -> reply {s.recv(1024)[7:].hex(' ')}")
            time.sleep(0.5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", nargs="?", default="all", choices=[*ATTACKS, "all"])
    parser.add_argument("--port", type=int, default=5020)
    args = parser.parse_args()
    for name in ATTACKS if args.name == "all" else [args.name]:
        try:
            attack(name, args.port)
        except OSError as error:
            raise SystemExit(f"  failed: {error}. Is `python cli.py` running?")
        time.sleep(0.5)
