"""One-command dashboard: python cli.py  |  test read: python cli.py read"""
import argparse
import os
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

ROOT = Path(__file__).resolve().parent
REASON = "Redirecting to Honeypot due to "
lock = threading.Lock()


class Traffic:
    """Turns the gateway's printed lines into one row per request."""

    def __init__(self):
        self.rows = deque(maxlen=12)
        self.fields = {}
        self.redirected = self.echo = False

    def feed(self, line):
        if line.startswith("Client Connected"):
            self.redirected = self.echo = False
        elif REASON in line and self.rows:
            self.redirected = self.echo = True  # the gateway reprints this request next
            self.rows[-1].update(route="HONEYPOT", reason=line.split(REASON)[1].rstrip("."))
        elif ":" in line:
            key, value = (part.strip() for part in line.split(":", 1))
            self.fields[key] = value
            if key in ("Count", "Value"):
                if self.echo:
                    self.echo = False
                    return
                self.rows.append({
                    "time": time.strftime("%H:%M:%S"),
                    "tx": self.fields.get("Transaction ID", "?"),
                    "fc": self.fields.get("Function code", "?"),
                    "addr": self.fields.get("Address", "?"),
                    "data": f"{key.lower()} {value}",
                    "route": "HONEYPOT" if self.redirected else "REAL",
                    "reason": "",
                })


class Service:
    def __init__(self, name, args, on_line=None):
        self.name = name
        self.log = deque(maxlen=4)
        self.reading = ""
        self.on_line = on_line
        self.proc = subprocess.Popen(
            [sys.executable, "-u", *args], cwd=ROOT, text=True, encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            with lock:
                if line.startswith("Temp:"):
                    self.reading = line
                elif line.strip("-"):  # skip blank and separator lines
                    self.log.append(line)
                    if self.on_line:
                        self.on_line(line)


def render(services, traffic, port):
    with lock:
        status = Table(expand=True)
        for column in ("Service", "State", "Latest"):
            status.add_column(column, ratio=1 if column == "Latest" else None)
        for s in services:
            up = s.proc.poll() is None
            status.add_row(
                s.name,
                Text("running" if up else "stopped", "green" if up else "bold red"),
                Text(s.reading or (s.log[-1] if s.log else "starting...")),
            )

        table = Table(expand=True, title=f"Traffic through gateway :{port}")
        for column in ("Time", "TX", "FC", "Addr", "Data", "Route", "Reason"):
            table.add_column(column)
        for r in traffic.rows:
            table.add_row(r["time"], r["tx"], r["fc"], r["addr"], r["data"],
                          Text(r["route"], "bold red" if r["route"] == "HONEYPOT" else "green"),
                          r["reason"])

        parts = [Panel("Deception-based ICS honeypot  ·  Ctrl+C to stop", style="bold cyan"),
                 status, table]
        for s in services:
            if s.proc.poll() is not None:
                parts.append(Panel(Text("\n".join(s.log)), title=f"{s.name} stopped", style="red"))
        return Group(*parts)


def run(port):
    traffic = Traffic()
    gateway = ("import sys; sys.path.insert(0, 'gateway'); import proxy; "
               f"proxy.port = {port}; proxy.startProxy()")
    services = []
    try:
        services.append(Service("Real PLC :1502", ["main.py"]))
        services.append(Service("Fake PLC :2502", ["honeypot/fake_plc.py"]))
        services.append(Service(f"Gateway :{port}", ["-c", gateway], traffic.feed))
        with Live(get_renderable=lambda: render(services, traffic, port), refresh_per_second=4):
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for s in services:
            s.proc.terminate()
        for s in services:
            s.proc.wait()


def read(host, port):
    from pymodbus.client import ModbusTcpClient

    console = Console()
    client = ModbusTcpClient(host, port=port, timeout=3, retries=0)
    try:
        if not client.connect():
            sys.exit(f"Cannot connect to {host}:{port}. Is `python cli.py` running?")
        result = client.read_holding_registers(address=0, count=4, slave=1)
        if result.isError():
            sys.exit(f"Modbus error: {result}")
        table = Table("Temperature", "Pressure", "Level", "Pump")
        table.add_row(*map(str, result.registers))
        console.print(table)
    finally:
        client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ICS honeypot CLI")
    parser.add_argument("command", nargs="?", choices=["run", "read"], default="run")
    parser.add_argument("--port", type=int, default=5020,
                        help="gateway port (default 5020; 502 needs root)")
    parser.add_argument("--host", default="127.0.0.1", help="gateway host for `read`")
    args = parser.parse_args()
    run(args.port) if args.command == "run" else read(args.host, args.port)
