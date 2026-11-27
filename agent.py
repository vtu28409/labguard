"""LabGuard lab-PC agent.

Watches new outbound TCP connections from this PC to a protected service,
reports each one to the LabGuard central server, and acts on the verdict.

DEFAULT = DRY-RUN: it only reports and prints what it WOULD block.
Real blocking needs BOTH:  --enforce  AND  the lab admin's approval phrase
(typed at startup, or set in env LABGUARD_ADMIN_APPROVAL). It also needs
administrator/root rights because it edits the local firewall.

New in this version
  * Heartbeat every --heartbeat seconds: the dashboard shows this PC as online,
    and if an admin releases the PC on the dashboard the block is lifted at once.
  * Stale firewall rules left by a crash are removed at startup (enforce mode).
  * "Server unreachable" is printed once per outage instead of on every request.

Example (dry-run):
  python agent.py --server https://your-app.onrender.com --token SECRET \
      --watch 192.168.1.50:80
  (--client defaults to this PC's hostname; the server registers it automatically.
   --server / --token / --watch can also come from env vars LABGUARD_SERVER,
   LABGUARD_AGENT_TOKEN, LABGUARD_WATCH - handy for rolling out to many PCs.)

Do NOT point --watch at the LabGuard server itself, or the agent's own
reports would be counted as requests.
"""
import argparse
import atexit
import ipaddress
import os
import platform
import random
import socket
import subprocess
import sys
import time

import psutil
import requests

APPROVAL_PHRASE = "I HAVE ADMIN PERMISSION"
RULE_NAME = "LabGuard-Block"


# ------------------------------------------------------------ firewall
class Firewall:
    """Block/unblock outbound traffic to one IP. Only used in enforce mode."""

    def __init__(self, ip):
        self.ip = ip
        self.windows = platform.system() == "Windows"
        self.active = False

    def _run(self, cmd):
        return subprocess.run(cmd, capture_output=True, text=True)

    def _delete_cmd(self):
        if self.windows:
            return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_NAME}"]
        return ["iptables", "-D", "OUTPUT", "-d", self.ip,
                "-m", "comment", "--comment", RULE_NAME, "-j", "REJECT"]

    def cleanup(self):
        """Remove rules left behind by an earlier run that was killed."""
        if self.windows:
            self._run(self._delete_cmd())
        else:
            while self._run(self._delete_cmd()).returncode == 0:
                pass

    def block(self):
        if self.active:
            return True
        if self.windows:
            r = self._run(["netsh", "advfirewall", "firewall", "add", "rule",
                           f"name={RULE_NAME}", "dir=out", "action=block",
                           f"remoteip={self.ip}"])
        else:
            r = self._run(["iptables", "-I", "OUTPUT", "-d", self.ip,
                           "-m", "comment", "--comment", RULE_NAME,
                           "-j", "REJECT"])
        self.active = r.returncode == 0
        if not self.active:
            print(f"  !! firewall block failed: {r.stderr.strip() or r.stdout.strip()}"
                  " (run as administrator/root?)")
        return self.active

    def unblock(self):
        if not self.active:
            return
        self._run(self._delete_cmd())
        self.active = False


# ------------------------------------------------------------ helpers
def parse_watch(value):
    host, _, port = value.rpartition(":")
    ip = str(ipaddress.ip_address(host))      # must be an IP address
    return ip, int(port)


def new_connections(ip, port, seen):
    """Return count of connections to ip:port not seen before."""
    current, fresh = set(), 0
    for c in psutil.net_connections(kind="tcp"):
        if not c.raddr or c.raddr.ip != ip or c.raddr.port != port:
            continue
        key = (c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port)
        current.add(key)
        if key not in seen:
            fresh += 1
    seen.intersection_update(current)
    seen.update(current)
    return fresh


def confirm_enforce():
    phrase = os.environ.get("LABGUARD_ADMIN_APPROVAL")
    if phrase is None:
        print("ENFORCE MODE will really block network access on this PC.")
        print(f'Lab admin must approve. Type exactly: {APPROVAL_PHRASE}')
        phrase = input("> ").strip()
    return phrase == APPROVAL_PHRASE


# ------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="LabGuard lab-PC agent")
    ap.add_argument("--server", default=os.environ.get("LABGUARD_SERVER"),
                    help="LabGuard server URL (or env LABGUARD_SERVER)")
    ap.add_argument("--token", default=os.environ.get("LABGUARD_AGENT_TOKEN"),
                    help="agent token (or env LABGUARD_AGENT_TOKEN)")
    ap.add_argument("--client", default=os.environ.get("LABGUARD_CLIENT") or socket.gethostname(),
                    help="this PC's name on the dashboard (default: the PC's hostname, "
                         "or env LABGUARD_CLIENT). Must be unique per PC.")
    ap.add_argument("--watch", default=os.environ.get("LABGUARD_WATCH"),
                    help="protected service ip:port (or env LABGUARD_WATCH)")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--heartbeat", type=float, default=5.0,
                    help="seconds between heartbeats to the server")
    ap.add_argument("--enforce", action="store_true",
                    help="actually block (needs admin approval + admin rights)")
    args = ap.parse_args()

    if not args.server:
        sys.exit("No server: pass --server or set LABGUARD_SERVER")
    if not args.watch:
        sys.exit("No service to watch: pass --watch ip:port or set LABGUARD_WATCH")
    if not args.token:
        sys.exit("No token: pass --token or set LABGUARD_AGENT_TOKEN")

    ip, port = parse_watch(args.watch)
    server = args.server.rstrip("/")
    headers = {"Authorization": f"Bearer {args.token}"}
    enforce = False

    if args.enforce:
        if confirm_enforce():
            enforce = True
        else:
            print("Approval not given - staying in DRY-RUN.")

    fw = Firewall(ip)
    if enforce:
        fw.cleanup()                      # remove any rule a crashed run left behind
    atexit.register(fw.unblock)           # never leave a rule behind
    mode = "ENFORCE" if enforce else "DRY-RUN (report only)"
    print(f"LabGuard agent for '{args.client}' watching {ip}:{port} - {mode}")

    server_ok = True

    def post(path, payload):
        nonlocal server_ok
        try:
            r = requests.post(server + path, json=payload, headers=headers, timeout=5)
            r.raise_for_status()
            if not server_ok:
                print("  server reachable again.")
                server_ok = True
            return r.json()
        except requests.RequestException as e:
            if server_ok:                 # print once per outage
                print(f"  server unreachable: {e}")
                server_ok = False
            return None

    seen = set()
    block_until = 0.0
    would_block_until = 0.0
    next_heartbeat = time.time() + random.uniform(0, args.heartbeat)   # spread 50 PCs out
    try:
        while True:
            fresh = new_connections(ip, port, seen)
            for _ in range(fresh):
                out = post("/api/agent/report", {"client": args.client})
                if out is None:
                    continue
                print(f"[{time.strftime('%H:%M:%S')}] {out.get('result')}")
                secs = out.get("restrict_seconds", 0)
                if secs > 0:
                    if enforce:
                        if fw.block():
                            block_until = time.time() + secs
                            print(f"  BLOCKING {ip} for {secs}s")
                    else:
                        would_block_until = time.time() + secs
                        print(f"  DRY-RUN: would block {ip} for {secs}s")

            # heartbeat: shows this PC as online and keeps the local block in
            # step with the server (e.g. an admin released the PC on the dashboard)
            if time.time() >= next_heartbeat:
                next_heartbeat = time.time() + args.heartbeat * random.uniform(0.8, 1.2)
                hb = post("/api/agent/heartbeat",
                          {"client": args.client, "mode": "enforce" if enforce else "dry-run"})
                if hb is not None:
                    left = hb.get("restrict_seconds", 0)
                    if enforce and fw.active:
                        if left <= 0:
                            fw.unblock()
                            block_until = 0.0
                            print(f"  released by server - unblocked {ip}")
                        else:
                            block_until = time.time() + left
                    elif not enforce and would_block_until and left <= 0:
                        would_block_until = 0.0
                        print("  DRY-RUN: released by server")

            # local timer is the fail-safe if the server cannot be reached
            if enforce and fw.active and time.time() >= block_until:
                fw.unblock()
                print(f"  restriction over - unblocked {ip}")
            if not enforce and would_block_until and time.time() >= would_block_until:
                would_block_until = 0.0
                print("  DRY-RUN: restriction would have ended")

            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopping agent.")


if __name__ == "__main__":
    main()
