#!/usr/bin/env python3
"""Standalone opt-in QA launcher. It never installs or changes system services."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

def ip_rows(*args):
    return json.loads(subprocess.check_output(["ip", "-j", *args], text=True, timeout=5))

def route_info(remote, routes, neighbors):
    if len(routes) != 1:
        raise ValueError("Expected one IPv4 route to the lab peer.")
    r = routes[0]
    dev = r.get("dev", "")
    local = str(ipaddress.IPv4Address(r.get("prefsrc") or r.get("src")))
    hop = str(ipaddress.IPv4Address(r.get("gateway", remote)))
    if not dev or dev == "lo" or local == remote:
        raise ValueError("No distinct Ethernet peer route.")
    good = []
    for n in neighbors:
        states = n.get("state", [])
        if isinstance(states, str):
            states = [states]
        if n.get("dst") == hop and n.get("dev") == dev and not set(states) & {"FAILED", "INCOMPLETE", "NOARP"}:
            mac = n.get("lladdr", "")
            if re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", mac) and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1:
                good.append(mac.lower())
    if len(set(good)) != 1:
        raise ValueError("No unique resolved unicast next-hop neighbor; no network settings changed.")
    return dev, local, good[0]

def copy_config(c, remote, local):
    eps = c.get("endpoints", [])
    if c.get("mode") != "tcp" or len(eps) != 1 or eps[0].get("transport") != "mekrov-tcp" or not c.get("noisePublic"):
        raise ValueError("Requires one existing Noise-enabled Mekrov TCP profile.")
    host, _, port = eps[0].get("address", "").rpartition(":")
    host = str(ipaddress.IPv4Address(host))
    if not 1 <= int(port) <= 65535:
        raise ValueError("Invalid carrier port.")
    if c.get("role") not in {"server", "client"}:
        raise ValueError("Invalid role.")
    if c["role"] == "client" and host != remote:
        raise ValueError("Remote address does not match the paired endpoint.")
    if c["role"] == "server" and host != local:
        raise ValueError("The server endpoint is not its local address; NAT not supported in this lab.")
    result = dict(c, packetCarrier="raw-ethernet-lab")
    if result["role"] == "server":
        result["listenHost"] = local
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("name", help="Existing isolated Mekrov profile name")
    p.add_argument("remote", help="Exact IPv4 address of the other test server")
    p.add_argument("--confirm-isolated", action="store_true", help="Confirm this server/profile serves no live users")
    p.add_argument("--check", action="store_true", help="Read-only route and profile check; no daemon is started")
    args = p.parse_args()
    remote = str(ipaddress.IPv4Address(args.remote))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", args.name):
        p.error("Invalid profile name")
    if os.geteuid() != 0:
        p.error("Run as root on the isolated lab server")
    if not args.check and not args.confirm_isolated:
        p.error("Explicit --confirm-isolated is required; do not use on a production service")
    config = Path("/etc/mekrov") / args.name / "config.json"
    with config.open("rb") as f:
        blob = f.read(65537)
    if len(blob)>65536:
        raise ValueError("Configuration exceeds supported size.")
    c=json.loads(blob)
    routes=ip_rows("route","get",remote)
    dev, local, mac=route_info(remote,routes,ip_rows("neigh","show"))
    new=copy_config(c,remote,local)
    print(f"Lab role={new['role']} local={local} iface={dev}; exact peer configured.",flush=True)
    if args.check:
        return 0
    unit="mekrov@"+args.name+".service"
    result=subprocess.run(["systemctl","is-active","--quiet",unit],timeout=5)
    if result.returncode==0:
        raise ValueError("Existing profile is still running. Stop it yourself ONLY on a dedicated test server.")
    if result.returncode not in (3,4):
        raise ValueError("Could not verify existing service is stopped.")
    binary=Path(__file__).resolve().with_name("mekrov-lab")
    if not binary.is_file():
        raise ValueError("Lab binary missing from this verified package.")
    env=dict(os.environ,MEKROV_PACKET_LAB="1",MEKROV_PACKET_LAB_IFACE=dev,
             MEKROV_PACKET_LAB_NEXT_HOP_MAC=mac,MEKROV_PACKET_LAB_REMOTE_IP=remote)
    with tempfile.TemporaryDirectory(prefix="mekrov-ethernet-lab-") as directory:
        path=Path(directory)/"config.json"
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f: json.dump(new,f)
        print("Temporary foreground lab. Ctrl+C ends it; installed Mekrov is unchanged.",flush=True)
        child=subprocess.Popen([str(binary),"daemon","--config",str(path)],env=env)
        old=signal.signal(signal.SIGTERM,lambda *_: child.terminate() if child.poll() is None else None)
        try:
            return child.wait()
        except KeyboardInterrupt:
            if child.poll() is None: child.terminate()
            return child.wait()
        finally:
            signal.signal(signal.SIGTERM,old)

if __name__=="__main__":
    try:
        sys.exit(main())
    except (ValueError,OSError,subprocess.SubprocessError) as e:
        print("Lab check failed:",e,file=sys.stderr)
        sys.exit(1)
