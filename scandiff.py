"""Compare two nmap XML scans (nmap -oX) and report what changed."""
import argparse
import sys
import xml.etree.ElementTree as ET

# Ports that deserve a second look when they newly appear.
RISKY = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
         3389: "RDP", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}


def parse(path):
    """Return {address: {(port, protocol): service text}} for open ports of hosts that were up."""
    with open(path, "rb") as handle:
        data = handle.read()
    if b"<!ENTITY" in data:          # nmap never writes entities; they can exhaust memory
        raise ValueError("XML entities are not allowed")
    root = ET.fromstring(data)
    if root.tag != "nmaprun":
        raise ValueError("not an nmap XML file")
    hosts = {}
    for host in root.findall("host"):
        status, address = host.find("status"), host.find("address")
        if address is None or (status is not None and status.get("state") != "up"):
            continue
        ports = {}
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            words = [] if service is None else [service.get(k, "") for k in ("name", "product", "version")]
            ports[int(port.get("portid")), port.get("protocol")] = " ".join(w for w in words if w)
        hosts[address.get("addr")] = ports
    return hosts


def diff(old, new):
    changes = []
    for address in sorted(set(old) | set(new)):
        before, after = old.get(address), new.get(address)
        if before is None:
            changes.append(("NEW HOST", address, ""))
        if after is None:
            changes.append(("HOST GONE", address, ""))
            continue
        before = before or {}
        for port in sorted(set(before) | set(after)):
            label = f"{port[0]}/{port[1]}"
            if port not in before:
                risk = f"  <- check: {RISKY[port[0]]}" if port[0] in RISKY else ""
                changes.append(("OPENED", address, f"{label} {after[port]}{risk}"))
            elif port not in after:
                changes.append(("CLOSED", address, label))
            elif before[port] != after[port]:
                changes.append(("CHANGED", address, f"{label} {before[port]!r} -> {after[port]!r}"))
    return changes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old")
    parser.add_argument("new")
    args = parser.parse_args(argv)
    try:
        changes = diff(parse(args.old), parse(args.new))
    except (OSError, ValueError, ET.ParseError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for kind, address, detail in changes:
        # Service banners come from the scanned machine: strip control characters.
        print("".join(c if c.isprintable() else "?" for c in f"{kind:10} {address:16} {detail}"))
    print(f"{len(changes)} changes")
    return 1 if changes else 0


if __name__ == "__main__":
    sys.exit(main())
