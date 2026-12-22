"""Compare two nmap XML scans (nmap -oX) and report what changed."""
import argparse
import ipaddress
import json
import shlex
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.parsers import expat

# Ports that deserve a second look when they newly appear.
RISKY = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
         3389: "RDP", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
MAX_BYTES = 50_000_000


def refuse_entity(*_):
    raise ValueError("XML entity declarations are not allowed")


def read_xml(path):
    """Parse a file, refusing entity declarations (they can expand to gigabytes)."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{path}: file is larger than 50 MB")
    # First pass: the XML parser itself reports declarations, whatever the file's encoding.
    checker = expat.ParserCreate()
    checker.EntityDeclHandler = refuse_entity
    checker.Parse(data, True)
    root = ET.fromstring(data)
    if root.tag != "nmaprun":
        raise ValueError(f"{path}: not an nmap XML file")
    return root


def port_set(text):
    """Turn nmap's "22,80,8000-8002" into a set of numbers."""
    ports = set()
    for part in filter(None, text.split(",")):
        first, _, last = part.partition("-")
        low, high = int(first), int(last or first)
        if high > 65535:                 # a huge range would use up all the memory
            raise ValueError(f"bad port range: {part}")
        ports.update(range(low, high + 1))
    return ports


def options(args):
    """The nmap command line without the program name, output files and verbosity."""
    words, kept, skip = shlex.split(args, posix=False)[1:], [], False
    for word in words:
        if skip:
            skip = False
        elif word.startswith("-o"):
            skip = len(word) == 3          # "-oX file": the next word is the file name
        elif not word.startswith("-v"):
            kept.append(word)
    return sorted(kept)


def parse(path):
    """Read one scan: its options, the ports it covered, and the hosts that were up."""
    root = read_xml(path)
    scan = {"args": options(root.get("args", "")), "scanned": {}, "hosts": {}, "warnings": []}
    for info in root.findall("scaninfo"):
        covered = scan["scanned"].setdefault(info.get("protocol"), set())
        covered |= port_set(info.get("services", ""))
    finished = root.find("runstats/finished")
    if finished is not None and finished.get("exit", "success") != "success":
        scan["warnings"].append(f"{path}: nmap did not finish successfully")
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addresses = {a.get("addrtype", "ipv4"): a.get("addr", "") for a in host.findall("address")}
        ip = addresses.get("ipv4") or addresses.get("ipv6")
        if not ip:
            continue
        ip = str(ipaddress.ip_address(ip))  # one spelling for each IPv6 address
        if host.get("timedout") == "true":
            scan["warnings"].append(f"{path}: {ip} timed out, its ports are incomplete")
        entry = scan["hosts"].setdefault(ip, {"mac": "", "ports": {}, "rest": set()})
        entry["mac"] = addresses.get("mac", entry["mac"])
        # nmap summarises the many uninteresting ports as <extraports state="...">.
        entry["rest"] |= {e.get("state") for e in host.findall("ports/extraports")}
        for port in host.findall("ports/port"):
            state, service = port.find("state"), port.find("service")
            words = [] if service is None else [service.get(k, "") for k in ("name", "product", "version")]
            key = int(port.get("portid", "")), port.get("protocol", "")
            entry["ports"][key] = ("unknown" if state is None else state.get("state", "unknown"),
                                   " ".join(w for w in words if w))
    return scan


def covers(scan, port):
    """Was this port part of the scan? Without <scaninfo> we have to assume yes."""
    number, protocol = port
    return not scan["scanned"] or number in scan["scanned"].get(protocol, set())


def load_allowlist(path):
    """Lines look like "192.0.2.10 3389/tcp" or "* 22/tcp". "#" starts a comment."""
    allowed = set()
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        words = line.split("#")[0].split()
        if not words:
            continue
        if len(words) != 2:
            raise ValueError(f"bad allowlist line: {line!r}")
        address = words[0] if words[0] == "*" else str(ipaddress.ip_address(words[0]))
        number, _, protocol = words[1].partition("/")
        allowed.add((address, int(number), protocol or "tcp"))
    return allowed


def diff(old, new, allowed=frozenset()):
    """Return a list of changes, each a dict with kind, address, port and detail."""
    changes = []

    def add(kind, address, port=None, detail=""):
        label = f"{port[0]}/{port[1]}" if port else ""
        changes.append({"kind": kind, "address": address, "port": label, "detail": detail})

    everyone = set(old["hosts"]) | set(new["hosts"])
    for address in sorted(everyone, key=lambda a: (ipaddress.ip_address(a).version,
                                                   int(ipaddress.ip_address(a)), a)):
        before, after = old["hosts"].get(address), new["hosts"].get(address)
        if after is None:
            add("HOST GONE", address)
            continue
        if before is None:
            add("NEW HOST", address)
        elif before["mac"] and after["mac"] and before["mac"] != after["mac"]:
            add("MAC CHANGED", address, detail=f"{before['mac']} -> {after['mac']}")
        ports_before = before["ports"] if before else {}
        for port in sorted(set(ports_before) | set(after["ports"])):
            was, was_service = ports_before.get(port, ("", ""))
            now, now_service = after["ports"].get(port, ("", ""))
            if now == "open" and was != "open":
                notes = [now_service]
                if before and not covers(old, port):
                    notes.append("(not scanned last time)")
                if port[0] in RISKY:
                    notes.append(f"<- check: {RISKY[port[0]]}")
                expected = {(address, *port), ("*", *port)} & allowed
                add("EXPECTED" if expected else "OPENED", address, port, " ".join(filter(None, notes)))
            elif was == "open" and now != "open":
                if not now and not covers(new, port):
                    add("NOT SCANNED", address, port, "was open, not checked this time")
                    continue
                # An unlisted port has the summarised state, if there is only one.
                if not now and len(after["rest"]) == 1:
                    now = next(iter(after["rest"]))
                if now == "closed":
                    add("CLOSED", address, port)
                elif now == "filtered":
                    add("FILTERED", address, port, "was open; a firewall may hide it now")
                else:
                    add("NOT OPEN", address, port, f"was open, now {now or 'unknown'}")
            elif was == now == "open" and was_service != now_service:
                add("CHANGED", address, port, f"'{was_service}' -> '{now_service}'")
    return changes


def compare_settings(old, new):
    """Warnings that tell the reader the two scans may not be comparable."""
    warnings = old["warnings"] + new["warnings"]
    if old["args"] != new["args"]:
        warnings.append(f"different options or targets: '{' '.join(old['args'])}' "
                        f"vs '{' '.join(new['args'])}'")
    if old["scanned"] != new["scanned"]:
        warnings.append("the two scans did not cover the same ports or protocols")
    return warnings


def clean(text):
    """Banners come from the scanned machine: keep only printable ASCII."""
    return "".join(c if " " <= c <= "~" else "?" for c in text)


def cell(text):
    """A Markdown table cell shown as code, so a banner cannot add links or HTML."""
    text = clean(text).replace("`", "'").replace("|", "\\|")
    return f"`{text}`" if text else ""


def render(changes, warnings, style):
    if style == "json":
        return json.dumps({"warnings": warnings, "changes": changes}, indent=2)
    if style == "markdown":
        lines = ["# Scan comparison", ""]
        if warnings:
            lines += [f"- **Warning:** {cell(w)}" for w in warnings] + [""]
        lines += ["| Change | Address | Port | Detail |", "|---|---|---|---|"]
        lines += [f"| {c['kind']} | {cell(c['address'])} | {c['port'] and cell(c['port'])} | "
                  f"{cell(c['detail'])} |" for c in changes]
    else:
        lines = [clean(f"WARNING: {w}") for w in warnings]
        lines += [clean(f"{c['kind']:12} {c['address']:16} {c['port']} {c['detail']}").rstrip()
                  for c in changes]
    unexpected = sum(c["kind"] != "EXPECTED" for c in changes)
    lines += ["", f"{unexpected} changes, {len(changes) - unexpected} expected"]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--allow", help="file of expected ports")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--output", help="write the report to this file (UTF-8)")
    args = parser.parse_args(argv)
    try:
        old, new = parse(args.old), parse(args.new)
        allowed = load_allowlist(args.allow) if args.allow else frozenset()
        changes = diff(old, new, allowed)
        report = render(changes, compare_settings(old, new), args.format)
        if args.output:
            Path(args.output).write_text(report + "\n", encoding="utf-8")
        else:
            print(report)
    except (OSError, ValueError, LookupError, ET.ParseError, expat.ExpatError) as error:
        print(clean(f"error: {error}"), file=sys.stderr)
        return 2
    return 1 if any(c["kind"] != "EXPECTED" for c in changes) else 0


if __name__ == "__main__":
    sys.exit(main())
