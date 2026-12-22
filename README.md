# scan-diff

Compares two `nmap -oX` scans and reports new and missing hosts, opened and closed ports, and changed services.

## Problem
A single scan is a long list. What matters to a defender is what is new since last time.

## Demo
```
python demo.py
```
Compares two small synthetic scans with `allowlist.txt`. Python 3.11 or newer, no packages; nmap is not needed for the demo.

## Use
Only scan systems you own or have written permission to test. Run both scans with the same options.
```
nmap -sV -oX monday.xml <your network>
nmap -sV -oX friday.xml <your network>
python scandiff.py monday.xml friday.xml --allow allowlist.txt --format markdown --output report.md
```
(These file names replace the sample files, so use your own names to keep the demo.)

- `--format text|json|markdown` (default `text`).
- `--allow FILE`: ports you expect, one `address port/protocol` per line, `*` for any host. A matching newly opened port is listed as `EXPECTED` and does not count as a change.
- `--output FILE`: write the report as UTF-8.

Exit code: 0 no unexpected change, 1 changes, 2 error. Warnings do not change the exit code, so read them.

## Method
1. Refuse entity declarations (checked by the XML parser, so the file's encoding does not matter), files over 50 MB and files that are not nmap output.
2. Identify each host that was up by its IPv4 address, or IPv6 if it has no IPv4. A different MAC on the same address is reported.
3. Compare port states. Only changes to or from `open` are reported:

| Result | Meaning |
|---|---|
| `OPENED` | open now, was not before; ports often abused (RDP, SMB, Telnet and others) are marked |
| `CLOSED` | was open, now answers as closed |
| `FILTERED` | was open, now something blocks the probe; the service may still be running |
| `NOT OPEN` | was open, now in another state or not listed and the state is unclear |
| `NOT SCANNED` | was open, but the second scan did not cover that port |
| `CHANGED` | still open, different service name, product or version |

4. Warn when the options or targets differ, the covered ports or protocols differ, a host timed out or nmap did not finish.

## Results
On the synthetic sample: one changed version, one closed, one filtered, two opened ports (one on a new host), one new host and one expected port. Behaviour is covered by tests on synthetic files only; it has not been measured on real networks.

## Limitations
- A host that is off, or blocks the scan, shows as gone.
- Hosts are matched by address, so a changed DHCP lease looks like a new host. IPv4 and IPv6 scans of one machine are not linked.
- UDP `open|filtered` is not treated as open, so a new silent UDP service is missed.
- nmap may summarise unlisted ports into several states; the tool then says `NOT OPEN`.
- The option check compares the command lines, so a harmless difference also warns. Script results and OS detection are not compared.
- nmap ships `ndiff`, which does more. This one is short enough to read and adds risk marks, an allowlist and comparability warnings.

Built with AI assistance.

## Tests
```
pip install -r requirements.txt
python -m pytest
```
