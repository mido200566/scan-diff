# scan-diff

Compares two `nmap -oX` scans and reports new hosts, opened and closed ports, and changed services.

## Problem
A single scan is a long list. What matters to a defender is what is new since last time.

## Demo
```
python demo.py
```
Compares two small synthetic scans. Python 3.11 or newer; nmap is not needed for the demo.

## Use
Only scan systems you own or have written permission to test.
```
nmap -sV -oX monday.xml <your network>
python scandiff.py monday.xml friday.xml
```
Exit code: 0 no change, 1 changes, 2 error.

## Method
Read the open ports of hosts that are up, then compare the two sets. Newly opened ports often abused (RDP, SMB, Telnet and others) are marked. Files containing XML entities are refused.

## Results
Behaviour is covered by the tests, on synthetic files only.

## Limitations
- A host that is off, or blocks the scan, shows as gone.
- Hosts are matched by address, so a changed DHCP lease looks like a new host.
- Scans with different options are not comparable.
- nmap ships `ndiff`, which does this more completely. This one is short enough to read and adds the risk marks.

Built with AI assistance.
