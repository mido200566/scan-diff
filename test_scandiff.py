import json
from pathlib import Path

import pytest

import scandiff

HERE = Path(__file__).parent
SAMPLE = [str(HERE / "monday.xml"), str(HERE / "friday.xml")]


def scan(tmp_path, name, ports="", address="192.0.2.1", services="1-100", args="nmap -sV t", extra=""):
    path = tmp_path / name
    path.write_text(
        f'<nmaprun args="{args}"><scaninfo protocol="tcp" services="{services}"/>'
        f'<host><address addr="{address}" addrtype="{"ipv6" if ":" in address else "ipv4"}"/>{extra}'
        f"<ports>{ports}</ports></host></nmaprun>")
    return scandiff.parse(path)


def port(number, state="open", banner=""):
    return (f'<port protocol="tcp" portid="{number}"><state state="{state}"/>'
            f'<service name="{banner}"/></port>')


def kinds(changes):
    return [c["kind"] for c in changes]


def test_sample_scans_with_allowlist(capsys):
    assert scandiff.main(SAMPLE + ["--allow", str(HERE / "allowlist.txt"), "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["warnings"] == []
    assert kinds(report["changes"]) == ["CHANGED", "CLOSED", "FILTERED", "OPENED", "EXPECTED",
                                        "NEW HOST", "OPENED"]


def test_only_expected_changes_exit_0(tmp_path):
    scan(tmp_path, "a.xml")
    scan(tmp_path, "b.xml", port(80))
    (tmp_path / "ok.txt").write_text("* 80/tcp\n")
    files = [str(tmp_path / n) for n in ("a.xml", "b.xml")]
    assert scandiff.main(files) == 1
    assert scandiff.main(files + ["--allow", str(tmp_path / "ok.txt")]) == 0


@pytest.mark.parametrize("now, extra, kind", [
    (port(80, "closed"), "", "CLOSED"),
    (port(80, "filtered"), "", "FILTERED"),
    ("", '<ports><extraports state="filtered"/></ports>', "FILTERED"),
    ("", "", "NOT OPEN"),
])
def test_port_that_stops_being_open(tmp_path, now, extra, kind):
    old = scan(tmp_path, "a.xml", port(80))
    assert kinds(scandiff.diff(old, scan(tmp_path, "b.xml", now, extra=extra))) == [kind]


def test_different_port_ranges_and_options(tmp_path):
    old = scan(tmp_path, "a.xml", port(80), args="nmap -sV -oX a.xml t")
    new = scan(tmp_path, "b.xml", services="1-50", args="nmap -oX b.xml t")
    assert kinds(scandiff.diff(old, new)) == ["NOT SCANNED"]
    assert len(scandiff.compare_settings(old, new)) == 2
    assert scandiff.compare_settings(old, old) == []


def test_ipv6_spellings_match_and_mac_change_is_reported(tmp_path):
    mac = '<address addr="02:00:00:00:00:{}" addrtype="mac"/>'
    old = scan(tmp_path, "a.xml", address="2001:DB8:0:0::1", extra=mac.format("01"))
    new = scan(tmp_path, "b.xml", address="2001:db8::1", extra=mac.format("02"))
    assert kinds(scandiff.diff(old, new)) == ["MAC CHANGED"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16", "utf-16-le", "utf-16-be"])
def test_entities_are_refused_in_any_encoding(tmp_path, encoding):
    bad = tmp_path / "bad.xml"
    bad.write_bytes('<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "aaaa">]>'
                    "<nmaprun>&a;</nmaprun>".encode(encoding))
    with pytest.raises(ValueError, match="entity"):
        scandiff.parse(bad)


@pytest.mark.parametrize("content", ["<html/>", "<nmaprun>", "",
                                     '<nmaprun><scaninfo services="1-999999999999"/></nmaprun>',
                                     '<?xml version="1.0" encoding="nope"?><nmaprun/>'])
def test_wrong_or_broken_file_gives_exit_2(tmp_path, content):
    (tmp_path / "x.xml").write_text(content)
    assert scandiff.main([str(tmp_path / "x.xml")] * 2) == 2


def test_hostile_banner_is_neutralised(tmp_path):
    old = scan(tmp_path, "a.xml")
    new = scan(tmp_path, "b.xml", port(80, banner="&#x202e;&#10;|`&lt;img&gt;"))
    text = scandiff.render(scandiff.diff(old, new), [], "text")
    markdown = scandiff.render(scandiff.diff(old, new), [], "markdown")
    assert "\u202e" not in text + markdown and len(text.splitlines()) == 3
    assert "`??\\|'<img>`" in markdown
