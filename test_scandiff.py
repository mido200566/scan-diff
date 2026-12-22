from pathlib import Path

import pytest

import scandiff

HERE = Path(__file__).parent


def test_sample_scans():
    changes = scandiff.diff(scandiff.parse(HERE / "monday.xml"), scandiff.parse(HERE / "friday.xml"))
    assert sorted(kind for kind, _, _ in changes) == ["CHANGED", "CLOSED", "NEW HOST", "OPENED", "OPENED"]


def test_entities_are_refused(tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_text('<!DOCTYPE nmaprun [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>')
    with pytest.raises(ValueError):
        scandiff.parse(bad)


def test_wrong_file_gives_exit_2(tmp_path):
    (tmp_path / "x.xml").write_text("<html/>")
    assert scandiff.main([str(tmp_path / "x.xml")] * 2) == 2
