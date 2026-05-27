from wifiscope.tools import (
    ALL_TOOLS,
    Aircrack,
    CrackStation,
    Hashcat,
    JohnTheRipper,
    L0phtCrack,
    Ophcrack,
)


def test_all_six_tools_registered():
    assert len(ALL_TOOLS) == 6
    names = {cls().name for cls in ALL_TOOLS}
    assert names == {
        "aircrack-ng",
        "hashcat",
        "john",
        "crackstation",
        "l0phtcrack",
        "ophcrack",
    }


def test_every_tool_has_defenses():
    for cls in ALL_TOOLS:
        tool = cls()
        assert tool.description, f"{tool.name} missing description"
        assert tool.defenses, f"{tool.name} missing defenses"


def test_crackstation_rejects_non_hex():
    cs = CrackStation()
    res = cs.lookup("not-a-hash", open_browser=False)
    assert res.cracked is False
    assert any("hex" in n for n in res.notes)


def test_crackstation_accepts_md5(monkeypatch):
    cs = CrackStation()
    res = cs.lookup("5f4dcc3b5aa765d61d8327deb882cf99", open_browser=False)
    assert any("crackstation.net" in n for n in res.notes)


def test_unwired_tools_refuse_wpa(tmp_path):
    cap = tmp_path / "fake.cap"
    cap.write_bytes(b"")
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n")
    for cls in (CrackStation, L0phtCrack, Ophcrack):
        result = cls().crack_handshake(cap, wl)
        assert result.cracked is False
        assert result.notes
