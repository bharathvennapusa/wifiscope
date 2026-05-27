import pytest

from wifiscope.auth import REQUIRED_PHRASE, require_authorization


def test_authorize_requires_exact_phrase(tmp_path, monkeypatch):
    monkeypatch.setenv("WIFISCOPE_AUDIT_LOG", str(tmp_path / "audit.log"))
    auth = require_authorization(
        target="MyHomeNetwork",
        attestation=f"I OWN THIS NETWORK; {REQUIRED_PHRASE}",
        interactive=False,
    )
    assert auth.target == "MyHomeNetwork"
    assert REQUIRED_PHRASE in auth.attestation.upper()


def test_authorize_rejects_missing_phrase(tmp_path, monkeypatch):
    monkeypatch.setenv("WIFISCOPE_AUDIT_LOG", str(tmp_path / "audit.log"))
    with pytest.raises(PermissionError):
        require_authorization(
            target="x",
            attestation="i guess i'm authorized?",
            interactive=False,
        )


def test_authorize_rejects_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("WIFISCOPE_AUDIT_LOG", str(tmp_path / "audit.log"))
    with pytest.raises(PermissionError):
        require_authorization(target="x", attestation=None, interactive=False)
