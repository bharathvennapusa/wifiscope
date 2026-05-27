"""Password strength rating based on the outcome of a crack run."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class Verdict(str, Enum):
    CRITICAL = "CRITICAL"
    WEAK = "WEAK"
    MODERATE = "MODERATE"
    STRONG = "STRONG"


@dataclass(frozen=True)
class Rating:
    verdict: Verdict
    summary: str
    recommendation: str


def rate(
    *,
    cracked: bool,
    elapsed_seconds: float,
    password: Optional[str] = None,
) -> Rating:
    """Map a crack outcome to a four-level verdict + plain-English advice."""
    if not cracked:
        return Rating(
            verdict=Verdict.STRONG,
            summary=(
                "Password was NOT recovered with the supplied wordlist + rules "
                f"in {elapsed_seconds:,.0f}s of cracking. This does not mean "
                "the password is uncrackable — only that it is not in the "
                "corpus you tested against."
            ),
            recommendation=(
                "Stay on WPA2-PSK with a 20+ character random passphrase, or "
                "(better) move to WPA3. Rotate the PSK at least annually."
            ),
        )

    pw_len = len(password or "")
    if elapsed_seconds < 10:
        return Rating(
            verdict=Verdict.CRITICAL,
            summary=(
                f"Password recovered in {elapsed_seconds:.1f}s "
                f"(length {pw_len}). It is in a public wordlist."
            ),
            recommendation=(
                "Rotate IMMEDIATELY. Pick a 20+ character random passphrase "
                "from a password manager. Disable WPS. Consider WPA3."
            ),
        )
    if elapsed_seconds < 3_600:
        return Rating(
            verdict=Verdict.WEAK,
            summary=(
                f"Password recovered in {elapsed_seconds/60:.1f} minutes "
                f"(length {pw_len})."
            ),
            recommendation=(
                "Rotate to a longer, random passphrase. Avoid dictionary "
                "words even with simple substitutions (e.g. P@ssw0rd is weak)."
            ),
        )
    if elapsed_seconds < 86_400:
        return Rating(
            verdict=Verdict.MODERATE,
            summary=(
                f"Password recovered in {elapsed_seconds/3600:.1f} hours "
                f"(length {pw_len}). Determined attackers can replicate this."
            ),
            recommendation=(
                "Lengthen the passphrase to 16+ characters and ensure it is "
                "not a transformation of a common word."
            ),
        )
    return Rating(
        verdict=Verdict.MODERATE,
        summary=(
            f"Password recovered after {elapsed_seconds/86400:.1f} days "
            f"(length {pw_len})."
        ),
        recommendation=(
            "Lengthen the passphrase and consider migrating to WPA3 / "
            "enterprise (802.1X) authentication."
        ),
    )
