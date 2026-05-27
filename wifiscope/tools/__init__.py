"""One module per password-cracker tool from the Rippling article.

Each module exposes a class derived from :class:`wifiscope.tools.base.ToolWrapper`
that knows how to (a) discover whether the tool is installed, (b) run it
against a captured WPA handshake or hash, and (c) parse the cracked
password out of stdout.
"""
from wifiscope.tools.aircrack import Aircrack
from wifiscope.tools.hashcat import Hashcat
from wifiscope.tools.john import JohnTheRipper
from wifiscope.tools.crackstation import CrackStation
from wifiscope.tools.lophtcrack import L0phtCrack
from wifiscope.tools.ophcrack import Ophcrack

ALL_TOOLS = [Aircrack, Hashcat, JohnTheRipper, CrackStation, L0phtCrack, Ophcrack]

__all__ = [
    "ALL_TOOLS",
    "Aircrack",
    "Hashcat",
    "JohnTheRipper",
    "CrackStation",
    "L0phtCrack",
    "Ophcrack",
]
