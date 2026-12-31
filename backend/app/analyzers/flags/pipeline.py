"""Module G (basic): flag detection with known CTF flag prefixes."""

from __future__ import annotations

import re
from uuid import uuid4

from app.core.schemas import Finding, FlagMatch, FlagReport, Severity

ANALYZER_NAME = "flags"

# Common CTF flag prefixes. Matching is case-insensitive.
FLAG_PREFIXES: tuple[str, ...] = (
    "flag",
    "ctf",
    "picoctf",
    "htb",
    "thm",
    "actf",
    "uiuctf",
    "dice",
    "corctf",
    "ductf",
    "lactf",
    "tjctf",
    "idek",
    "ictf",
    "vsctf",
    "crewctf",
    "uoftctf",
    "grey",
    "buckeye",
    "umdctf",
    "csr",
    "ritsec",
    "tamu",
    "utflag",
    "zer0pts",
    "justctf",
    "securinets",
    "bi0s",
    "nite",
    "wgmy",
    "hxp",
    "kalmar",
    "balsn",
    "asis",
    "sharif",
    "suctf",
    "defcamp",
    "ractf",
    "darkctf",
    "ctfzone",
    "hacktoday",
    "sekai",
    "angstrom",
    "utctf",
    "nahamcon",
    "shaktictf",
    "zh3r0",
    "cryptohack",
)

_PREFIX_ALTERNATION = "|".join(
    re.escape(prefix) for prefix in sorted(FLAG_PREFIXES, key=len, reverse=True)
)

# Printable characters except { and }. A flag must not continue inside a word.
FLAG_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])(?:" + _PREFIX_ALTERNATION + r")\{[\x20-\x7a\x7c\x7e]{1,200}\}",
    re.IGNORECASE,
)


def run_flags(data: bytes, max_matches: int = 64) -> FlagReport:
    """Find flag candidates in raw bytes (ASCII and UTF-16LE). Pure function."""
    found: dict[str, FlagMatch] = {}
    truncated = False

    def scan_text(text: str, source: str, offset_scale: int) -> None:
        nonlocal truncated
        for match in FLAG_PATTERN.finditer(text):
            value = match.group(0)
            if value in found:
                continue
            if len(found) >= max_matches:
                truncated = True
                return
            prefix = value.split("{", 1)[0]
            confidence = 0.9 if prefix.lower() == "flag" else 0.8
            found[value] = FlagMatch(
                value=value,
                prefix=prefix,
                source=source,  # type: ignore[arg-type]
                offset=match.start() * offset_scale,
                confidence=confidence,
            )

    scan_text(data.decode("latin-1"), "ascii", 1)
    if not truncated and len(data) >= 2:
        # UTF-16LE text has a NUL byte between ASCII characters.
        scan_text(data.decode("utf-16le", errors="ignore"), "utf-16le", 2)

    matches = list(found.values())
    findings = [
        Finding(
            id=str(uuid4()),
            analyzer=ANALYZER_NAME,
            title=f"Flag candidate found: {match.value}",
            severity=Severity.HIGH,
            confidence=match.confidence,
            evidence={
                "value": match.value,
                "prefix": match.prefix,
                "source": match.source,
                "offset": match.offset,
            },
        )
        for match in matches
    ]
    warnings: list[str] = []
    if truncated:
        warnings.append(f"Flag scan stopped after {max_matches} matches.")

    return FlagReport(
        matches=matches,
        findings=findings,
        prefixes_checked=list(FLAG_PREFIXES),
        warnings=warnings,
    )
