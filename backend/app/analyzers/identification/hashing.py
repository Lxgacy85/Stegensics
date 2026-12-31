"""Cryptographic hashes for uploaded files."""

from __future__ import annotations

import hashlib

from app.core.schemas import Hashes


def compute_hashes(data: bytes) -> Hashes:
    """Return MD5, SHA-1 and SHA-256 hex digests of the data."""
    return Hashes(
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
    )
