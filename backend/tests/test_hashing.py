import hashlib

from app.analyzers.identification.hashing import compute_hashes


def test_known_vectors_for_abc() -> None:
    hashes = compute_hashes(b"abc")
    assert hashes.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert hashes.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert hashes.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_matches_hashlib_on_binary_data() -> None:
    data = bytes(range(256)) * 40
    hashes = compute_hashes(data)
    assert hashes.md5 == hashlib.md5(data).hexdigest()
    assert hashes.sha1 == hashlib.sha1(data).hexdigest()
    assert hashes.sha256 == hashlib.sha256(data).hexdigest()
