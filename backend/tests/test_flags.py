from app.analyzers.flags.pipeline import FLAG_PREFIXES, run_flags


def test_detects_flag_pattern() -> None:
    data = b"prefix text flag{th1s_is_a_test} suffix"
    report = run_flags(data)

    assert [match.value for match in report.matches] == ["flag{th1s_is_a_test}"]
    match = report.matches[0]
    assert match.prefix == "flag"
    assert match.source == "ascii"
    assert match.offset == data.index(b"flag{")
    assert match.confidence == 0.9
    assert len(report.findings) == 1
    assert report.findings[0].severity.value == "high"
    assert report.findings[0].analyzer == "flags"
    assert report.prefixes_checked == list(FLAG_PREFIXES)


def test_detects_case_insensitive_and_known_prefixes() -> None:
    report = run_flags(b"HTB{capture_the_flag} and PICOCTF{more_text} and flag{ok}")

    values = [match.value for match in report.matches]
    assert values == ["HTB{capture_the_flag}", "PICOCTF{more_text}", "flag{ok}"]
    assert report.matches[0].confidence == 0.8
    assert report.matches[2].confidence == 0.9


def test_detects_utf16le_flag() -> None:
    data = "note flag{wide_chars}".encode("utf-16le")
    report = run_flags(data)

    assert len(report.matches) == 1
    match = report.matches[0]
    assert match.value == "flag{wide_chars}"
    assert match.source == "utf-16le"
    assert match.offset == len("note ") * 2


def test_deduplicates_the_same_flag() -> None:
    report = run_flags(b"flag{same} and again flag{same}")

    assert [match.value for match in report.matches] == ["flag{same}"]
    assert len(report.findings) == 1


def test_ignores_plain_text_without_flag() -> None:
    report = run_flags(b"hello world {not a flag} flagless")

    assert report.matches == []
    assert report.findings == []
    assert report.warnings == []


def test_ignores_flag_inside_a_word() -> None:
    report = run_flags(b"myflag{not_a_match}")

    assert report.matches == []


def test_respects_limit_and_warns() -> None:
    data = b" ".join(f"flag{{value{i}}}".encode() for i in range(5))
    report = run_flags(data, max_matches=2)

    assert len(report.matches) == 2
    assert len(report.findings) == 2
    assert report.warnings == ["Flag scan stopped after 2 matches."]
