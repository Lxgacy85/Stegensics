import hashlib

from app.analyzers.identification import pipeline as identification_pipeline
from app.orchestration import orchestrator
from app.orchestration.orchestrator import ORCHESTRATOR_NAME, run_investigation
from tests.helpers import make_even_png, make_png, make_stego_png, make_wav


def test_orchestrator_runs_modules_and_builds_recommendations(settings) -> None:
    appended = b"PK\x03\x04" + b"x" * 20 + b"\nflag{appended_flag}\n"
    data = make_png(appended=appended)

    outcome = run_investigation(data, "image.png", settings)

    assert outcome.hashes.sha256 == hashlib.sha256(data).hexdigest()
    assert ORCHESTRATOR_NAME == "orchestrator"
    assert [step.analyzer for step in outcome.steps] == [
        "identification",
        "flags",
        "image_analysis",
    ]
    assert all(step.status == "completed" for step in outcome.steps)

    assert outcome.analysis.detected_type.name == "PNG"
    assert outcome.analysis.signatures.has_trailing_data is True
    assert [match.value for match in outcome.flags.matches] == ["flag{appended_flag}"]

    modules = [rec.suggested_module for rec in outcome.recommendations]
    assert "flags" in modules
    assert "carving" in modules
    assert "image_analysis" in modules
    # High priority recommendations come first.
    priorities = [rec.priority for rec in outcome.recommendations]
    assert priorities == sorted(priorities, key=["high", "medium", "low"].index)

    image_findings = outcome.image.findings if outcome.image is not None else []
    assert len(outcome.findings) == (
        len(outcome.analysis.findings) + len(outcome.flags.findings) + len(image_findings)
    )
    assert any(finding.analyzer == "flags" for finding in outcome.findings)

    flag_step = outcome.steps[1]
    assert flag_step.metrics["matches"] == 1
    assert flag_step.metrics["findings"] == 1
    assert flag_step.error is None
    assert outcome.image is not None
    assert outcome.image.image.format == "PNG"


def test_clean_png_gets_image_recommendation(settings) -> None:
    outcome = run_investigation(make_png(), "image.png", settings)

    assert outcome.flags.matches == []
    assert [rec.suggested_module for rec in outcome.recommendations] == ["image_analysis"]


def test_image_module_is_skipped_for_non_image_files(settings) -> None:
    outcome = run_investigation(make_wav(), "sound.wav", settings)

    assert outcome.image is None
    image_step = outcome.steps[2]
    assert image_step.analyzer == "image_analysis"
    assert image_step.status == "skipped"
    assert image_step.skip_reason is not None
    assert image_step.duration_ms == 0
    assert image_step.findings == []


def test_wav_gets_audio_recommendation(settings) -> None:
    outcome = run_investigation(make_wav(), "sound.wav", settings)

    assert outcome.analysis.detected_type.name == "WAVE"
    assert any(rec.suggested_module == "audio_analysis" for rec in outcome.recommendations)


def test_plain_text_without_signal_gets_fallback_recommendation(settings) -> None:
    outcome = run_investigation(b"just some notes for the team\n", "notes.txt", settings)

    assert [rec.suggested_module for rec in outcome.recommendations] == ["strings_review"]
    assert outcome.recommendations[0].priority == "low"


def test_flag_failure_is_isolated(settings, monkeypatch) -> None:
    def boom(*args, **kwargs):
        raise RuntimeError("flag module broke")

    monkeypatch.setattr(orchestrator, "run_flags", boom)
    outcome = run_investigation(make_png(), "image.png", settings)

    identification_step, flag_step, image_step = outcome.steps
    assert identification_step.status == "completed"
    assert flag_step.status == "failed"
    assert flag_step.error == "RuntimeError: flag module broke"
    assert outcome.flags.matches == []
    assert outcome.flags.warnings == ["Flag detection failed. Other results are still valid."]
    assert outcome.analysis.detected_type.name == "PNG"
    assert image_step.status == "completed"
    assert any(rec.suggested_module == "image_analysis" for rec in outcome.recommendations)


def test_file_is_hashed_once(settings, monkeypatch) -> None:
    data = make_png()
    calls = {"count": 0}
    original = orchestrator.compute_hashes

    def counting_hashes(payload: bytes):
        calls["count"] += 1
        return original(payload)

    def fail_on_second_hash(*args, **kwargs):
        raise AssertionError("identification hashed the file again")

    monkeypatch.setattr(orchestrator, "compute_hashes", counting_hashes)
    monkeypatch.setattr(identification_pipeline, "compute_hashes", fail_on_second_hash)

    outcome = run_investigation(data, "image.png", settings)

    assert calls["count"] == 1
    assert outcome.hashes.sha256 == hashlib.sha256(data).hexdigest()
    assert outcome.analysis.metadata.size_bytes == len(data)


def test_stego_image_runs_image_module_and_finds_lsb_payload(settings) -> None:
    outcome = run_investigation(
        make_stego_png(b"flag{orchestrated_lsb}"),
        "stego.png",
        settings,
    )

    assert outcome.flags.matches == []
    assert outcome.image is not None
    assert outcome.image.lsb is not None
    assert outcome.image.lsb.suspicious is True
    candidates = [c.value for c in outcome.image.lsb.flag_candidates]
    assert candidates == ["flag{orchestrated_lsb}"]

    image_step = outcome.steps[2]
    assert image_step.status == "completed"
    assert image_step.metrics["lsb_suspicious"] is True
    assert image_step.metrics["flag_candidates"] == 1
    assert any(finding.analyzer == "image_analysis" for finding in outcome.findings)
    assert any(
        finding.analyzer == "image_analysis"
        and "flag{orchestrated_lsb}" in finding.title
        for finding in outcome.findings
    )
    top = outcome.recommendations[0]
    assert top.priority == "high"
    assert top.suggested_module == "image_analysis"


def test_clean_even_png_does_not_trigger_lsb_finding(settings) -> None:
    outcome = run_investigation(make_even_png(64, 64), "clean.png", settings)

    assert outcome.image is not None
    assert outcome.image.lsb is not None
    assert outcome.image.lsb.suspicious is False
    assert outcome.image.findings == []
    assert outcome.recommendations[0].suggested_module == "image_analysis"
    assert outcome.recommendations[0].priority == "medium"
    assert all(rec.priority != "high" for rec in outcome.recommendations)


def test_image_failure_is_isolated(settings, monkeypatch) -> None:
    def boom(*args, **kwargs):
        raise ValueError("image module broke")

    monkeypatch.setattr(orchestrator, "run_image_analysis", boom)
    outcome = run_investigation(make_png(), "image.png", settings)

    identification_step, flag_step, image_step = outcome.steps
    assert identification_step.status == "completed"
    assert flag_step.status == "completed"
    assert image_step.status == "failed"
    assert image_step.error == "ValueError: image module broke"
    assert image_step.warnings == ["Image analysis failed. Other results are still valid."]
    assert outcome.image is None
    assert outcome.analysis.detected_type.name == "PNG"
    assert any(rec.suggested_module == "image_analysis" for rec in outcome.recommendations)
