import hashlib

from app.orchestration import orchestrator
from app.orchestration.orchestrator import ORCHESTRATOR_NAME, run_investigation
from tests.helpers import make_png, make_wav


def test_orchestrator_runs_modules_and_builds_recommendations(settings) -> None:
    appended = b"PK\x03\x04" + b"x" * 20 + b"\nflag{appended_flag}\n"
    data = make_png(appended=appended)

    outcome = run_investigation(data, "image.png", settings)

    assert outcome.hashes.sha256 == hashlib.sha256(data).hexdigest()
    assert ORCHESTRATOR_NAME == "orchestrator"
    assert [step.analyzer for step in outcome.steps] == ["identification", "flags"]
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

    assert len(outcome.findings) == len(outcome.analysis.findings) + len(outcome.flags.findings)
    assert any(finding.analyzer == "flags" for finding in outcome.findings)

    flag_step = outcome.steps[1]
    assert flag_step.metrics["matches"] == 1
    assert flag_step.metrics["findings"] == 1
    assert flag_step.error is None


def test_clean_png_gets_image_recommendation(settings) -> None:
    outcome = run_investigation(make_png(), "image.png", settings)

    assert outcome.flags.matches == []
    assert [rec.suggested_module for rec in outcome.recommendations] == ["image_analysis"]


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

    identification_step, flag_step = outcome.steps
    assert identification_step.status == "completed"
    assert flag_step.status == "failed"
    assert flag_step.error == "RuntimeError: flag module broke"
    assert outcome.flags.matches == []
    assert outcome.flags.warnings == ["Flag detection failed. Other results are still valid."]
    assert outcome.analysis.detected_type.name == "PNG"
    assert any(rec.suggested_module == "image_analysis" for rec in outcome.recommendations)
