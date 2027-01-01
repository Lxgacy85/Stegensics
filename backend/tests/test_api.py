import hashlib

from fastapi.testclient import TestClient

from app.storage.models import AnalysisStep, FileRecord, FindingRecord, Investigation
from tests.helpers import make_png, make_stego_png, make_zip, upload


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "Stegensics"


def test_upload_png_returns_structured_analysis(client: TestClient, settings) -> None:
    data = make_png()
    response = upload(client, "image.png", data)
    assert response.status_code == 201
    body = response.json()

    assert body["file"]["original_name"] == "image.png"
    assert body["file"]["extension"] == "png"
    assert body["file"]["size_bytes"] == len(data)
    assert body["file"]["hashes"] == {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

    analysis = body["analysis"]
    assert analysis["detected_type"]["name"] == "PNG"
    assert analysis["detected_type"]["mime_type"] == "image/png"
    assert analysis["metadata"]["extension_matches_type"] is True
    assert analysis["entropy"]["bits_per_byte"] > 0
    assert analysis["entropy"]["block_size"] == settings.entropy_block_size
    assert analysis["strings"]["returned"] == len(analysis["strings"]["items"])
    assert analysis["signatures"]["has_trailing_data"] is False
    assert analysis["signatures"]["footers"][0]["name"] == "IEND chunk"
    assert analysis["findings"] == []
    assert analysis["warnings"] == []

    investigation = body["investigation"]
    assert investigation["status"] == "completed"
    assert investigation["analyzer"] == "orchestrator"
    assert investigation["pipeline_version"] == settings.pipeline_version
    assert investigation["duration_ms"] is not None and investigation["duration_ms"] >= 0

    stored = settings.files_dir / hashlib.sha256(data).hexdigest()
    assert stored.is_file()
    assert stored.read_bytes() == data


def test_upload_saves_database_records(client: TestClient) -> None:
    response = upload(client, "image.png", make_png())
    assert response.status_code == 201
    body = response.json()

    with client.app.state.db.session() as session:
        assert session.query(FileRecord).count() == 1
        assert session.query(Investigation).count() == 1
        assert session.query(AnalysisStep).count() == 3
        expected_findings = (
            len(body["analysis"]["findings"])
            + len(body["flags"]["findings"])
            + len(body["image"]["findings"])
        )
        assert session.query(FindingRecord).count() == expected_findings
        investigation = session.get(Investigation, body["investigation"]["id"])
        assert investigation is not None
        assert investigation.result_json is not None
        assert "analysis" in investigation.result_json
        assert "flags" in investigation.result_json
        assert "image" in investigation.result_json
        assert "recommendations" in investigation.result_json


def test_extension_mismatch_is_reported(client: TestClient) -> None:
    response = upload(client, "photo.jpg", make_png())
    assert response.status_code == 201
    analysis = response.json()["analysis"]

    assert analysis["detected_type"]["name"] == "PNG"
    assert analysis["metadata"]["extension_matches_type"] is False
    titles = [finding["title"] for finding in analysis["findings"]]
    assert any("does not match detected type" in title for title in titles)
    mismatch = next(f for f in analysis["findings"] if "does not match" in f["title"])
    assert mismatch["severity"] == "medium"


def test_appended_data_gives_high_finding(client: TestClient) -> None:
    data = make_png(appended=b"PK\x03\x04" + b"\x00" * 30)
    response = upload(client, "image.png", data)
    assert response.status_code == 201
    analysis = response.json()["analysis"]

    assert analysis["signatures"]["has_trailing_data"] is True
    trailing = analysis["signatures"]["trailing_data"]
    assert trailing["detected_type"] == "ZIP"
    embedded = analysis["signatures"]["embedded_signatures"]
    assert any(hit["name"] == "ZIP" and hit["offset"] == trailing["offset"] for hit in embedded)

    appended = next(f for f in analysis["findings"] if "appended data" in f["title"])
    assert appended["severity"] == "high"
    assert appended["confidence"] >= 0.9
    assert appended["evidence"]["offset"] == trailing["offset"]


def test_text_upload(client: TestClient) -> None:
    response = upload(client, "notes.txt", b"hello from the test file\nsecond line\n")
    assert response.status_code == 201
    analysis = response.json()["analysis"]

    assert analysis["detected_type"]["name"] == "Plain text"
    assert analysis["metadata"]["extension_matches_type"] is True
    values = [item["value"] for item in analysis["strings"]["items"]]
    assert "hello from the test file" in values
    assert analysis["findings"] == []


def test_text_with_wrong_extension_is_reported(client: TestClient) -> None:
    response = upload(client, "picture.png", b"this is actually text data")
    assert response.status_code == 201
    analysis = response.json()["analysis"]
    assert analysis["detected_type"]["name"] == "Plain text"
    assert any("does not match" in finding["title"] for finding in analysis["findings"])


def test_empty_file_is_rejected(client: TestClient) -> None:
    response = upload(client, "empty.bin", b"")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "empty_file"


def test_too_large_file_is_rejected(client: TestClient, settings) -> None:
    response = upload(client, "big.bin", b"A" * (settings.max_upload_bytes + 1))
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "file_too_large"


def test_filename_path_traversal_is_sanitized(client: TestClient, settings) -> None:
    data = make_png()
    response = upload(client, "../../etc/passwd\\..\\image.png", data)
    assert response.status_code == 201
    body = response.json()

    assert body["file"]["original_name"] == "image.png"
    stored_files = list(settings.files_dir.iterdir())
    assert len(stored_files) == 1
    assert stored_files[0].name == hashlib.sha256(data).hexdigest()
    assert stored_files[0].parent == settings.files_dir


def test_get_file_returns_latest_analysis(client: TestClient) -> None:
    created = upload(client, "image.png", make_png()).json()

    response = client.get(f"/api/v1/files/{created['file']['id']}")
    assert response.status_code == 200
    body = response.json()
    assert body["file"]["id"] == created["file"]["id"]
    assert body["investigation"]["id"] == created["investigation"]["id"]
    assert body["analysis"] == created["analysis"]


def test_get_unknown_file_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/files/does-not-exist")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_same_bytes_are_stored_once_and_create_new_investigation(client: TestClient, settings) -> None:
    first = upload(client, "first.png", make_png()).json()
    second = upload(client, "second.png", make_png()).json()

    assert first["file"]["id"] == second["file"]["id"]
    assert first["investigation"]["id"] != second["investigation"]["id"]
    assert len(list(settings.files_dir.iterdir())) == 1

    with client.app.state.db.session() as session:
        assert session.query(FileRecord).count() == 1
        assert session.query(Investigation).count() == 2


def test_upload_stego_png_returns_image_report(client: TestClient) -> None:
    payload = b"\x89PNG\r\n\x1a\n" + b"flag{api_lsb}"
    response = upload(client, "hidden.png", make_stego_png(payload))
    assert response.status_code == 201
    body = response.json()

    image = body["image"]
    assert image["image"]["format"] == "PNG"
    assert image["image"]["width"] == 64
    assert image["image"]["height"] == 64
    assert image["lsb"]["suspicious"] is True
    assert image["lsb"]["embedded_signatures"][0]["name"] == "PNG"
    assert [c["value"] for c in image["lsb"]["flag_candidates"]] == ["flag{api_lsb}"]

    steps = {step["analyzer"]: step for step in body["steps"]}
    assert steps["image_analysis"]["status"] == "completed"
    assert steps["image_analysis"]["metrics"]["flag_candidates"] == 1
    assert steps["image_analysis"]["error"] is None

    assert any(finding["analyzer"] == "image_analysis" for finding in image["findings"])
    assert body["recommendations"][0]["suggested_module"] == "image_analysis"
    assert body["recommendations"][0]["priority"] == "high"

    with client.app.state.db.session() as session:
        image_findings = [
            record
            for record in session.query(FindingRecord).all()
            if record.analyzer == "image_analysis"
        ]
        assert len(image_findings) == len(image["findings"])
        image_step = (
            session.query(AnalysisStep)
            .filter(AnalysisStep.analyzer == "image_analysis")
            .one()
        )
        assert all(record.step_id == image_step.id for record in image_findings)

    stored = client.get(f"/api/v1/investigations/{body['investigation']['id']}")
    assert stored.status_code == 200
    assert stored.json()["image"] == image


def test_text_upload_skips_image_module(client: TestClient) -> None:
    response = upload(client, "notes.txt", b"just some notes here\n")
    assert response.status_code == 201
    body = response.json()

    assert body["image"] is None
    image_step = next(step for step in body["steps"] if step["analyzer"] == "image_analysis")
    assert image_step["status"] == "skipped"
    assert image_step["skip_reason"] is not None


def test_missing_file_field_is_rejected(client: TestClient) -> None:
    response = client.post("/api/v1/files")
    assert response.status_code == 422
