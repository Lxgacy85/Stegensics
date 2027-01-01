from fastapi.testclient import TestClient

from app.storage.models import AnalysisStep, FindingRecord, Investigation
from tests.helpers import make_png, upload


def test_upload_reports_flags_steps_and_recommendations(client: TestClient) -> None:
    data = b"the secret is flag{api_round_trip}\n"
    response = upload(client, "clue.txt", data)
    assert response.status_code == 201
    body = response.json()

    matches = body["flags"]["matches"]
    assert [match["value"] for match in matches] == ["flag{api_round_trip}"]
    assert matches[0]["source"] == "ascii"
    assert matches[0]["offset"] == data.index(b"flag{")
    assert "flag" in body["flags"]["prefixes_checked"]

    flag_findings = body["flags"]["findings"]
    assert len(flag_findings) == 1
    assert flag_findings[0]["severity"] == "high"
    assert flag_findings[0]["analyzer"] == "flags"

    assert [step["analyzer"] for step in body["steps"]] == [
        "identification",
        "flags",
        "image_analysis",
    ]
    statuses = {step["analyzer"]: step["status"] for step in body["steps"]}
    assert statuses == {
        "identification": "completed",
        "flags": "completed",
        "image_analysis": "skipped",
    }
    assert all(step["duration_ms"] is not None for step in body["steps"])

    recommendations = body["recommendations"]
    assert recommendations[0]["priority"] == "high"
    assert recommendations[0]["suggested_module"] == "flags"


def test_flag_findings_are_stored_with_their_step(client: TestClient) -> None:
    response = upload(client, "clue.txt", b"flag{stored_in_db}")
    assert response.status_code == 201
    body = response.json()

    with client.app.state.db.session() as session:
        steps = (
            session.query(AnalysisStep)
            .order_by(AnalysisStep.started_at.asc())
            .all()
        )
        assert [step.analyzer for step in steps] == ["identification", "flags", "image_analysis"]
        flag_step = next(step for step in steps if step.analyzer == "flags")
        findings = session.query(FindingRecord).all()
        flag_records = [record for record in findings if record.analyzer == "flags"]
        assert len(flag_records) == 1
        assert flag_records[0].step_id == flag_step.id
        assert flag_records[0].investigation_id == body["investigation"]["id"]
        assert flag_records[0].evidence_json["value"] == "flag{stored_in_db}"


def test_history_lists_all_investigations_newest_first(client: TestClient) -> None:
    first = upload(client, "first.png", make_png()).json()
    second = upload(client, "second.png", make_png()).json()

    response = client.get(f"/api/v1/files/{first['file']['id']}/investigations")
    assert response.status_code == 200
    body = response.json()

    assert body["file_id"] == first["file"]["id"]
    assert len(body["investigations"]) == 2
    assert body["investigations"][0]["id"] == second["investigation"]["id"]
    assert body["investigations"][1]["id"] == first["investigation"]["id"]
    assert body["investigations"][0]["analyzer"] == "orchestrator"
    assert body["investigations"][0]["status"] == "completed"


def test_history_items_include_counts(client: TestClient) -> None:
    created = upload(client, "clue.txt", b"flag{history_count}").json()

    response = client.get(f"/api/v1/files/{created['file']['id']}/investigations")
    assert response.status_code == 200
    item = response.json()["investigations"][0]

    assert item["flag_count"] == 1
    assert item["recommendation_count"] == len(created["recommendations"])
    image_findings = created["image"]["findings"] if created["image"] else []
    expected_findings = (
        len(created["analysis"]["findings"])
        + len(created["flags"]["findings"])
        + len(image_findings)
    )
    assert item["findings_count"] == expected_findings


def test_get_investigation_returns_stored_snapshot(client: TestClient) -> None:
    created = upload(client, "clue.txt", b"flag{snapshot_check}").json()

    response = client.get(f"/api/v1/investigations/{created['investigation']['id']}")
    assert response.status_code == 200
    body = response.json()

    assert body["file"]["id"] == created["file"]["id"]
    assert body["investigation"] == created["investigation"]
    assert body["analysis"] == created["analysis"]
    assert body["flags"] == created["flags"]
    assert body["image"] == created["image"]
    assert body["recommendations"] == created["recommendations"]
    assert body["steps"] == created["steps"]


def test_get_file_returns_flags_and_steps(client: TestClient) -> None:
    created = upload(client, "clue.txt", b"flag{get_file_check}").json()

    response = client.get(f"/api/v1/files/{created['file']['id']}")
    assert response.status_code == 200
    body = response.json()

    assert body["flags"] == created["flags"]
    assert body["image"] == created["image"]
    assert body["recommendations"] == created["recommendations"]
    assert body["steps"] == created["steps"]


def test_second_upload_creates_new_history_entry(client: TestClient) -> None:
    created = upload(client, "clue.txt", b"flag{second_run}").json()
    upload(client, "clue.txt", b"flag{second_run}")

    with client.app.state.db.session() as session:
        assert session.query(Investigation).count() == 2

    history = client.get(f"/api/v1/files/{created['file']['id']}/investigations").json()
    assert len(history["investigations"]) == 2
    assert history["investigations"][0]["id"] != history["investigations"][1]["id"]


def test_unknown_investigation_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/investigations/does-not-exist")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_unknown_file_history_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/files/does-not-exist/investigations")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
