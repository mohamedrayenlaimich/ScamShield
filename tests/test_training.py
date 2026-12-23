import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import db as db_module
from backend.agents import trainer as trainer_module
from backend.agents.trainer import EXAMPLES, EXAMPLES_BY_ID
from backend.config import Settings
from backend.main import app

DEVICE_ID = "dev-train-000000000000001"
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


def read_frontend(name: str) -> str:
    return (FRONTEND_DIR / name).read_text(encoding="utf-8")


@pytest.fixture
def client_and_db(tmp_path, monkeypatch):
    db_path = tmp_path / "phase7_training.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    trainer_module.reset_training_state()
    client = TestClient(app)
    yield client, db_path
    trainer_module.reset_training_state()


def test_at_least_20_builtin_examples_are_complete():
    assert len(EXAMPLES) >= 20
    answers = {example["answer"] for example in EXAMPLES}
    assert answers == {"SCAM", "LOOKS_SAFE"}
    ids = [example["id"] for example in EXAMPLES]
    assert len(ids) == len(set(ids))
    for example in EXAMPLES:
        assert isinstance(example["text"], str) and example["text"].strip()
        assert example["answer"] in {"SCAM", "LOOKS_SAFE"}
        assert example["scam_type"]
        explanations = example["explanations"]
        assert set(explanations) == {"en", "fr", "derja"}
        for text in explanations.values():
            assert isinstance(text, str) and text.strip()
        for url in re.findall(r"https?://\S+", example["text"]):
            url = url.rstrip(".,);")
            host = url.split("://", 1)[1].split("/", 1)[0]
            assert host.endswith((".example.com", ".example.org")), host
        assert not re.search(r"\+?\d[\d ]{7,}", example["text"])


def test_next_example_hides_answer(client_and_db):
    client, _ = client_and_db
    response = client.get("/training/next", params={"device_id": DEVICE_ID})
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["example_id"], int)
    assert isinstance(body["text"], str) and body["text"].strip()
    for hidden in (
        "answer",
        "correct_answer",
        "correct",
        "scam_type",
        "explanation",
        "explanations",
    ):
        assert hidden not in body


def test_next_rotates_and_does_not_repeat_immediately(client_and_db):
    client, _ = client_and_db
    first = client.get("/training/next", params={"device_id": DEVICE_ID}).json()
    second = client.get("/training/next", params={"device_id": DEVICE_ID}).json()
    assert first["example_id"] != second["example_id"]
    seen = {first["example_id"], second["example_id"]}
    previous = second["example_id"]
    for _ in range(len(EXAMPLES) - 2):
        nxt = client.get("/training/next", params={"device_id": DEVICE_ID}).json()
        assert nxt["example_id"] != previous
        previous = nxt["example_id"]
        seen.add(nxt["example_id"])
    assert len(seen) == len(EXAMPLES)


def test_correct_answer_scores_and_progress(client_and_db):
    client, _ = client_and_db
    example = client.get("/training/next", params={"device_id": DEVICE_ID}).json()
    correct_answer = EXAMPLES_BY_ID[example["example_id"]]["answer"]

    response = client.post(
        "/training/answer",
        json={
            "example_id": example["example_id"],
            "answer": correct_answer,
            "device_id": DEVICE_ID,
            "language": "en",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["correct"] is True
    assert body["correct_answer"] == correct_answer
    assert body["your_answer"] == correct_answer
    assert body["score"] == 10
    assert body["total_answered"] == 1
    assert body["correct_count"] == 1
    assert body["explanation"]
    assert set(body["explanations"]) == {"en", "fr", "derja"}

    progress = client.get("/training/progress", params={"device_id": DEVICE_ID})
    assert progress.status_code == 200
    assert progress.json()["total_answered"] == 1
    assert progress.json()["correct_count"] == 1
    assert progress.json()["score"] == 10


def test_wrong_answer_explains_and_does_not_score(client_and_db):
    client, _ = client_and_db
    example = client.get("/training/next", params={"device_id": DEVICE_ID}).json()
    correct_answer = EXAMPLES_BY_ID[example["example_id"]]["answer"]
    wrong_answer = "SCAM" if correct_answer == "LOOKS_SAFE" else "LOOKS_SAFE"

    response = client.post(
        "/training/answer",
        json={
            "example_id": example["example_id"],
            "answer": wrong_answer,
            "device_id": DEVICE_ID,
            "language": "fr",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["correct"] is False
    assert body["correct_answer"] == correct_answer
    assert body["your_answer"] == wrong_answer
    assert body["score"] == 0
    assert body["streak"] == 0
    assert body["explanation"] == EXAMPLES_BY_ID[example["example_id"]]["explanations"]["fr"]
    assert body["explanation"]


def test_progress_counts_multiple_answers(client_and_db):
    client, _ = client_and_db
    first = client.get("/training/next", params={"device_id": DEVICE_ID}).json()
    second = client.get("/training/next", params={"device_id": DEVICE_ID}).json()

    answer_first = EXAMPLES_BY_ID[first["example_id"]]["answer"]
    answer_second = EXAMPLES_BY_ID[second["example_id"]]["answer"]
    wrong_second = "SCAM" if answer_second == "LOOKS_SAFE" else "LOOKS_SAFE"

    client.post(
        "/training/answer",
        json={
            "example_id": first["example_id"],
            "answer": answer_first,
            "device_id": DEVICE_ID,
        },
    )
    client.post(
        "/training/answer",
        json={
            "example_id": second["example_id"],
            "answer": wrong_second,
            "device_id": DEVICE_ID,
        },
    )

    progress = client.get("/training/progress", params={"device_id": DEVICE_ID}).json()
    assert progress["total_answered"] == 2
    assert progress["correct_count"] == 1
    assert progress["score"] == 10
    assert progress["streak"] == 0


def test_unknown_device_progress_is_zero(client_and_db):
    client, _ = client_and_db
    progress = client.get("/training/progress", params={"device_id": DEVICE_ID})
    assert progress.status_code == 200
    assert progress.json() == {
        "total_answered": 0,
        "correct_count": 0,
        "score": 0,
        "streak": 0,
    }


def test_invalid_example_and_answer_are_rejected(client_and_db):
    client, _ = client_and_db
    missing = client.post(
        "/training/answer",
        json={"example_id": 99999, "answer": "SCAM", "device_id": DEVICE_ID},
    )
    assert missing.status_code == 404
    bad_answer = client.post(
        "/training/answer",
        json={"example_id": 1, "answer": "MAYBE", "device_id": DEVICE_ID},
    )
    assert bad_answer.status_code == 422


def test_training_progress_is_per_device(client_and_db):
    client, _ = client_and_db
    example = client.get("/training/next", params={"device_id": DEVICE_ID}).json()
    correct_answer = EXAMPLES_BY_ID[example["example_id"]]["answer"]
    client.post(
        "/training/answer",
        json={
            "example_id": example["example_id"],
            "answer": correct_answer,
            "device_id": DEVICE_ID,
        },
    )
    other = client.get(
        "/training/progress", params={"device_id": "dev-train-000000000000002"}
    ).json()
    assert other["total_answered"] == 0
    assert other["score"] == 0


def test_learn_frontend_contract():
    html = read_frontend("index.html")
    js = read_frontend("app.js")
    for element_id in (
        "nav-home",
        "nav-learn",
        "nav-community",
        "nav-family",
        "screen-learn",
        "training-text",
        "btn-train-scam",
        "btn-train-safe",
        "training-feedback",
        "training-result",
        "training-explanation",
        "btn-training-next",
    ):
        assert f'id="{element_id}"' in html
    for path in ("/training/next", "/training/answer", "/training/progress"):
        assert path in js
    for key in ("navLearn", "learnTitle", "btnTrainScam", "btnTrainSafe", "trainingNext"):
        assert js.count(f"{key}:") == 3
