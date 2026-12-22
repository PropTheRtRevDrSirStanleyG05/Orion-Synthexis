"""Per-account local knowledge-pack review for the LinuxONE dashboard.

This module never performs network I/O and never reads chat transcripts, model
weights, checkpoints, or the host's shared generation-memory file. It accepts
only the existing Synthexis knowledge-pack shape, stages records whose
pack-provided verifier claim meets the expected ID/score format, unchecked,
and exports only individually selected records. The verifier claim is not
cryptographically authenticated by this gateway.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from typing import Any

PACK_FORMAT = "synthexis-pseudo-ai-knowledge-v1"
PACK_VERSION = 1
VERIFIER_ID = "synthexis-local-verifier-v1"
VERIFIER_BAR = 0.8
ALLOWED_SOURCES = {"seeded", "gguf", "frontier_agent", "human_authored", "other"}
MAX_PACK_BYTES = 2 * 1024 * 1024
MAX_RECORDS = 512
MAX_QUESTION_BYTES = 4 * 1024
MAX_ANSWER_BYTES = 24 * 1024
MAX_METADATA_BYTES = 8 * 1024
MAX_EVIDENCE_ITEMS = 32
MAX_QUEUE_BYTES = 2 * 1024 * 1024


def init_schema(db: sqlite3.Connection) -> None:
    db.execute("""
        CREATE TABLE IF NOT EXISTS community_knowledge_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            fingerprint TEXT NOT NULL,
            record_json TEXT NOT NULL,
            selected INTEGER NOT NULL DEFAULT 0 CHECK(selected IN (0,1)),
            created_at INTEGER NOT NULL,
            UNIQUE(user_id, fingerprint)
        )
    """)
    db.execute(
        "CREATE INDEX IF NOT EXISTS community_knowledge_user_idx "
        "ON community_knowledge_records(user_id, id)"
    )


def _size(value: str) -> int:
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("knowledge pack text must be valid UTF-8") from exc


def _text(value: Any, name: str, limit: int, *, required: bool = True) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    if required and not value.strip():
        raise ValueError(f"{name} must not be empty")
    if _size(value) > limit:
        raise ValueError(f"{name} exceeds its size limit")
    return value


def validate_record(record: Any) -> dict[str, Any]:
    fields = {"question", "answer", "source", "provenance", "evidence", "caveats", "verification"}
    if not isinstance(record, dict) or set(record) != fields:
        raise ValueError("knowledge record has missing or unknown fields")

    question = _text(record["question"], "question", MAX_QUESTION_BYTES)
    answer = _text(record["answer"], "answer", MAX_ANSWER_BYTES)
    source = record["source"]
    if not isinstance(source, str) or source not in ALLOWED_SOURCES:
        raise ValueError("knowledge record source is unsupported")
    provenance = _text(record["provenance"], "provenance", MAX_METADATA_BYTES)
    caveats = _text(record["caveats"], "caveats", MAX_METADATA_BYTES)
    evidence = record["evidence"]
    if not isinstance(evidence, list) or not 1 <= len(evidence) <= MAX_EVIDENCE_ITEMS:
        raise ValueError("knowledge record needs 1–32 evidence items")
    evidence = [_text(item, "evidence item", MAX_METADATA_BYTES) for item in evidence]

    verification = record["verification"]
    if not isinstance(verification, dict) or set(verification) - {"status", "verifier_id", "score"}:
        raise ValueError("knowledge record verification has unknown fields")
    status = verification.get("status")
    verifier_id = verification.get("verifier_id")
    score = verification.get("score")
    if status == "local_verifier_passed":
        if verifier_id != VERIFIER_ID or isinstance(score, bool) or not isinstance(score, (int, float)):
            raise ValueError("verified records require the local verifier ID and a score")
        if not math.isfinite(float(score)) or not VERIFIER_BAR <= float(score) <= 1.0:
            raise ValueError("verified record score is outside the accepted range")
    elif status == "candidate_unverified":
        if verifier_id is not None or score is not None:
            raise ValueError("unverified candidates cannot include verifier metadata")
    else:
        raise ValueError("knowledge record verification status is unsupported")

    return {
        "question": question,
        "answer": answer,
        "source": source,
        "provenance": provenance,
        "evidence": evidence,
        "caveats": caveats,
        "verification": {
            "status": status,
            **({"verifier_id": verifier_id} if verifier_id is not None else {}),
            **({"score": score} if score is not None else {}),
        },
    }


def validate_pack(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"format", "version", "records"}:
        raise ValueError("knowledge pack has missing or unknown fields")
    if value["format"] != PACK_FORMAT or type(value["version"]) is not int or value["version"] != PACK_VERSION:
        raise ValueError("unsupported knowledge pack format/version")
    records = value["records"]
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError("knowledge pack must contain 1–512 records")
    clean = {"format": PACK_FORMAT, "version": PACK_VERSION, "records": [validate_record(r) for r in records]}
    encoded = json.dumps(clean, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_PACK_BYTES:
        raise ValueError("knowledge pack exceeds the 2 MiB size cap")
    return clean


def _normalized_question(question: str) -> str:
    return " ".join(question.strip().lower().split()).rstrip("?.")


def _fingerprint(record: dict[str, Any]) -> str:
    material = _normalized_question(record["question"]) + "\0" + record["answer"]
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def import_pack(db: sqlite3.Connection, user_id: int, value: Any) -> dict[str, int]:
    pack = validate_pack(value)
    summary = {"added": 0, "skipped_unverified": 0, "skipped_duplicate": 0, "skipped_limit": 0}
    db.execute("BEGIN IMMEDIATE")
    try:
        existing = db.execute(
            "SELECT record_json FROM community_knowledge_records WHERE user_id=? ORDER BY id",
            (user_id,),
        ).fetchall()
        queue_bytes = sum(_size(row[0]) for row in existing)
        count = len(existing)
        for record in pack["records"]:
            verification = record["verification"]
            if verification["status"] != "local_verifier_passed":
                summary["skipped_unverified"] += 1
                continue
            fingerprint = _fingerprint(record)
            if db.execute(
                "SELECT 1 FROM community_knowledge_records WHERE user_id=? AND fingerprint=?",
                (user_id, fingerprint),
            ).fetchone():
                summary["skipped_duplicate"] += 1
                continue
            encoded = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            added_bytes = _size(encoded)
            if count >= MAX_RECORDS or queue_bytes + added_bytes > MAX_QUEUE_BYTES:
                summary["skipped_limit"] += 1
                continue
            db.execute(
                "INSERT INTO community_knowledge_records(user_id,fingerprint,record_json,selected,created_at) "
                "VALUES(?,?,?,0,?)",
                (user_id, fingerprint, encoded, int(time.time())),
            )
            count += 1
            queue_bytes += added_bytes
            summary["added"] += 1
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return summary


def list_records(db: sqlite3.Connection, user_id: int) -> list[dict[str, Any]]:
    rows = db.execute(
        "SELECT id,record_json,selected,created_at FROM community_knowledge_records WHERE user_id=? ORDER BY id",
        (user_id,),
    ).fetchall()
    return [
        {"id": row[0], "record": json.loads(row[1]), "selected": bool(row[2]), "created_at": row[3]}
        for row in rows
    ]


def set_selected(db: sqlite3.Connection, user_id: int, record_id: int, selected: bool) -> bool:
    row = db.execute(
        "SELECT record_json FROM community_knowledge_records WHERE id=? AND user_id=?",
        (record_id, user_id),
    ).fetchone()
    if not row:
        return False
    if selected:
        record = validate_record(json.loads(row[0]))
        if record["verification"]["status"] != "local_verifier_passed":
            raise ValueError("only verifier-approved records can be selected")
    result = db.execute(
        "UPDATE community_knowledge_records SET selected=? WHERE id=? AND user_id=?",
        (int(selected), record_id, user_id),
    )
    return result.rowcount == 1


def update_metadata(
    db: sqlite3.Connection,
    user_id: int,
    record_id: int,
    provenance: Any,
    evidence_text: Any,
    caveats: Any,
) -> bool:
    provenance = _text(provenance, "provenance", MAX_METADATA_BYTES)
    caveats = _text(caveats, "caveats", MAX_METADATA_BYTES)
    evidence_text = _text(evidence_text, "evidence", MAX_METADATA_BYTES * MAX_EVIDENCE_ITEMS)
    evidence = [line.strip() for line in evidence_text.splitlines() if line.strip()]
    if not 1 <= len(evidence) <= MAX_EVIDENCE_ITEMS:
        raise ValueError("evidence must contain 1–32 non-empty lines")
    if any(_size(item) > MAX_METADATA_BYTES for item in evidence):
        raise ValueError("an evidence item exceeds its size limit")
    row = db.execute(
        "SELECT record_json FROM community_knowledge_records WHERE id=? AND user_id=?",
        (record_id, user_id),
    ).fetchone()
    if not row:
        return False
    record = json.loads(row[0])
    record["provenance"] = provenance
    record["evidence"] = evidence
    record["caveats"] = caveats
    record = validate_record(record)
    encoded = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    old_size = _size(row[0])
    total_size = sum(
        _size(item[0]) for item in db.execute(
            "SELECT record_json FROM community_knowledge_records WHERE user_id=?",
            (user_id,),
        ).fetchall()
    )
    if total_size - old_size + _size(encoded) > MAX_QUEUE_BYTES:
        raise ValueError("review queue exceeds its 2 MiB size cap")
    result = db.execute(
        "UPDATE community_knowledge_records SET record_json=? WHERE id=? AND user_id=?",
        (encoded, record_id, user_id),
    )
    return result.rowcount == 1


def delete_record(db: sqlite3.Connection, user_id: int, record_id: int) -> bool:
    result = db.execute(
        "DELETE FROM community_knowledge_records WHERE id=? AND user_id=?",
        (record_id, user_id),
    )
    return result.rowcount == 1


def clear_user(db: sqlite3.Connection, user_id: int) -> None:
    db.execute("DELETE FROM community_knowledge_records WHERE user_id=?", (user_id,))


def export_selected(db: sqlite3.Connection, user_id: int) -> dict[str, Any]:
    rows = db.execute(
        "SELECT record_json FROM community_knowledge_records WHERE user_id=? AND selected=1 ORDER BY id",
        (user_id,),
    ).fetchall()
    if not rows:
        raise ValueError("select at least one reviewed knowledge record before exporting")
    pack = validate_pack({
        "format": PACK_FORMAT,
        "version": PACK_VERSION,
        "records": [json.loads(row[0]) for row in rows],
    })
    return pack
