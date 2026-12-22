import json
import sqlite3
import unittest
from unittest.mock import patch

import community_packs


def verified_record(question="What is 6 times 7?", answer="42"):
    return {
        "question": question,
        "answer": answer,
        "source": "human_authored",
        "provenance": "Reviewed from a harmless arithmetic fixture.",
        "evidence": ["tests::verified_fixture"],
        "caveats": "Applies to this arithmetic example.",
        "verification": {
            "status": "local_verifier_passed",
            "verifier_id": community_packs.VERIFIER_ID,
            "score": 0.95,
        },
    }


def candidate_record():
    record = verified_record("What remains unverified?", "A candidate answer.")
    record["verification"] = {
        "status": "candidate_unverified",
        "verifier_id": None,
        "score": None,
    }
    return record


def pack(*records):
    return {"format": community_packs.PACK_FORMAT, "version": 1, "records": list(records)}


class CommunityPackTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.execute("CREATE TABLE users(id INTEGER PRIMARY KEY)")
        self.db.executemany("INSERT INTO users(id) VALUES(?)", [(1,), (2,)])
        community_packs.init_schema(self.db)
        self.addCleanup(self.db.close)

    def test_import_stages_only_verified_records_unselected_with_provenance(self):
        summary = community_packs.import_pack(self.db, 1, pack(verified_record(), candidate_record()))
        self.assertEqual(summary, {
            "added": 1,
            "skipped_unverified": 1,
            "skipped_duplicate": 0,
            "skipped_limit": 0,
        })
        records = community_packs.list_records(self.db, 1)
        self.assertEqual(len(records), 1)
        self.assertFalse(records[0]["selected"])
        self.assertEqual(records[0]["record"]["question"], "What is 6 times 7?")
        self.assertEqual(records[0]["record"]["source"], "human_authored")
        self.assertEqual(records[0]["record"]["provenance"], "Reviewed from a harmless arithmetic fixture.")
        self.assertEqual(records[0]["record"]["evidence"], ["tests::verified_fixture"])
        self.assertEqual(records[0]["record"]["verification"]["score"], 0.95)

    def test_duplicate_import_is_idempotent_and_accounts_are_isolated(self):
        first = community_packs.import_pack(self.db, 1, pack(verified_record()))
        duplicate = community_packs.import_pack(self.db, 1, pack(verified_record("  what is 6 times 7?  ")))
        other_user = community_packs.import_pack(self.db, 2, pack(verified_record()))
        self.assertEqual(first["added"], 1)
        self.assertEqual(duplicate["skipped_duplicate"], 1)
        self.assertEqual(other_user["added"], 1)
        self.assertEqual(len(community_packs.list_records(self.db, 1)), 1)
        self.assertEqual(len(community_packs.list_records(self.db, 2)), 1)

    def test_export_contains_only_selected_records_and_retains_provenance(self):
        community_packs.import_pack(self.db, 1, pack(verified_record(), verified_record("What is 7 times 8?", "56")))
        records = community_packs.list_records(self.db, 1)
        self.assertFalse(records[0]["selected"])
        community_packs.update_metadata(
            self.db, 1, records[0]["id"],
            "Reviewed locally; contains no account data.",
            "tests::checked\ndocs/arithmetic.md",
            "Limited to the stated operation.",
        )
        self.assertTrue(community_packs.set_selected(self.db, 1, records[0]["id"], True))
        output = community_packs.export_selected(self.db, 1)
        self.assertEqual(len(output["records"]), 1)
        record = output["records"][0]
        self.assertEqual(record["question"], "What is 6 times 7?")
        self.assertEqual(record["answer"], "42")
        self.assertEqual(record["provenance"], "Reviewed locally; contains no account data.")
        self.assertEqual(record["evidence"], ["tests::checked", "docs/arithmetic.md"])
        self.assertEqual(record["caveats"], "Limited to the stated operation.")
        self.assertEqual(record["verification"]["verifier_id"], community_packs.VERIFIER_ID)
        self.assertNotIn("What is 7 times 8?", str(output))
        self.assertNotIn("private chat", str(output))

    def test_metadata_queue_cap_counts_utf8_bytes(self):
        community_packs.import_pack(self.db, 1, pack(verified_record(question="π" * 10)))
        stored = self.db.execute(
            "SELECT record_json FROM community_knowledge_records WHERE user_id=1"
        ).fetchone()[0]
        old_size = len(stored.encode("utf-8"))
        updated = json.loads(stored)
        updated["provenance"] = "λ" * 100
        expected_size = len(json.dumps(updated, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        with patch.object(community_packs, "MAX_QUEUE_BYTES", expected_size - 1):
            with self.assertRaisesRegex(ValueError, "review queue exceeds its 2 MiB size cap"):
                community_packs.update_metadata(
                    self.db, 1, 1, "λ" * 100, "tests::verified_fixture",
                    "Applies to this arithmetic example.",
                )

    def test_unselected_export_and_cross_account_mutation_are_rejected(self):
        community_packs.import_pack(self.db, 1, pack(verified_record()))
        record_id = community_packs.list_records(self.db, 1)[0]["id"]
        with self.assertRaisesRegex(ValueError, "select at least one"):
            community_packs.export_selected(self.db, 1)
        self.assertFalse(community_packs.set_selected(self.db, 2, record_id, True))
        self.assertFalse(community_packs.delete_record(self.db, 2, record_id))
        self.assertEqual(len(community_packs.list_records(self.db, 1)), 1)
        self.assertEqual(community_packs.list_records(self.db, 2), [])

    def test_pack_validation_rejects_unknown_fields_low_scores_and_bad_verification(self):
        bad = verified_record()
        bad["extra"] = "must not pass"
        with self.assertRaises(ValueError):
            community_packs.validate_pack(pack(bad))
        low = verified_record()
        low["verification"]["score"] = 0.79
        with self.assertRaises(ValueError):
            community_packs.validate_pack(pack(low))
        bad_source = verified_record()
        bad_source["source"] = "unknown"
        with self.assertRaises(ValueError):
            community_packs.validate_pack(pack(bad_source))

    def test_opt_out_clear_removes_only_that_accounts_staged_records(self):
        community_packs.import_pack(self.db, 1, pack(verified_record()))
        community_packs.import_pack(self.db, 2, pack(verified_record()))
        community_packs.clear_user(self.db, 1)
        self.assertEqual(community_packs.list_records(self.db, 1), [])
        self.assertEqual(len(community_packs.list_records(self.db, 2)), 1)


if __name__ == "__main__":
    unittest.main()
