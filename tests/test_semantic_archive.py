from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    write_json,
)
from wechat_archive.query.semantic_archive import (
    activate_semantic_archive_version,
    build_semantic_archive_version,
    cleanup_semantic_version_scratch,
    mark_semantic_version_verified,
    read_active_semantic_archive,
    run_semantic_query,
    verify_semantic_archive_version,
)
from wechat_archive.query.navigator import (
    prepare_local_query_cache,
    run_navigation_query,
)
from wechat_archive.query.local_ui import make_handler


COMMIT = "7" * 40
MESSAGE_DB = "db_storage/message/message_0.db"


def _seal(path: Path) -> str:
    manifest = build_and_verify_staging_manifest(path)
    write_json(
        path / "COMPLETE",
        {"schema_version": 1, "manifest_sha256": manifest},
    )
    return manifest


class SemanticArchiveTests(unittest.TestCase):
    def _fixture(
        self,
        root: Path,
        *,
        ambiguous_session: bool = False,
        wrong_neutral_binding: bool = False,
    ) -> dict[str, Path | str]:
        contract = root / "production-static-contract-synthetic"
        contract.mkdir()
        chat = "chat-a"
        suffix = hashlib.md5(chat.encode("utf-8")).hexdigest()
        definitions = [
            (
                "scope-message",
                MESSAGE_DB,
                f"Msg_{suffix}",
                2,
                [
                    ("local_id", "INTEGER", "source_identifier_candidate"),
                    ("server_id", "INTEGER", "source_identifier_candidate"),
                    (
                        "local_type",
                        "INTEGER",
                        "source_classification_candidate",
                    ),
                    (
                        "real_sender_id",
                        "INTEGER",
                        "source_identifier_candidate",
                    ),
                    ("create_time", "INTEGER", "source_time_candidate"),
                    ("message_content", "TEXT", "text_payload_candidate"),
                ],
            ),
            (
                "scope-session",
                "db_storage/session/session.db",
                "SessionTable",
                2 if ambiguous_session else 1,
                [
                    ("username", "TEXT", "opaque_field"),
                    ("last_timestamp", "INTEGER", "source_time_candidate"),
                ],
            ),
            (
                "scope-sender",
                MESSAGE_DB,
                "Name2Id",
                1,
                [("user_name", "TEXT", "opaque_field")],
            ),
            (
                "scope-chat-name",
                "db_storage/message/message_resource.db",
                "ChatName2Id",
                1,
                [("user_name", "TEXT", "opaque_field")],
            ),
            (
                "scope-resource-sender",
                "db_storage/message/message_resource.db",
                "SenderName2Id",
                1,
                [("user_name", "TEXT", "opaque_field")],
            ),
            (
                "scope-resource",
                "db_storage/message/message_resource.db",
                "MessageResourceInfo",
                1,
                [
                    (
                        "message_id",
                        "INTEGER",
                        "source_identifier_candidate",
                    ),
                    ("chat_id", "INTEGER", "source_identifier_candidate"),
                    (
                        "sender_id",
                        "INTEGER",
                        "source_identifier_candidate",
                    ),
                    (
                        "message_local_type",
                        "INTEGER",
                        "source_classification_candidate",
                    ),
                    (
                        "message_create_time",
                        "INTEGER",
                        "source_time_candidate",
                    ),
                    (
                        "message_local_id",
                        "INTEGER",
                        "source_identifier_candidate",
                    ),
                    (
                        "message_svr_id",
                        "INTEGER",
                        "source_identifier_candidate",
                    ),
                ],
            ),
        ]
        table_rows = []
        field_rows = []
        for selector, database, name, count, fields in definitions:
            table_rows.append(
                {
                    "schema_version": 1,
                    "database_selector": database,
                    "table_selector": selector,
                    "table_name": name,
                    "row_count": count,
                    "field_count": len(fields),
                    "outcome": "normalized",
                    "reason_code": None,
                    "locator_kind": "sqlite_rowid",
                    "locator_fields": [],
                    "object_class": "sqlite_table_occurrence",
                    "schema_fingerprint": "1" * 64,
                }
            )
            for ordinal, (field_name, declared, concept) in enumerate(fields):
                field_rows.append(
                    {
                        "schema_version": 1,
                        "database_selector": database,
                        "table_selector": selector,
                        "field_selector": f"{selector}-field-{ordinal}",
                        "field_name": field_name,
                        "ordinal": ordinal,
                        "declared_type": declared,
                        "neutral_concept": concept,
                        "evidence_level": "schema_and_value_shape",
                        "outcome": "normalized",
                        "reason_code": None,
                        "storage_class_counts": {},
                        "null_count": 0,
                        "non_null_count": count,
                        "minimum_byte_length": 1,
                        "maximum_byte_length": 64,
                    }
                )
        (contract / "table-scope-results.jsonl").write_bytes(
            b"".join(canonical_json(row) + b"\n" for row in table_rows)
        )
        (contract / "field-mappings.jsonl").write_bytes(
            b"".join(canonical_json(row) + b"\n" for row in field_rows)
        )
        contract_manifest = _seal(contract)

        authority = root / "authority-store-synthetic"
        authority.mkdir()
        database = sqlite3.connect(authority / "archive.db")
        database.executescript(
            """
            CREATE TABLE source_occurrences(
                occurrence_id TEXT PRIMARY KEY,
                scope_unit_id TEXT NOT NULL,
                source_locator_json TEXT NOT NULL,
                payload_json TEXT
            );
            CREATE TABLE cas_objects(
                object_sha256 TEXT PRIMARY KEY,
                object_size INTEGER NOT NULL
            );
            CREATE TABLE source_occurrence_cas_refs(
                occurrence_id TEXT NOT NULL,
                object_sha256 TEXT NOT NULL,
                ref_kind TEXT NOT NULL,
                field_selector TEXT
            );
            """
        )

        def payload(values: list[object]) -> str:
            encoded = []
            for value in values:
                if value is None:
                    encoded.append(None)
                elif isinstance(value, int):
                    encoded.append(["integer_v1", value])
                else:
                    encoded.append(["text_utf8_v1", value])
            return canonical_json(
                {"schema_version": 1, "values": encoded}
            ).decode("ascii")

        rows = [
            (
                "session-a",
                "scope-session",
                '{"locator_kind":"sqlite_rowid","rowid":1}',
                payload([chat, 1_700_000_002]),
            ),
            (
                "sender-a",
                "scope-sender",
                '{"locator_kind":"sqlite_rowid","rowid":7}',
                payload(["sender-a"]),
            ),
            (
                "chat-name-a",
                "scope-chat-name",
                '{"locator_kind":"sqlite_rowid","rowid":9}',
                payload([chat]),
            ),
            (
                "resource-sender-a",
                "scope-resource-sender",
                '{"locator_kind":"sqlite_rowid","rowid":8}',
                payload(["sender-a"]),
            ),
            (
                "message-a",
                "scope-message",
                '{"locator_kind":"sqlite_rowid","rowid":1}',
                payload(
                    [1, 101, 1, 7, 1_700_000_001, "hello semantic world"]
                ),
            ),
            (
                "message-b",
                "scope-message",
                '{"locator_kind":"sqlite_rowid","rowid":2}',
                payload(
                    [2, 102, 3, 7, 1_700_000_002, "<msg>image</msg>"]
                ),
            ),
            (
                "resource-a",
                "scope-resource",
                '{"locator_kind":"sqlite_rowid","rowid":1}',
                payload([55, 9, 8, 3, 1_700_000_002, 2, 102]),
            ),
        ]
        if ambiguous_session:
            rows.append(
                (
                    "session-b",
                    "scope-session",
                    '{"locator_kind":"sqlite_rowid","rowid":2}',
                    payload([chat, 1_700_000_002]),
                )
            )
        database.executemany(
            "INSERT INTO source_occurrences VALUES(?,?,?,?)", rows
        )
        database.execute(
            "INSERT INTO cas_objects VALUES(?,?)", ("d" * 64, 123)
        )
        database.execute(
            "INSERT INTO source_occurrence_cas_refs VALUES(?,?,?,?)",
            ("message-b", "d" * 64, "image_blob", "scope-message-field-5"),
        )
        database.commit()
        database.close()
        write_json(
            authority / "authority-report.json",
            {
                "schema_version": 1,
                "artifact_id": authority.name,
                "expected_count": len(rows),
                "production_contract_id": contract.name,
                "production_contract_manifest_sha256": contract_manifest,
                "source_object_coverage_complete": True,
                "media_cas_coverage_complete": True,
                "semantic_interpretation": "neutral_candidates_only",
            },
        )
        authority_manifest = _seal(authority)
        authority_runtime = root / "runtime" / "authority-import" / "wp20"
        authority_runtime.mkdir(parents=True)
        write_json(
            authority_runtime / "status.json",
            {
                "artifact_id": authority.name,
                "manifest_sha256": authority_manifest,
                "state": "verified",
                "verifier_conclusion": "success",
            },
        )

        neutral = root / "archive-version-neutral"
        neutral.mkdir()
        write_json(
            neutral / "archive-summary.json",
            {
                "schema_version": 1,
                "artifact_id": neutral.name,
                "semantic_interpretation": "neutral_candidates_only",
                "active_version": False,
                "authority_id": (
                    "wrong-authority"
                    if wrong_neutral_binding
                    else authority.name
                ),
                "authority_manifest_sha256": authority_manifest,
                "production_contract_id": contract.name,
                "production_contract_manifest_sha256": contract_manifest,
            },
        )
        neutral_manifest = _seal(neutral)
        neutral_runtime = root / "runtime" / "archive-version" / "wp21"
        neutral_runtime.mkdir(parents=True)
        write_json(
            neutral_runtime / "status.json",
            {
                "artifact_id": neutral.name,
                "manifest_sha256": neutral_manifest,
                "state": "verified",
                "verifier_conclusion": "success",
            },
        )
        return {
            "authority": authority,
            "authority_manifest": authority_manifest,
            "authority_runtime": root / "runtime" / "authority-import",
            "contract": contract,
            "neutral": neutral,
            "neutral_manifest": neutral_manifest,
            "neutral_runtime": root / "runtime" / "archive-version",
            "versions": root / "versions",
            "staging": root / "staging",
            "scratch": root / "scratch",
            "runtime": root / "runtime" / "semantic",
            "active": root / "active-version.json",
        }

    def _build(self, fixture: dict[str, Path | str]) -> Path:
        return build_semantic_archive_version(
            fixture["authority"],
            fixture["contract"],
            fixture["neutral"],
            expected_authority_manifest_sha256=fixture[
                "authority_manifest"
            ],
            expected_neutral_manifest_sha256=fixture["neutral_manifest"],
            authority_runtime_root=fixture["authority_runtime"],
            archive_version_runtime_root=fixture["neutral_runtime"],
            archive_versions_root=fixture["versions"],
            staging_root=fixture["staging"],
            local_scratch_root=fixture["scratch"],
            runtime_root=fixture["runtime"],
            code_commit=COMMIT,
            operation_id="wp21-semantic-test",
            io_rate_limit_bps=None,
            require_separate_volume=False,
        )

    def test_build_verify_query_activate_snapshot_local_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            artifact = self._build(fixture)
            evidence = verify_semantic_archive_version(artifact)
            self.assertEqual(evidence["message_count"], 2)
            self.assertEqual(evidence["conversation_count"], 1)
            self.assertEqual(evidence["time_mapped_count"], 2)
            self.assertEqual(evidence["sender_mapped_count"], 2)
            self.assertEqual(evidence["resource_linked_message_count"], 1)
            self.assertEqual(evidence["direct_cas_linked_message_count"], 1)

            search = run_semantic_query(
                artifact,
                {"mode": "search", "query_text": "semantic"},
            )
            self.assertEqual(search["result_count"], 1)
            context = run_semantic_query(
                artifact,
                {
                    "mode": "context",
                    "message_id": "message-b",
                    "before": 1,
                    "after": 0,
                },
            )
            self.assertEqual(
                [
                    row["snapshot_local_message_id"]
                    for row in context["results"]
                ],
                ["message-a", "message-b"],
            )
            media = run_semantic_query(
                artifact, {"mode": "media", "message_id": "message-b"}
            )
            self.assertEqual(media["result_count"], 2)

            mark_semantic_version_verified(
                fixture["runtime"],
                artifact_id=artifact.name,
                manifest_sha256=evidence["manifest_sha256"],
            )
            activation = activate_semantic_archive_version(
                artifact,
                runtime_root=fixture["runtime"],
                active_pointer=fixture["active"],
            )
            self.assertEqual(activation["archive_version_id"], artifact.name)
            self.assertEqual(
                read_active_semantic_archive(
                    fixture["versions"],
                    runtime_root=fixture["runtime"],
                    active_pointer=fixture["active"],
                ),
                artifact,
            )
            for name in (
                "archive-summary.json",
                "query-contract.json",
                "semantic-evidence.json",
                "manifest.json",
                "COMPLETE",
            ):
                content = (artifact / name).read_bytes()
                self.assertNotIn(b"hello semantic world", content)
                self.assertNotIn(b"sender-a", content)

    def test_navigator_supports_browse_calendar_and_short_scoped_search(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            artifact = self._build(fixture)
            chat = hashlib.md5(b"chat-a").hexdigest()

            overview = run_navigation_query(
                artifact,
                {"mode": "overview"},
            )
            self.assertEqual(overview["message_count"], 2)
            self.assertEqual(overview["conversation_count"], 1)
            self.assertEqual(overview["type_counts"]["text"], 1)
            self.assertEqual(
                overview["type_counts"]["direct_binary_reference"],
                1,
            )

            calendar = run_navigation_query(
                artifact,
                {"mode": "calendar"},
            )
            self.assertEqual(calendar["result_count"], 1)
            self.assertEqual(calendar["results"][0]["message_count"], 2)

            conversations = run_navigation_query(
                artifact,
                {
                    "mode": "navigator_conversations",
                    "sort": "messages",
                    "limit": 1,
                },
            )
            self.assertEqual(conversations["total_count"], 1)
            self.assertEqual(
                conversations["results"][0]["conversation_id"],
                chat,
            )

            scoped = run_navigation_query(
                artifact,
                {
                    "mode": "browse",
                    "query_text": "se",
                    "conversation_id": chat,
                },
            )
            self.assertEqual(scoped["total_count"], 1)
            self.assertEqual(
                scoped["results"][0]["snapshot_local_message_id"],
                "message-a",
            )
            with self.assertRaises(RealDiscoveryError) as raised:
                run_navigation_query(
                    artifact,
                    {"mode": "browse", "query_text": "se"},
                )
            self.assertEqual(
                raised.exception.code,
                "navigator_query_request_invalid",
            )

            media = run_navigation_query(
                artifact,
                {"mode": "browse", "media_state": "with_resource"},
            )
            self.assertEqual(media["total_count"], 1)
            self.assertEqual(
                media["results"][0]["snapshot_local_message_id"],
                "message-b",
            )

            bounded = run_navigation_query(
                artifact,
                {
                    "mode": "browse",
                    "start_at": 1_700_000_001,
                    "end_at": 1_700_000_002,
                },
            )
            self.assertEqual(bounded["total_count"], 1)
            self.assertEqual(
                bounded["results"][0]["snapshot_local_message_id"],
                "message-a",
            )

    def test_navigator_local_query_cache_is_exact_and_tamper_evident(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            artifact = self._build(fixture)
            cache_root = Path(temporary) / "query-cache"
            cached = prepare_local_query_cache(
                artifact,
                cache_root,
                rate_limit_bps=None,
            )
            self.assertEqual(
                cached.read_bytes(),
                (artifact / "query.sqlite").read_bytes(),
            )
            cached_overview = run_navigation_query(
                artifact,
                {"mode": "overview"},
                query_database_path=cached,
            )
            self.assertEqual(cached_overview["message_count"], 2)
            self.assertEqual(
                prepare_local_query_cache(
                    artifact,
                    cache_root,
                    rate_limit_bps=32 * 1024 * 1024,
                ),
                cached,
            )
            with cached.open("ab") as stream:
                stream.write(b"tampered")
            with self.assertRaises(RealDiscoveryError) as raised:
                prepare_local_query_cache(
                    artifact,
                    cache_root,
                    rate_limit_bps=None,
                )
            self.assertEqual(
                raised.exception.code,
                "navigator_cache_invalid",
            )

    def test_ambiguous_session_fails_without_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(
                Path(temporary), ambiguous_session=True
            )
            with self.assertRaises(RealDiscoveryError) as raised:
                self._build(fixture)
            self.assertEqual(
                raised.exception.code, "semantic_evidence_gate_failed"
            )
            self.assertFalse(any(Path(fixture["versions"]).glob("*")))
            self.assertFalse(any(Path(fixture["staging"]).glob("*")))

    def test_wrong_neutral_binding_and_unverified_activation_fail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(
                Path(temporary), wrong_neutral_binding=True
            )
            with self.assertRaises(RealDiscoveryError) as raised:
                self._build(fixture)
            self.assertEqual(
                raised.exception.code,
                "semantic_neutral_binding_mismatch",
            )
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            artifact = self._build(fixture)
            with self.assertRaises(RealDiscoveryError) as raised:
                activate_semantic_archive_version(
                    artifact,
                    runtime_root=fixture["runtime"],
                    active_pointer=fixture["active"],
                )
            self.assertEqual(
                raised.exception.code, "semantic_version_not_verified"
            )
            self.assertFalse(Path(fixture["active"]).exists())

    def test_independent_verifier_rejects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            artifact = self._build(fixture)
            with (artifact / "query.sqlite").open("ab") as stream:
                stream.write(b"tampered")
            with self.assertRaises(RealDiscoveryError):
                verify_semantic_archive_version(artifact)

    def test_verified_scratch_cleanup_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            scratch = Path(temporary) / "semantic-scratch"
            operation = scratch / "wp21-semantic-synthetic"
            operation.mkdir(parents=True)
            (operation / "status.json").write_text("{}", encoding="utf-8")

            cleanup_semantic_version_scratch(
                scratch,
                operation_id=operation.name,
            )
            self.assertFalse(operation.exists())

            cleanup_semantic_version_scratch(
                scratch,
                operation_id=operation.name,
            )

    def test_local_ui_serves_active_version_on_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self._fixture(Path(temporary))
            artifact = self._build(fixture)
            evidence = verify_semantic_archive_version(artifact)
            mark_semantic_version_verified(
                fixture["runtime"],
                artifact_id=artifact.name,
                manifest_sha256=evidence["manifest_sha256"],
            )
            activate_semantic_archive_version(
                artifact,
                runtime_root=fixture["runtime"],
                active_pointer=fixture["active"],
            )
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0),
                make_handler(
                    fixture["versions"],
                    runtime_root=fixture["runtime"],
                    active_pointer=fixture["active"],
                ),
            )
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                host, port = server.server_address
                self.assertEqual(host, "127.0.0.1")
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/", timeout=5
                ) as response:
                    html = response.read().decode("utf-8")
                self.assertIn("微信个人档案", html)
                self.assertIn("exact_archive_object_link", html)
                self.assertIn("未关联原因", html)
                with urllib.request.urlopen(
                    "http://127.0.0.1:"
                    f"{port}/api?mode=conversations&limit=10",
                    timeout=5,
                ) as response:
                    payload = json.loads(response.read())
                self.assertEqual(payload["result_count"], 1)
                with urllib.request.urlopen(
                    "http://127.0.0.1:"
                    f"{port}/api?mode=overview",
                    timeout=5,
                ) as response:
                    overview = json.loads(response.read())
                self.assertEqual(overview["message_count"], 2)
                with urllib.request.urlopen(
                    "http://127.0.0.1:"
                    f"{port}/api?mode=browse"
                    "&body_state=nonempty&limit=10",
                    timeout=5,
                ) as response:
                    browse = json.loads(response.read())
                self.assertEqual(browse["total_count"], 2)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
