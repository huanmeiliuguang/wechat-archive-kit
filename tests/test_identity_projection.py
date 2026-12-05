from __future__ import annotations

import sqlite3
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.query.identity_projection import (
    SELECTED_DATABASES,
    build_identity_database,
    build_identity_projection,
    identity_projection_bindings,
    lookup_names,
    run_identity_query,
    search_identity_names,
    verify_identity_projection,
)


class IdentityProjectionTests(unittest.TestCase):
    def _fixture(self, root: Path, *, duplicate: bool = False) -> dict[str, Path]:
        root.mkdir(parents=True, exist_ok=True)
        contact = root / "contact.db"
        connection = sqlite3.connect(contact)
        connection.executescript(
            """
            CREATE TABLE contact(
                id INTEGER PRIMARY KEY,username TEXT,remark TEXT,nick_name TEXT,
                alias TEXT,remark_pin_yin_initial TEXT,
                remark_quan_pin TEXT,pin_yin_initial TEXT,quan_pin TEXT
            );
            CREATE TABLE stranger(
                id INTEGER PRIMARY KEY,username TEXT,remark TEXT,nick_name TEXT,
                alias TEXT,remark_pin_yin_initial TEXT,
                remark_quan_pin TEXT,pin_yin_initial TEXT,quan_pin TEXT
            );
            CREATE TABLE chat_room(id INTEGER PRIMARY KEY,username TEXT);
            CREATE TABLE chatroom_member(room_id INTEGER,member_id INTEGER);
            """
        )
        connection.executemany(
            "INSERT INTO contact VALUES(?,?,?,?,?,?,?,?,?)",
            [
                (1, "person-a", "备注甲", "昵称甲", "alias-a", "BJ", "beijia", "NJ", "nijia"),
                (2, "room-a@chatroom", "", "项目群", "", "", "", "", ""),
                (3, "member-a", "", "成员甲", "", "", "", "", ""),
            ],
        )
        if duplicate:
            connection.execute(
                "INSERT INTO contact VALUES(?,?,?,?,?,?,?,?,?)",
                (4, "person-a", "", "冲突", "", "", "", "", ""),
            )
        connection.execute(
            "INSERT INTO chat_room VALUES(10,'room-a@chatroom')"
        )
        connection.execute("INSERT INTO chatroom_member VALUES(10,3)")
        connection.commit()
        connection.close()

        contact_fts = root / "contact_fts.db"
        connection = sqlite3.connect(contact_fts)
        connection.executescript(
            """
            CREATE TABLE contact_fts_v5_content(id INTEGER,c0 TEXT,c1 TEXT);
            CREATE TABLE chatroom_member_fts_v3_content(
                id INTEGER,c0 TEXT,c1 TEXT,c2 TEXT
            );
            INSERT INTO contact_fts_v5_content VALUES(1,'beijia','BJ');
            INSERT INTO chatroom_member_fts_v3_content
            VALUES(1,'成员甲','','');
            """
        )
        connection.commit()
        connection.close()

        session = root / "session.db"
        connection = sqlite3.connect(session)
        connection.executescript(
            """
            CREATE TABLE SessionTable(
                username TEXT,last_sender_display_name TEXT
            );
            INSERT INTO SessionTable VALUES('room-a@chatroom','成员甲');
            """
        )
        connection.commit()
        connection.close()

        bizchat = root / "bizchat.db"
        connection = sqlite3.connect(bizchat)
        connection.executescript(
            """
            CREATE TABLE chat_group(
                brand_user_name TEXT,chat_name TEXT
            );
            INSERT INTO chat_group VALUES('biz-a','企业群');
            """
        )
        connection.commit()
        connection.close()

        semantic = root / "query.sqlite"
        connection = sqlite3.connect(semantic)
        connection.executescript(
            """
            CREATE TABLE conversations(
                conversation_id TEXT,username TEXT
            );
            CREATE TABLE messages(sender_username TEXT);
            INSERT INTO conversations VALUES('conversation-a','person-a');
            INSERT INTO conversations
            VALUES('conversation-room','room-a@chatroom');
            INSERT INTO messages VALUES('person-a');
            INSERT INTO messages VALUES('person-a');
            INSERT INTO messages VALUES('member-a');
            """
        )
        connection.commit()
        connection.close()
        return {
            "contact": contact,
            "contact_fts": contact_fts,
            "session": session,
            "bizchat": bizchat,
            "semantic": semantic,
        }

    def test_builds_exact_name_precedence_and_group_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = self._fixture(root)
            projection = root / "identity.sqlite"
            evidence = build_identity_database(
                contact_database=fixture["contact"],
                contact_fts_database=fixture["contact_fts"],
                session_database=fixture["session"],
                bizchat_database=fixture["bizchat"],
                semantic_database=fixture["semantic"],
                output_database=projection,
                metadata={"artifact_id": "identity-projection-synthetic"},
            )
            self.assertEqual(evidence["conversation_count"], 2)
            self.assertEqual(evidence["conversation_named_count"], 2)
            self.assertEqual(evidence["group_member_edge_count"], 1)
            self.assertEqual(evidence["group_member_named_count"], 1)
            self.assertEqual(evidence["distinct_sender_named_count"], 2)
            names = lookup_names(
                projection,
                ["person-a", "room-a@chatroom", "missing"],
            )
            self.assertEqual(names["person-a"]["display_name"], "备注甲")
            self.assertEqual(
                names["person-a"]["display_source"],
                "remark",
            )
            self.assertEqual(
                names["room-a@chatroom"]["display_name"],
                "项目群",
            )
            search = search_identity_names(
                projection,
                "beijia",
                limit=20,
            )
            self.assertEqual(search[0]["username"], "person-a")

    def test_duplicate_contact_username_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = self._fixture(root, duplicate=True)
            with self.assertRaises(RealDiscoveryError) as captured:
                build_identity_database(
                    contact_database=fixture["contact"],
                    contact_fts_database=fixture["contact_fts"],
                    session_database=fixture["session"],
                    bizchat_database=fixture["bizchat"],
                    semantic_database=fixture["semantic"],
                    output_database=root / "identity.sqlite",
                    metadata={"artifact_id": "identity-projection-synthetic"},
                )
            self.assertEqual(
                captured.exception.code,
                "identity_username_conflict",
            )

    def test_build_publishes_manifest_bound_projection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = self._fixture(root / "fixture")
            materialization = root / "materialization"
            records = {}
            local_by_name = {
                "contact.db": fixture["contact"],
                "contact_fts.db": fixture["contact_fts"],
                "session.db": fixture["session"],
                "bizchat.db": fixture["bizchat"],
            }
            for relative, local_name in SELECTED_DATABASES.items():
                destination = materialization / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(local_by_name[local_name], destination)
                metadata = destination.stat()
                records[relative] = {
                    "path": relative,
                    "size": metadata.st_size,
                    "mtime_ns": metadata.st_mtime_ns,
                    "sha256": hashlib.sha256(
                        destination.read_bytes()
                    ).hexdigest(),
                }
            input_lock = root / "input-lock"
            semantic = root / "semantic"
            input_lock.mkdir()
            semantic.mkdir()
            context = {
                "input_lock": input_lock,
                "input_lock_manifest_sha256": "a" * 64,
                "materialization": materialization,
                "materialization_manifest_sha256": "b" * 64,
                "materialization_records": records,
                "semantic": semantic,
                "semantic_manifest_sha256": "c" * 64,
                "semantic_summary": {},
                "materialization_id": "pc-local-full-synthetic",
            }
            with (
                mock.patch(
                    "wechat_archive.query.identity_projection._source_context",
                    return_value=context,
                ),
                mock.patch(
                    "wechat_archive.query.identity_projection.prepare_local_query_cache",
                    return_value=fixture["semantic"],
                ),
            ):
                published = build_identity_projection(
                    input_lock=input_lock,
                    semantic_artifact=semantic,
                    expected_semantic_manifest_sha256="c" * 64,
                    materializations_root=root / "materializations",
                    identity_projections_root=root / "published",
                    staging_root=root / "staging",
                    local_scratch_root=root / "scratch",
                    semantic_runtime_root=root / "semantic-runtime",
                    identity_runtime_root=root / "identity-runtime",
                    code_commit="7" * 40,
                    operation_id="identity-synthetic-operation",
                    io_rate_limit_bps=1024 * 1024 * 100,
                )
                evidence = verify_identity_projection(
                    published,
                    input_locks_root=root / "input-locks",
                    materializations_root=root / "materializations",
                    archive_versions_root=root / "archive-versions",
                    semantic_runtime_root=root / "semantic-runtime",
                    local_scratch_root=root / "verifier-scratch",
                    io_rate_limit_bps=1024 * 1024 * 100,
                )
            self.assertTrue((published / "COMPLETE").is_file())
            self.assertEqual(evidence["verifier_conclusion"], "success")
            bindings = identity_projection_bindings(published)
            self.assertEqual(
                bindings["archive_version_id"],
                semantic.name,
            )
            self.assertFalse(
                (root / "scratch" / "identity-synthetic-operation").exists()
            )

    def test_private_query_requires_bounded_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = self._fixture(root)
            projection = root / "identity.sqlite"
            build_identity_database(
                contact_database=fixture["contact"],
                contact_fts_database=fixture["contact_fts"],
                session_database=fixture["session"],
                bizchat_database=fixture["bizchat"],
                semantic_database=fixture["semantic"],
                output_database=projection,
                metadata={"artifact_id": "identity-projection-synthetic"},
            )
            with self.assertRaises(RealDiscoveryError):
                run_identity_query(
                    root / "missing-artifact",
                    {"mode": "arbitrary_sql"},
                    database_path=projection,
                )


if __name__ == "__main__":
    unittest.main()
