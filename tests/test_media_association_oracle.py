import sqlite3
import tempfile
import unittest
from pathlib import Path

from wechat_archive.query.media_association_oracle import (
    calculate_media_association_oracle,
)


class MediaAssociationOracleTests(unittest.TestCase):
    def test_oracle_keeps_detail_evidence_aggregate_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            semantic = root / "semantic.sqlite"
            connection = sqlite3.connect(semantic)
            connection.executescript(
                """
                CREATE TABLE message_resource_links(
                    snapshot_local_message_id TEXT,
                    resource_occurrence_id TEXT
                );
                CREATE TABLE resource_messages(
                    occurrence_id TEXT,
                    message_id INTEGER
                );
                INSERT INTO message_resource_links VALUES('m-1','r-1');
                INSERT INTO resource_messages VALUES('r-1',1);
                """
            )
            connection.commit()
            connection.close()

            resource = root / "resource.sqlite"
            connection = sqlite3.connect(resource)
            connection.executescript(
                """
                CREATE TABLE MessageResourceInfo(
                    message_id INTEGER,
                    packed_info BLOB
                );
                CREATE TABLE MessageResourceDetail(
                    message_id INTEGER,
                    resource_id INTEGER,
                    type INTEGER,
                    size INTEGER,
                    data_index TEXT,
                    packed_info BLOB
                );
                """
            )
            token = "a" * 32
            connection.execute(
                "INSERT INTO MessageResourceInfo VALUES(?,?)",
                (1, b"no locator"),
            )
            connection.execute(
                "INSERT INTO MessageResourceDetail VALUES(?,?,?,?,?,?)",
                (1, 9, 2, 100, f"idx:{token}", f"packed:{token}".encode()),
            )
            connection.commit()
            connection.close()

            hardlink = root / "hardlink.sqlite"
            connection = sqlite3.connect(hardlink)
            connection.executescript(
                """
                CREATE TABLE image_hardlink_info_v4(
                    file_name TEXT,type INTEGER,md5 TEXT,file_size INTEGER,
                    modify_time INTEGER,dir1 INTEGER,dir2 INTEGER
                );
                """
            )
            connection.execute(
                "INSERT INTO image_hardlink_info_v4 VALUES(?,?,?,?,?,?,?)",
                (f"{token}.dat", 2, token, 100, 1, 2, 3),
            )
            connection.commit()
            connection.close()

            report = calculate_media_association_oracle(
                semantic_database=semantic,
                message_resource_database=resource,
                hardlink_database=hardlink,
                snapshot_records=[
                    {
                        "path": f"source/x/msg/attach/y/Img/{token}.dat",
                        "size": 100,
                        "mtime_ns": 1,
                        "sha256": "1" * 64,
                    }
                ],
            )
            self.assertEqual(report["resource_link_count"], 1)
            self.assertEqual(report["r3_exact_recomputed_count"], 0)
            self.assertEqual(report["promotion_eligible_count"], 1)
            serialized = repr(report)
            self.assertNotIn(token, serialized)
            self.assertNotIn("source/x", serialized)
            self.assertNotIn("m-1", serialized)

    def test_ambiguous_snapshot_name_is_not_eligible(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            semantic = root / "semantic.sqlite"
            connection = sqlite3.connect(semantic)
            connection.executescript(
                """
                CREATE TABLE message_resource_links(
                    snapshot_local_message_id TEXT,
                    resource_occurrence_id TEXT
                );
                CREATE TABLE resource_messages(
                    occurrence_id TEXT,
                    message_id INTEGER
                );
                INSERT INTO message_resource_links VALUES('m','r');
                INSERT INTO resource_messages VALUES('r',1);
                """
            )
            connection.commit()
            connection.close()
            resource = root / "resource.sqlite"
            connection = sqlite3.connect(resource)
            connection.executescript(
                """
                CREATE TABLE MessageResourceInfo(message_id INTEGER,packed_info BLOB);
                CREATE TABLE MessageResourceDetail(
                    message_id INTEGER,resource_id INTEGER,type INTEGER,size INTEGER,
                    data_index TEXT,packed_info BLOB
                );
                INSERT INTO MessageResourceInfo VALUES(1,NULL);
                """
            )
            token = "b" * 32
            connection.execute(
                "INSERT INTO MessageResourceDetail VALUES(1,1,2,10,?,?)",
                (token, token.encode()),
            )
            connection.commit()
            connection.close()
            hardlink = root / "hardlink.sqlite"
            connection = sqlite3.connect(hardlink)
            connection.execute(
                """
                CREATE TABLE image_hardlink_info_v4(
                    file_name TEXT,type INTEGER,md5 TEXT,file_size INTEGER,
                    modify_time INTEGER,dir1 INTEGER,dir2 INTEGER
                )
                """
            )
            connection.execute(
                "INSERT INTO image_hardlink_info_v4 VALUES(?,?,?,?,?,?,?)",
                (f"{token}.dat", 2, token, 10, 1, 1, 1),
            )
            connection.commit()
            connection.close()
            records = [
                {
                    "path": f"a/msg/attach/x/Img/{token}.dat",
                    "size": 10,
                    "mtime_ns": 1,
                    "sha256": "1" * 64,
                },
                {
                    "path": f"b/msg/attach/x/Img/{token}.dat",
                    "size": 10,
                    "mtime_ns": 2,
                    "sha256": "2" * 64,
                },
            ]
            report = calculate_media_association_oracle(
                semantic_database=semantic,
                message_resource_database=resource,
                hardlink_database=hardlink,
                snapshot_records=records,
            )
            self.assertEqual(report["dual_field_ambiguous_candidate_count"], 1)
            self.assertEqual(report["promotion_eligible_count"], 0)


if __name__ == "__main__":
    unittest.main()
