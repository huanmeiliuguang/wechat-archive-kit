"""Recovery of interrupted writes in a private realtime query view."""
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from wechat_archive.query.navigator import prepare_live_query_cache


class LiveQueryRecoveryTests(unittest.TestCase):
    def test_hot_journal_is_recovered_without_changing_base(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "base"
            artifact.mkdir()
            marker = artifact / "immutable.txt"
            marker.write_text("unchanged")
            manifest = "a" * 64
            journal = root / "observations.sqlite"
            target = root / "cache" / "live-v2" / f"base-{manifest[:16]}" / "query.sqlite"
            target.parent.mkdir(parents=True)
            with closing(sqlite3.connect(target)) as conn, conn:
                conn.execute("CREATE TABLE live_projection_state(key TEXT PRIMARY KEY,value TEXT)")
                conn.executemany("INSERT INTO live_projection_state VALUES(?,?)", [("base_manifest", manifest), ("journal_path", str(journal.resolve()))])
                conn.execute("CREATE TABLE payload(value TEXT)")
                conn.executemany("INSERT INTO payload VALUES(?)", [("a" * 4000,)] * 200)
            child = """import sqlite3,sys,os
c=sqlite3.connect(sys.argv[1])
c.execute('PRAGMA cache_size=5')
c.execute('BEGIN IMMEDIATE')
c.execute("UPDATE payload SET value=?", ('b'*4000,))
os._exit(0)
"""
            subprocess.run([sys.executable, "-c", child, str(target)], check=True)
            with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as conn:
                with self.assertRaises(sqlite3.OperationalError) as error:
                    conn.execute("SELECT count(*) FROM payload").fetchone()
                self.assertEqual(error.exception.sqlite_errorname, "SQLITE_READONLY_ROLLBACK")
            with patch("wechat_archive.query.navigator._read_summary", return_value=(artifact, manifest, {})):
                self.assertEqual(prepare_live_query_cache(artifact, root / "cache", journal_path=journal), target)
            with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM payload WHERE value=?", ("a" * 4000,)).fetchone()[0], 200)
            self.assertEqual(marker.read_text(), "unchanged")
