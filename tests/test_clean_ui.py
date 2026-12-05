"""Tests for WP-23 Clean UI (local_ui.py)."""

import http.client
import json
import re
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from wechat_archive.query.local_ui import HTML, make_handler


class CleanUITests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.versions_root = self.root / "versions"
        self.runtime_root = self.root / "runtime"
        self.active_pointer = self.root / "active.json"
        self.query_db = self.root / "query.sqlite"
        self.identity_db = self.root / "identity.sqlite"

        self.versions_root.mkdir(parents=True)
        self.runtime_root.mkdir(parents=True)

        # Init synthetic query.sqlite with full schema matching navigator expectations
        conn = sqlite3.connect(self.query_db)
        conn.executescript(
            """
            CREATE TABLE conversations(conversation_id TEXT PRIMARY KEY, username TEXT);
            CREATE TABLE messages(
                snapshot_local_message_id TEXT PRIMARY KEY,
                conversation_id TEXT,
                sent_at_unix INTEGER,
                local_type INTEGER,
                type_label TEXT,
                sender_username TEXT,
                body TEXT,
                direct_cas_ref_count INTEGER DEFAULT 0,
                resource_match_count INTEGER DEFAULT 0,
                message_seq INTEGER,
                database_selector TEXT DEFAULT 'message_0.sqlite'
            );
            INSERT INTO conversations VALUES('conv1', 'wxid_test');
            INSERT INTO messages VALUES('m1', 'conv1', 1700000000, 1, 'text', 'wxid_test', '测试消息1', 0, 0, 1, 'message_0.sqlite');
            """
        )
        conn.commit()
        conn.close()

        # Init synthetic identity.sqlite
        iconn = sqlite3.connect(self.identity_db)
        iconn.executescript(
            """
            CREATE TABLE names(username TEXT PRIMARY KEY, display_name TEXT, display_source TEXT, subject_kind TEXT);
            CREATE TABLE name_aliases(username TEXT, alias_value TEXT, PRIMARY KEY(username, alias_value));
            CREATE TABLE group_members(room_username TEXT, member_username TEXT, PRIMARY KEY(room_username, member_username));
            INSERT INTO names VALUES('wxid_test', '测试用户', 'remark', 'contact');
            """
        )
        iconn.commit()
        iconn.close()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_html_contains_clean_ui_components(self):
        # Verify required Linear / macOS Clean UI components
        self.assertIn("微信个人档案", HTML)
        self.assertIn('id="global-search"', HTML)
        self.assertIn('id="btn-copy-agent"', HTML)
        self.assertIn("复制给 Agent", HTML)
        self.assertIn('id="lightbox"', HTML)
        self.assertIn('id="chat-window"', HTML)
        # Compatibility strings required by test_semantic_archive.py
        self.assertIn("exact_archive_object_link", HTML)
        self.assertIn("未关联原因", HTML)

    @patch("wechat_archive.query.local_ui.read_active_semantic_archive")
    def test_clean_ui_server_and_agent_endpoint(self, mock_read_active):
        mock_artifact = MagicMock()
        mock_artifact.name = "synthetic-archive-v1"
        mock_read_active.return_value = mock_artifact

        handler_cls = make_handler(
            self.versions_root,
            runtime_root=self.runtime_root,
            active_pointer=self.active_pointer,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            bound_archive_id="synthetic-archive-v1",
            policy_path=self.root / "preferences.json",
        )

        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()

        try:
            # 1. Test Root GET returns clean HTML with correct security headers (X-Frame-Options DENY, CSP frame-ancestors 'none')
            req = urllib.request.Request(f"http://127.0.0.1:{port}/")
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, HTTPStatus.OK)
                self.assertEqual(resp.headers.get("Content-Type"), "text/html; charset=utf-8")
                self.assertIn("nosniff", resp.headers.get("X-Content-Type-Options", ""))
                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                self.assertIn("frame-ancestors 'none'", resp.headers.get("Content-Security-Policy", ""))
                html_body = resp.read().decode("utf-8")
                self.assertIn("微信个人档案", html_body)
                self.assertIn("复制给 Agent", html_body)

            token = re.search(r"'X-Archive-Token': '([^']+)'", html_body).group(1)

            # 2. Host and CSRF Defenses (DNS Rebinding prevention)
            # 2a. GET with fake Host returns 403
            fake_get_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/",
                headers={"Host": "evil.attacker.com"},
            )
            with self.assertRaises(urllib.error.HTTPError) as rejected:
                urllib.request.urlopen(fake_get_req, timeout=5)
            self.assertEqual(rejected.exception.code, HTTPStatus.FORBIDDEN)

            # 2b. POST with fake Host + matching Origin + correct token returns 403
            fake_post_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api",
                data=json.dumps({"mode": "set_category", "conversation_id": "conv1", "category": "promotion"}).encode(),
                headers={
                    "Host": "evil.attacker.com",
                    "Origin": "http://evil.attacker.com",
                    "X-Archive-Token": token,
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as rejected:
                urllib.request.urlopen(fake_post_req, timeout=5)
            self.assertEqual(rejected.exception.code, HTTPStatus.FORBIDDEN)

            # 2c. POST with missing Origin + correct token returns 403
            missing_origin_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api",
                data=json.dumps({"mode": "set_category", "conversation_id": "conv1", "category": "promotion"}).encode(),
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "X-Archive-Token": token,
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as rejected:
                urllib.request.urlopen(missing_origin_req, timeout=5)
            self.assertEqual(rejected.exception.code, HTTPStatus.FORBIDDEN)

            # 2d. Cross-origin POST with untrusted Origin returns 403
            denied = urllib.request.Request(
                f"http://127.0.0.1:{port}/api",
                data=b'{"mode":"set_category"}',
                method="POST",
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Origin": "https://untrusted.example",
                    "Content-Type": "application/json",
                },
            )
            with self.assertRaises(urllib.error.HTTPError) as rejected:
                urllib.request.urlopen(denied, timeout=5)
            self.assertEqual(rejected.exception.code, HTTPStatus.FORBIDDEN)

            # 3. Content-Length & JSON parsing defenses
            # 3a. Negative Content-Length returns 400
            hconn = http.client.HTTPConnection("127.0.0.1", port)
            hconn.putrequest("POST", "/api")
            hconn.putheader("Host", f"127.0.0.1:{port}")
            hconn.putheader("Origin", f"http://127.0.0.1:{port}")
            hconn.putheader("X-Archive-Token", token)
            hconn.putheader("Content-Type", "application/json")
            hconn.putheader("Content-Length", "-1")
            hconn.endheaders()
            hresp = hconn.getresponse()
            self.assertEqual(hresp.status, HTTPStatus.BAD_REQUEST)
            hconn.close()

            # 3b. Content-Length > 65536 returns 413
            hconn = http.client.HTTPConnection("127.0.0.1", port)
            hconn.putrequest("POST", "/api")
            hconn.putheader("Host", f"127.0.0.1:{port}")
            hconn.putheader("Origin", f"http://127.0.0.1:{port}")
            hconn.putheader("X-Archive-Token", token)
            hconn.putheader("Content-Type", "application/json")
            hconn.putheader("Content-Length", "70000")
            hconn.endheaders()
            hresp = hconn.getresponse()
            self.assertEqual(hresp.status, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            hconn.close()

            # 3c. Non-dict JSON parse results (list, null, primitive) return 400
            for bad_body in (b"[]", b"null", b'"raw_string"', b"12345"):
                bad_json_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api",
                    data=bad_body,
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": f"http://127.0.0.1:{port}",
                        "X-Archive-Token": token,
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_json_req, timeout=5)
                self.assertEqual(ctx.exception.code, HTTPStatus.BAD_REQUEST)

            # 4. Mutation GETs are strictly rejected with 405 Method Not Allowed
            for mode in ("sync_now", "prune_conversation", "toggle_ignore_conversation", "set_category"):
                with self.assertRaises(urllib.error.HTTPError) as rejected:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api?mode={mode}&conversation_id=conv1", timeout=5)
                self.assertEqual(rejected.exception.code, HTTPStatus.METHOD_NOT_ALLOWED)

            # 5. Normal POST with valid Host, Origin, and Token succeeds
            for category in ("promotion", "auto"):
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api",
                    data=json.dumps({"mode": "set_category", "conversation_id": "conv1", "category": category}).encode(),
                    headers={
                        "Host": f"127.0.0.1:{port}",
                        "Origin": f"http://127.0.0.1:{port}",
                        "X-Archive-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(request, timeout=5) as response:
                    result = json.load(response)
                expected = {"conv1": "promotion"} if category == "promotion" else {}
                self.assertEqual(result["policy"]["category_overrides"], expected)

            # 6. Test /api?mode=agent_context
            target_encoded = urllib.parse.quote("测试用户")
            agent_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api?mode=agent_context&target={target_encoded}"
            )
            with urllib.request.urlopen(agent_req, timeout=5) as resp:
                self.assertEqual(resp.status, HTTPStatus.OK)
                payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(payload.get("mode"), "agent_context")
                self.assertIn("conversation", payload)
                self.assertEqual(payload["conversation"]["name"], "测试用户")
                self.assertIn("markdown", payload)
                self.assertIn("与测试用户的对话", payload["markdown"])

            # 7. Test /dat-media without path fails closed
            bad_dat_req = urllib.request.Request(f"http://127.0.0.1:{port}/dat-media")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_dat_req, timeout=5)
            self.assertEqual(ctx.exception.code, HTTPStatus.BAD_REQUEST)

            # 8. Test /api?mode=sync_status
            sync_req = urllib.request.Request(f"http://127.0.0.1:{port}/api?mode=sync_status")
            with urllib.request.urlopen(sync_req, timeout=5) as resp:
                self.assertEqual(resp.status, HTTPStatus.OK)
                payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(payload.get("mode"), "sync_status")
                self.assertIn("watermarks", payload)

        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    @patch("wechat_archive.query.local_ui.read_active_semantic_archive")
    def test_post_policy_modifications_and_prune_never_deletes(self, mock_read_active):
        mock_artifact = MagicMock()
        mock_artifact.name = "synthetic-archive-v1"
        mock_read_active.return_value = mock_artifact

        handler_cls = make_handler(
            self.versions_root,
            runtime_root=self.runtime_root,
            active_pointer=self.active_pointer,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            bound_archive_id="synthetic-archive-v1",
            policy_path=self.root / "preferences.json",
        )

        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                html_body = resp.read().decode("utf-8")
            token = re.search(r"'X-Archive-Token': '([^']+)'", html_body).group(1)
            headers = {
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "X-Archive-Token": token,
                "Content-Type": "application/json",
            }

            # 1. Test toggle_ignore_conversation (hide then restore)
            toggle_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api",
                data=json.dumps({"mode": "toggle_ignore_conversation", "conversation_id": "conv1"}).encode(),
                headers=headers,
            )
            with urllib.request.urlopen(toggle_req, timeout=5) as resp:
                res = json.load(resp)
                self.assertTrue(res["is_ignored"])
                self.assertIn("conv1", res["policy"]["ignored_conversation_ids"])

            with urllib.request.urlopen(toggle_req, timeout=5) as resp:
                res = json.load(resp)
                self.assertFalse(res["is_ignored"])
                self.assertNotIn("conv1", res["policy"]["ignored_conversation_ids"])

            # 2. Test set_ignore_policy (promotion_keywords)
            policy_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api",
                data=json.dumps({"mode": "set_ignore_policy", "promotion_keywords": "特惠,折扣群"}).encode(),
                headers=headers,
            )
            with urllib.request.urlopen(policy_req, timeout=5) as resp:
                res = json.load(resp)
                self.assertIn("特惠", res["promotion_keywords"])
                self.assertIn("折扣群", res["promotion_keywords"])

            # 3. Test prune_conversation: returns 410 Gone, modifies no policy, never deletes database rows
            prune_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api",
                data=json.dumps({"mode": "prune_conversation", "conversation_id": "conv1"}).encode(),
                headers=headers,
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(prune_req, timeout=5)
            self.assertEqual(ctx.exception.code, HTTPStatus.GONE)

            with open(self.root / "preferences.json", "r", encoding="utf-8") as f:
                saved_policy = json.load(f)
            self.assertNotIn("conv1", saved_policy.get("ignored_conversation_ids", []))

            conn = sqlite3.connect(self.query_db)
            msg_count = conn.execute("SELECT count(*) FROM messages").fetchone()[0]
            conv_count = conn.execute("SELECT count(*) FROM conversations").fetchone()[0]
            conn.close()
            self.assertEqual(msg_count, 1)
            self.assertEqual(conv_count, 1)

        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    @patch("wechat_archive.query.local_ui.read_active_semantic_archive")
    def test_agent_context_message_ids_and_navigator_classification(self, mock_read_active):
        mock_artifact = MagicMock()
        mock_artifact.name = "synthetic-archive-v1"
        mock_read_active.return_value = mock_artifact

        # Insert a second message into query.sqlite with database_selector
        conn = sqlite3.connect(self.query_db)
        conn.execute(
            "INSERT INTO messages VALUES('m2', 'conv1', 1700000100, 1, 'text', 'wxid_test', '测试消息2', 0, 0, 2, 'message_0.sqlite')"
        )
        conn.commit()
        conn.close()

        handler_cls = make_handler(
            self.versions_root,
            runtime_root=self.runtime_root,
            active_pointer=self.active_pointer,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            bound_archive_id="synthetic-archive-v1",
            policy_path=self.root / "preferences.json",
        )

        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()

        try:
            # 1. Test agent_context with explicit message_ids
            target_encoded = urllib.parse.quote("conv1")
            msg_ids_encoded = urllib.parse.quote(json.dumps(["m1"]))
            agent_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api?mode=agent_context&target={target_encoded}&message_ids={msg_ids_encoded}&limit=1"
            )
            with urllib.request.urlopen(agent_req, timeout=5) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(payload["messages"]), 1)
                self.assertEqual(payload["messages"][0]["id"], "m1")

            # 2. Test navigator_conversations returns full category counts and classification metadata
            nav_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api?mode=navigator_conversations&filter=focus"
            )
            with urllib.request.urlopen(nav_req, timeout=5) as resp:
                nav_payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(nav_payload.get("mode"), "navigator_conversations")
                counts = nav_payload.get("counts", {})
                for key in ("all", "focus", "direct", "group", "official", "promotion", "service", "unknown", "blocked"):
                    self.assertIn(key, counts)
                self.assertEqual(len(nav_payload["results"]), 1)
                first = nav_payload["results"][0]
                self.assertIn("category", first)
                self.assertIn("category_label", first)
                self.assertIn("category_reason", first)
                self.assertIn("in_focus", first)
                self.assertIn("hidden", first)

        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    @patch("wechat_archive.query.local_ui.perform_sync")
    @patch("wechat_archive.query.local_ui.read_active_semantic_archive")
    def test_sync_now_shared_service(self, mock_read_active, mock_perform_sync):
        mock_artifact = MagicMock()
        mock_artifact.name = "synthetic-archive-v1"
        mock_read_active.return_value = mock_artifact
        mock_perform_sync.return_value = [{"status": "completed", "messages": 10, "elapsed_ms": 12.5}]

        handler_cls = make_handler(
            self.versions_root,
            runtime_root=self.runtime_root,
            active_pointer=self.active_pointer,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            bound_archive_id="synthetic-archive-v1",
            policy_path=self.root / "preferences.json",
        )

        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                html_body = resp.read().decode("utf-8")
            token = re.search(r"'X-Archive-Token': '([^']+)'", html_body).group(1)

            sync_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api",
                data=json.dumps({"mode": "sync_now"}).encode(),
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "X-Archive-Token": token,
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(sync_req, timeout=5) as resp:
                res = json.load(resp)
                self.assertEqual(res.get("mode"), "sync_now")
                self.assertEqual(len(res.get("results", [])), 1)
                self.assertEqual(res["results"][0]["status"], "completed")

        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_javascript_parses(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if node is None:
            self.skipTest("node syntax verifier unavailable")
        script = HTML.split("<script>", 1)[1].split("</script>", 1)[0]
        result = subprocess.run([node, "--check"], input=script.encode("utf-8"), capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
