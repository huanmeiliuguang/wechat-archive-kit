from contextlib import closing
"""Tests for agent_interface module (WP-22)."""

import io
import json
import os
import sqlite3
import struct
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from PIL import Image
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wechat_archive.query.v4_image_decoder import V2_MAGIC
from wechat_archive.query.agent_interface import (
    format_as_markdown,
    get_conversation_context,
    resolve_media_to_image,
)
import wechat_archive.cli as cli


def _create_minimal_jpeg() -> bytes:
    img = Image.new("RGB", (8, 8), color="blue")
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


def _create_minimal_png() -> bytes:
    img = Image.new("RGB", (8, 8), color="green")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class AgentInterfaceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.query_db = self.root / "query.sqlite"
        self.identity_db = self.root / "identity.sqlite"
        self.output_dir = self.root / "decoded"

        self._init_synthetic_databases()

        self.orig_env = os.environ.copy()
        self.aes_key = b"1234567890abcdef"
        self.xor_key = 0x5A
        os.environ["WECHAT_ARCHIVE_IMAGE_AES_KEY"] = self.aes_key.decode("ascii")
        os.environ["WECHAT_ARCHIVE_IMAGE_XOR_KEY"] = str(self.xor_key)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)
        self.temp_dir.cleanup()

    def _init_synthetic_databases(self):
        # 1. Query SQLite
        q_conn = sqlite3.connect(self.query_db)
        q_conn.executescript(
            """
            CREATE TABLE conversations(
                conversation_id TEXT PRIMARY KEY,
                username TEXT NOT NULL
            );
            CREATE TABLE messages(
                snapshot_local_message_id TEXT PRIMARY KEY,
                conversation_id TEXT NOT NULL,
                sent_at_unix INTEGER NOT NULL,
                local_type INTEGER NOT NULL,
                type_label TEXT NOT NULL,
                sender_username TEXT,
                body TEXT,
                direct_cas_ref_count INTEGER DEFAULT 0,
                resource_match_count INTEGER DEFAULT 0,
                message_seq INTEGER NOT NULL
            );
            """
        )
        q_conn.execute(
            "INSERT INTO conversations VALUES('conv_zhangsan', 'wxid_zhangsan')"
        )
        q_conn.execute(
            "INSERT INTO conversations VALUES('conv_group', 'team@chatroom')"
        )

        messages = [
            ("msg_1", "conv_zhangsan", 1700000000, 1, "text", "wxid_zhangsan", "你好！", 0, 0, 1),
            ("msg_2", "conv_zhangsan", 1700001000, 1, "text", "wxid_user", "排期表已发送给您", 0, 0, 2),
            ("msg_3", "conv_zhangsan", 1700002000, 3, "image", "wxid_zhangsan", "", 1, 0, 3),
            # System message (should be excluded)
            ("msg_4", "conv_zhangsan", 1700003000, 10000, "system", "", "你拍了拍张三", 0, 0, 4),
            # Empty message (should be excluded)
            ("msg_5", "conv_zhangsan", 1700004000, 1, "text", "wxid_zhangsan", "   ", 0, 0, 5),
            ("msg_6", "conv_zhangsan", 1700005000, 1, "text", "wxid_zhangsan", "已收到", 0, 0, 6),
            # Group message
            ("msg_g1", "conv_group", 1700001000, 1, "text", "wxid_zhangsan", "群聊测试消息", 0, 0, 7),
        ]
        q_conn.executemany("INSERT INTO messages VALUES(?,?,?,?,?,?,?,?,?,?)", messages)
        q_conn.commit()
        q_conn.close()

        # 2. Identity SQLite
        i_conn = sqlite3.connect(self.identity_db)
        i_conn.executescript(
            """
            CREATE TABLE names(
                username TEXT PRIMARY KEY,
                display_name TEXT,
                display_source TEXT,
                subject_kind TEXT
            );
            CREATE TABLE name_aliases(
                username TEXT NOT NULL,
                alias_value TEXT NOT NULL,
                PRIMARY KEY(username, alias_value)
            );
            CREATE TABLE group_members(
                room_username TEXT NOT NULL,
                member_username TEXT NOT NULL,
                display_name TEXT,
                PRIMARY KEY(room_username, member_username)
            );
            """
        )
        i_conn.execute(
            "INSERT INTO names VALUES('wxid_zhangsan', '张三', 'remark', 'contact')"
        )
        i_conn.execute(
            "INSERT INTO names VALUES('wxid_user', '用户本人', 'remark', 'contact')"
        )
        i_conn.execute(
            "INSERT INTO names VALUES('team@chatroom', '开发核心群', 'room_name', 'room')"
        )
        i_conn.execute(
            "INSERT INTO group_members VALUES('team@chatroom', 'wxid_zhangsan', NULL)"
        )
        i_conn.execute(
            "INSERT INTO group_members VALUES('team@chatroom', 'wxid_user', NULL)"
        )
        i_conn.execute(
            "INSERT INTO group_members VALUES('team@chatroom', 'wxid_lisi', NULL)"
        )
        i_conn.commit()
        i_conn.close()

    def _build_synthetic_v4_file(self, raw_img: bytes) -> Path:
        # First 16 bytes encrypted with AES-ECB
        head_len = 16
        aes_part = raw_img[:head_len]
        tail_len = min(16, len(raw_img) - head_len)
        xor_part = raw_img[-tail_len:] if tail_len > 0 else b""
        mid_part = raw_img[head_len:-tail_len] if tail_len > 0 else raw_img[head_len:]

        cipher = Cipher(algorithms.AES(self.aes_key), modes.ECB())
        encryptor = cipher.encryptor()
        enc_aes = encryptor.update(aes_part) + encryptor.finalize()
        enc_xor = bytes(b ^ self.xor_key for b in xor_part)

        header = struct.pack("<6sLLx", V2_MAGIC, len(enc_aes), len(enc_xor))
        v4_content = header + enc_aes + mid_part + enc_xor

        dat_path = self.root / "test_v4.dat"
        dat_path.write_bytes(v4_content)
        return dat_path

    def _build_synthetic_3x_file(self, raw_img: bytes, xor_byte: int = 0x5A) -> Path:
        enc = bytes(b ^ xor_byte for b in raw_img)
        dat_path = self.root / f"test_3x_{xor_byte}.dat"
        dat_path.write_bytes(enc)
        return dat_path

    def test_resolve_media_to_image_3x(self):
        raw_jpeg = _create_minimal_jpeg()
        dat_path = self._build_synthetic_3x_file(raw_jpeg, xor_byte=0x6B)

        img_path = resolve_media_to_image(dat_path, output_dir=self.output_dir)
        self.assertTrue(img_path.is_file())
        self.assertEqual(img_path.suffix, ".jpg")

        # Verify pixel validity with PIL
        with Image.open(img_path) as img:
            self.assertEqual(img.size, (8, 8))
            self.assertEqual(img.format, "JPEG")

        # Test caching: calling again returns the same existing file immediately
        cached_path = resolve_media_to_image(dat_path, output_dir=self.output_dir)
        self.assertEqual(img_path, cached_path)

    def test_resolve_media_to_image_4x(self):
        raw_jpeg = _create_minimal_jpeg()
        dat_path = self._build_synthetic_v4_file(raw_jpeg)

        img_path = resolve_media_to_image(dat_path, output_dir=self.output_dir)
        self.assertTrue(img_path.is_file())
        self.assertEqual(img_path.suffix, ".jpg")

        with Image.open(img_path) as img:
            self.assertEqual(img.size, (8, 8))

    def test_resolve_media_to_image_missing_keys_raises(self):
        raw_jpeg = _create_minimal_jpeg()
        dat_path = self._build_synthetic_v4_file(raw_jpeg)

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                resolve_media_to_image(dat_path, output_dir=self.output_dir)
            self.assertIn("WECHAT_ARCHIVE_IMAGE_AES_KEY", str(ctx.exception))

    def test_resolve_media_to_image_corrupt_fails(self):
        bad_file = self.root / "corrupt.dat"
        bad_file.write_bytes(b"\x00\x01\x02\x03\x04\x05")
        with self.assertRaises(ValueError):
            resolve_media_to_image(bad_file, output_dir=self.output_dir)

    def test_resolve_media_to_image_not_found(self):
        with self.assertRaises(FileNotFoundError):
            resolve_media_to_image(self.root / "nonexistent.dat")

    def test_get_conversation_context_filtering(self):
        ctx = get_conversation_context(
            target="张三",
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            limit=50,
        )

        conv = ctx["conversation"]
        self.assertEqual(conv["id"], "conv_zhangsan")
        self.assertEqual(conv["name"], "张三")
        self.assertEqual(conv["type"], "direct")
        self.assertEqual(conv["participant_count"], 2)

        messages = ctx["messages"]
        # Should have msg_1, msg_2, msg_6 (msg_3 has no media link yet and empty body; msg_4 & msg_5 excluded)
        self.assertEqual(len(messages), 5)
        self.assertEqual(messages[0]["content"], "你好！")
        self.assertEqual(messages[0]["sender"], "张三")
        self.assertEqual(messages[1]["content"], "排期表已发送给您")
        self.assertEqual(messages[1]["sender"], "用户本人")
        self.assertEqual(messages[-1]["content"], "已收到")
        self.assertEqual(messages[2]["media_status"], "unavailable")

    def test_get_conversation_context_time_window(self):
        start_dt = datetime.fromtimestamp(1700000500)
        end_dt = datetime.fromtimestamp(1700002000)

        ctx = get_conversation_context(
            target="wxid_zhangsan",
            start_time=start_dt,
            end_time=end_dt,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
        )

        # Only msg_2 falls in [1700000500, 1700002000)
        messages = ctx["messages"]
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["id"], "msg_2")

    def test_get_conversation_context_limit(self):
        ctx = get_conversation_context(
            target="张三",
            limit=2,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
        )
        self.assertEqual(len(ctx["messages"]), 2)

    def test_get_conversation_context_group(self):
        ctx = get_conversation_context(
            target="开发核心群",
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
        )
        conv = ctx["conversation"]
        self.assertEqual(conv["type"], "group")
        self.assertEqual(conv["participant_count"], 3)
        self.assertEqual(len(ctx["messages"]), 1)
        self.assertEqual(ctx["messages"][0]["content"], "群聊测试消息")

    def test_get_conversation_context_with_image_resolution(self):
        raw_png = _create_minimal_png()
        dat_path = self._build_synthetic_3x_file(raw_png, xor_byte=0x42)

        # Update msg_3 to point to dat_path via [media_path: ...]
        conn = sqlite3.connect(self.query_db)
        conn.execute(
            "UPDATE messages SET body=? WHERE snapshot_local_message_id='msg_3'",
            (f"[media_path: {dat_path}]",),
        )
        conn.commit()
        conn.close()

        ctx = get_conversation_context(
            target="张三",
            resolve_images=True,
            output_dir=self.output_dir,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
        )

        img_msgs = [m for m in ctx["messages"] if m["id"] == "msg_3"]
        self.assertEqual(len(img_msgs), 1)
        # Chat content is untrusted: a path marker must not cause arbitrary file reads.
        self.assertIsNone(img_msgs[0]["media"])
        self.assertEqual(img_msgs[0]["media_status"], "unavailable")

    def test_get_conversation_context_target_not_found(self):
        with self.assertRaises(ValueError) as ctx:
            get_conversation_context(
                target="不存在的目标",
                query_database_path=self.query_db,
                identity_database_path=self.identity_db,
            )
        self.assertIn("Target conversation not found", str(ctx.exception))

    def test_get_conversation_context_invalid_time_range(self):
        with self.assertRaises(ValueError):
            get_conversation_context(
                target="张三",
                start_time="2026-09-18",
                end_time="2026-09-15",
                query_database_path=self.query_db,
                identity_database_path=self.identity_db,
            )

    def test_format_as_markdown(self):
        sample_ctx = {
            "conversation": {"name": "张三", "type": "direct", "participant_count": 2},
            "metadata": {
                "start_time": "2026-09-15 14:00:00",
                "end_time": "2026-09-18 18:00:00",
                "total_messages": 2,
            },
            "messages": [
                {
                    "time": "2026-09-15 14:02:15",
                    "sender": "张三",
                    "content": "排期表已发送给您",
                    "media": None,
                },
                {
                    "time": "2026-09-15 14:02:30",
                    "sender": "张三",
                    "content": "",
                    "media": r"F:\decoded\plan.jpg",
                },
            ],
        }
        md = format_as_markdown(sample_ctx)
        self.assertIn("# 与张三的对话 (2026-09-15 14:00:00 ~ 2026-09-18 18:00:00)", md)
        self.assertIn("**[2026-09-15 14:02:15] 张三:**\n排期表已发送给您", md)
        self.assertIn("**[2026-09-15 14:02:30] 张三:**\n[图片: F:\\decoded\\plan.jpg]", md)

    def test_format_as_markdown_empty(self):
        sample_ctx = {
            "conversation": {"name": "李四"},
            "metadata": {},
            "messages": [],
        }
        md = format_as_markdown(sample_ctx)
        self.assertIn("# 与李四的对话", md)
        self.assertIn("（无消息记录）", md)

    def test_cli_agent_context(self):
        from unittest.mock import MagicMock

        mock_config = MagicMock()
        mock_ctx = {
            "conversation": {"name": "张三", "type": "direct", "participant_count": 2},
            "metadata": {"start_time": "", "end_time": "", "total_messages": 1},
            "messages": [
                {
                    "time": "2026-09-18 10:00:00",
                    "sender": "张三",
                    "content": "你好Agent",
                    "media": None,
                }
            ],
        }

        with patch("wechat_archive.cli.load_config", return_value=mock_config), \
             patch("wechat_archive.query.agent_interface.get_conversation_context", return_value=mock_ctx), \
             patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:

            # Test markdown format
            exit_code = cli.main(["agent-context", "--target", "张三", "--format", "markdown"])
            self.assertEqual(exit_code, 0)
            output = mock_stdout.getvalue()
            self.assertIn("# 与张三的对话", output)
            self.assertIn("你好Agent", output)

            # Test json format
            mock_stdout.truncate(0)
            mock_stdout.seek(0)
            exit_code = cli.main(["agent-context", "--target", "张三", "--format", "json"])
            self.assertEqual(exit_code, 0)
            json_output = mock_stdout.getvalue()
            parsed = json.loads(json_output)
            self.assertEqual(parsed["conversation"]["name"], "张三")

    def test_freshness_metadata_and_meta_status(self):
        ctx = get_conversation_context(
            "张三",
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            resolve_images=False,
        )
        self.assertIn("meta", ctx)
        meta = ctx["meta"]
        self.assertEqual(meta["status"], "possibly_stale")
        self.assertIsNone(meta["unknown_shards"])
        self.assertEqual(meta["chat_latest_timestamp"], 1700005000)

    def test_freshness_windowed_status(self):
        ctx = get_conversation_context(
            "张三",
            start_time=1700001000,
            end_time=1700003000,
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            resolve_images=False,
        )
        self.assertEqual(ctx["meta"]["scope"], "time_window")

    def test_freshness_stale_status(self):
        # Update conversations table with a last_timestamp_unix far ahead (> 24h)
        conn = sqlite3.connect(self.query_db)
        try:
            conn.execute("ALTER TABLE conversations ADD COLUMN last_timestamp_unix INTEGER")
        except sqlite3.OperationalError:
            pass
        conn.execute("UPDATE conversations SET last_timestamp_unix = 1700200000 WHERE conversation_id='conv_zhangsan'")
        conn.commit()
        conn.close()

        ctx = get_conversation_context(
            "张三",
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            resolve_images=False,
        )
        self.assertEqual(ctx["meta"]["status"], "possibly_stale")

        # Verify markdown alert banner
        md = format_as_markdown(ctx)
        self.assertIn("数据新鲜度提示（possibly_stale）", md)

    def test_stable_identity_triplet_and_group_nickname(self):
        # Update group member nickname in identity db
        id_conn = sqlite3.connect(self.identity_db)
        id_conn.execute(
            "UPDATE group_members SET display_name='小张总' WHERE room_username='team@chatroom' AND member_username='wxid_zhangsan'"
        )
        id_conn.commit()
        id_conn.close()

        ctx = get_conversation_context(
            "conv_group",
            query_database_path=self.query_db,
            identity_database_path=self.identity_db,
            resolve_images=False,
        )
        self.assertEqual(len(ctx["messages"]), 1)
        msg = ctx["messages"][0]
        self.assertEqual(msg["sender_username"], "wxid_zhangsan")
        self.assertEqual(msg["sender_contact_display"], "张三")
        self.assertEqual(msg["sender_group_nickname"], "小张总")
        # In group, sender display prioritizes group nickname
        self.assertEqual(msg["sender"], "小张总")


    def test_latest_pagination_and_explicit_selection(self):
        kwargs = dict(query_database_path=self.query_db, identity_database_path=self.identity_db, resolve_images=False)
        first = get_conversation_context("张三", limit=2, **kwargs)
        self.assertEqual([m["id"] for m in first["messages"]], ["msg_5", "msg_6"])
        self.assertTrue(first["meta"]["has_more"])
        second = get_conversation_context("张三", limit=2, cursor=first["meta"]["next_cursor"], **kwargs)
        self.assertEqual([m["id"] for m in second["messages"]], ["msg_2", "msg_3"])
        exact = get_conversation_context("张三", message_ids=["msg_2", "msg_6"], **kwargs)
        self.assertEqual([m["id"] for m in exact["messages"]], ["msg_2", "msg_6"])
        with self.assertRaises(ValueError):
            get_conversation_context("conv_group", cursor=first["meta"]["next_cursor"], **kwargs)

    def test_ambiguous_name_is_not_silently_selected(self):
        with closing(sqlite3.connect(self.identity_db)) as conn, conn:
            conn.execute("UPDATE names SET display_name='same' WHERE username IN ('wxid_zhangsan','team@chatroom')")
        with self.assertRaisesRegex(ValueError, "ambiguous_target"):
            get_conversation_context("same", query_database_path=self.query_db, identity_database_path=self.identity_db)

    def test_media_failure_preserves_other_messages(self):
        with patch("wechat_archive.query.agent_interface.resolve_context_image", side_effect=ValueError("bad media")):
            result = get_conversation_context("张三", query_database_path=self.query_db, identity_database_path=self.identity_db)
        self.assertEqual(len(result["messages"]), 5)
        self.assertEqual(result["messages"][2]["media_status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
