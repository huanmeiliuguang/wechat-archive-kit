"""Synthetic unit tests for desensitized local multimodal OCR helper scripts."""
import importlib.util
import sys
from pathlib import Path

import pytest
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _load_script(name: str):
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_validate_local_gateway_fail_closed():
    mod = _load_script("archive_media_ocr")
    assert mod.validate_local_gateway("http://127.0.0.1:8888") == "http://127.0.0.1:8888/v1"
    assert mod.validate_local_gateway("http://localhost:18888/v1") == "http://localhost:18888/v1"
    assert mod.validate_local_gateway("http://192.168.0.10:8888/v1") == "http://192.168.0.10:8888/v1"
    assert mod.validate_local_gateway("http://100.64.0.10:8888") == "http://100.64.0.10:8888/v1"

    for blocked in [
        "https://api.openai.com/v1",
        "https://8.8.8.8:443/v1",
        "http://1.1.1.1:8888/v1",
        "ftp://127.0.0.1:8888/v1",
        "http://127.0.0.1:8888/v2",
    ]:
        with pytest.raises(ValueError, match="unrecognized_local_gateway"):
            mod.validate_local_gateway(blocked)


def test_select_reason_and_join_text():
    mod = _load_script("archive_media_ocr")
    img = Image.new("RGB", (400, 300), color="white")
    assert mod.select_reason(img, "发票合计实付 128.00")[0] == "receipt"
    assert mod.select_reason(img, "今天去露营带了月亮椅")[0] == "chinese_text"
    long_img = Image.new("RGB", (400, 1200), color="white")
    assert mod.select_reason(long_img, "")[0] == "long_image"

    merged = mod.join_text(
        [
            {"text": "第一行\n第二行\n第三行"},
            {"text": "第二行\n第三行\n第四行"},
        ]
    )
    assert merged == "第一行\n第二行\n第三行\n第四行"


def test_load_ocr_nodes_example_config():
    mod = _load_script("archive_qwen_ocr")
    model, nodes = mod.load_nodes_config(REPO_ROOT / "config" / "ocr_nodes.example.json")
    assert model == "Qwen3.8-Flash-Next"
    assert list(nodes.keys()) == [18897]
    assert nodes[18897]["ssh_alias"] == "local-gpu-node-1"
    assert nodes[18897]["capacity"] == 8
