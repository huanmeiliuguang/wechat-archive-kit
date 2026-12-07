"""WP-M5 v2: Document triage, ownership/business-domain classification & tiered memory admission.

Three memory tiers:
- M1_personal_self: personal authored works & strictly private personal/family records.
- M2_work_main_ops: primary business HR/admin, procurement/equipment/branch operations,
  plus other work projects (isolated from personal self-profile; customizable via --rules-config).
- M3_reference_cold: books, textbooks, domain/professional compendiums (any format incl. docx),
  whitepapers, templates, bulk data dumps, and group forwards (excluded from default search unless --include-reference).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import html as html_lib
import json
import re
import sqlite3
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from wechat_archive.memory.allowlist import InferenceAllowlist, load_secrets_subset
from wechat_archive.memory.receipt import emit_desensitized_receipt

TRIAGE_VERSION = "layer4-doc-triage-v2.2"

VALID_DOC_CATEGORIES = (
    "personal_authored",
    "personal_private_record",
    "work_main_hr_admin",
    "work_main_procurement_ops",
    "work_other_project",
    "domain_reference_reading",
    "reference_reading",
    "template_or_bulk_dump",
    "group_noise_forward",
)

CATEGORY_TO_TIER: dict[str, str] = {
    "personal_authored": "M1_personal_self",
    "personal_private_record": "M1_personal_self",
    "work_main_hr_admin": "M2_work_main_ops",
    "work_main_procurement_ops": "M2_work_main_ops",
    "work_other_project": "M2_work_main_ops",
    "domain_reference_reading": "M3_reference_cold",
    "reference_reading": "M3_reference_cold",
    "template_or_bulk_dump": "M3_reference_cold",
    "group_noise_forward": "M3_reference_cold",
}

VALID_MEMORY_TIERS = ("M1_personal_self", "M2_work_main_ops", "M3_reference_cold")

BOOK_TEXT_RE = re.compile(
    r"(ISBN\s*[:：\-]?\s*[0-9Xx\-]{8,}|出版社|版权所有|Copyright\s*©?|All\s+rights\s+reserved|"
    r"图书在版编目|CIP数据|第[一二三四五六七八九十百0-9]+章|Chapter\s+\d+|目\s*录\s*\n)",
    re.I,
)

# Catches books / textbooks / veterinary compendiums across ALL formats (PDF, DOCX, PPTX, TXT)
REFERENCE_TITLE_RE = re.compile(
    r"(合订本|全套.{0,8}资料|外科学|内科学|解剖学|药理学|病理学|诊断学|"
    r"电子书|教科书|教材|教程|讲义|课件|白皮书|蓝皮书|行业报告|研究报告|研报|手册|说明书|指南大全|合集|"
    r"从入门到精通|实战宝典|权威指南|典藏版|高清版|扫描版|完整版PDF|PDF版|《[^》]{2,}》|"
    r"国家标准|法律法规汇编|考试题库|真题|复习资料|PPT模板|简历模板|第[一二三四五六七八九十0-9]+版)",
    re.I,
)

BULK_DUMP_TITLE_RE = re.compile(
    r"(模板|空白表|空表|导入模板|导出明细|全量导出|原始数据|raw[_\-]?data|"
    r"backup|dump|log\.txt|changelog|license|requirements\.txt|package-lock)",
    re.I,
)

# Domain-specific professional books (belongs to primary business reference shelf, M3 cold)
DOMAIN_BOOK_RE = re.compile(r"(?!x)x")  # Optional domain-specific book pattern via --rules-config

# Primary business HR & Admin
WORK_MAIN_HR_RE = re.compile(
    r"(社会保险|社保|公积金|入职|离职|员工确认|员工花名册|花名册|排班|考勤|岗位补助|员工宿舍|宿舍租房|"
    r"薪资|薪酬|工资表|工资条|发薪|绩效考核|绩效表|劳动合同|试用期|转正|请假|加班统计|值班表|人员名单|人员架构|岗位职责|招聘|简历筛选|人事)",
    re.I,
)

# Primary business branches, procurement, equipment brochures/quotes, and operations
WORK_MAIN_BRANCH_ABBR_RE = re.compile(
    r"(?!x)x",  # Optional branch abbreviations loaded from --rules-config
    re.I,
)
WORK_MAIN_OPS_RE = re.compile(
    r"(门店|分部|分公司|采购合同|采购单|订货|出入库|供货协议|供货合同|报价单|报价表|"
    r"设备彩页|产品彩页|彩页|耗材|物料清单|营业额|日报表|月报表|营收|财务报表|对账单|供应商|"
    r"消防|平面图|装修|物业|商铺租赁|租赁合同|房租|股权|股东|工商|营业执照)",
    re.I,
)

# Invoice buyer-header & content routing (company/branch buyer -> M2; personal buyer -> M1)
INVOICE_DOC_RE = re.compile(r"(发票|增值税|电子普通发票|专用发票|价税合计|开票日期|购买方)", re.I)
CORP_BUYER_RE = re.compile(
    r"(有限(?:责任)?公司|集团|企业|分公司|工作室|事务所)",
    re.I,
)
PERSONAL_BUYER_RE = re.compile(r"(?:购买方|名\s*称|抬头)[^\n]{0,12}个人", re.I)

# Strictly private personal / family records (only when NOT matched by work HR/ops)
PERSONAL_PRIVATE_RE = re.compile(
    r"(本人体检|个人体检|家庭账单|护照|签证|登机牌|机票行程单|个人所得税|个税汇算|个人简历|结婚证|出生证明|户口本|驾驶证|行驶证)",
    re.I,
)

TRIAGE_SYSTEM_PROMPT = """你是一位严谨的个人档案分类员。请严格区分个人私人事务、日常工作运营文档与外部备查书刊资料。
给你一份微信历史附件的元数据与首尾片段（最多约 1200 字），请判断其准确归属，只返回合法 JSON。

必须严格区分三层（8 选 1 doc_category）：
【第一层 M1_personal_self：仅限本人私人与家庭】
- personal_authored：本人原创或主导撰写的个人思考、AI/技术方案、个人复盘、笔记、个人创作
- personal_private_record：仅限本人或家庭私人的体检、房产、护照签证、行程单、个人税务或个人账单（绝不含公司/门店员工人事、社保、采购或业务文档）

【第二层 M2_work_main_ops：主业经营与其他工作项目】
- work_main_hr_admin：公司/门店人事与行政文档（社会保险、入职离职确认、员工花名册、排班、考勤、补助、薪酬绩效、劳动合同等）
- work_main_procurement_ops：公司/门店经营与采购文档（采购合同、设备报价单、产品彩页、物料耗材、门店装修/消防/平面图、营收与运营报表等）
- work_other_project：其他工作项目、副业软件或工程研发过程文档

【第三层 M3_reference_cold：外部书刊/资料/大表/无关转发，默认退出主检索】
- reference_reading：任何格式（含 Word/PDF/PPT）的电子书、教科书、专业资料合订本、全套资料、白皮书、行业研报、产品通用手册、公开教程讲义（仅用于阅读备查，不是本人经历）
- template_or_bulk_dump：空白表格模板、系统批量导出的巨型原始流水/数据表、纯日志/代码依赖
- group_noise_forward：群内他人转发的公开宣传、广告、与本人无直接关系的杂项文件

只返回 JSON，不要解释：
{"doc_category": "work_main_hr_admin", "brief_note": "不超过40字中文概括用途", "confidence": 0.9}"""


def ensure_triage_schema(con: sqlite3.Connection) -> None:
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=60000")
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS document_triage (
            file_sha256 TEXT PRIMARY KEY,
            doc_category TEXT NOT NULL,
            memory_tier TEXT NOT NULL,
            ownership_signal TEXT NOT NULL,
            brief_note TEXT NOT NULL,
            triage_method TEXT NOT NULL,
            confidence REAL NOT NULL,
            triage_version TEXT NOT NULL,
            triaged_at TEXT NOT NULL
        )
        """
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_doc_triage_tier ON document_triage(memory_tier)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_doc_triage_cat ON document_triage(doc_category)")
    con.commit()


def compute_ownership_signal(con: sqlite3.Connection, file_sha256: str) -> tuple[str, str, str]:
    """Return (ownership_signal, best_title, best_tier) from document_links + clean_messages."""
    rows = con.execute(
        """
        SELECT dl.file_title, dl.domain, dl.sensitivity, cm.sender_role, cm.tier
        FROM document_links dl
        LEFT JOIN clean_messages cm ON cm.mid = dl.source_message_id
        WHERE dl.file_sha256 = ?
        ORDER BY dl.sent_at_unix DESC
        LIMIT 12
        """,
        (file_sha256,),
    ).fetchall()
    if not rows:
        return "unknown", "", "unknown"
    best_title = str(rows[0]["file_title"] or "")
    best_tier = str(rows[0]["tier"] or "unknown")
    roles = {str(r["sender_role"] or "") for r in rows}
    tiers = {str(r["tier"] or "") for r in rows}
    if "filehelper" in tiers or "owner" in roles or "self" in roles:
        return "self_sent", best_title, best_tier
    if any(t.startswith("P") for t in tiers):
        return "peer_sent_direct", best_title, best_tier
    if any(t.startswith("G") for t in tiers):
        return "group_peer_only", best_title, best_tier
    return "unknown", best_title, best_tier


def _compile_extra_re(terms: list[str] | None, *, word_boundary: bool = False) -> re.Pattern[str] | None:
    cleaned = [re.escape(str(t).strip()) for t in (terms or []) if str(t).strip()]
    if not cleaned:
        return None
    joined = "|".join(cleaned)
    if word_boundary:
        return re.compile(rf"(?<![A-Za-z0-9])(?:{joined})(?![A-Za-z0-9])", re.I)
    return re.compile(f"(?:{joined})", re.I)


def load_custom_rules(rules_config_path: Path | str | None) -> dict[str, re.Pattern[str] | None]:
    """Load optional user-local triage rules JSON (see config/triage_rules.example.json)."""
    if not rules_config_path:
        return {}
    raw = json.loads(Path(rules_config_path).read_text(encoding="utf-8"))
    return {
        "work_hr": _compile_extra_re(raw.get("work_hr_keywords")),
        "work_ops": _compile_extra_re(raw.get("work_ops_keywords")),
        "branch_abbr": _compile_extra_re(raw.get("work_branch_abbreviations"), word_boundary=True),
        "corp_buyer": _compile_extra_re(raw.get("invoice_corp_buyer_keywords")),
        "domain_book": _compile_extra_re(raw.get("domain_book_keywords")),
        "ref_book": _compile_extra_re(raw.get("reference_book_keywords")),
    }


def _match(base_re: re.Pattern[str], extra_re: re.Pattern[str] | None, text: str) -> bool:
    return bool(base_re.search(text) or (extra_re is not None and extra_re.search(text)))


def deterministic_rule_triage(
    *,
    extract_status: str,
    detected_format: str,
    page_or_sheet_count: int,
    char_count: int,
    file_title: str,
    ownership_signal: str,
    head_text: str,
    custom_rules: dict[str, re.Pattern[str] | None] | None = None,
) -> tuple[str, str, str, float] | None:
    """Return (doc_category, memory_tier, brief_note, confidence) or None if LLM needed."""
    if extract_status not in ("extracted", "extracted_ocr"):
        return (
            "template_or_bulk_dump",
            "M3_reference_cold",
            f"不可提取或非文本归档文件（{extract_status}）",
            1.0,
        )

    cr = custom_rules or {}
    title = (file_title or "").strip()
    head = (head_text or "")[:2000]
    fmt = (detected_format or "").lower()

    is_domain_book = _match(DOMAIN_BOOK_RE, cr.get("domain_book"), title) or _match(DOMAIN_BOOK_RE, cr.get("domain_book"), head[:800])
    is_work_ops_title = _match(WORK_MAIN_OPS_RE, cr.get("work_ops"), title) or _match(WORK_MAIN_BRANCH_ABBR_RE, cr.get("branch_abbr"), title)

    # 1. Explicit external books, domain compendiums, textbooks (ANY format!)
    if _match(REFERENCE_TITLE_RE, cr.get("ref_book"), title):
        if is_domain_book:
            return (
                "domain_reference_reading",
                "M3_reference_cold",
                "主业垂直领域专业书籍/资料合订本（归属主业参考书架，默认退出主检索）",
                0.97,
            )
        return (
            "reference_reading",
            "M3_reference_cold",
            "外部书刊/教材/白皮书（仅备查，默认退出主检索）",
            0.96,
        )
    if fmt == "pdf" and page_or_sheet_count >= 80 and not is_work_ops_title:
        if BOOK_TEXT_RE.search(head) or page_or_sheet_count >= 150:
            if is_domain_book:
                return (
                    "domain_reference_reading",
                    "M3_reference_cold",
                    f"主业垂直领域长篇专业书 PDF（{page_or_sheet_count} 页，备查降权）",
                    0.96,
                )
            return (
                "reference_reading",
                "M3_reference_cold",
                f"长篇外部书刊/教材类 PDF（{page_or_sheet_count} 页，备查降权）",
                0.96,
            )
    if fmt in ("docx", "plain_txt") and char_count >= 120000 and BOOK_TEXT_RE.search(head):
        if is_domain_book:
            return (
                "domain_reference_reading",
                "M3_reference_cold",
                f"主业垂直领域超长专业资料/合订本（{char_count:,} 字，备查降权）",
                0.95,
            )
        return (
            "reference_reading",
            "M3_reference_cold",
            f"超长外部书刊/专业资料（{char_count:,} 字，备查降权）",
            0.94,
        )

    # 1.5 Invoice routing strictly by buyer header & content (not just filename)
    if INVOICE_DOC_RE.search(title) or INVOICE_DOC_RE.search(head[:1200]):
        if _match(CORP_BUYER_RE, cr.get("corp_buyer"), head[:1600]) or is_work_ops_title:
            return (
                "work_main_procurement_ops",
                "M2_work_main_ops",
                "公司/门店抬头发票（按正文抬头与开票内容归入主业）",
                0.96,
            )
        if PERSONAL_BUYER_RE.search(head[:1600]):
            return (
                "personal_private_record",
                "M1_personal_self",
                "个人抬头发票（按正文抬头与开票内容归入个人）",
                0.95,
            )

    # 2. Primary business HR & Admin
    if _match(WORK_MAIN_HR_RE, cr.get("work_hr"), title):
        return (
            "work_main_hr_admin",
            "M2_work_main_ops",
            "工作人事与行政文档（社保/考勤/排班/补助/宿舍/入离职）",
            0.95,
        )

    # 3. Primary business branches, procurement, equipment brochures/quotes, operations
    if is_work_ops_title:
        return (
            "work_main_procurement_ops",
            "M2_work_main_ops",
            "工作采购、订货、报价、彩页或运营管理文档",
            0.95,
        )

    # 4. Obvious templates or massive raw dumps (after checking work titles!)
    if BULK_DUMP_TITLE_RE.search(title) and not PERSONAL_PRIVATE_RE.search(title):
        return (
            "template_or_bulk_dump",
            "M3_reference_cold",
            "模板/系统批量导出流水或原始数据文件",
            0.92,
        )
    if fmt == "xlsx" and char_count >= 120000 and not PERSONAL_PRIVATE_RE.search(title):
        return (
            "template_or_bulk_dump",
            "M3_reference_cold",
            f"超大规模表格数据导出（{char_count:,} 字，默认不入主检索）",
            0.90,
        )

    return None


def _call_local_triage(
    *,
    base_url: str,
    model: str,
    api_key: str | None,
    user_prompt: str,
    timeout_sec: float = 90.0,
) -> tuple[dict[str, Any], dict[str, int]]:
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 180,
        "messages": [
            {"role": "system", "content": TRIAGE_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            raw = str(data["choices"][0]["message"]["content"])
            raw = re.sub(r"<think>.*?</think>", "", raw, flags=re.S).strip()
            m = re.search(r"\{.*\}", raw, re.S)
            parsed = json.loads(m.group(0)) if m else {}
            usage = data.get("usage") or {}
            return parsed, {
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
            }
        except Exception as exc:
            last_exc = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"local_triage_failed:{type(last_exc).__name__}")


def _normalize_triage_result(parsed: dict[str, Any]) -> tuple[str, str, str, float]:
    cat = str(parsed.get("doc_category") or "").strip()
    if cat not in VALID_DOC_CATEGORIES:
        cat = "work_other_project"
    tier = CATEGORY_TO_TIER[cat]
    note = str(parsed.get("brief_note") or "").strip()[:60] or f"分类为 {cat}"
    try:
        conf = max(0.0, min(1.0, float(parsed.get("confidence", 0.75))))
    except Exception:
        conf = 0.75
    return cat, tier, note, conf


def run_doc_triage(
    *,
    db_path: Path | str,
    allowlist_path: Path | str | None = None,
    secrets_path: Path | str | None = None,
    endpoint_id: str | None = None,
    max_workers: int | None = None,
    limit: int | None = None,
    rule_only: bool = False,
    reset: bool = False,
    triage_fn: Callable[[str], tuple[dict[str, Any], dict[str, int]]] | None = None,
    rules_config_path: Path | str | None = None,
    receipt_path: Path | str | None = None,
    sample_html_path: Path | str | None = None,
) -> dict[str, Any]:
    """Run two-stage deterministic + local-LLM triage over all document_assets."""
    t0 = time.time()
    custom_rules = load_custom_rules(rules_config_path)
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    ensure_triage_schema(con)

    if reset:
        con.execute("DELETE FROM document_triage")
        con.commit()

    done_set = {
        str(r[0])
        for r in con.execute(
            "SELECT file_sha256 FROM document_triage WHERE triage_version = ?",
            (TRIAGE_VERSION,),
        ).fetchall()
    }
    assets = con.execute(
        """
        SELECT file_sha256, detected_format, byte_size, page_or_sheet_count, extract_status, char_count, chunk_count
        FROM document_assets
        ORDER BY char_count DESC, file_sha256 ASC
        """
    ).fetchall()

    pending = [a for a in assets if str(a["file_sha256"]) not in done_set]
    if limit is not None:
        pending = pending[:limit]

    now_iso = datetime.now(timezone.utc).isoformat()
    rule_count = 0
    llm_candidates: list[dict[str, Any]] = []

    for a in pending:
        sha = str(a["file_sha256"])
        own_sig, title, conv_tier = compute_ownership_signal(con, sha)
        chunk_rows = con.execute(
            "SELECT chunk_index, page_or_sheet, chunk_text FROM document_chunks WHERE file_sha256 = ? ORDER BY chunk_index ASC",
            (sha,),
        ).fetchall()
        head_text = "\n".join(str(r["chunk_text"] or "")[:600] for r in chunk_rows[:2])
        tail_text = str(chunk_rows[-1]["chunk_text"] or "")[:300] if len(chunk_rows) >= 3 else ""

        rule_hit = deterministic_rule_triage(
            extract_status=str(a["extract_status"] or ""),
            detected_format=str(a["detected_format"] or ""),
            page_or_sheet_count=int(a["page_or_sheet_count"] or 0),
            char_count=int(a["char_count"] or 0),
            file_title=title,
            ownership_signal=own_sig,
            head_text=head_text,
            custom_rules=custom_rules,
        )
        if rule_hit is not None:
            cat, tier, note, conf = rule_hit
            con.execute(
                """
                INSERT OR REPLACE INTO document_triage
                (file_sha256, doc_category, memory_tier, ownership_signal, brief_note, triage_method, confidence, triage_version, triaged_at)
                VALUES (?, ?, ?, ?, ?, 'rule_deterministic', ?, ?, ?)
                """,
                (sha, cat, tier, own_sig, note, conf, TRIAGE_VERSION, now_iso),
            )
            rule_count += 1
        else:
            snippet = (
                f"文件名: {title or '(无标题)'}\n"
                f"格式: {a['detected_format']} | 页/表数: {a['page_or_sheet_count']} | 字符数: {a['char_count']}\n"
                f"发送线索: {own_sig} | 会话档位: {conv_tier}\n"
                f"开头片段:\n{head_text[:900]}\n"
                + (f"末尾片段:\n{tail_text[:280]}" if tail_text else "")
            )[:1450]
            llm_candidates.append(
                {
                    "file_sha256": sha,
                    "ownership_signal": own_sig,
                    "prompt": snippet,
                }
            )
    con.commit()

    llm_count = 0
    llm_errors = 0
    prompt_tokens = 0
    completion_tokens = 0
    used_model = "rule_only"

    if llm_candidates and not rule_only:
        if triage_fn is not None:
            workers = max_workers or 4
            used_model = "injected_mock"
            call_fn = triage_fn
        else:
            if not allowlist_path:
                raise RuntimeError("allowlist_path_required_for_llm_triage")
            al = InferenceAllowlist.from_file(
                allowlist_path,
                hard_concurrency_caps={"spark-cluster-ds1017": 4},
            )
            if endpoint_id:
                ep = al.get_endpoint(endpoint_id)
            else:
                dec = al.route(capability="distill", sensitivity="L3")
                if dec.mode != "inference" or dec.endpoint is None:
                    raise RuntimeError(f"no_enabled_local_trusted_endpoint:{dec.reason}")
                ep = dec.endpoint
            if ep.trust_zone != "local_trusted":
                raise RuntimeError("refuse_non_local_endpoint_for_doc_triage")
            sec_p = Path(secrets_path) if secrets_path else (Path.home() / ".config/aaroncraft/secrets/secrets.env")
            api_key = load_secrets_subset(sec_p, {ep.api_key_env}).get(ep.api_key_env) if ep.api_key_env else None
            workers = min(max_workers or ep.max_concurrency, ep.max_concurrency)
            used_model = f"{ep.id}:{ep.model}x{workers}"

            def call_fn(prompt: str) -> tuple[dict[str, Any], dict[str, int]]:
                return _call_local_triage(
                    base_url=ep.base_url,
                    model=ep.model,
                    api_key=api_key,
                    user_prompt=prompt,
                )

        db_lock = threading.Lock()
        batch_buf: list[tuple[Any, ...]] = []

        def _worker(item: dict[str, Any]) -> tuple[str, str, tuple[str, str, str, float] | None, dict[str, int]]:
            try:
                parsed, usage = call_fn(item["prompt"])
                return item["file_sha256"], item["ownership_signal"], _normalize_triage_result(parsed), usage
            except Exception:
                return item["file_sha256"], item["ownership_signal"], None, {"prompt_tokens": 0, "completion_tokens": 0}

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for sha, own_sig, res, usage in ex.map(_worker, llm_candidates):
                prompt_tokens += usage.get("prompt_tokens", 0)
                completion_tokens += usage.get("completion_tokens", 0)
                if res is None:
                    llm_errors += 1
                    continue
                cat, tier, note, conf = res
                batch_buf.append((sha, cat, tier, own_sig, note, conf, TRIAGE_VERSION, datetime.now(timezone.utc).isoformat()))
                llm_count += 1
                if len(batch_buf) >= 25:
                    with db_lock:
                        con.executemany(
                            """
                            INSERT OR REPLACE INTO document_triage
                            (file_sha256, doc_category, memory_tier, ownership_signal, brief_note, triage_method, confidence, triage_version, triaged_at)
                            VALUES (?, ?, ?, ?, ?, 'local_llm', ?, ?, ?)
                            """,
                            batch_buf,
                        )
                        con.commit()
                        batch_buf.clear()
        if batch_buf:
            con.executemany(
                """
                INSERT OR REPLACE INTO document_triage
                (file_sha256, doc_category, memory_tier, ownership_signal, brief_note, triage_method, confidence, triage_version, triaged_at)
                VALUES (?, ?, ?, ?, ?, 'local_llm', ?, ?, ?)
                """,
                batch_buf,
            )
            con.commit()

    by_tier: dict[str, dict[str, int]] = {}
    for r in con.execute(
        """
        SELECT dt.memory_tier, COUNT(*) AS docs,
               COALESCE(SUM(a.chunk_count), 0) AS chunks,
               COALESCE(SUM(a.char_count), 0) AS chars
        FROM document_triage dt
        JOIN document_assets a ON a.file_sha256 = dt.file_sha256
        GROUP BY dt.memory_tier
        """
    ).fetchall():
        by_tier[str(r["memory_tier"])] = {
            "docs": int(r["docs"]),
            "chunks": int(r["chunks"]),
            "chars": int(r["chars"]),
        }

    by_category: dict[str, dict[str, int]] = {}
    for r in con.execute(
        """
        SELECT dt.doc_category, COUNT(*) AS docs,
               COALESCE(SUM(a.chunk_count), 0) AS chunks,
               COALESCE(SUM(a.char_count), 0) AS chars
        FROM document_triage dt
        JOIN document_assets a ON a.file_sha256 = dt.file_sha256
        GROUP BY dt.doc_category
        """
    ).fetchall():
        by_category[str(r["doc_category"])] = {
            "docs": int(r["docs"]),
            "chunks": int(r["chunks"]),
            "chars": int(r["chars"]),
        }

    by_method = {
        str(r[0]): int(r[1])
        for r in con.execute("SELECT triage_method, COUNT(*) FROM document_triage GROUP BY triage_method").fetchall()
    }
    total_triaged = int(con.execute("SELECT COUNT(*) FROM document_triage").fetchone()[0])
    total_assets = int(con.execute("SELECT COUNT(*) FROM document_assets").fetchone()[0])

    if sample_html_path:
        _write_local_review_html(con, Path(sample_html_path))

    con.close()

    receipt = {
        "stage": "wp_m5_document_triage_v2",
        "triage_version": TRIAGE_VERSION,
        "model": used_model,
        "total_assets": total_assets,
        "total_triaged": total_triaged,
        "already_done_before_run": len(done_set),
        "rule_triaged_this_run": rule_count,
        "llm_triaged_this_run": llm_count,
        "llm_errors_this_run": llm_errors,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "elapsed_sec": round(time.time() - t0, 2),
        "by_memory_tier": by_tier,
        "by_doc_category": by_category,
        "by_triage_method": by_method,
    }
    if receipt_path:
        emit_desensitized_receipt(receipt, output_path=receipt_path)
    return receipt


def _write_local_review_html(con: sqlite3.Connection, out_path: Path) -> None:
    """Write local-only stratified sample (Top 25 per tier) for Data Owner spotcheck."""
    labels = {
        "M1_personal_self": "M1_personal_self · 本人原创与私人/家庭核心记录（不含公司门店业务）",
        "M2_work_main_ops": "M2_work_main_ops · 主业经营与其他工作项目（人事、采购、运营）",
        "M3_reference_cold": "M3_reference_cold · 电子书/专业合订本/大表/群转发（默认退出主检索）",
    }
    sections: list[str] = []
    for tier in VALID_MEMORY_TIERS:
        rows = con.execute(
            """
            SELECT dt.file_sha256, dt.doc_category, dt.memory_tier, dt.ownership_signal,
                   dt.brief_note, dt.triage_method, dt.confidence,
                   a.detected_format, a.page_or_sheet_count, a.char_count,
                   (SELECT dl.file_title FROM document_links dl WHERE dl.file_sha256 = dt.file_sha256 LIMIT 1) AS file_title
            FROM document_triage dt
            JOIN document_assets a ON a.file_sha256 = dt.file_sha256
            WHERE dt.memory_tier = ?
            ORDER BY a.char_count DESC
            LIMIT 25
            """,
            (tier,),
        ).fetchall()
        trs = []
        for r in rows:
            trs.append(
                f"<tr><td>{html_lib.escape(str(r['file_title'] or '(无标题)'))}</td>"
                f"<td>{html_lib.escape(str(r['detected_format']))}</td>"
                f"<td>{r['page_or_sheet_count']}</td><td>{r['char_count']:,}</td>"
                f"<td>{html_lib.escape(str(r['doc_category']))}</td>"
                f"<td>{html_lib.escape(str(r['ownership_signal']))}</td>"
                f"<td>{html_lib.escape(str(r['triage_method']))} ({r['confidence']:.2f})</td>"
                f"<td>{html_lib.escape(str(r['brief_note']))}</td></tr>"
            )
        sections.append(
            f"<h2>{html_lib.escape(labels[tier])} (Top 25 by char_count)</h2>"
            "<table><thead><tr><th>Title</th><th>Fmt</th><th>Pages/Sheets</th><th>Chars</th>"
            "<th>Category</th><th>Owner</th><th>Method</th><th>Note</th></tr></thead>"
            f"<tbody>{''.join(trs)}</tbody></table>"
        )
    doc = (
        "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'/>"
        "<title>WP-M5 v2 Document Triage Spotcheck (LOCAL ONLY)</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:24px;background:#fafaf9;color:#1c1917}"
        "table{border-collapse:collapse;width:100%;margin-bottom:28px;font-size:13px}"
        "th,td{border:1px solid #d6d3d1;padding:6px 8px;text-align:left}th{background:#e7e5e4}</style>"
        f"</head><body><h1>WP-M5 v2 附件三层精准分档抽检（严禁入库或外发）</h1>{''.join(sections)}</body></html>"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-M5 v2 two-stage document triage over archive-clean.sqlite.")
    parser.add_argument("--db", required=True)
    parser.add_argument("--allowlist", default=None)
    parser.add_argument("--secrets", default=None)
    parser.add_argument("--endpoint-id", default=None)
    parser.add_argument("--max-workers", type=int, default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--rule-only", action="store_true")
    parser.add_argument("--reset", action="store_true")
    parser.add_argument("--rules-config", default=None, help="Optional JSON rules config (see config/triage_rules.example.json)")
    parser.add_argument("--receipt", default=None)
    parser.add_argument("--sample-html", default=None)
    args = parser.parse_args(argv)

    rec = run_doc_triage(
        db_path=args.db,
        allowlist_path=args.allowlist,
        secrets_path=args.secrets,
        endpoint_id=args.endpoint_id,
        max_workers=args.max_workers,
        limit=args.limit,
        rule_only=args.rule_only,
        reset=args.reset,
        rules_config_path=args.rules_config,
        receipt_path=args.receipt,
        sample_html_path=args.sample_html,
    )
    print(json.dumps(rec, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
