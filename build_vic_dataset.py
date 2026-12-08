import hashlib
import html
import json
import random
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import duckdb

# ==============================================================================
# CONFIGURACIÓN DE RUTAS Y PARÁMETROS (DINÁMICO EN E:\vertex-vic-dataset-builder)
# ==============================================================================
BASE_DIR = Path(__file__).resolve().parent
INPUT_JSON = BASE_DIR / "raw" / "MyActivity.json"
DUCKDB_PATH = BASE_DIR / "vic_knowledge.duckdb"
OUTPUT_JSONL = BASE_DIR / "vic_gemma_sft_v2_clean.jsonl"

MIN_PROMPT_CHARS = 25
MIN_RESPONSE_CHARS = 120
ALPHA_BALANCE = 0.5
MAX_GENERAL_SAMPLES = 300
RANDOM_SEED = 42

# ==============================================================================
# HARDENING: OWASP LLM01 (TEMPLATE INJECTION) Y LLM02 (PII / SECRETOS)
# ==============================================================================
TEMPLATE_TOKENS_RE = re.compile(
    r"(<start_of_turn>|<end_of_turn>|<bos>|<eos>|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|<\|eot_id\|>)",
    re.IGNORECASE,
)

SECRET_PATTERNS = [
    (re.compile(r"\b(sk-[a-zA-Z0-9_-]{20,})\b"), "[REDACTED_OPENAI_KEY]"),
    (re.compile(r"\b(hf_[a-zA-Z0-9]{20,})\b"), "[REDACTED_HF_TOKEN]"),
    (re.compile(r"\b(ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[a-zA-Z0-9\-\._~\+\/]+=*"), r"\1[REDACTED_BEARER]"),
    (re.compile(r"(?i)(password|passwd|secret|api_key|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"), r"\1='[REDACTED_SECRET]'"),
]

LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])[C-Fc-f]:(?:\\(?![ntr](?:[^A-Za-z0-9_\\]|$))[^\s\"'`<>|;,\)\]]+|/[A-Za-z0-9_.\-/]+)",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
IPV4_RE = re.compile(r"\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:\d{1,3}\.){3}\d{1,3}\b")

# Amplía aquí nombres o IDs privados que nunca deban entrar al entrenamiento
CUSTOM_PII_REPLACEMENTS = {
    r"\bDenis\s+S[aá]nchez(?:\s+Leyva)?\b": "[FOUNDER_NAME]",
}

REFUSAL_PATTERNS = re.compile(
    r"^(?:lo siento,?\s+(?:pero\s+)?no puedo|como modelo de lenguaje|i'm sorry,?\s+but i cannot|as an ai language model)",
    re.IGNORECASE,
)

EMPTY_PROMISE_RE = re.compile(
    r"(?:aquí tienes|te dejo|implementaci[oó]n del|c[oó]digo completo|siguiente script|siguiente componente)",
    re.IGNORECASE,
)

DOMAIN_KEYWORDS = {
    "cybersecurity_owasp": ["owasp", "cve", "exploit", "pentest", "kali", "parrot", "semgrep", "sha-256", "hardening", "ransomware", "hack the box", "htb"],
    "mcp_agents": ["mcp", "fastmcp", "mcp.json", "tool-calling", "function calling", "agente", "agent", "orquestador"],
    "ml_qlora_gguf": ["qlora", "unsloth", "gguf", "llama.cpp", "lm studio", "gemma", "qwen", "kaggle", "destilaci", "distill", "fine-tun", "tokenizer"],
    "backend_fastapi_duckdb": ["fastapi", "duckdb", "pydantic", "sqlalchemy", "postgresql", "redis", "docker", "uvicorn", "endpoint"],
    "frontend_angular": ["angular", "tailwind", "typescript", "component", "observable", "rxjs", "signal"],
    "mobile_kotlin": ["kotlin", "jetpack compose", "wear os", "android", "ndk", "google play"],
}

TECH_FALLBACK_KEYWORDS = {
    "python", "sql", "git", "linux", "powershell", "bash", "json", "yaml",
    "regex", "server", "api", "http", "ssh", "schema", "script", "dockerfile",
    "html", "css", "node", "npm", "pytest", "asyncio", "websocket",
}


def html_to_markdown(raw_html: str) -> str:
    """Convierte HTML de Takeout a Markdown sin destruir templates Angular ni genéricos <T>."""
    if not raw_html:
        return ""
    text = raw_html
    code_blocks: list[str] = []
    inline_codes: list[str] = []

    def _clean_inner_code(raw_code: str) -> str:
        # 1) Eliminar solo etiquetas HTML reales de resaltado (ej. <span>, <br>)
        #    mientras el código real aún está escapado (&lt;div&gt;, &lt;T&gt;)
        cleaned = re.sub(r"<br\s*/?>", "\n", raw_code, flags=re.IGNORECASE)
        cleaned = re.sub(r"<[^>]+>", "", cleaned)
        # 2) Ahora sí desescapar el código real intacto
        return html.unescape(cleaned).strip()

    def _stash_block(lang: str, raw_code: str) -> str:
        idx = len(code_blocks)
        code_blocks.append(f"\n```{lang}\n{_clean_inner_code(raw_code)}\n```\n")
        return f"@@VIC_CODE_BLOCK_{idx}@@"

    def _stash_inline(match: re.Match) -> str:
        idx = len(inline_codes)
        inline_codes.append(f"`{_clean_inner_code(match.group(1))}`")
        return f"@@VIC_INLINE_CODE_{idx}@@"

    # Blindar bloques de código antes de tocar el HTML estructural
    text = re.sub(
        r'<pre[^>]*>\s*<code(?:\s+class="language-([^"]+)")?[^>]*>(.*?)</code>\s*</pre>',
        lambda m: _stash_block(m.group(1) or "", m.group(2)),
        text,
        flags=re.DOTALL | re.IGNORECASE,
    )
    text = re.sub(
        r"<pre[^>]*>(.*?)</pre>",
        lambda m: _stash_block("", m.group(1)),
        text,
        flags=re.DOTALL | re.IGNORECASE,
    )
    text = re.sub(
        r"<code[^>]*>(.*?)</code>",
        _stash_inline,
        text,
        flags=re.DOTALL | re.IGNORECASE,
    )

    # Limpiar HTML fuera del código
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</p>|</div>|</li>|</h[1-6]>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<li[^>]*>", "- ", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)

    # Restaurar código protegido
    for idx, code in enumerate(inline_codes):
        text = text.replace(f"@@VIC_INLINE_CODE_{idx}@@", code)
    for idx, block in enumerate(code_blocks):
        text = text.replace(f"@@VIC_CODE_BLOCK_{idx}@@", block)

    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def sanitize_text(text: str) -> str:
    text = TEMPLATE_TOKENS_RE.sub("", text)
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = LOCAL_PATH_RE.sub("[LOCAL_PATH]", text)
    text = EMAIL_RE.sub(
        lambda m: m.group(0) if m.group(0).endswith("@vertexcoders.com") else "[REDACTED_EMAIL]",
        text,
    )
    text = IPV4_RE.sub("[REDACTED_IP]", text)
    for pattern_str, replacement in CUSTOM_PII_REPLACEMENTS.items():
        text = re.sub(pattern_str, replacement, text, flags=re.IGNORECASE)
    return text.strip()


def classify_domain(prompt: str, response: str) -> str | None:
    combined = f"{prompt} {response}".lower()
    scores = {
        domain: sum(1 for kw in kws if kw in combined)
        for domain, kws in DOMAIN_KEYWORDS.items()
    }
    best_domain, best_score = max(scores.items(), key=lambda x: x[1])
    if best_score > 0:
        return best_domain
    if "```" in response or any(kw in combined for kw in TECH_FALLBACK_KEYWORDS):
        return "general_architecture"
    return None  # Descartar charla no técnica


def extract_prompt_from_title(title: str) -> str:
    prefixes = [r"^Prompted\s+", r"^Se introdujo la petici[oó]n\s+", r"^Asked\s+"]
    cleaned = title.strip()
    for p in prefixes:
        cleaned = re.sub(p, "", cleaned, count=1, flags=re.IGNORECASE)
    return cleaned.strip()


def init_duckdb(con: duckdb.DuckDBPyConnection) -> None:
    con.execute("""
        CREATE TABLE IF NOT EXISTS dataset_records (
            record_hash VARCHAR PRIMARY KEY,
            created_at TIMESTAMP,
            domain VARCHAR,
            prompt_clean VARCHAR,
            response_clean VARCHAR,
            has_code BOOLEAN,
            prompt_len INTEGER,
            response_len INTEGER,
            ingested_at TIMESTAMP
        );
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS audit_ledger (
            batch_id VARCHAR PRIMARY KEY,
            run_timestamp TIMESTAMP,
            source_file VARCHAR,
            total_raw INTEGER,
            accepted_new INTEGER,
            rejected_noise INTEGER,
            rejected_empty_promise INTEGER,
            rejected_non_tech INTEGER,
            rejected_refusal INTEGER,
            duplicates_skipped INTEGER
        );
    """)


def run_pipeline() -> None:
    if not INPUT_JSON.exists():
        raise FileNotFoundError(f"No se encontró {INPUT_JSON}.")

    raw_data = json.loads(INPUT_JSON.read_text(encoding="utf-8"))
    con = duckdb.connect(str(DUCKDB_PATH))
    init_duckdb(con)

    stats = {
        "raw": len(raw_data), "new": 0, "noise": 0,
        "empty_promise": 0, "non_tech": 0, "refusal": 0, "dup": 0,
    }
    now_utc = datetime.now(timezone.utc)

    for entry in raw_data:
        title = entry.get("title", "")
        safe_items = entry.get("safeHtmlItem", [])
        if not title or not safe_items:
            stats["noise"] += 1
            continue

        raw_prompt = extract_prompt_from_title(title)
        raw_html = "\n".join(item.get("html", "") for item in safe_items if item.get("html"))
        raw_response = html_to_markdown(raw_html)

        clean_prompt = sanitize_text(raw_prompt)
        clean_response = sanitize_text(raw_response)

        if len(clean_prompt) < MIN_PROMPT_CHARS or len(clean_response) < MIN_RESPONSE_CHARS:
            stats["noise"] += 1
            continue

        if REFUSAL_PATTERNS.search(clean_response):
            stats["refusal"] += 1
            continue

        has_code = "```" in clean_response
        if EMPTY_PROMISE_RE.search(clean_response) and not has_code:
            stats["empty_promise"] += 1
            continue

        domain = classify_domain(clean_prompt, clean_response)
        if domain is None:
            stats["non_tech"] += 1
            continue

        canonical = f"{clean_prompt}\n---\n{clean_response}".encode("utf-8")
        record_hash = hashlib.sha256(canonical).hexdigest()

        if con.execute("SELECT 1 FROM dataset_records WHERE record_hash = ?", [record_hash]).fetchone():
            stats["dup"] += 1
            continue

        con.execute(
            "INSERT INTO dataset_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                record_hash, entry.get("time"), domain, clean_prompt, clean_response,
                has_code, len(clean_prompt), len(clean_response), now_utc,
            ],
        )
        stats["new"] += 1

    batch_id = hashlib.sha256(f"{now_utc.isoformat()}-{stats['new']}".encode()).hexdigest()[:16]
    con.execute(
        "INSERT INTO audit_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            batch_id, now_utc, INPUT_JSON.name, stats["raw"], stats["new"],
            stats["noise"], stats["empty_promise"], stats["non_tech"],
            stats["refusal"], stats["dup"],
        ],
    )

    rows = con.execute("SELECT domain, prompt_clean, response_clean FROM dataset_records").fetchall()
    by_domain: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for dom, prm, rsp in rows:
        by_domain[dom].append((prm, rsp))

    random.seed(RANDOM_SEED)
    core_domains = {d: items for d, items in by_domain.items() if d != "general_architecture"}
    weights = {dom: len(items) ** ALPHA_BALANCE for dom, items in core_domains.items()}
    min_ratio = min(len(items) / weights[dom] for dom, items in core_domains.items())

    exported_samples = []
    for dom, items in core_domains.items():
        target = max(1, min(len(items), int(round(weights[dom] * min_ratio))))
        for prm, rsp in random.sample(items, target):
            exported_samples.append({
                "domain": dom,
                "conversations": [
                    {"role": "user", "content": prm},
                    {"role": "assistant", "content": rsp},
                ],
            })

    if "general_architecture" in by_domain:
        gen_items = by_domain["general_architecture"]
        for prm, rsp in random.sample(gen_items, min(len(gen_items), MAX_GENERAL_SAMPLES)):
            exported_samples.append({
                "domain": "general_architecture",
                "conversations": [
                    {"role": "user", "content": prm},
                    {"role": "assistant", "content": rsp},
                ],
            })

    random.shuffle(exported_samples)
    with OUTPUT_JSONL.open("w", encoding="utf-8") as f:
        for sample in exported_samples:
            f.write(json.dumps(sample, ensure_ascii=False) + "\n")

    print("=== RESUMEN v2 (AUDITORÍA SHA-256) ===")
    print(f"Entradas crudas leídas       : {stats['raw']}")
    print(f"Nuevos registros técnicos    : {stats['new']}")
    print(f"Descartados ruido/cortos     : {stats['noise']}")
    print(f"Descartados promesas vacías  : {stats['empty_promise']}")
    print(f"Descartados charla no técnica: {stats['non_tech']}")
    print(f"Descartados por refusal      : {stats['refusal']}")
    print(f"\nExportados a {OUTPUT_JSONL.name}: {len(exported_samples)} muestras")
    for dom, items in sorted(by_domain.items(), key=lambda x: -len(x[1])):
        with_code = sum(1 for _, r in items if "```" in r)
        print(f"  - {dom:<24}: {len(items):>4} en DuckDB ({with_code:>4} con código)")


if __name__ == "__main__":
    run_pipeline()