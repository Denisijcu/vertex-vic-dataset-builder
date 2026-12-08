"""
build_claude_vault.py — Vertex Coders LLC
Ingesta la exportación oficial de Claude (Settings > Privacy > Export data)
y la sella en DuckDB (claude_knowledge.duckdb) con SHA-256, igual que vic-vault.

Entrada (dentro de raw/claude/):
  - formato nuevo: el manifiesto trae links; descarga conversations-000.zip (y -001, -002... si hay)
  - formato viejo: un data-*.zip con conversations.json adentro, o el conversations.json suelto
También acepta una ruta explícita:  python build_claude_vault.py <ruta_zip_o_json>

Es incremental: si vuelves a exportar más adelante, solo entran los turnos nuevos (dedup por hash).
"""
import hashlib
import json
import re
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

import duckdb

# ==============================================================================
# RUTAS Y PARÁMETROS
# ==============================================================================
BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "raw" / "claude"
DUCKDB_PATH = BASE_DIR / "claude_knowledge.duckdb"

MIN_RESPONSE_CHARS = 80          # en Claude los prompts cortos ("dale") son válidos: el contexto está en la conversación
MIN_TOOL_CONTENT_CHARS = 200     # código que Claude escribió vía herramientas (artifacts, Write, etc.)

# Para un MCP LOCAL de solo lectura, las rutas (E:\vertex-...) son información útil, no un riesgo:
# el README de VIC demostró que los marcadores [LOCAL_PATH] solo envenenaban el fine-tuning.
REDACT_LOCAL_PATHS = False
REDACT_PUBLIC_IPS = True         # IPs privadas / localhost se conservan

# ==============================================================================
# HARDENING: OWASP LLM01 (tokens de plantilla) y LLM02 (secretos)
# ==============================================================================
TEMPLATE_TOKENS_RE = re.compile(
    r"(<start_of_turn>|<end_of_turn>|<bos>|<eos>|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|<\|eot_id\|>)",
    re.IGNORECASE,
)

SECRET_PATTERNS = [
    (re.compile(r"\b(sk-ant-[a-zA-Z0-9_-]{20,})\b"), "[REDACTED_ANTHROPIC_KEY]"),
    (re.compile(r"\b(sk-[a-zA-Z0-9_-]{20,})\b"), "[REDACTED_OPENAI_KEY]"),
    (re.compile(r"\b(hf_[a-zA-Z0-9]{20,})\b"), "[REDACTED_HF_TOKEN]"),
    (re.compile(r"\b(ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(xox[abposr]-[a-zA-Z0-9-]{10,})\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"(?i)(bearer\s+)[a-zA-Z0-9\-\._~\+\/]{16,}=*"), r"\1[REDACTED_BEARER]"),
    (re.compile(r"(?i)(password|passwd|secret|api_key|apikey|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"), r"\1='[REDACTED_SECRET]'"),
]

LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])[C-Gc-g]:(?:\\(?![ntr](?:[^A-Za-z0-9_\\]|$))[^\s\"'`<>|;,\)\]]+|/[A-Za-z0-9_.\-/]+)",
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

REFUSAL_PATTERNS = re.compile(
    r"^(?:lo siento,?\s+(?:pero\s+)?no puedo|i'm sorry,?\s+but i (?:cannot|can't))",
    re.IGNORECASE,
)

# Mismos 7 dominios de vic-vault + 2 propios de tus chats con Claude
DOMAIN_KEYWORDS = {
    "cybersecurity_owasp": ["owasp", "cve", "exploit", "pentest", "kali", "parrot", "semgrep", "sha-256", "hardening",
                            "ransomware", "hack the box", "htb", "wireshark", "pcap", "soc", "nmap", "yara"],
    "mcp_agents": ["mcp", "fastmcp", "mcp.json", "tool-calling", "function calling", "agente", "agent", "orquestador",
                   "lm studio", "langgraph"],
    "ml_qlora_gguf": ["qlora", "unsloth", "gguf", "llama.cpp", "gemma", "qwen", "kaggle", "destilaci", "distill",
                      "fine-tun", "tokenizer", "hugging face", "lora", "dataset"],
    "backend_fastapi_duckdb": ["fastapi", "duckdb", "pydantic", "sqlalchemy", "postgresql", "redis", "docker",
                               "uvicorn", "endpoint"],
    "frontend_angular": ["angular", "tailwind", "typescript", "component", "observable", "rxjs", "signal", "material 3"],
    "mobile_kotlin": ["kotlin", "jetpack compose", "wear os", "android", "ndk", "google play", "play store"],
    "books_publishing": ["libro", "book", "kdp", "amazon kdp", "capítulo", "capitulo", "chapter", "portada", "cover",
                         "manuscrito", "epub", "manim", "video promo"],
}
TECH_FALLBACK_KEYWORDS = {
    "python", "sql", "git", "linux", "powershell", "bash", "json", "yaml", "regex", "server", "api", "http", "ssh",
    "schema", "script", "dockerfile", "html", "css", "node", "npm", "pytest", "asyncio", "websocket", "wsl",
}


def _redact_ip(m: re.Match) -> str:
    raw = m.group(0)
    try:
        ip = ip_address(raw)
    except ValueError:
        return raw  # no es una IP real (p. ej. número de versión 1.2.3.4 inválido)
    if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        return raw
    return "[REDACTED_PUBLIC_IP]"


def sanitize_text(text: str) -> str:
    text = TEMPLATE_TOKENS_RE.sub("", text or "")
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    if REDACT_LOCAL_PATHS:
        text = LOCAL_PATH_RE.sub("[LOCAL_PATH]", text)
    text = EMAIL_RE.sub(
        lambda m: m.group(0) if m.group(0).lower().endswith(("@vertexcoders.com", "@anthropic.com", "@example.com"))
        else "[REDACTED_EMAIL]",
        text,
    )
    if REDACT_PUBLIC_IPS:
        text = IPV4_RE.sub(_redact_ip, text)
    return text.strip()


def classify_domain(name: str, prompt: str, response: str) -> str:
    combined = f"{name} {prompt} {response}".lower()
    scores = {d: sum(1 for kw in kws if kw in combined) for d, kws in DOMAIN_KEYWORDS.items()}
    best_domain, best_score = max(scores.items(), key=lambda x: x[1])
    if best_score > 0:
        return best_domain
    if "```" in response or any(kw in combined for kw in TECH_FALLBACK_KEYWORDS):
        return "general_architecture"
    return "general_chat"  # a diferencia de VIC, no se descarta: aquí también vive la conversación de proyectos


# ==============================================================================
# PARSER DE LA EXPORTACIÓN DE CLAUDE
# ==============================================================================
def _tool_input_as_code(block: dict) -> str:
    """Rescata el código que Claude escribió vía herramientas (artifacts, Write, create_file...)."""
    inp = block.get("input") or {}
    if not isinstance(inp, dict):
        return ""
    content = inp.get("content") or inp.get("file_text") or inp.get("code")
    if not isinstance(content, str) or len(content) < MIN_TOOL_CONTENT_CHARS:
        return ""
    title = inp.get("title") or inp.get("file_path") or inp.get("path") or block.get("name") or "tool"
    lang = (inp.get("language") or "").strip()
    if not lang:
        suffix = Path(str(inp.get("file_path") or inp.get("path") or "")).suffix.lstrip(".")
        lang = {"py": "python", "ts": "typescript", "js": "javascript", "kt": "kotlin", "md": "markdown",
                "ps1": "powershell", "sh": "bash"}.get(suffix, suffix)
    return f"**[{title}]**\n```{lang}\n{content.strip()}\n```"


def extract_message_text(msg: dict, include_tools: bool) -> str:
    """Las exportaciones nuevas ponen el texto en content[] y dejan 'text' vacío; las viejas al revés."""
    parts: list[str] = []
    content = msg.get("content")
    if isinstance(content, list) and content:
        for block in content:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text" and block.get("text"):
                parts.append(block["text"])
            elif btype == "tool_use" and include_tools:
                code = _tool_input_as_code(block)
                if code:
                    parts.append(code)
            # thinking, tool_result, imágenes: se ignoran a propósito
    if not parts and msg.get("text"):
        parts.append(msg["text"])
    return "\n\n".join(p.strip() for p in parts if p and p.strip())


def _parse_conversation_payload(raw: bytes, member_name: str) -> list[dict]:
    """Acepta: lista JSON, objeto con 'conversations', una conversación suelta, o JSONL (una por línea)."""
    text = raw.decode("utf-8-sig")
    if member_name.lower().endswith(".jsonl"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    data = json.loads(text)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if isinstance(data.get("conversations"), list):
            return data["conversations"]
        if "chat_messages" in data or "messages" in data:
            return [data]
    return []


def _collect_sources(source: Path) -> list[Path]:
    if source.is_file():
        return [source]
    if not source.is_dir():
        raise FileNotFoundError(f"No existe {source}")
    files = sorted(source.glob("conversations*.zip")) + sorted(source.glob("conversations*.json")) \
        + sorted(source.glob("conversations*.jsonl"))
    if not files:  # formato viejo: un solo data-*.zip con todo adentro
        files = sorted(p for p in source.glob("*.zip") if not p.name.startswith(
            ("projects", "memories", "frames", "light_metadata", "claude_code_cloud")))
    if not files:
        manifests = list(source.glob("manifest-*.json"))
        hint = (" Solo encontré el manifiesto: descarga conversations-000.zip desde su export_url "
                "y ponlo en esta carpeta.") if manifests else ""
        raise FileNotFoundError(f"No hay zip/json de conversaciones en {source}.{hint}")
    return files


def load_conversations(source: Path) -> tuple[list[dict], str]:
    conversations: list[dict] = []
    names: list[str] = []
    for path in _collect_sources(source):
        names.append(path.name)
        if path.suffix.lower() == ".zip":
            with zipfile.ZipFile(path) as zf:
                members = [n for n in zf.namelist() if n.lower().endswith((".json", ".jsonl"))
                           and "manifest" not in n.lower()]
                preferred = [n for n in members if "conversation" in n.lower()] or members
                found = 0
                for member in preferred:
                    items = _parse_conversation_payload(zf.read(member), member)
                    items = [c for c in items if isinstance(c, dict)
                             and ("chat_messages" in c or "messages" in c)]
                    conversations.extend(items)
                    found += len(items)
                if found == 0:
                    raise ValueError(
                        f"{path.name} no tiene conversaciones en un formato conocido. Archivos adentro: "
                        f"{zf.namelist()[:15]}  -> pásale esta lista a Claude para ajustar el parser."
                    )
        else:
            conversations.extend(_parse_conversation_payload(path.read_bytes(), path.name))

    for c in conversations:  # normaliza por si alguna parte usa 'messages'
        if "chat_messages" not in c and isinstance(c.get("messages"), list):
            c["chat_messages"] = c["messages"]
        if "uuid" not in c and c.get("id"):
            c["uuid"] = c["id"]
    return conversations, ", ".join(names)


def _sender(m: dict) -> str:
    s = (m.get("sender") or m.get("role") or "").lower()
    return {"user": "human", "human": "human", "assistant": "assistant"}.get(s, s)


def iter_turns(conv: dict):
    """Empareja cada mensaje humano con la(s) respuesta(s) del asistente que le siguen."""
    msgs = [m for m in (conv.get("chat_messages") or []) if isinstance(m, dict)]
    msgs.sort(key=lambda m: m.get("created_at") or "")
    turn_index = 0
    i = 0
    while i < len(msgs):
        if _sender(msgs[i]) != "human":
            i += 1
            continue
        human = msgs[i]
        prompt = extract_message_text(human, include_tools=False)
        j = i + 1
        answers: list[str] = []
        while j < len(msgs) and _sender(msgs[j]) != "human":
            if _sender(msgs[j]) == "assistant":
                t = extract_message_text(msgs[j], include_tools=True)
                if t:
                    answers.append(t)
            j += 1
        yield turn_index, human.get("created_at"), prompt, "\n\n".join(answers)
        turn_index += 1
        i = j


# ==============================================================================
# DUCKDB
# ==============================================================================
def init_duckdb(con: duckdb.DuckDBPyConnection) -> None:
    con.execute("""
        CREATE TABLE IF NOT EXISTS conversations (
            conversation_uuid VARCHAR PRIMARY KEY,
            name VARCHAR,
            created_at TIMESTAMP,
            updated_at TIMESTAMP,
            turns INTEGER
        );
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS claude_records (
            record_hash VARCHAR PRIMARY KEY,
            conversation_uuid VARCHAR,
            turn_index INTEGER,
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
            conversations_seen INTEGER,
            turns_seen INTEGER,
            accepted_new INTEGER,
            rejected_short INTEGER,
            rejected_refusal INTEGER,
            duplicates_skipped INTEGER
        );
    """)


def run_pipeline(source: Path) -> None:
    conversations, source_name = load_conversations(source)
    con = duckdb.connect(str(DUCKDB_PATH))
    init_duckdb(con)

    stats = Counter()
    now_utc = datetime.now(timezone.utc)
    domains_new = Counter()

    for conv in conversations:
        conv_uuid = conv.get("uuid")
        if not conv_uuid:
            continue
        stats["conversations"] += 1
        name = sanitize_text(conv.get("name") or "(sin título)")
        n_turns = 0

        for turn_index, created_at, raw_prompt, raw_response in iter_turns(conv):
            n_turns += 1
            stats["turns"] += 1
            prompt = sanitize_text(raw_prompt)
            response = sanitize_text(raw_response)

            if not prompt or len(response) < MIN_RESPONSE_CHARS:
                stats["short"] += 1
                continue
            if REFUSAL_PATTERNS.search(response):
                stats["refusal"] += 1
                continue

            # Mismo sello canónico que vic-vault
            record_hash = hashlib.sha256(f"{prompt}\n---\n{response}".encode("utf-8")).hexdigest()
            if con.execute("SELECT 1 FROM claude_records WHERE record_hash = ?", [record_hash]).fetchone():
                stats["dup"] += 1
                continue

            domain = classify_domain(name, prompt, response)
            con.execute(
                "INSERT INTO claude_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [record_hash, conv_uuid, turn_index, created_at, domain, prompt, response,
                 "```" in response, len(prompt), len(response), now_utc],
            )
            stats["new"] += 1
            domains_new[domain] += 1

        con.execute(
            """
            INSERT INTO conversations VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (conversation_uuid) DO UPDATE SET
                name = excluded.name, updated_at = excluded.updated_at, turns = excluded.turns
            """,
            [conv_uuid, name, conv.get("created_at"), conv.get("updated_at"), n_turns],
        )

    batch_id = hashlib.sha256(f"{now_utc.isoformat()}-{stats['new']}".encode()).hexdigest()[:16]
    con.execute(
        "INSERT INTO audit_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [batch_id, now_utc, source_name, stats["conversations"], stats["turns"], stats["new"],
         stats["short"], stats["refusal"], stats["dup"]],
    )

    totals = con.execute(
        "SELECT domain, COUNT(*), SUM(CASE WHEN has_code THEN 1 ELSE 0 END) FROM claude_records "
        "GROUP BY domain ORDER BY 2 DESC"
    ).fetchall()
    con.close()

    print("=== CLAUDE-VAULT (AUDITORÍA SHA-256) ===")
    print(f"Fuente                        : {source_name}")
    print(f"Conversaciones leídas         : {stats['conversations']}")
    print(f"Turnos leídos                 : {stats['turns']}")
    print(f"Nuevos registros sellados     : {stats['new']}")
    print(f"Descartados cortos/vacíos     : {stats['short']}")
    print(f"Descartados por refusal       : {stats['refusal']}")
    print(f"Duplicados (ya en la bóveda)  : {stats['dup']}")
    print(f"Lote de auditoría             : {batch_id}")
    print("\nBóveda completa por dominio:")
    for dom, total, with_code in totals:
        print(f"  - {dom:<24}: {total:>5} ({int(with_code or 0):>5} con código)")


if __name__ == "__main__":
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else RAW_DIR
    run_pipeline(src)
