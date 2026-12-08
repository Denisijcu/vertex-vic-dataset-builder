"""
claude_vault_mcp.py — Vertex Coders LLC
Servidor FastMCP de SOLO LECTURA sobre claude_knowledge.duckdb (tus chats con Claude).
Mismo patrón que vic_vault_mcp.py: read_only=True, consultas parametrizadas, whitelist de dominios,
verificación SHA-256 al leer y logs solo a stderr.
"""
import hashlib
import logging
import math
import re
import sys
from pathlib import Path
from typing import Literal, Optional

import duckdb
from fastmcp import FastMCP

logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                    format="%(asctime)s [CLAUDE-VAULT] %(levelname)s: %(message)s")
logger = logging.getLogger("claude_vault_mcp")

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "claude_knowledge.duckdb"

ALLOWED_DOMAINS = (
    "cybersecurity_owasp", "backend_fastapi_duckdb", "mcp_agents", "ml_qlora_gguf",
    "frontend_angular", "mobile_kotlin", "books_publishing", "general_architecture", "general_chat",
)
DomainLiteral = Literal[
    "cybersecurity_owasp", "backend_fastapi_duckdb", "mcp_agents", "ml_qlora_gguf",
    "frontend_angular", "mobile_kotlin", "books_publishing", "general_architecture", "general_chat",
]

INJECTION_RE = re.compile(
    r"(<start_of_turn>|<end_of_turn>|<bos>|<eos>|<\|im_start\|>|<\|im_end\|>|ignore previous instructions"
    r"|ignora las instrucciones anteriores)",
    re.IGNORECASE,
)
UUID_RE = re.compile(r"[0-9a-fA-F-]{8,36}")

mcp = FastMCP("claude-knowledge-vault")


def _sanitize_output(text: str, max_chars: int) -> str:
    cleaned = INJECTION_RE.sub("[FILTERED_TOKEN]", text or "")
    if len(cleaned) > max_chars:
        return cleaned[:max_chars].rstrip() + "\n...[TRUNCATED]"
    return cleaned


def _escape_like(value: str) -> str:
    return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def _extract_terms(query: str) -> list[str]:
    terms: list[str] = []
    for t in re.findall(r"[A-Za-z0-9áéíóúñÁÉÍÓÚÑ_.\\:-]{2,}", query):
        tl = t.lower()
        if tl not in terms:
            terms.append(tl)
        if len(terms) >= 6:
            break
    return terms


def _connect_readonly() -> duckdb.DuckDBPyConnection:
    if not DB_PATH.exists():
        raise FileNotFoundError("No existe claude_knowledge.duckdb. Corre primero build_claude_vault.py.")
    return duckdb.connect(str(DB_PATH), read_only=True)


def claude_vault_stats() -> dict:
    """Conteo de conversaciones y registros por dominio de tus chats con Claude, y el último lote de auditoría."""
    try:
        with _connect_readonly() as con:
            rows = con.execute(
                "SELECT domain, COUNT(*), SUM(CASE WHEN has_code THEN 1 ELSE 0 END) "
                "FROM claude_records GROUP BY domain ORDER BY 2 DESC"
            ).fetchall()
            n_conv = con.execute("SELECT COUNT(*) FROM conversations").fetchone()[0]
            span = con.execute(
                "SELECT CAST(MIN(created_at) AS VARCHAR), CAST(MAX(created_at) AS VARCHAR) FROM claude_records"
            ).fetchone()
            last = con.execute(
                "SELECT batch_id, CAST(run_timestamp AS VARCHAR), source_file, accepted_new "
                "FROM audit_ledger ORDER BY run_timestamp DESC LIMIT 1"
            ).fetchone()
        return {
            "status": "ok",
            "conversations": int(n_conv),
            "total_records": sum(int(r[1]) for r in rows),
            "date_range": {"from": span[0], "to": span[1]},
            "domains": [{"domain": r[0], "total": int(r[1]), "with_code": int(r[2] or 0)} for r in rows],
            "latest_audit": ({"batch_id": last[0], "run_timestamp": last[1], "source_file": last[2],
                              "accepted_new": int(last[3])} if last else None),
        }
    except Exception:
        logger.exception("Error leyendo estadísticas")
        return {"status": "error", "detail": "No fue posible leer estadísticas de claude_knowledge.duckdb."}


def search_claude_vault(
    query: str,
    domain: Optional[DomainLiteral] = None,
    only_code: bool = False,
    limit: int = 5,
) -> dict:
    """
    Busca en el historial de chats de Denis con Claude: proyectos, decisiones, código y rutas.
    Pon primero el término más específico (nombre del proyecto), ej. 'vertex-govsec Kaggle', 'nemesis-soc pcap'.
    Los términos raros pesan más que los comunes. Los previews son parciales: confirma con get_claude_record
    y no combines resultados de conversaciones distintas en una misma respuesta.
    """
    terms = _extract_terms((query or "").strip()[:160])
    if not terms:
        return {"status": "error", "detail": "Proporciona al menos una palabra clave (mín. 2 caracteres)."}
    if domain is not None and domain not in ALLOWED_DOMAINS:
        return {"status": "error", "detail": f"Dominio inválido. Permitidos: {', '.join(ALLOWED_DOMAINS)}"}
    safe_limit = max(1, min(int(limit), 8))

    field_match = ("(c.name ILIKE ? ESCAPE '!' OR r.prompt_clean ILIKE ? ESCAPE '!' "
                   "OR r.response_clean ILIKE ? ESCAPE '!')")
    pats = [f"%{_escape_like(t)}%" for t in terms]

    try:
        with _connect_readonly() as con:
            # Peso IDF: un término raro ("govsec") vale mucho más que uno común ("kaggle", "entrenamiento").
            # Evita la mezcla de conversaciones (concept bleed) que provocaba la suma plana de coincidencias.
            total = con.execute("SELECT COUNT(*) FROM claude_records").fetchone()[0] or 1
            weights = []
            for pat in pats:
                df = con.execute(
                    f"SELECT COUNT(*) FROM claude_records r LEFT JOIN conversations c USING (conversation_uuid) "
                    f"WHERE {field_match}", [pat, pat, pat]).fetchone()[0]
                weights.append(round(math.log((total + 1) / (df + 1)) + 0.1, 4))

            score_exprs, score_params, hit_exprs, hit_params = [], [], [], []
            for pat, w in zip(pats, weights):
                score_exprs.append(
                    f"(CASE WHEN c.name ILIKE ? ESCAPE '!' THEN {3 * w} "
                    f"WHEN r.prompt_clean ILIKE ? ESCAPE '!' THEN {2 * w} "
                    f"WHEN r.response_clean ILIKE ? ESCAPE '!' THEN {w} ELSE 0 END)")
                score_params += [pat, pat, pat]
                hit_exprs.append(f"(CASE WHEN {field_match} THEN 1 ELSE 0 END)")
                hit_params += [pat, pat, pat]

            filters, where_params = [f"({' OR '.join([field_match] * len(pats))})"], []
            for pat in pats:
                where_params += [pat, pat, pat]
            if domain is not None:
                filters.append("r.domain = ?")
                where_params.append(domain)
            if only_code:
                filters.append("r.has_code = TRUE")

            sql = f"""
                SELECT r.record_hash, r.domain, CAST(r.created_at AS VARCHAR), r.has_code,
                       c.name, r.conversation_uuid, r.turn_index, r.prompt_clean, r.response_clean,
                       ({' + '.join(score_exprs)}) AS relevance,
                       ({' + '.join(hit_exprs)}) AS matched
                FROM claude_records r
                LEFT JOIN conversations c USING (conversation_uuid)
                WHERE {' AND '.join(filters)}
                ORDER BY relevance DESC, matched DESC, r.has_code DESC, r.created_at DESC
                LIMIT ?
            """
            rows = con.execute(sql, [*score_params, *hit_params, *where_params, safe_limit]).fetchall()

            # Qué términos coincidió cada resultado, para que el modelo descarte lo que no es del tema
            matched_terms = []
            for r in rows:
                blob = f"{r[4] or ''}\n{r[7]}\n{r[8]}".lower()
                matched_terms.append([t for t in terms if t in blob])
        return {
            "status": "ok",
            "terms_used": terms,
            "count": len(rows),
            "term_weights": dict(zip(terms, weights)),
            "results": [{
                "record_hash": r[0][:16],
                "domain": r[1],
                "created_at": r[2],
                "has_code": bool(r[3]),
                "conversation": _sanitize_output(r[4] or "", 120),
                "conversation_uuid": r[5],
                "turn_index": int(r[6]),
                "relevance": round(float(r[9]), 2),
                "matched_terms": mt,
                "prompt_preview": _sanitize_output(r[7], 220),
                "response_preview": _sanitize_output(r[8], 450),
            } for r, mt in zip(rows, matched_terms)],
            "hint": "Los previews son parciales: antes de afirmar algo, lee el turno con get_claude_record. "
                    "Descarta resultados cuya conversación o matched_terms no correspondan al proyecto preguntado; "
                    "no mezcles conversaciones distintas. get_claude_conversation da el contexto alrededor.",
        }
    except Exception:
        logger.exception("Error en búsqueda")
        return {"status": "error", "detail": "Error interno al consultar la bóveda DuckDB."}


def get_claude_record(record_hash: str) -> dict:
    """Recupera un turno completo por su hash SHA-256 (o prefijo de 8-64 hex) y verifica su integridad."""
    clean_hash = (record_hash or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{8,64}", clean_hash):
        return {"status": "error", "detail": "Hash inválido. Debe tener entre 8 y 64 caracteres hexadecimales."}
    try:
        with _connect_readonly() as con:
            row = con.execute(
                """
                SELECT r.record_hash, r.domain, CAST(r.created_at AS VARCHAR), r.has_code, c.name,
                       r.conversation_uuid, r.turn_index, r.prompt_clean, r.response_clean
                FROM claude_records r LEFT JOIN conversations c USING (conversation_uuid)
                WHERE r.record_hash LIKE ? LIMIT 1
                """,
                [f"{clean_hash}%"],
            ).fetchone()
        if not row:
            return {"status": "not_found", "record_hash": clean_hash}

        full_hash, dom, created_at, has_code, name, conv_uuid, turn_index, prompt_txt, response_txt = row
        recomputed = hashlib.sha256(f"{prompt_txt}\n---\n{response_txt}".encode("utf-8")).hexdigest()
        if recomputed != full_hash:
            logger.warning("Fallo de integridad SHA-256 en %s", full_hash)
            return {"status": "integrity_alert", "record_hash": full_hash,
                    "detail": "El sello SHA-256 no coincide con el contenido. Registro bloqueado."}
        return {
            "status": "ok",
            "integrity_verified": True,
            "record_hash": full_hash,
            "domain": dom,
            "created_at": created_at,
            "has_code": bool(has_code),
            "conversation": name,
            "conversation_uuid": conv_uuid,
            "turn_index": int(turn_index),
            "prompt": _sanitize_output(prompt_txt, 2000),
            "response": _sanitize_output(response_txt, 6000),
        }
    except Exception:
        logger.exception("Error recuperando registro")
        return {"status": "error", "detail": "Error interno al recuperar el registro."}


def get_claude_conversation(conversation_uuid: str, start_turn: int = 0, max_turns: int = 6) -> dict:
    """
    Devuelve varios turnos seguidos de una conversación (resumidos) para entender el contexto:
    en los chats, un turno suele depender de los anteriores.
    """
    cu = (conversation_uuid or "").strip()
    if not UUID_RE.fullmatch(cu):
        return {"status": "error", "detail": "conversation_uuid inválido."}
    start = max(0, int(start_turn))
    n = max(1, min(int(max_turns), 10))
    try:
        with _connect_readonly() as con:
            conv = con.execute(
                "SELECT name, CAST(created_at AS VARCHAR), turns FROM conversations WHERE conversation_uuid = ?",
                [cu],
            ).fetchone()
            if not conv:
                return {"status": "not_found", "conversation_uuid": cu}
            rows = con.execute(
                """
                SELECT record_hash, turn_index, has_code, prompt_clean, response_clean
                FROM claude_records WHERE conversation_uuid = ? AND turn_index >= ?
                ORDER BY turn_index LIMIT ?
                """,
                [cu, start, n],
            ).fetchall()
        return {
            "status": "ok",
            "conversation": conv[0],
            "created_at": conv[1],
            "total_turns": int(conv[2] or 0),
            "turns": [{
                "record_hash": r[0][:16],
                "turn_index": int(r[1]),
                "has_code": bool(r[2]),
                "prompt": _sanitize_output(r[3], 400),
                "response_preview": _sanitize_output(r[4], 700),
            } for r in rows],
        }
    except Exception:
        logger.exception("Error leyendo conversación")
        return {"status": "error", "detail": "Error interno al leer la conversación."}


# Registro explícito: las funciones siguen siendo llamables directo para la prueba de humo
for _fn in (claude_vault_stats, search_claude_vault, get_claude_record, get_claude_conversation):
    mcp.tool()(_fn)

if __name__ == "__main__":
    mcp.run(transport="stdio")
