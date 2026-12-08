import hashlib
import logging
import math
import re
import sys
from pathlib import Path
from typing import Literal, Optional

import duckdb
from fastmcp import FastMCP

# Regla crítica de MCP sobre stdio: jamás escribir logs en stdout
logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="%(asctime)s [VIC-MCP] %(levelname)s: %(message)s",
)
logger = logging.getLogger("vic_vault_mcp")

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vic_knowledge.duckdb"

ALLOWED_DOMAINS = (
    "cybersecurity_owasp",
    "backend_fastapi_duckdb",
    "mcp_agents",
    "ml_qlora_gguf",
    "frontend_angular",
    "mobile_kotlin",
    "general_architecture",
)

DomainLiteral = Literal[
    "cybersecurity_owasp",
    "backend_fastapi_duckdb",
    "mcp_agents",
    "ml_qlora_gguf",
    "frontend_angular",
    "mobile_kotlin",
    "general_architecture",
]

# Defensa contra Indirect Prompt Injection (OWASP LLM01) en registros históricos
INJECTION_RE = re.compile(
    r"(<start_of_turn>|<end_of_turn>|<bos>|<eos>|<\|im_start\|>|<\|im_end\|>|ignore previous instructions)",
    re.IGNORECASE,
)

mcp = FastMCP("vic-knowledge-vault")


def _sanitize_output(text: str, max_chars: int) -> str:
    cleaned = INJECTION_RE.sub("[FILTERED_TOKEN]", text or "")
    if len(cleaned) > max_chars:
        return cleaned[:max_chars].rstrip() + "\n...[TRUNCATED]"
    return cleaned


def _escape_like(value: str) -> str:
    return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def _extract_terms(query: str) -> list[str]:
    raw_terms = re.findall(r"[A-Za-z0-9áéíóúñÁÉÍÓÚÑ_.-]{2,}", query)
    terms: list[str] = []
    for t in raw_terms:
        tl = t.lower()
        if tl not in terms:
            terms.append(tl)
        if len(terms) >= 5:
            break
    return terms


def _connect_readonly() -> duckdb.DuckDBPyConnection:
    if not DB_PATH.exists():
        raise FileNotFoundError("No existe vic_knowledge.duckdb en el directorio del servidor.")
    return duckdb.connect(str(DB_PATH), read_only=True)


@mcp.tool()
def vault_stats() -> dict:
    """Devuelve el conteo de registros técnicos por dominio y el último lote de auditoría SHA-256."""
    try:
        with _connect_readonly() as con:
            domain_rows = con.execute(
                """
                SELECT domain, COUNT(*) AS total, SUM(CASE WHEN has_code THEN 1 ELSE 0 END) AS with_code
                FROM dataset_records
                GROUP BY domain
                ORDER BY total DESC
                """
            ).fetchall()

            last_audit = con.execute(
                """
                SELECT batch_id, CAST(run_timestamp AS VARCHAR), accepted_new
                FROM audit_ledger
                ORDER BY run_timestamp DESC
                LIMIT 1
                """
            ).fetchone()

        return {
            "status": "ok",
            "total_records": sum(r[1] for r in domain_rows),
            "domains": [
                {"domain": r[0], "total": int(r[1]), "with_code": int(r[2])}
                for r in domain_rows
            ],
            "latest_audit": (
                {
                    "batch_id": last_audit[0],
                    "run_timestamp": last_audit[1],
                    "accepted_new": int(last_audit[2]),
                }
                if last_audit
                else None
            ),
        }
    except Exception:
        logger.exception("Error consultando estadísticas de la bóveda")
        return {"status": "error", "detail": "No fue posible leer estadísticas de vic_knowledge.duckdb."}


@mcp.tool()
def search_vic_vault(
    query: str,
    domain: Optional[DomainLiteral] = None,
    only_code: bool = False,
    limit: int = 5,
) -> dict:
    """
    Busca soluciones, arquitecturas y fragmentos previos en la bóveda histórica de Vertex Coders.
    Usa palabras clave técnicas (ej. 'FastAPI DuckDB cursor', 'Angular signal', 'OWASP Semgrep').
    Los términos raros pesan más que los comunes. Los previews son parciales: confirma con get_vic_record.
    """
    clean_query = (query or "").strip()[:120]
    terms = _extract_terms(clean_query)
    if not terms:
        return {"status": "error", "detail": "Proporciona al menos una palabra clave técnica (mín. 2 caracteres)."}

    if domain is not None and domain not in ALLOWED_DOMAINS:
        return {"status": "error", "detail": f"Dominio inválido. Permitidos: {', '.join(ALLOWED_DOMAINS)}"}

    safe_limit = max(1, min(int(limit), 8))

    field_match = "(prompt_clean ILIKE ? ESCAPE '!' OR response_clean ILIKE ? ESCAPE '!')"
    pats = [f"%{_escape_like(term)}%" for term in terms]

    try:
        with _connect_readonly() as con:
            # Peso IDF: un término raro (nombre de proyecto) vale más que uno común ("python", "kaggle").
            # Corrige la mezcla de conversaciones (concept bleed) de la suma plana de coincidencias.
            total = con.execute("SELECT COUNT(*) FROM dataset_records").fetchone()[0] or 1
            weights: list[float] = []
            for pat in pats:
                df = con.execute(f"SELECT COUNT(*) FROM dataset_records WHERE {field_match}", [pat, pat]).fetchone()[0]
                weights.append(round(math.log((total + 1) / (df + 1)) + 0.1, 4))

            score_exprs: list[str] = []
            score_params: list[str] = []
            hit_exprs: list[str] = []
            hit_params: list[str] = []
            for pat, w in zip(pats, weights):
                score_exprs.append(
                    f"(CASE WHEN prompt_clean ILIKE ? ESCAPE '!' THEN {2 * w} "
                    f"WHEN response_clean ILIKE ? ESCAPE '!' THEN {w} ELSE 0 END)"
                )
                score_params.extend([pat, pat])
                hit_exprs.append(f"(CASE WHEN {field_match} THEN 1 ELSE 0 END)")
                hit_params.extend([pat, pat])

            filters = [f"({' OR '.join([field_match] * len(pats))})"]
            where_params: list[object] = []
            for pat in pats:
                where_params.extend([pat, pat])
            if domain is not None:
                filters.append("domain = ?")
                where_params.append(domain)
            if only_code:
                filters.append("has_code = TRUE")

            sql = f"""
                SELECT
                    record_hash,
                    domain,
                    CAST(created_at AS VARCHAR) AS created_at,
                    has_code,
                    prompt_clean,
                    response_clean,
                    ({' + '.join(score_exprs)}) AS relevance,
                    ({' + '.join(hit_exprs)}) AS matched
                FROM dataset_records
                WHERE {' AND '.join(filters)}
                ORDER BY relevance DESC, matched DESC, has_code DESC, created_at DESC
                LIMIT ?
            """
            rows = con.execute(sql, [*score_params, *hit_params, *where_params, safe_limit]).fetchall()

        results = [
            {
                "record_hash": r[0][:16],
                "domain": r[1],
                "created_at": r[2],
                "has_code": bool(r[3]),
                "relevance": round(float(r[6]), 2),
                "matched_terms": [t for t in terms if t in f"{r[4]}\n{r[5]}".lower()],
                "prompt_preview": _sanitize_output(r[4], 220),
                "response_preview": _sanitize_output(r[5], 450),
            }
            for r in rows
        ]
        return {
            "status": "ok",
            "terms_used": terms,
            "term_weights": dict(zip(terms, weights)),
            "count": len(results),
            "results": results,
            "hint": "Los previews son parciales: lee el registro con get_vic_record(record_hash) antes de afirmar algo. "
                    "Descarta resultados cuyos matched_terms no correspondan al tema y no mezcles registros distintos.",
        }
    except Exception:
        logger.exception("Error ejecutando búsqueda en la bóveda")
        return {"status": "error", "detail": "Error interno al consultar la bóveda DuckDB."}


@mcp.tool()
def get_vic_record(record_hash: str) -> dict:
    """
    Recupera un registro completo de la bóveda a partir de su hash SHA-256 (o prefijo de 8-64 hex)
    y verifica su integridad criptográfica antes de devolverlo.
    """
    clean_hash = (record_hash or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{8,64}", clean_hash):
        return {"status": "error", "detail": "Hash inválido. Debe contener entre 8 y 64 caracteres hexadecimales."}

    try:
        with _connect_readonly() as con:
            row = con.execute(
                """
                SELECT record_hash, domain, CAST(created_at AS VARCHAR), has_code, prompt_clean, response_clean
                FROM dataset_records
                WHERE record_hash LIKE ?
                LIMIT 1
                """,
                [f"{clean_hash}%"],
            ).fetchone()

        if not row:
            return {"status": "not_found", "record_hash": clean_hash}

        full_hash, dom, created_at, has_code, prompt_txt, response_txt = row
        canonical = f"{prompt_txt}\n---\n{response_txt}".encode("utf-8")
        recomputed = hashlib.sha256(canonical).hexdigest()
        integrity_ok = recomputed == full_hash

        if not integrity_ok:
            logger.warning("Fallo de integridad SHA-256 detectado en %s", full_hash)
            return {
                "status": "integrity_alert",
                "record_hash": full_hash,
                "detail": "El sello SHA-256 no coincide con el contenido almacenado. Registro bloqueado.",
            }

        return {
            "status": "ok",
            "integrity_verified": True,
            "record_hash": full_hash,
            "domain": dom,
            "created_at": created_at,
            "has_code": bool(has_code),
            "prompt": _sanitize_output(prompt_txt, 1200),
            "response": _sanitize_output(response_txt, 4500),
        }
    except Exception:
        logger.exception("Error recuperando registro por hash")
        return {"status": "error", "detail": "Error interno al recuperar el registro."}


if __name__ == "__main__":
    mcp.run(transport="stdio")