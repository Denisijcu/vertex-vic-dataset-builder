"""
rag_core.py — Vertex Coders LLC
Piezas compartidas del experimento RAG vs MCP vs fine-tuning:
  - cliente mínimo del API de LM Studio (OpenAI-compatible) solo con la librería estándar
  - embeddings con el modelo que LM Studio trae de fábrica (nomic-embed-text-v1.5)
  - búsqueda semántica (coseno) dentro de DuckDB: sin ChromaDB, sin dependencias nuevas
"""
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import duckdb

BASE_DIR = Path(__file__).resolve().parent
RAG_DB_PATH = BASE_DIR / "rag_index.duckdb"

LMSTUDIO_URL = os.environ.get("LMSTUDIO_URL", "http://127.0.0.1:1234/v1").rstrip("/")
EMBED_MODEL = os.environ.get("VIC_EMBED_MODEL", "text-embedding-nomic-embed-text-v1.5")
# Gemma 4 razona por defecto vía API aunque el botón Think de LM Studio esté apagado.
# Medido el 2026-12-05: T1 con razonamiento = 2,861 de 3,072 tokens pensando y respuesta cortada (17.5 min);
# con "none" = 0 tokens de razonamiento, respuesta completa en 2 min 52 s. "" desactiva el parámetro.
REASONING_EFFORT = os.environ.get("VIC_REASONING_EFFORT", "none")


def post_json(path: str, payload: dict, timeout: int = 1800) -> dict:
    req = urllib.request.Request(
        f"{LMSTUDIO_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"LM Studio respondió {e.code} en {path}: {body}") from None


def _prefix(kind: str) -> str:
    # nomic-embed-text exige prefijo de tarea; otros modelos no lo usan
    if "nomic" not in EMBED_MODEL.lower():
        return ""
    return "search_query: " if kind == "query" else "search_document: "


def embed(texts: list[str], kind: str = "document") -> list[list[float]]:
    pre = _prefix(kind)
    data = post_json("/embeddings", {"model": EMBED_MODEL, "input": [pre + t for t in texts]})
    items = sorted(data["data"], key=lambda d: d["index"])
    return [d["embedding"] for d in items]


def rag_search(query: str, k: int = 5, source: str | None = None) -> list[dict]:
    """Top-k fragmentos por similitud coseno. source: 'vic', 'claude' o None (ambos)."""
    if not RAG_DB_PATH.exists():
        raise FileNotFoundError("No existe rag_index.duckdb. Corre primero build_rag_index.py.")
    qv = embed([query], kind="query")[0]
    dim = len(qv)
    where, params = "", [qv]
    if source:
        where, params = "WHERE source = ?", [qv, source]
    sql = f"""
        SELECT source, record_hash, domain, title, chunk_idx, text,
               array_cosine_similarity(embedding, ?::FLOAT[{dim}]) AS score
        FROM rag_chunks {where}
        ORDER BY score DESC
        LIMIT ?
    """
    with duckdb.connect(str(RAG_DB_PATH), read_only=True) as con:
        rows = con.execute(sql, [*params, int(k)]).fetchall()
    return [
        {"source": r[0], "record_hash": r[1][:16], "domain": r[2], "title": r[3],
         "chunk_idx": int(r[4]), "text": r[5], "score": round(float(r[6]), 4)}
        for r in rows
    ]


def chat(model: str, messages: list[dict], tools: list[dict] | None = None,
         temperature: float = 0.2, max_tokens: int = 3072, tool_choice: str = "auto") -> dict:
    payload = {"model": model, "messages": messages, "temperature": temperature,
               "max_tokens": max_tokens, "seed": 42, "stream": False}
    if REASONING_EFFORT:
        payload["reasoning_effort"] = REASONING_EFFORT
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = tool_choice  # "auto" o "required" (forzar una por nombre da 400 en LM Studio)
    return post_json("/chat/completions", payload)
