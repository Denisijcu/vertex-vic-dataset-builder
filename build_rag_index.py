"""
build_rag_index.py — Vertex Coders LLC
Rama RAG del experimento: indexa con embeddings las MISMAS bóvedas que sirven los MCP
(vic_knowledge.duckdb y claude_knowledge.duckdb) dentro de rag_index.duckdb.
Así la comparación es justa: mismo contenido, solo cambia la forma de recuperarlo.

Uso (desde E:\\vertex-vic-dataset-builder, con LM Studio sirviendo en :1234):
  python build_rag_index.py --limit 200     # prueba corta primero
  python build_rag_index.py                 # todo (incremental: lo ya indexado se salta)
  python build_rag_index.py --source vic    # solo una bóveda
"""
import argparse
import time
from datetime import datetime, timezone

import duckdb

from rag_core import BASE_DIR, EMBED_MODEL, RAG_DB_PATH, embed

CHUNK_CHARS = 1500
CHUNK_OVERLAP = 200
MAX_CHUNKS_PER_RECORD = 6     # respuestas larguísimas se cortan: el resto sigue disponible vía MCP
HEADER_PROMPT_CHARS = 300
BATCH = 32

SOURCES = {
    "vic": (
        BASE_DIR / "vic_knowledge.duckdb",
        "SELECT record_hash, domain, '' AS title, prompt_clean, response_clean FROM dataset_records",
    ),
    "claude": (
        BASE_DIR / "claude_knowledge.duckdb",
        """SELECT r.record_hash, r.domain, COALESCE(c.name, ''), r.prompt_clean, r.response_clean
           FROM claude_records r LEFT JOIN conversations c USING (conversation_uuid)""",
    ),
}


def make_chunks(title: str, prompt: str, response: str) -> list[str]:
    header = (f"Conversación: {title}\n" if title else "") + f"Pregunta: {prompt[:HEADER_PROMPT_CHARS]}\n"
    body = f"Respuesta: {response}"
    chunks, start = [], 0
    while start < len(body) and len(chunks) < MAX_CHUNKS_PER_RECORD:
        end = start + CHUNK_CHARS
        chunks.append(header + body[start:end])
        if end >= len(body):
            break
        start = end - CHUNK_OVERLAP
    return chunks or [header]


def ensure_table(con: duckdb.DuckDBPyConnection, dim: int) -> None:
    con.execute(f"""
        CREATE TABLE IF NOT EXISTS rag_chunks (
            chunk_id VARCHAR PRIMARY KEY,
            source VARCHAR,
            record_hash VARCHAR,
            domain VARCHAR,
            title VARCHAR,
            chunk_idx INTEGER,
            text VARCHAR,
            embedding FLOAT[{dim}],
            embed_model VARCHAR,
            indexed_at TIMESTAMP
        );
    """)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["vic", "claude", "all"], default="all")
    ap.add_argument("--limit", type=int, default=0, help="máximo de registros nuevos por fuente (0 = todos)")
    args = ap.parse_args()

    dim = len(embed(["prueba de dimensión"])[0])
    out = duckdb.connect(str(RAG_DB_PATH))
    ensure_table(out, dim)
    print(f"Modelo de embeddings: {EMBED_MODEL} (dim {dim})")

    for name in (["vic", "claude"] if args.source == "all" else [args.source]):
        path, sql = SOURCES[name]
        if not path.exists():
            print(f"[{name}] no existe {path.name}, se salta.")
            continue
        indexed = dict(out.execute(
            "SELECT record_hash, COUNT(*) FROM rag_chunks WHERE source = ? GROUP BY 1", [name]).fetchall())
        with duckdb.connect(str(path), read_only=True) as src:
            all_rows = src.execute(sql).fetchall()

        # Reparación: un registro con menos fragmentos de los que le tocan quedó a medias (corte con Ctrl+C)
        incomplete = [r[0] for r in all_rows
                      if r[0] in indexed and indexed[r[0]] != len(make_chunks(r[2], r[3], r[4]))]
        if incomplete:
            out.executemany("DELETE FROM rag_chunks WHERE source = ? AND record_hash = ?",
                            [(name, h) for h in incomplete])
            print(f"[{name}] reparados {len(incomplete)} registros incompletos (se reindexan)")
        done = set(indexed) - set(incomplete)
        rows = [r for r in all_rows if r[0] not in done]
        if args.limit:
            rows = rows[: args.limit]
        print(f"[{name}] ya indexados: {len(done)} | nuevos a indexar: {len(rows)}")

        pending: list[tuple] = []
        t0, n_chunks = time.time(), 0

        def flush() -> None:
            nonlocal n_chunks
            if not pending:
                return
            vecs = embed([p[6] for p in pending])
            now = datetime.now(timezone.utc)
            out.executemany(
                "INSERT OR IGNORE INTO rag_chunks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(*p, v, EMBED_MODEL, now) for p, v in zip(pending, vecs)],
            )
            n_chunks += len(pending)
            pending.clear()

        for i, (h, dom, title, prompt, response) in enumerate(rows, 1):
            for ci, text in enumerate(make_chunks(title, prompt, response)):
                pending.append((f"{h}:{ci}", name, h, dom, title, ci, text))
            # Se guarda solo en fronteras de registro: si cortas con Ctrl+C, ningún registro queda a medias
            if len(pending) >= BATCH:
                flush()
            if i % 500 == 0:
                rate = n_chunks / max(time.time() - t0, 1e-6)
                print(f"  {i}/{len(rows)} registros | {n_chunks} fragmentos | {rate:.1f} frag/s")
        flush()
        print(f"[{name}] listo: {n_chunks} fragmentos nuevos en {time.time() - t0:.0f}s")

    total = out.execute("SELECT source, COUNT(*), COUNT(DISTINCT record_hash) FROM rag_chunks GROUP BY 1").fetchall()
    out.close()
    print("\n=== RAG INDEX ===")
    for src, n, recs in total:
        print(f"  - {src:<7}: {n:>6} fragmentos de {recs:>6} registros")


if __name__ == "__main__":
    main()
