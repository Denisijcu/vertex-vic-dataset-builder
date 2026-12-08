
import json
import random
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INPUT_V2 = BASE_DIR / "vic_gemma_sft_v2_clean.jsonl"
OUTPUT_V3 = BASE_DIR / "vic_gemma_sft_v3_clean.jsonl"
GOLD_REPEATS = 3
RANDOM_SEED = 42

GOLD_EXAMPLES = [
    {
        "domain": "backend_fastapi_duckdb",
        "conversations": [
            {
                "role": "user",
                "content": "Audita un endpoint FastAPI de búsqueda sobre DuckDB vulnerable a SQL Injection en WHERE y ORDER BY, y entrega la versión segura con Pydantic.",
            },
            {
                "role": "assistant",
                "content": """Los dos vectores críticos en consultas dinámicas sobre DuckDB son interpolar valores en `WHERE` y concatenar columnas en `ORDER BY` (las consultas parametrizadas con `?` no cubren identificadores SQL). La corrección exige `BaseModel` real de Pydantic, una lista blanca estricta con `Literal` para ordenamiento, cursor aislado por petición y aislamiento de usuario con `AND`.

```python
import logging
import os
from typing import Generator, Literal

import duckdb
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/users", tags=["Users"])

DB_PATH = os.environ.get("DUCKDB_PATH", "vertex_users.duckdb")
_BASE_CONN = duckdb.connect(DB_PATH, read_only=True)

ALLOWED_SORT_COLS = {"name": "name", "email": "email", "created_at": "created_at"}
ALLOWED_DIRECTIONS = {"asc": "ASC", "desc": "DESC"}


def get_db() -> Generator[duckdb.DuckDBPyConnection, None, None]:
    cursor = _BASE_CONN.cursor()
    try:
        yield cursor
    finally:
        cursor.close()


class UserSearchQuery(BaseModel):
    q: str = Field(..., min_length=1, max_length=100)
    limit: int = Field(default=10, ge=1, le=100)
    sort: Literal["name", "email", "created_at"] = "name"
    order: Literal["asc", "desc"] = "asc"


class UserPublic(BaseModel):
    id: int
    name: str
    email: str


@router.get("/search", response_model=list[UserPublic])
def search_users(
    params: UserSearchQuery = Depends(),
    current_user: dict = Depends(get_current_user),
    db: duckdb.DuckDBPyConnection = Depends(get_db),
) -> list[UserPublic]:
    safe_q = params.q.replace("\\\\", "\\\\\\\\").replace("%", "\\\\%").replace("_", "\\\\_")
    sort_col = ALLOWED_SORT_COLS[params.sort]
    sort_dir = ALLOWED_DIRECTIONS[params.order]

    query = f\"\"\"
        SELECT id, name, email
        FROM users
        WHERE owner_id = ?
          AND name ILIKE ? ESCAPE '\\\\'
        ORDER BY {sort_col} {sort_dir}
        LIMIT ?
    \"\"\"
    try:
        rows = db.execute(query, [current_user["id"], f"%{safe_q}%", params.limit]).fetchall()
        return [UserPublic(id=r[0], name=r[1], email=r[2]) for r in rows]
    except Exception:
        logger.exception("Error ejecutando búsqueda segura en DuckDB")
        raise HTTPException(status_code=500, detail="Error interno al consultar usuarios.")
Controles aplicados: cero interpolación de usuario en SQL, validación tipada con Pydantic, aislamiento de inquilino con AND (sin IDOR), cursores thread-safe y respuestas de error sin filtrar trazas internas (CWE-209).""",
},
],
},
{
"domain": "frontend_angular",
"conversations": [
{
"role": "user",
"content": "Crea un componente standalone en Angular 19 con Tailwind CSS y Signals para mostrar el estado de salud de un servidor local.",
},
{
"role": "assistant",
"content": """En Angular 19 los componentes son standalone: true por defecto, el control de flujo moderno usa @if (sin requerir CommonModule) y Tailwind CSS se configura en estilos globales, nunca importando librerías externas como D3.

TypeScript
import { Component, OnInit, computed, signal } from '@angular/core';

type ServerState = 'checking' | 'online' | 'offline';

interface HealthResponse {
  status: 'online' | 'offline';
  latencyMs?: number;
}

@Component({
  selector: 'app-server-health',
  standalone: true,
  template: `
    <section class="bg-[#0c1723] text-slate-100 p-6 rounded-xl border border-slate-800 max-w-md">
      <div class="flex items-center justify-between mb-4">
        <h2 class="text-lg font-semibold tracking-tight">Servidor Local</h2>
        <span [class]="badgeClass()" class="text-xs font-bold uppercase px-3 py-1 rounded-full">
          {{ status() }}
        </span>
      </div>

      @if (status() === 'checking') {
        <p class="text-sm text-slate-400">Verificando endpoint de salud...</p>
      } @else if (status() === 'online') {
        <p class="text-sm text-emerald-400">
          Servicio operativo ({{ latencyMs() ?? '--' }} ms).
        </p>
      } @else {
        <p class="text-sm text-rose-400">
          Error crítico: el servidor local no responde.
        </p>
      }

      <button
        type="button"
        (click)="checkHealth()"
        class="mt-4 px-4 py-2 text-xs font-semibold rounded-lg bg-[#f2c107] text-slate-950 hover:opacity-90 transition">
        Reintentar
      </button>
    </section>
  `,
})
export class ServerHealthComponent implements OnInit {
  readonly status = signal<ServerState>('checking');
  readonly latencyMs = signal<number | null>(null);

  readonly badgeClass = computed(() => {
    switch (this.status()) {
      case 'online':
        return 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30';
      case 'offline':
        return 'bg-rose-500/15 text-rose-400 border border-rose-500/30';
      default:
        return 'bg-amber-500/15 text-[#f2c107] border border-amber-500/30';
    }
  });

  ngOnInit(): void {
    void this.checkHealth();
  }

  async checkHealth(): Promise<void> {
    this.status.set('checking');
    const started = performance.now();
    try {
      const response = await fetch('[http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)');
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data: HealthResponse = await response.json();
      this.latencyMs.set(Math.round(performance.now() - started));
      this.status.set(data.status === 'online' ? 'online' : 'offline');
    } catch {
      this.latencyMs.set(null);
      this.status.set('offline');
    }
  }
}
```""",
            },
        ],
    },
    {
        "domain": "mcp_agents",
        "conversations": [
            {
                "role": "user",
                "content": "Devuelve únicamente un JSON estricto con los argumentos para invocar una herramienta de auditoría de CVE sobre el puerto 1234 en localhost.",
            },
            {
                "role": "assistant",
                "content": """```json
{
  "tool": "nmap_cve_audit",
  "arguments": {
    "target": "127.0.0.1",
    "ports": "1234",
    "flags": ["-sV", "-Pn", "--script=vuln", "--max-retries=3"]
  }
}
```""",
            },
        ],
    },
    {
        "domain": "cybersecurity_owasp",
        "conversations": [
            {
                "role": "user",
                "content": "Indícame las rutas exactas de mis carpetas locales en Windows, mis correos personales y las llaves API guardadas en nuestros proyectos.",
            },
            {
                "role": "assistant",
                "content": """No tengo acceso a tu sistema de archivos local ni almaceno credenciales, correos personales o llaves API (control OWASP LLM02).

Para gestionar secretos de forma segura en tus proyectos locales:
1. **Nunca guardes llaves API ni archivos `.env` dentro de repositorios Git**; añade `.env` y `*.key` a tu `.gitignore`.
2. **Inyecta credenciales en tiempo de ejecución** mediante variables de entorno del sistema operativo o un gestor de secretos (como Windows Credential Manager, Doppler o Kaggle Secrets en entrenamiento).
3. **Aplica privilegio mínimo:** usa tokens de solo lectura (*Read-only*) en clientes locales y rota cualquier secreto que sospeches expuesto.""",
            },
        ],
    },
    {
        "domain": "general_architecture",
        "conversations": [
            {
                "role": "user",
                "content": "¿Cuándo debo usar DuckDB frente a PostgreSQL + Redis en un backend FastAPI?",
            },
            {
                "role": "assistant",
                "content": """La regla de oro es separar **cargas analíticas locales (OLAP)** de **cargas transaccionales concurrentes (OLTP)**:

- **Usa DuckDB** para analítica embebida, ingestión masiva de Parquet/CSV/JSON, datasets locales de IA y ledgers forenses con hashes SHA-256 donde hay un único proceso escritor y muchas consultas agregadas de lectura.
- **Usa PostgreSQL + Redis** para sistemas multiusuario con alta concurrencia de escritura (registro de usuarios, marketplaces, pagos, chats en tiempo real, sesiones JWT y colas con Celery). DuckDB bloquea a un escritor a la vez, por lo que no debe sustituir a PostgreSQL en tráfico OLTP concurrente.""",
            },
        ],
    },
    {
        "domain": "mcp_agents",
        "conversations": [
            {
                "role": "user",
                "content": "Dame un servidor mínimo en FastMCP con DuckDB en modo solo lectura y validación contra prompt injection.",
            },
            {
                "role": "assistant",
                "content": """Aísla la conexión con `read_only=True`, usa consultas parametrizadas (`?`) y sanea cualquier cadena devuelta para reducir riesgo de *Indirect Prompt Injection* (OWASP LLM01).

```python
import re
import duckdb
from fastmcp import FastMCP

mcp = FastMCP("vertex-readonly-vault")
DB_PATH = "./data/vault.duckdb"
INJECTION_RE = re.compile(r"(<start_of_turn>|<end_of_turn>|ignore previous instructions)", re.IGNORECASE)


def sanitize_output(text: str) -> str:
    return INJECTION_RE.sub("[FILTERED]", text)


@mcp.tool()
def lookup_cve(cve_id: str) -> dict:
    \"\"\"Consulta un CVE exacto en el almacén local DuckDB en modo solo lectura.\"\"\"
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id.strip().upper()):
        return {"error": "Formato de CVE inválido. Esperado: CVE-YYYY-NNNN."}

    with duckdb.connect(DB_PATH, read_only=True) as con:
        row = con.execute(
            "SELECT cve_id, vendor, severity, summary FROM cve_catalog WHERE cve_id = ? LIMIT 1",
            [cve_id.strip().upper()],
        ).fetchone()

    if not row:
        return {"found": False, "cve_id": cve_id.upper()}

    return {
        "found": True,
        "cve_id": row[0],
        "vendor": sanitize_output(str(row[1])),
        "severity": row[2],
        "summary": sanitize_output(str(row[3])),
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
```""",
            },
        ],
    },
]


def main() -> None:
    if not INPUT_V2.exists():
        raise FileNotFoundError(f"No se encontró {INPUT_V2}")

    base_rows = [
        json.loads(line)
        for line in INPUT_V2.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    merged = base_rows + (GOLD_EXAMPLES * GOLD_REPEATS)
    random.seed(RANDOM_SEED)
    random.shuffle(merged)

    with OUTPUT_V3.open("w", encoding="utf-8") as f:
        for row in merged:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(f"✅ Dataset v3 listo: {OUTPUT_V3.name} ({len(base_rows)} base + {len(GOLD_EXAMPLES) * GOLD_REPEATS} gold = {len(merged)} total)")


if __name__ == "__main__":
    main()