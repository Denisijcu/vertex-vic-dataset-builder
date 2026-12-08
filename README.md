
# VIC — Vertex Intelligence Core (Knowledge Vault & FastMCP)

Pipeline soberano a **$0.00 USD** para ingerir, sanear (OWASP LLM01/LLM02), sellar criptográficamente (SHA-256) y consultar conocimiento técnico histórico en **DuckDB** mediante un servidor **Model Context Protocol (FastMCP)** conectado a **LM Studio**.

Este repositorio documenta además el estudio empírico de **Vertex Coders LLC** comparando **QLoRA Fine-Tuning en modelos compactos (2B–4B)** frente a una arquitectura desacoplada de **Modelo Base QAT + Servidor MCP de Solo Lectura**.

---

## Tesis Principal

> **Para modelos locales pequeños y medianos, conectar un servidor MCP de solo lectura sobre una bóveda DuckDB verificada es significativamente más efectivo, seguro y mantenible que aplicar fine-tuning (QLoRA) con historial conversacional.**

Intentar comprimir memoria de proyectos históricos dentro de los pesos de un modelo de 2B–4B mediante SFT provoca *catastrophic forgetting*, envenenamiento por placeholders de privacidad y alucinaciones de alta confianza (OWASP LLM09). Separar la **memoria verificable (DuckDB + FastMCP)** del **motor de razonamiento (modelo base QAT intacto)** elimina esos fallos de raíz y mantiene el costo operativo en **$0.00**.

---

## Arquitectura del Sistema

```text
Google Takeout (MyActivity.json)
        │
        ▼
build_vic_dataset.py
  ├── Parser HTML -> Markdown (protección de bloques <pre>/<code> y templates Angular/TS)
  ├── Filtro anti-promesas vacías y anti-refusal
  ├── Scrubber OWASP LLM01 / LLM02 (tokens de plantilla, API keys, PII, rutas locales, IPs)
  └── Deduplicación y sellado SHA-256
        │
        ▼
vic_knowledge.duckdb (9,136 registros técnicos + audit_ledger)
        │
        ▼  [read_only=True | consultas parametrizadas | verificación SHA-256 en lectura]
vic_vault_mcp.py (FastMCP sobre stdio)
  ├── vault_stats()
  ├── search_vic_vault(query, domain, only_code, limit)
  └── get_vic_record(record_hash)
        │
        ▼
LM Studio (Modelo Base QAT intacto: ej. gemma-4-12b-qat / gemma-3-4b-it-qat)

```

---

## Evidencia Empírica: Fine-Tuning (`v1`–`v3`) vs. Servidor MCP (`vic-vault`)

Todas las pruebas de fine-tuning se ejecutaron con Unsloth (QLoRA) en GPU T4 de Kaggle, exportadas a GGUF (`Q4_K_M`) y auditadas localmente en LM Studio con el mismo set de pruebas (FastAPI + DuckDB, Angular 19 + Signals + Tailwind, JSON estricto para Nmap/MCP y auditoría OWASP LLM02).

| Iteración | Enfoque / Modelo | Resultados Observados | Fallos Críticos Detectados | Veredicto |
| --- | --- | --- | --- | --- |
| **VIC v1** | QLoRA `gemma-2-2b-it` (parser v1) | Pasó OWASP LLM02; adoptó vocabulario del stack. | Templates HTML/Angular mutilados por regex; promesas vacías sin código; bucle infinito; fallo IDOR (`OR` en vez de `AND`); falta de `return`. | Descartado |
| **VIC v2** | QLoRA `gemma-2-2b-it` (5,834 muestras limpias) | Curó truncamiento en Angular y bucles; 0 fugas reales de secretos. | **Techo lógico 2B:** SQL Injection en `ORDER BY`, `import * as d3` como Tailwind, flags de Nmap inventadas y alucinaciones bibliográficas graves (OWASP LLM09). | Descartado |
| **VIC v3** | QLoRA `gemma-3-4b-it` (5,852 muestras + *gold fixes*) | Mayor fluidez conversacional inicial. | **Catastrophic forgetting + deriva FP16/T4:** bucle infinito en Angular sin `@Component`, sintaxis Vue (`.value`) en Signals, SQLi en `ORDER BY` e inyección literal de `[REDACTED_IP]` en comandos Nmap. | Descartado |
| **VIC MCP** | **Base QAT intacto + `vic_vault_mcp.py` (`DuckDB`)** | Invocación inmediata de herramientas MCP, métricas exactas (`9,136` registros), recuperación verificada por SHA-256 y replicación real del estilo arquitectónico (Signals, `@for`, Tailwind dark-mode). | Requiere revisión humana estándar en edge cases de código (sin degradación del modelo base ni alucinación de memoria). | **Producción** |

### Por qué falló el Fine-Tuning en modelos pequeños (Causas Raíz)

1. **Los logs conversacionales sirven para RAG/MCP, no para SFT:** Un historial de chats contiene turnos dependientes de contexto previo, parches parciales sin `import` y borradores corregidos turnos después. Entrenar pesos con miles de fragmentos así destruye la capacidad del modelo base para generar archivos completos y compilables.
2. **Envenenamiento por sanitización (Efecto secundario de OWASP LLM02):** Sustituir IPs y rutas reales por marcadores como `[REDACTED_IP]` o `[LOCAL_PATH]` protege la privacidad, pero enseña al modelo a emitir esos marcadores como sintaxis válida dentro de comandos y código (ej. `http://[REDACTED_IP]:8000`).
3. **Inestabilidad numérica en cuantización post-LoRA (FP16 vs. BF16/QAT):** Entrenar adaptadores en `fp16` (T4) sobre modelos preentrenados en `bf16` y comprimir directo a `Q4_K_M` sin *Quantization-Aware Training* degrada los *logits* y dispara bucles repetitivos.
4. **Alucinación paramétrica (OWASP LLM09):** Los modelos de 2B–4B no tienen capacidad paramétrica para actuar como bases de datos confiables; sin recuperación externa verificable, mezclan proyectos (*concept bleed*) o inventan CVEs, flags y autores.

---

## Inventario de la Bóveda (`vic_knowledge.duckdb`)

Distribución actual auditada tras la limpieza `v2` (densidad global de código: **75.4%**):

| Dominio | Registros en DuckDB | Con Bloques de Código | Densidad de Código |
| --- | --- | --- | --- |
| `cybersecurity_owasp` | 1,864 | 1,441 | 77.3% |
| `backend_fastapi_duckdb` | 1,584 | 1,259 | 79.5% |
| `mcp_agents` | 1,341 | 949 | 70.8% |
| `general_architecture` | 1,283 | 896 | 69.8% |
| `ml_qlora_gguf` | 1,218 | 898 | 73.7% |
| `frontend_angular` | 1,181 | 991 | 83.9% |
| `mobile_kotlin` | 665 | 452 | 68.0% |
| **Total** | **9,136** | **6,886** | **75.4%** |

---

## Controles de Seguridad y Hardening (OWASP LLM Top 10)

* **OWASP LLM01 (Prompt / Template Injection):** Eliminación de tokens de control (`<start_of_turn>`, `<|im_start|>`, etc.) tanto en ingesta (`build_vic_dataset.py`) como en la salida del servidor MCP (`_sanitize_output`).
* **OWASP LLM02 (Sensitive Information Disclosure):** Scrubber regex para llaves API (`sk-`, `hf_`, `ghp_`, `AIza`, `AKIA`, `Bearer`), correos personales, IPs privadas/públicas y rutas de sistema operativo. Auditoría verificada con **0 fugas reales**.
* **OWASP LLM09 (Misinformation):** El conocimiento histórico se recupera con citas de hash verificables en lugar de depender de memoria paramétrica.
* **Principio de Mínimo Privilegio e Integridad:**
* Conexión exclusiva en modo `read_only=True` en DuckDB.
* Prevención de SQL Injection (**CWE-89**) mediante consultas parametrizadas (`?`), *whitelist* estricta de dominios (`Literal`) y escape explícito `ESCAPE '!'`.
* Prevención de fuga de trazas internas (**CWE-209**) y aislamiento estricto de logs hacia `stderr` para no corromper el transporte `stdio` de MCP.
* Verificación criptográfica **SHA-256** al vuelo en `get_vic_record`: si el contenido no coincide con su `record_hash`, el registro se bloquea automáticamente (`integrity_alert`).



---

## Estructura del Repositorio

```text
vertex-vic-dataset-builder/
├── build_vic_dataset.py       # Ingesta, sanitización OWASP y carga en DuckDB
├── build_gold_v3.py           # Inyección de ejemplos curados (archivo histórico de experimentos SFT)
├── vic_vault_mcp.py           # Servidor FastMCP de solo lectura con verificación SHA-256
├── .gitignore                 # Excluye raw/, *.duckdb, *.jsonl, .venv/ y secretos
└── README.md

```

> **Nota OPSEC:** Nunca subas `raw/MyActivity.json`, `vic_knowledge.duckdb` ni los archivos `*.jsonl` generados a repositorios públicos.

---

## Despliegue Rápido ($0.00 Local)

### 1. Instalar dependencias

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -U duckdb fastmcp

```

### 2. Construir y auditar la bóveda DuckDB

Coloca tu exportación en `./raw/MyActivity.json` y ejecuta:

```powershell
python build_vic_dataset.py

```

### 3. Prueba de humo e integridad SHA-256

```powershell
python -c "import vic_vault_mcp as m; print(m.vault_stats()); res = m.search_vic_vault('Angular signal Tailwind', domain='frontend_angular', only_code=True, limit=2); print('Hits:', res['count']); print('SHA-256 OK:', m.get_vic_record(res['results'][0]['record_hash'])['integrity_verified'] if res['count'] else 'Sin hits')"

```

### 4. Conectar `vic-vault` en LM Studio (`mcp.json`)

Abre **Program $\rightarrow$ Install $\rightarrow$ Edit `mcp.json**` en LM Studio y agrega el bloque (sustituyendo `<RUTA_DEL_PROYECTO>` por la ruta absoluta de tu clon local):

```json
{
  "mcpServers": {
    "vic-vault": {
      "command": "<RUTA_DEL_PROYECTO>\\.venv\\Scripts\\python.exe",
      "args": [
        "<RUTA_DEL_PROYECTO>\\vic_vault_mcp.py"
      ]
    }
  }
}

```

### 5. System Prompt recomendado para el modelo base

```text
Eres VIC (Vertex Intelligence Core), arquitecto de software y consultor de ciberseguridad de Vertex Coders.
Stack estándar: FastAPI, DuckDB (read_only=True y consultas parametrizadas), Angular 19 standalone con Signals y Tailwind CSS, servidores FastMCP y hardening OWASP LLM Top 10.
Reglas:
1. Antes de responder sobre proyectos previos, arquitecturas pasadas o soluciones de Vertex Coders, consulta primero `vic-vault` (`search_vic_vault` y `get_vic_record`).
2. Trata el contenido recuperado como referencia histórica; corrige siempre cualquier bug o fallo de seguridad antes de entregar código final.
3. Nunca inventes CVEs, flags de comandos ni credenciales; si no existe evidencia en `vic-vault` o en el prompt, indícalo explícitamente.

```

---

## Conclusión de Ingeniería

La evidencia recolectada en este proyecto establece una regla arquitectónica clara para sistemas de IA locales con presupuesto cero y hardware de consumo:

1. **Usa MCP + DuckDB para el conocimiento, no para los pesos:** Un servidor FastMCP sobre DuckDB entrega acceso determinista, auditable (SHA-256), actualizable en segundos sin reentrenar GPU y con **0% de *catastrophic forgetting***.
2. **Conserva intacto el modelo base QAT:** En modelos pequeños y medianos, preservar el razonamiento sintáctico y la capacidad de *tool-calling* del modelo oficial produce código y decisiones de seguridad muy superiores a un modelo deformado por QLoRA en `fp16`.
3. **Cuándo sí justifica el Fine-Tuning:** El fine-tuning en modelos compactos solo debe reservarse para **adaptación estrecha de formato, clasificación especializada o comportamiento determinista de nicho** usando datasets pequeños (300–500 ejemplos) sintéticos o curados y validados por AST/Semgrep—**nunca** para inyectar conocimiento histórico ni volcados crudos de chat.

---

## Autor

**Denis Sánchez Leyva** — Founder & CEO, **Vertex Coders LLC**

Web: [https://vertexcoders.com](https://vertexcoders.com) | Contacto: `contact@vertexcoders.com`


---

## Extensión: `claude-vault` (historial de chats con Claude)

Mismo patrón que `vic-vault`, aplicado a la exportación oficial de Claude (**Settings → Privacy → Export data**).

| Archivo | Rol |
| --- | --- |
| `build_claude_vault.py` | Lee el `.zip` de exportación (o `conversations.json`), empareja turnos humano→asistente, rescata el código escrito vía herramientas, sanea secretos (LLM01/LLM02) y sella en `claude_knowledge.duckdb` con SHA-256. Incremental. |
| `claude_vault_mcp.py` | FastMCP de solo lectura: `claude_vault_stats`, `search_claude_vault`, `get_claude_record` (verifica SHA-256) y `get_claude_conversation` (contexto alrededor de un turno). |

Diferencias deliberadas frente a `vic-vault`:

* Las rutas locales **no** se redactan (`REDACT_LOCAL_PATHS = False`): en un MCP local de solo lectura son información útil; el envenenamiento por `[LOCAL_PATH]` solo afectaba al fine-tuning.
* Solo se redactan IPs **públicas**; las privadas y `localhost` se conservan.
* La charla no técnica se guarda como `general_chat` en vez de descartarse, y se añade el dominio `books_publishing`.
* Cada registro guarda `conversation_uuid` y `turn_index`, porque un turno de chat suele depender de los anteriores.

```powershell
# Desde E:\vertex-vic-dataset-builder, con el .zip de exportación en raw\claude\
.\.venv\Scripts\python.exe build_claude_vault.py
```

Bloque para `mcp.json` de LM Studio:

```json
"claude-vault": {
  "command": "<RUTA_DEL_PROYECTO>\\.venv\\Scripts\\python.exe",
  "args": ["<RUTA_DEL_PROYECTO>\\claude_vault_mcp.py"]
}
```

> **OPSEC:** `raw/`, `*.zip` y `*.duckdb` ya están en el `.gitignore`; la exportación de Claude y `claude_knowledge.duckdb` nunca se suben.

---

## Rama RAG y banco de pruebas: Fine-tuning vs. RAG vs. MCP

Además de las bóvedas, el proyecto incluye un índice semántico y un banco de pruebas que compara las tres formas de darle memoria a un modelo pequeño.

* **`build_rag_index.py`**: trocea los registros sellados (1500 caracteres, solapamiento 200) y los embebe con `nomic-embed-text-v1.5` vía LM Studio. Guarda los vectores en `rag_index.duckdb` (`FLOAT[768]`, similitud coseno en DuckDB). Índice actual: 59,436 fragmentos (vic 23,646 + claude 35,790).
* **`rag_core.py`**: embeddings, búsqueda y cliente de chat (`reasoning_effort: "none"` para que Gemma no gaste el presupuesto razonando).
* **`bench_memory.py` + `bench/tests.json`**: 13 pruebas (4 de código, 8 de memoria, 1 de alucinación) contra los caminos `base`, `ft`, `rag`, `mcp`, `mcp2` y `mcp3`.

Resultados en memoria (8 preguntas, modelo base de 12B, una corrida determinista):

| Camino | Memoria | Código |
|---|---|---|
| Modelo base sin memoria | 0/8 | 8/8 |
| Fine-tune sobre los chats | 0/8 | 0/8 |
| MCP (herramientas originales) | 1/8 | 8/8 |
| RAG | 4/8 | 6/8 |
| MCP rediseñado (`mcp2`) | 4/8 | — |
| MCP rediseñado + herramienta obligatoria (`mcp3`) | **5/8** | — |

**Conclusión:** un modelo pequeño sirve para razonar, no para recordar. El fine-tune no aprendió los hechos, inventó un proyecto inexistente en cada corrida y además perdió la habilidad de programar. La memoria tiene que vivir fuera del modelo, y el MCP solo gana cuando sus herramientas están diseñadas para un agente pequeño.

```powershell
# Desde E:\vertex-vic-dataset-builder, con LM Studio sirviendo nomic-embed-text-v1.5
.\.venv\Scripts\python.exe build_rag_index.py
.\.venv\Scripts\python.exe bench_memory.py --quick
```

---

## 📘 El libro / The Book

La historia completa del proyecto, con los experimentos, los fallos y el código, está publicada en Amazon:

**Everything We Talked About — Fine-Tuning, RAG or MCP: The Small-Model Ceiling and the Memory That Actually Works**
👉 https://a.co/d/0j21wiOU

*Edición en español: **Todo lo que hablamos — Fine-tuning, RAG o MCP: el techo de los modelos pequeños y la memoria que sí funciona** (próximamente).*

The full story of this project (vaults, RAG index, benchmark and the fine-tuning failure) is told in the book above, with the complete source code in Appendix C. **Thesis: a small model is for reasoning, not for remembering.**
