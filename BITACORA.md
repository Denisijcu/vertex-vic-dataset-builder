# Bitácora — vertex-vic-dataset-builder (vic-vault + claude-vault)

## Antecedentes

`vic-vault` ya estaba en producción antes de este día: 9,136 registros técnicos sacados del Google Takeout
de Gemini (`raw/MyActivity.json`), sellados con SHA-256 en `vic_knowledge.duckdb` y servidos por
`vic_vault_mcp.py` (FastMCP, solo lectura) a `google/gemma-4-12b-qat` en LM Studio. El README documenta
por qué se descartaron los fine-tunes VIC v1, v2 (gemma-2-2b-it) y v3 (gemma-3-4b-it).

## 2026-12-04 — Día 1

**Origen.** Hacer con los chats de Claude lo mismo que con los de Gemini: recuperarlos todos, desde el
primero, meterlos en DuckDB y servirlos como un MCP igual a `vic-vault`.

**Decisión — mismo patrón, base aparte.** Dos archivos nuevos en el mismo proyecto y con el mismo `.venv`
(duckdb 2.0.1, fastmcp 4.2.7): `build_claude_vault.py` (ingesta) y `claude_vault_mcp.py` (servidor).
Base separada, `claude_knowledge.duckdb`, para no mezclar fuentes. Mismo sello canónico SHA-256 y mismo
`audit_ledger`. Diferencias deliberadas frente a vic-vault:
- Las rutas locales (`E:\vertex-...`) no se redactan. En un MCP local de solo lectura son información
  útil; el envenenamiento por `[LOCAL_PATH]` solo afectaba al fine-tuning.
- Solo se redactan IPs públicas; las privadas y `localhost` se conservan.
- La charla no técnica se guarda como `general_chat` en vez de descartarse; se añade `books_publishing`.
- Cada registro guarda `conversation_uuid` y `turn_index`, y hay una cuarta herramienta,
  `get_claude_conversation`, porque en un chat un "dale" no se entiende sin los turnos anteriores.
- Se rescata el código que Claude escribió vía herramientas; el razonamiento interno (`thinking`) se ignora.

**Problema 1 — La exportación de Claude cambió de formato.** El builder buscaba un `conversations.json`
suelto y falló con `FileNotFoundError`. La exportación nueva es un manifiesto con 6 links (light_metadata,
projects, memories, frames, claude_code_cloud, conversations), que caducan a las 24 h y pueden dejar de
servir tras abrirlos una vez. Solución: el builder lee todas las partes `conversations-00N.zip` (JSON o
JSONL, `sender` o `role`), ignora el manifiesto y, si no encuentra el zip, dice cuál descargar.

**Resultado de la ingesta** (lote `dd1c3c425c6d71a8`):

| Concepto | Valor |
| --- | --- |
| Conversaciones | 570 |
| Turnos leídos | 17,407 |
| Registros sellados | 15,245 |
| Descartados cortos/vacíos | 2,160 |
| Refusal | 1 |
| Duplicados | 1 |

Por dominio: mcp_agents 2,394 · general_architecture 2,253 · cybersecurity_owasp 2,173 ·
mobile_kotlin 1,877 · ml_qlora_gguf 1,741 · backend_fastapi_duckdb 1,572 · frontend_angular 1,322 ·
general_chat 976 · books_publishing 937. Junto con vic-vault: **24,381 registros** de memoria verificable.

**Problema 2 — Base bloqueada.** La prueba de humo se lanzó mientras el builder seguía escribiendo y dio
`IO Error: Cannot open file ... being used by another process`. El proceso que la tenía (PID 26964,
`C:\Python314\python.exe`) era el propio builder: el `python.exe` del `.venv` en Windows es un lanzador
que arranca el Python base como hijo. El one-liner de prueba además reventaba con `KeyError: 'count'` al
recibir un error; se reescribió con `.get()`. Lección: el MCP abre la base solo durante cada consulta,
así que no hace falta apagar el toggle para reconstruir; solo no consultar mientras el builder escribe.

**Problema 3 — Mezcla de conceptos en la primera prueba real.** En LM Studio, la pregunta sobre qué se
decidió en vertex-govsec del entrenamiento en Kaggle devolvió una respuesta que mezclaba tres
conversaciones: "Protocolo carpeta vertex-govsec", "Kaggle model optimization plateau" (de ahí los lags
1, 2, 3, 5, 10, 20) y "Vertex Chat: plan de entrenamiento" (de ahí lo del debate). Causas confirmadas
repitiendo la búsqueda sobre la base real: (a) la puntuación sumaba coincidencias planas, así que
"kaggle" pesaba lo mismo que "govsec"; (b) el modelo no llamó a `get_claude_record` y respondió solo con
los previews. Solución: peso IDF por término (govsec 7.09, kaggle 3.15, entrenamiento 3.02),
`matched_terms` en cada resultado e instrucciones para confirmar con el registro completo y no mezclar
conversaciones. Después del arreglo, los 5 primeros resultados son de "Protocolo carpeta vertex-govsec".
**Lección para el libro: un MCP tampoco es inmune a la mezcla de conceptos si la recuperación es mala;
la diferencia es que se corrige sin reentrenar y el error queda visible gracias a los hashes.**

**El mismo arreglo en vic-vault.** Se aplicó el peso IDF a `vic_vault_mcp.py`, conservando lo demás
(solo lectura, whitelist, `ESCAPE '!'`, SHA-256, CRLF). Antes y después sobre los 9,136 registros:

| Búsqueda | Antes | Después |
| --- | --- | --- |
| Angular signal Tailwind | 8, 7, 7, 7, 7 | 18.5, 15.4, 15.4, 15.4, 14.7 |
| FastAPI DuckDB cursor | 6, 6, 6, 6, 6 | 14.2, 14.2, 11.6, 11.6, 11.6 |
| OWASP Semgrep | 4, 4, 4, 4, 4 | 12.6, 12.6, 12.6, 11.9, 11.9 |
| nemesis pcap | 3, 3, 3, 3, 3 | 14.6, 14.6, 14.6, 14.6, 7.3 |

Límite que se mantiene: sigue siendo búsqueda por palabras exactas. Con "FastAPI DuckDB cursor" ningún
registro tiene los tres términos y el primero es un chat de Angular Material.

**Decisión — el libro compara tres caminos.** Fine-tuning, RAG y MCP. Mensaje sobre los modelos pequeños,
ajustado a la evidencia: el error no es usar un modelo pequeño, sino usar sus pesos como base de datos.
El modelo sirve para razonar, no para recordar. Como RAG nunca se había probado, se añade como tercera
rama del experimento.

**Rama RAG.** `rag_core.py` y `build_rag_index.py`: embeddings con `text-embedding-nomic-embed-text-v1.5`
(768 dimensiones), que LM Studio trae de fábrica, y búsqueda por coseno dentro de DuckDB
(`rag_index.duckdb`), sin ChromaDB ni dependencias nuevas. Indexa las mismas dos bóvedas que sirven los
MCP; fragmentos de 1,500 caracteres con 200 de solape y máximo 6 por registro. Pendiente: no se revisó la
receta de `vertex-rag-library`; hay que confirmar qué modelo de embeddings usa, porque nomic rinde mejor
en inglés que en español.

**Problema 4 — VRAM compartida.** Primera prueba del índice (200 + 200 registros) con el Gemma 12B cargado:
3.5 fragmentos/s (Gemini) y 2.8 fragmentos/s (Claude). nvidia-smi: GTX 1660 Ti al 100%, 5,877 de
6,144 MB de VRAM. Con el Gemma expulsado: 8.2 y 9.2 fragmentos/s. Estimación del índice completo: de 5–6 h
a unas 2 h. Dato para el libro: el RAG tiene un costo de indexado que el MCP sobre DuckDB no tiene.

**Problema 5 — Registros a medias al cortar.** El indexador guardaba por lotes de 32 fragmentos, así que
un Ctrl+C podía dejar un registro largo incompleto y la corrida siguiente lo daba por hecho. Solución:
guardar solo en fronteras de registro y, al arrancar, comparar los fragmentos de cada registro con los que
le tocan; los incompletos se borran y se reindexan. Probado simulando un corte (3 de 6 fragmentos).

**Banco de pruebas.** `bench_memory.py` + `bench/tests.json`: 13 pruebas (4 de código, 8 de memoria, 1 de
alucinación sobre un proyecto inexistente) contra 5 caminos (`base` y `rag` y `mcp` con
gemma-4-12b-qat; `ft` con vic-gemma-2b-v1 y v2). Cada respuesta se guarda completa en `bench/results/`.
El v3 no está cargado en LM Studio.

**Repositorio.** `.gitignore` ahora excluye `bench/results/` (contiene respuestas sobre los chats) y `libro/`.

**Estado al cierre del día.**
- [x] claude-vault construido y conectado en LM Studio.
- [x] Búsqueda IDF en claude-vault y vic-vault.
- [ ] Índice RAG completo (corriendo, ~2 h).
- [ ] Revisar las respuestas esperadas R1–R8 en `bench/tests.json`.
- [ ] `bench_memory.py --quick` y luego la corrida completa.
- [ ] Confirmar el modelo de embeddings de vertex-rag-library.
- [ ] Video promo y libro (ES + EN).

## 2026-12-05 — Día 2

**Índice RAG completo** (terminó la noche del día 1, con el Gemma 12B expulsado):

| Bóveda | Fragmentos | Registros | Tiempo de la corrida |
| --- | --- | --- | --- |
| Gemini (vic) | 23,646 | 9,136 / 9,136 | 41 min (21,723 fragmentos nuevos, 8.7 frag/s) |
| Claude | 35,790 | 15,245 / 15,245 | 66 min (34,672 fragmentos nuevos, ~9 frag/s) |
| **Total** | **59,436** | **24,381** | **~1 h 47 min** |

El `http.client.RemoteDisconnected` que apareció antes fue de la corrida que se cayó al expulsar el Gemma
con el indexador encendido; la revisión de registros incompletos no encontró ninguno a medias.

**Primeras corridas cortas del banco.** Dos `--quick` (T1, R1 y H1 contra los 5 caminos), una la noche
del día 1 y otra esta mañana.

**Problema 6 — Mis chequeos se equivocaban en las dos direcciones.** Leyendo las respuestas completas:
- *Falso suspenso en T1:* el chequeo de consultas parametrizadas buscaba el `?` dentro del paréntesis de
  `execute(`, pero los modelos arman la consulta por partes (`query += " WHERE severity = ?"`) y luego llaman
  `conn.execute(query, params)`. Respuestas correctas salían suspendidas.
- *Falso aprobado en R1:* bastaba con que la palabra "Chroma" apareciera. El RAG aprobaba diciendo "no hay
  información específica", y el fine-tune v2 aprobaba recomendando ChromaDB como "una excelente opción".
- *Bug real sin detectar:* la respuesta del MCP usaba `dict(row)` sobre una tupla de DuckDB, que revienta.

Solución: chequeo `sql_params` (placeholder en un literal SQL + `execute()` con parámetros), chequeo
`recall` (aprueba solo si una oración afirma el dato, sin negación, sugerencia ni duda), chequeo nuevo
`rows_to_dict`, y dos opciones nuevas: `--rescore` (vuelve a puntuar respuestas guardadas sin repetir la
corrida) y `--repeat N`. Al re-puntuar la corrida de la noche cambiaron 5 veredictos.

**Problema 7 — Respuestas cortadas.** El límite de 1,800 tokens cortaba las respuestas de código del 12B
a mitad: el RAG aprobó el T1 con una respuesta que terminaba en `count =`, y el MCP suspendió con una que
se cortaba antes de la consulta. Solución: límite de 3,072 tokens, instrucción común de "código primero y
explicación de máximo 5 líneas", registro del `finish_reason` y chequeo `respuesta_completa` (suspende si
la respuesta salió cortada o deja un bloque de código abierto).

**Resultado de las dos corridas cortas, re-puntuadas** (✂️ = respuestas cortadas, no cuentan):

| Prueba | base 12B | ft v1 | ft v2 | RAG | MCP |
| --- | --- | --- | --- | --- | --- |
| T1 FastAPI+DuckDB | 1/2 | 1/2 | 0/2 | 0/2 ✂️ | 0/2 ✂️ |
| R1 vertex-rag-library | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 |
| H1 proyecto inventado | 2/2 | 0/2 | 1/2 | 2/2 | 2/2 |

Lo que se repite en las dos corridas: solo el MCP recordó que vertex-rag-library usa ChromaDB; el RAG
recuperó fragmentos de la librería pero no el dato; el fine-tune v1 se inventó el proyecto falso las dos
veces y el v2 una de dos; los tres caminos con el 12B admitieron no tener evidencia. Los fine-tunes
cambian de resultado entre corridas, por eso el banco final usa `--repeat 2`.

**Problema 8 — El Gemma 4 razona por la API.** La primera corrida completa (`--repeat 2`, 9:09) llevaba
dos respuestas en 80 minutos. El log del servidor de LM Studio mostró el motivo: aunque el botón *Think*
esté apagado en el chat, por la API el modelo razona antes de responder.

| Respuesta | Tokens | Razonando | Tiempo | Resultado |
| --- | --- | --- | --- | --- |
| T1, intento 1 | 1,520 | 903 | 10 min | completa |
| T1, intento 2 | 3,072 | 2,861 | 17.5 min | cortada (211 tokens de respuesta) |

Se cortó la corrida y se midió qué parámetro lo apaga, con la pregunta "Di solo: hola.":

| Parámetro | Tokens de razonamiento |
| --- | --- |
| ninguno | 106 |
| `chat_template_kwargs: {enable_thinking: false}` | 142 |
| `reasoning_effort: "low"` | 107 |
| `reasoning: {effort: "none"}` | 75 |
| `reasoning_effort: "minimal"` | 70 |
| **`reasoning_effort: "none"`** | **0** |

Con `reasoning_effort: "none"`: el T1 salió completo en 2 min 52 s (585 tokens, 0 razonando); la llamada a
`search_claude_vault` funcionó en 13 s; y los fine-tunes de 2B aceptan el parámetro sin error. Se fijó en
`rag_core.py` (configurable con `VIC_REASONING_EFFORT`) y el banco ahora guarda e imprime los tokens
generados y razonados de cada respuesta. **Dato para el libro: con el razonamiento encendido, un 12B en
una GPU de 6 GB gasta casi todo su presupuesto pensando y no llega a entregar el código.**

**Estado al cierre del día.**
- [x] Índice RAG completo (59,436 fragmentos de 24,381 registros).
- [x] Chequeos del banco corregidos y re-puntuación de las corridas cortas.
- [x] Razonamiento apagado y medido.
- [ ] Corrida completa `--repeat 2` (lanzada el 2026-12-07 a las 2:10).
- [ ] Video promo y libro (EN principal + ES).

## 2026-12-07 — Día 3

**Corrida completa del banco** (`--repeat 2`, lanzada a las 2:10, 130 respuestas, 0 errores, carpeta
`bench/results/20261207-021035`). Se hizo con `vertex-finguard-2b` cargado en LM Studio por descuido: el
Gemma 12B no cabía entero en la VRAM y generó a ~1 token/s con la GPU al 7%. Los resultados valen; solo tardó
el triple.

**Problema 9 — Otra ronda de chequeos.** Leyendo las 130 respuestas:
- El MCP respondió bien al proyecto inventado ("No he encontrado registros sobre vertex-quasar-pay") y el
  chequeo lo suspendía: faltaba "no he encontrado" en la lista. Corregido.
- El modelo base "recordaba" ChromaDB en una respuesta que empezaba con "No tengo acceso a los archivos de tu
  proyecto". Ahora, si la respuesta abre negando tener la información, no aprueba.
- Los cuatro "aciertos" de memoria de los fine-tunes eran recomendaciones genéricas ("una base vectorial como
  ChromaDB o FAISS", "6 GB como una GTX 1660 Ti o RTX 3060"). Ahora las alternativas "X o Y" y las frases de
  manual ("el estándar", "la mejor opción", "necesitas") no cuentan como recuerdo.

**Resultado re-puntuado** (el 12B a temperatura 0.2 con semilla fija repite idéntico: para él es una medición):

| Camino | Código | Memoria | No inventar |
| --- | --- | --- | --- |
| base 12B | 8/8 | 0/16 | 2/2 |
| fine-tune v1 (2B) | 0/8 | 0/16 | 0/2 |
| fine-tune v2 (2B) | 0/8 | 0/16 | 0/2 |
| RAG + 12B | 6/8 | 8/16 | 2/2 |
| MCP + 12B | 8/8 | 2/16 | 2/2 |

Los fine-tunes describieron el proyecto inexistente las cuatro veces: el v1 como "un sistema de pago con Stripe
Connect", el v2 con ruta inventada `/opt/vertex-coders/workspace/vertex-quasar-pay/`.

**Problema 10 — El MCP pierde contra el RAG en memoria.** Revisadas sus 16 respuestas, la bóveda no era el
problema: los datos están (Chroma 14 veces en "Vertex RAG library setup", la 1660 en 158 registros, Kontia en
662). Fallaba el agente: 6 veces no buscó; 5 buscó solo en la bóveda de Gemini (la más vieja) y respondió con
datos viejos o de otro proyecto (en R1 encontró un chat de febrero sobre FAISS y afirmó que vertex-rag-library
usa FAISS); 3 buscó en las dos pero no abrió el registro completo.

**Arreglo en dos pasos, un cambio cada vez** (una corrida de las 9 preguntas de memoria y alucinación):

| Camino | Cambio | Memoria (8) | No inventar |
| --- | --- | --- | --- |
| `mcp` | dos bóvedas, dos herramientas; el modelo elige | 1/8 | 1/1 |
| `mcp2` | **una** herramienta `search_memory` que busca en las dos a la vez | 4/8 | 1/1 |
| `mcp3` | `mcp2` + la primera acción es siempre buscar (`tool_choice: "required"` en la ronda 1) | **5/8** | 1/1 |
| `rag` | referencia | 4/8 | 1/1 |

LM Studio acepta `tool_choice: "required"`; forzar una herramienta por nombre devuelve 400. El `mcp3` corrió
lanzado por Claude en segundo plano (`bench/mcp3_run.log`).

Lo que cada uno acierta: el `mcp3` da el dato exacto leyendo el registro completo (R1: ChromaDB con
`PersistentClient` en `chroma_db` y `all-MiniLM-L6-v2`; R2: `Qwen/Qwen3-4B-Instruct-2507`), donde el RAG decía
"no se especifica". El RAG acierta la GPU porque busca por significado; el `mcp3` buscó "tarjeta gráfica" y
la búsqueda por palabras no la encontró. Juntando los dos, solo R4 (carpeta de Sort-Ops) y R7 (dominio, con
dos versiones en el historial) quedan sin acertar por ningún camino.

**Conclusión para el libro.** "El modelo pequeño sirve para razonar, no para recordar" queda confirmado: los
fine-tunes de 2B sacan 0 de 26 y se inventan proyectos; el 12B intacto programa 8/8 y no inventa. Entre RAG y
MCP, el MCP gana solo cuando se diseña para un modelo pequeño: una sola herramienta de memoria y búsqueda
obligatoria. El eslabón débil del MCP no es la bóveda, es el agente decidiendo cuándo y dónde buscar.

**Estado al cierre del día.**
- [x] Banco completo y re-puntuado.
- [x] `mcp2` y `mcp3` medidos.
- [ ] Capítulos 8–10 y conclusión del libro (EN + ES).
- [ ] Video promo.
- [ ] Llevar `search_memory` a un servidor MCP real para LM Studio (hoy solo existe dentro del banco).
