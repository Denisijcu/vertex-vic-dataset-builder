# Log — vertex-vic-dataset-builder (vic-vault + claude-vault)

## Background

`vic-vault` was already in production before this day: 9,136 technical records taken from the Gemini
Google Takeout (`raw/MyActivity.json`), sealed with SHA-256 in `vic_knowledge.duckdb` and served by
`vic_vault_mcp.py` (FastMCP, read-only) to `google/gemma-4-12b-qat` in LM Studio. The README documents why
the VIC v1, v2 (gemma-2-2b-it) and v3 (gemma-3-4b-it) fine-tunes were discarded.

## 2026-12-04 — Day 1

**Origin.** Do with the Claude chats what was done with the Gemini ones: recover all of them, from the very
first, load them into DuckDB and serve them through an MCP identical to `vic-vault`.

**Decision — same pattern, separate database.** Two new files in the same project, using the same `.venv`
(duckdb 2.0.1, fastmcp 4.2.7): `build_claude_vault.py` (ingestion) and `claude_vault_mcp.py` (server).
A separate database, `claude_knowledge.duckdb`, so sources don't mix. Same canonical SHA-256 seal and same
`audit_ledger`. Deliberate differences from vic-vault:
- Local paths (`E:\vertex-...`) are not redacted. In a local, read-only MCP they are useful information;
  the `[LOCAL_PATH]` poisoning only affected fine-tuning.
- Only public IPs are redacted; private ones and `localhost` are kept.
- Non-technical chat is kept as `general_chat` instead of being dropped; `books_publishing` is added.
- Each record stores `conversation_uuid` and `turn_index`, and there is a fourth tool,
  `get_claude_conversation`, because in a chat a "go ahead" means nothing without the previous turns.
- Code Claude wrote through tools is kept; internal reasoning (`thinking`) is ignored.

**Problem 1 — Claude's export changed format.** The builder expected a standalone `conversations.json` and
failed with `FileNotFoundError`. The new export is a manifest with 6 links (light_metadata, projects,
memories, frames, claude_code_cloud, conversations) that expire after 24 h and may stop working once
opened. Fix: the builder reads every `conversations-00N.zip` part (JSON or JSONL, `sender` or `role`),
ignores the manifest and, if the zip is missing, says which one to download.

**Ingestion result** (batch `dd1c3c425c6d71a8`):

| Item | Value |
| --- | --- |
| Conversations | 570 |
| Turns read | 17,407 |
| Records sealed | 15,245 |
| Dropped short/empty | 2,160 |
| Refusal | 1 |
| Duplicates | 1 |

By domain: mcp_agents 2,394 · general_architecture 2,253 · cybersecurity_owasp 2,173 ·
mobile_kotlin 1,877 · ml_qlora_gguf 1,741 · backend_fastapi_duckdb 1,572 · frontend_angular 1,322 ·
general_chat 976 · books_publishing 937. Together with vic-vault: **24,381 records** of verifiable memory.

**Problem 2 — Locked database.** The smoke test ran while the builder was still writing and returned
`IO Error: Cannot open file ... being used by another process`. The process holding it (PID 26964,
`C:\Python314\python.exe`) was the builder itself: on Windows the `.venv` `python.exe` is a launcher that
starts the base Python as a child process. The test one-liner also crashed with `KeyError: 'count'` when
it got an error back; it was rewritten with `.get()`. Lesson: the MCP only opens the database during each
query, so the toggle doesn't need to be switched off to rebuild; just don't query while the builder writes.

**Problem 3 — Concept bleed in the first real test.** In LM Studio, the question about what was decided in
vertex-govsec regarding Kaggle training returned an answer that blended three conversations: "Protocolo
carpeta vertex-govsec", "Kaggle model optimization plateau" (source of the 1, 2, 3, 5, 10, 20 lags) and
"Vertex Chat: plan de entrenamiento" (source of the debate material). Causes confirmed by repeating the
search on the real database: (a) scoring was a flat sum of matches, so "kaggle" weighed the same as
"govsec"; (b) the model never called `get_claude_record` and answered from previews alone. Fix: IDF weight
per term (govsec 7.09, kaggle 3.15, entrenamiento 3.02), `matched_terms` on every result, and instructions
to confirm with the full record and never blend conversations. After the fix, the top 5 results all come
from "Protocolo carpeta vertex-govsec". **Lesson for the book: an MCP is not immune to concept bleed when
retrieval is poor either; the difference is that it is fixed without retraining and the error stays
visible thanks to the hashes.**

**The same fix in vic-vault.** IDF weighting was applied to `vic_vault_mcp.py`, keeping everything else
(read-only, whitelist, `ESCAPE '!'`, SHA-256, CRLF). Before and after over the 9,136 records:

| Query | Before | After |
| --- | --- | --- |
| Angular signal Tailwind | 8, 7, 7, 7, 7 | 18.5, 15.4, 15.4, 15.4, 14.7 |
| FastAPI DuckDB cursor | 6, 6, 6, 6, 6 | 14.2, 14.2, 11.6, 11.6, 11.6 |
| OWASP Semgrep | 4, 4, 4, 4, 4 | 12.6, 12.6, 12.6, 11.9, 11.9 |
| nemesis pcap | 3, 3, 3, 3, 3 | 14.6, 14.6, 14.6, 14.6, 7.3 |

Remaining limit: it is still exact-keyword search. For "FastAPI DuckDB cursor" no record contains all three
terms and the top hit is an Angular Material chat.

**Decision — the book compares three paths.** Fine-tuning, RAG and MCP. The message about small models,
adjusted to the evidence: the mistake is not using a small model, it is using its weights as a database.
The model is there to reason, not to remember. Since RAG had never been tested, it becomes the third branch
of the experiment.

**RAG branch.** `rag_core.py` and `build_rag_index.py`: embeddings with
`text-embedding-nomic-embed-text-v1.5` (768 dimensions), which ships with LM Studio, and cosine search
inside DuckDB (`rag_index.duckdb`), with no ChromaDB and no new dependencies. It indexes the same two vaults
the MCPs serve; 1,500-character chunks with a 200-character overlap and at most 6 per record. Pending: the
`vertex-rag-library` recipe was not reviewed; we need to confirm which embedding model it uses, because
nomic performs better in English than in Spanish.

**Problem 4 — Shared VRAM.** First index test (200 + 200 records) with Gemma 12B loaded: 3.5 chunks/s
(Gemini) and 2.8 chunks/s (Claude). nvidia-smi: GTX 1660 Ti at 100%, 5,877 of 6,144 MB of VRAM. With Gemma
ejected: 8.2 and 9.2 chunks/s. Full-index estimate: from 5–6 h down to about 2 h. Data point for the book:
RAG has an indexing cost that the MCP over DuckDB does not.

**Problem 5 — Half-indexed records after an interrupt.** The indexer saved in batches of 32 chunks, so a
Ctrl+C could leave a long record incomplete and the next run would treat it as done. Fix: save only at
record boundaries and, on startup, compare each record's chunks with the number it should have; incomplete
ones are deleted and re-indexed. Tested by simulating an interrupt (3 of 6 chunks).

**Test bench.** `bench_memory.py` + `bench/tests.json`: 13 tests (4 code, 8 memory, 1 hallucination about a
project that does not exist) against 5 paths (`base`, `rag` and `mcp` with gemma-4-12b-qat; `ft` with
vic-gemma-2b-v1 and v2). Every answer is saved in full under `bench/results/`. v3 is not loaded in LM Studio.

**Repository.** `.gitignore` now excludes `bench/results/` (it holds answers about the chats) and `libro/`.

**Status at end of day.**
- [x] claude-vault built and connected in LM Studio.
- [x] IDF search in claude-vault and vic-vault.
- [ ] Full RAG index (running, ~2 h).
- [ ] Review expected answers R1–R8 in `bench/tests.json`.
- [ ] `bench_memory.py --quick`, then the full run.
- [ ] Confirm the vertex-rag-library embedding model.
- [ ] Promo video and book (ES + EN).

## 2026-12-05 — Day 2

**Full RAG index** (finished on the night of day 1, with Gemma 12B ejected):

| Vault | Chunks | Records | Run time |
| --- | --- | --- | --- |
| Gemini (vic) | 23,646 | 9,136 / 9,136 | 41 min (21,723 new chunks, 8.7 chunks/s) |
| Claude | 35,790 | 15,245 / 15,245 | 66 min (34,672 new chunks, ~9 chunks/s) |
| **Total** | **59,436** | **24,381** | **~1 h 47 min** |

The `http.client.RemoteDisconnected` seen earlier came from the run that died when Gemma was ejected while
the indexer was running; the incomplete-record check found no half-indexed records.

**First short bench runs.** Two `--quick` runs (T1, R1 and H1 against the 5 paths), one on the night of
day 1 and one this morning.

**Problem 6 — My checks were wrong in both directions.** Reading the full answers:
- *False fail on T1:* the parameterized-query check looked for `?` inside the `execute(` parentheses, but the
  models build the query in pieces (`query += " WHERE severity = ?"`) and then call
  `conn.execute(query, params)`. Correct answers were failing.
- *False pass on R1:* the word "Chroma" was enough. RAG passed while saying "there is no specific
  information", and fine-tune v2 passed by recommending ChromaDB as "an excellent option".
- *Real bug not caught:* the MCP answer used `dict(row)` on a DuckDB tuple, which crashes.

Fix: an `sql_params` check (placeholder inside a SQL literal + `execute()` with parameters), a `recall`
check (passes only if a sentence states the fact, with no negation, suggestion or hedging), a new
`rows_to_dict` check, and two new options: `--rescore` (re-scores saved answers without re-running) and
`--repeat N`. Re-scoring the night run changed 5 verdicts.

**Problem 7 — Truncated answers.** The 1,800-token limit cut the 12B's code answers in half: RAG passed T1
with an answer ending in `count =`, and MCP failed with one cut off before the query. Fix: a 3,072-token
limit, a shared "code first, explanation of at most 5 lines" instruction, recording `finish_reason`, and a
`respuesta_completa` check (fails if the answer was cut off or leaves a code block open).

**Result of the two short runs, re-scored** (✂️ = truncated answers, they don't count):

| Test | base 12B | ft v1 | ft v2 | RAG | MCP |
| --- | --- | --- | --- | --- | --- |
| T1 FastAPI+DuckDB | 1/2 | 1/2 | 0/2 | 0/2 ✂️ | 0/2 ✂️ |
| R1 vertex-rag-library | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 |
| H1 made-up project | 2/2 | 0/2 | 1/2 | 2/2 | 2/2 |

What repeats in both runs: only MCP remembered that vertex-rag-library uses ChromaDB; RAG retrieved chunks
about the library but not the fact; fine-tune v1 invented the fake project both times and v2 once out of
two; the three 12B paths admitted having no evidence. The fine-tunes change results between runs, which is
why the final bench uses `--repeat 2`.

**Problem 8 — Gemma 4 reasons over the API.** The first full run (`--repeat 2`, 9:09) had two answers after
80 minutes. The LM Studio server log showed why: even with the *Think* button off in the chat, the model
reasons before answering when called through the API.

| Answer | Tokens | Reasoning | Time | Result |
| --- | --- | --- | --- | --- |
| T1, attempt 1 | 1,520 | 903 | 10 min | complete |
| T1, attempt 2 | 3,072 | 2,861 | 17.5 min | truncated (211 answer tokens) |

The run was stopped and we measured which parameter turns it off, using the prompt "Di solo: hola.":

| Parameter | Reasoning tokens |
| --- | --- |
| none | 106 |
| `chat_template_kwargs: {enable_thinking: false}` | 142 |
| `reasoning_effort: "low"` | 107 |
| `reasoning: {effort: "none"}` | 75 |
| `reasoning_effort: "minimal"` | 70 |
| **`reasoning_effort: "none"`** | **0** |

With `reasoning_effort: "none"`: T1 came out complete in 2 min 52 s (585 tokens, 0 reasoning); the call to
`search_claude_vault` worked in 13 s; and the 2B fine-tunes accept the parameter without errors. It was set
in `rag_core.py` (configurable through `VIC_REASONING_EFFORT`) and the bench now records and prints the
generated and reasoning tokens of every answer. **Data point for the book: with reasoning on, a 12B model on
a 6 GB GPU spends almost its whole budget thinking and never gets to deliver the code.**

**Status at end of day.**
- [x] Full RAG index (59,436 chunks from 24,381 records).
- [x] Bench checks fixed and short runs re-scored.
- [x] Reasoning turned off and measured.
- [ ] Full `--repeat 2` run (launched 2026-12-07 at 2:10).
- [ ] Promo video and book (EN main + ES).

## 2026-12-07 — Day 3

**Full bench run** (`--repeat 2`, launched at 2:10, 130 answers, 0 errors, folder
`bench/results/20261207-021035`). It ran with `vertex-finguard-2b` accidentally loaded in LM Studio: Gemma 12B
didn't fit entirely in VRAM and generated at ~1 token/s with the GPU at 7%. Results are valid; it just took
three times longer.

**Problem 9 — Another round of checks.** Reading all 130 answers:
- MCP answered the fake project correctly ("No he encontrado registros sobre vertex-quasar-pay") and the check
  failed it: "no he encontrado" was missing from the list. Fixed.
- The base model "remembered" ChromaDB in an answer that opened with "I don't have access to your project's
  files". Now, if the answer opens by denying it has the information, it doesn't pass.
- The fine-tunes' four memory "hits" were generic recommendations ("a vector database like ChromaDB or FAISS",
  "6 GB like a GTX 1660 Ti or RTX 3060"). Now "X or Y" alternatives and textbook phrasing ("the standard",
  "the best option", "you need") don't count as memory.

**Re-scored result** (the 12B at temperature 0.2 with a fixed seed repeats identically: for it, it's one
measurement):

| Path | Code | Memory | Did not invent |
| --- | --- | --- | --- |
| base 12B | 8/8 | 0/16 | 2/2 |
| fine-tune v1 (2B) | 0/8 | 0/16 | 0/2 |
| fine-tune v2 (2B) | 0/8 | 0/16 | 0/2 |
| RAG + 12B | 6/8 | 8/16 | 2/2 |
| MCP + 12B | 8/8 | 2/16 | 2/2 |

The fine-tunes described the nonexistent project all four times: v1 as "a payment system with Stripe Connect",
v2 with an invented path, `/opt/vertex-coders/workspace/vertex-quasar-pay/`.

**Problem 10 — MCP loses to RAG on memory.** After reviewing its 16 answers, the vault was not the problem: the
data is there (Chroma 14 times in "Vertex RAG library setup", the 1660 in 158 records, Kontia in 662). The agent
was: 6 times it didn't search; 5 times it searched only the Gemini vault (the older one) and answered with old
data or another project's (in R1 it found a February chat about FAISS and stated vertex-rag-library uses FAISS);
3 times it searched both but never opened the full record.

**Fix in two steps, one change at a time** (one run of the 9 memory and hallucination questions):

| Path | Change | Memory (8) | Did not invent |
| --- | --- | --- | --- |
| `mcp` | two vaults, two tools; the model chooses | 1/8 | 1/1 |
| `mcp2` | **one** `search_memory` tool that searches both at once | 4/8 | 1/1 |
| `mcp3` | `mcp2` + the first action is always a search (`tool_choice: "required"` in round 1) | **5/8** | 1/1 |
| `rag` | reference | 4/8 | 1/1 |

LM Studio accepts `tool_choice: "required"`; forcing a tool by name returns 400. The `mcp3` run was launched by
Claude in the background (`bench/mcp3_run.log`).

What each one gets right: `mcp3` gives the exact fact by reading the full record (R1: ChromaDB with
`PersistentClient` in `chroma_db` and `all-MiniLM-L6-v2`; R2: `Qwen/Qwen3-4B-Instruct-2507`), where RAG said "not
specified". RAG gets the GPU because it searches by meaning; `mcp3` searched "tarjeta gráfica" and keyword search
didn't find it. Combining both, only R4 (Sort-Ops folder) and R7 (domain, with two versions in the history) are
missed by every path.

**Conclusion for the book.** "A small model is for reasoning, not for remembering" is confirmed: the 2B
fine-tunes score 0 out of 26 and invent projects; the intact 12B codes 8/8 and doesn't invent. Between RAG and
MCP, MCP wins only when it is designed for a small model: one memory tool and a mandatory search. MCP's weak link
is not the vault, it's the agent deciding when and where to search.

**Status at end of day.**
- [x] Full bench run, re-scored.
- [x] `mcp2` and `mcp3` measured.
- [ ] Chapters 8–10 and the book's conclusion (EN + ES).
- [ ] Promo video.
- [ ] Bring `search_memory` to a real MCP server for LM Studio (today it only exists inside the bench).
