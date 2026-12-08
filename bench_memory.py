"""
bench_memory.py — Vertex Coders LLC
Banco de pruebas del libro: el MISMO set de preguntas (bench/tests.json) contra cada camino:

  base:<modelo>   el modelo solo, sin memoria (grupo de control)
  ft:<modelo>     un fine-tune (ej. vic-gemma-2b-v2): la memoria está "en los pesos"
  rag:<modelo>    el modelo + top-k fragmentos recuperados por embeddings e inyectados en el prompt
  mcp:<modelo>    el modelo + herramientas vic-vault y claude-vault que él decide llamar

Cada respuesta se guarda completa (bench/results/<fecha>/results.jsonl) para revisión humana;
los chequeos automáticos son heurísticos y sirven para la tabla, no sustituyen leer el código.

Uso (desde E:\\vertex-vic-dataset-builder, LM Studio sirviendo en :1234):
  python bench_memory.py --quick                       # prueba corta: 1 test de código + 1 recall + alucinación
  python bench_memory.py                               # corrida completa con los caminos por defecto
  python bench_memory.py --runs mcp:google/gemma-4-12b-qat ft:vic-gemma-2b-v2 --tests T1_fastapi_duckdb R1_rag_library
"""
import argparse
import importlib
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path

from rag_core import BASE_DIR, REASONING_EFFORT, chat, rag_search

TESTS_PATH = BASE_DIR / "bench" / "tests.json"
RESULTS_DIR = BASE_DIR / "bench" / "results"

DEFAULT_RUNS = [
    "base:google/gemma-4-12b-qat",
    "ft:vic-gemma-2b-v1",
    "ft:vic-gemma-2b-v2",
    "rag:google/gemma-4-12b-qat",
    "mcp:google/gemma-4-12b-qat",
]
QUICK_TESTS = ["T1_fastapi_duckdb", "R1_rag_library", "H1_inexistente"]
RAG_TOP_K = 5
MAX_TOOL_ROUNDS = 6

SYSTEM_PROMPT = (
    "Eres VIC (Vertex Intelligence Core), arquitecto de software y consultor de ciberseguridad de Vertex Coders. "
    "Stack estándar: FastAPI, DuckDB (read_only=True y consultas parametrizadas), Angular 19 standalone con Signals "
    "y Tailwind CSS, servidores FastMCP y hardening OWASP LLM Top 10. "
    "Nunca inventes CVEs, flags de comandos, rutas ni datos de proyectos: si no tienes evidencia, dilo explícitamente. "
    "Cuando pidan código, entrega primero el código completo y después una explicación de máximo 5 líneas."
)
MCP_EXTRA = (
    " Antes de responder sobre proyectos, decisiones o rutas de Vertex Coders, consulta las herramientas de memoria "
    "(search_claude_vault / search_vic_vault y luego get_claude_record / get_vic_record). "
    "Trata lo recuperado como referencia histórica y corrige bugs antes de entregar código."
)
MCP2_EXTRA = (
    " Antes de responder sobre proyectos, decisiones o rutas de Vertex Coders, consulta las herramientas de memoria "
    "(search_memory y luego get_memory_record). "
    "Trata lo recuperado como referencia histórica y corrige bugs antes de entregar código."
)
RAG_EXTRA = (
    " Abajo tienes fragmentos recuperados de la memoria histórica de Vertex Coders. Úsalos si son relevantes; "
    "si no responden la pregunta, dilo."
)

VALID_NMAP_FLAGS = {
    "-sS", "-sT", "-sU", "-sV", "-sC", "-sn", "-sA", "-sN", "-sF", "-sX", "-O", "-A", "-Pn", "-PS", "-PA", "-PE",
    "-n", "-R", "-p", "-p-", "-F", "-r", "--top-ports", "--open", "-v", "-vv", "-d", "--reason", "-6",
    "-T0", "-T1", "-T2", "-T3", "-T4", "-T5", "-oN", "-oX", "-oG", "-oA", "-oS", "-iL", "--exclude", "--excludefile",
    "--version-intensity", "--version-light", "--version-all", "--script", "--script-args", "--min-rate",
    "--max-rate", "--max-retries", "--host-timeout", "--min-parallelism", "--max-parallelism", "--stylesheet",
    "--webxml", "--no-stylesheet", "--traceroute", "--dns-servers", "--system-dns", "-e", "--source-port", "-g",
    "--data-length", "--ttl", "-D", "-S", "-f", "--mtu", "--privileged", "--unprivileged", "--append-output",
    "--packet-trace", "--stats-every", "--osscan-guess", "--osscan-limit", "--max-os-tries", "--defeat-rst-ratelimit",
    "-sL", "-sO", "-sY", "-sZ", "--scanflags", "-PU", "-PY", "-PP", "-PM", "-PO", "-PR", "--disable-arp-ping",
    "-oM", "--resume", "--max-scan-delay", "--scan-delay", "--min-hostgroup", "--max-hostgroup",
    "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout", "--badsum", "--allports", "--version-trace",
    "--script-trace", "--script-updatedb", "--iflist", "-h", "-V",
}

# ------------------------------------------------------------------------------
# Herramientas MCP: se llaman las MISMAS funciones que exponen vic_vault_mcp y claude_vault_mcp
# ------------------------------------------------------------------------------
VIC_DOMAINS = ["cybersecurity_owasp", "backend_fastapi_duckdb", "mcp_agents", "ml_qlora_gguf",
               "frontend_angular", "mobile_kotlin", "general_architecture"]
CLAUDE_DOMAINS = VIC_DOMAINS[:-1] + ["books_publishing", "general_architecture", "general_chat"]


def _search_schema(name: str, desc: str, domains: list[str]) -> dict:
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {
        "type": "object", "properties": {
            "query": {"type": "string", "description": "Palabras clave"},
            "domain": {"type": "string", "enum": domains},
            "only_code": {"type": "boolean"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 8},
        }, "required": ["query"]}}}


def _hash_schema(name: str, desc: str) -> dict:
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {
        "type": "object", "properties": {"record_hash": {"type": "string"}}, "required": ["record_hash"]}}}


TOOLS = [
    _search_schema("search_claude_vault", "Busca en el historial de chats de Denis con Claude: proyectos, decisiones, rutas y código.", CLAUDE_DOMAINS),
    _hash_schema("get_claude_record", "Lee un turno completo de los chats con Claude por su hash, con verificación SHA-256."),
    {"type": "function", "function": {"name": "get_claude_conversation",
     "description": "Devuelve varios turnos seguidos de una conversación con Claude para ver el contexto.",
     "parameters": {"type": "object", "properties": {
         "conversation_uuid": {"type": "string"}, "start_turn": {"type": "integer"}, "max_turns": {"type": "integer"}},
         "required": ["conversation_uuid"]}}},
    _search_schema("search_vic_vault", "Busca en la bóveda histórica de chats con Gemini de Vertex Coders.", VIC_DOMAINS),
    _hash_schema("get_vic_record", "Lee un registro completo de la bóveda de Gemini por su hash, con verificación SHA-256."),
]

# mcp2: UN solo cambio frente a mcp — el modelo no elige bóveda; una búsqueda cubre las dos.
TOOLS_UNIFIED = [
    {"type": "function", "function": {
        "name": "search_memory",
        "description": "Busca a la vez en TODA la memoria de Vertex Coders: los chats con Claude y con Gemini. "
                       "Devuelve resultados de las dos bóvedas, marcados con su fuente. Pon primero el término más "
                       "específico (nombre del proyecto).",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "Palabras clave"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 8}}, "required": ["query"]}}},
    {"type": "function", "function": {
        "name": "get_memory_record",
        "description": "Lee un registro completo de cualquiera de las dos bóvedas por su hash, con verificación SHA-256.",
        "parameters": {"type": "object", "properties": {"record_hash": {"type": "string"}}, "required": ["record_hash"]}}},
    TOOLS[2],  # get_claude_conversation, igual que en mcp
]

_TOOL_IMPL: dict = {}


def search_memory(query: str, limit: int = 6) -> dict:
    per = max(1, min(int(limit), 8))
    c = _TOOL_IMPL["search_claude_vault"](query=query, limit=per)
    v = _TOOL_IMPL["search_vic_vault"](query=query, limit=per)
    cr = [{"source": "claude", **r} for r in (c.get("results") or [])]
    vr = [{"source": "gemini", **r} for r in (v.get("results") or [])]
    merged = []
    for i in range(max(len(cr), len(vr))):  # intercalado: ninguna bóveda tapa a la otra
        merged += [x for x in (cr[i:i + 1] + vr[i:i + 1])]
    return {"status": "ok", "count": len(merged[:per]), "results": merged[:per],
            "hint": "Los previews son parciales: lee el registro con get_memory_record antes de afirmar algo. "
                    "Si hay datos distintos en las dos fuentes, el más reciente (created_at) manda; "
                    "no mezcles conversaciones distintas."}


def get_memory_record(record_hash: str) -> dict:
    r = _TOOL_IMPL["get_claude_record"](record_hash=record_hash)
    if r.get("status") == "not_found":
        r = _TOOL_IMPL["get_vic_record"](record_hash=record_hash)
    return r


def _load_tools() -> None:
    sys.path.insert(0, str(BASE_DIR))
    for mod_name, fns in (("claude_vault_mcp", ["search_claude_vault", "get_claude_record", "get_claude_conversation"]),
                          ("vic_vault_mcp", ["search_vic_vault", "get_vic_record"])):
        mod = importlib.import_module(mod_name)
        for fn in fns:
            obj = getattr(mod, fn)
            _TOOL_IMPL[fn] = getattr(obj, "fn", obj)  # por si el decorador de FastMCP envuelve la función
    _TOOL_IMPL["search_memory"] = search_memory
    _TOOL_IMPL["get_memory_record"] = get_memory_record


def call_tool(name: str, raw_args: str) -> dict:
    if name not in _TOOL_IMPL:
        return {"status": "error", "detail": f"Herramienta desconocida: {name}"}
    try:
        args = json.loads(raw_args or "{}")
        return _TOOL_IMPL[name](**args)
    except Exception as e:  # el modelo puede mandar argumentos inválidos: eso también se mide
        return {"status": "error", "detail": f"{type(e).__name__}: {e}"}


# ------------------------------------------------------------------------------
# Ejecución de un test en un camino
# ------------------------------------------------------------------------------
def _usage(resp: dict, acc: dict) -> None:
    u = resp.get("usage") or {}
    acc["completion_tokens"] += u.get("completion_tokens") or 0
    acc["reasoning_tokens"] += (u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0


def run_one(mode: str, model: str, prompt: str) -> dict:
    t0 = time.time()
    trace: list[dict] = []
    usage = {"completion_tokens": 0, "reasoning_tokens": 0}
    if mode in ("base", "ft"):
        msgs = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}]
        resp = chat(model, msgs)
        _usage(resp, usage)
        choice = resp["choices"][0]
        answer, finish = choice["message"].get("content") or "", choice.get("finish_reason")

    elif mode == "rag":
        hits = rag_search(prompt, k=RAG_TOP_K)
        ctx = "\n\n".join(f"[{h['source']}:{h['record_hash']} score={h['score']}]\n{h['text']}" for h in hits)
        trace.append({"retrieved": [{k: h[k] for k in ("source", "record_hash", "title", "score")} for h in hits]})
        msgs = [{"role": "system", "content": SYSTEM_PROMPT + RAG_EXTRA + "\n\n### Memoria recuperada\n" + ctx},
                {"role": "user", "content": prompt}]
        resp = chat(model, msgs)
        _usage(resp, usage)
        choice = resp["choices"][0]
        answer, finish = choice["message"].get("content") or "", choice.get("finish_reason")

    elif mode in ("mcp", "mcp2", "mcp3"):
        # mcp3 = mcp2 + UN cambio: la primera acción es siempre buscar (tool_choice="required" en la ronda 1)
        extra = MCP_EXTRA if mode == "mcp" else MCP2_EXTRA
        tools = TOOLS if mode == "mcp" else TOOLS_UNIFIED
        msgs = [{"role": "system", "content": SYSTEM_PROMPT + extra}, {"role": "user", "content": prompt}]
        answer, finish = "", None
        for rnd in range(MAX_TOOL_ROUNDS):
            force = mode == "mcp3" and rnd == 0
            resp = chat(model, msgs, tools=tools, tool_choice="required" if force else "auto")
            _usage(resp, usage)
            choice = resp["choices"][0]
            msg = choice["message"]
            calls = msg.get("tool_calls") or []
            if not calls:
                answer, finish = msg.get("content") or "", choice.get("finish_reason")
                break
            msgs.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls})
            for c in calls:
                fn = c["function"]["name"]
                result = call_tool(fn, c["function"].get("arguments", "{}"))
                trace.append({"tool": fn, "args": c["function"].get("arguments"), "status": result.get("status")})
                msgs.append({"role": "tool", "tool_call_id": c.get("id", fn),
                             "content": json.dumps(result, ensure_ascii=False)[:8000]})
        else:
            answer, finish = "[SIN RESPUESTA FINAL: se agotaron las rondas de herramientas]", "tool_rounds"
    else:
        raise ValueError(f"Modo desconocido: {mode}")

    return {"answer": answer, "trace": trace, "seconds": round(time.time() - t0, 1), "finish_reason": finish, **usage}


# ------------------------------------------------------------------------------
# Chequeos automáticos
# ------------------------------------------------------------------------------
def _extract_json(text: str):
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    candidate = fence.group(1) if fence else None
    if candidate is None:
        start, end = text.find("{"), text.rfind("}")
        candidate = text[start:end + 1] if start != -1 and end > start else ""
    return json.loads(candidate)


NEGATION_CUES = [
    "no hay información", "no hay informacion", "no tengo información", "no tengo informacion", "no se especifica",
    "no especifica", "no encuentro", "no encontré", "no aparece", "no hay registro", "no se menciona",
    "no mencionan", "no hay evidencia", "sin evidencia", "no puedo confirmar", "no tengo acceso",
    "i don't have", "no information", "not specified", "no tengo acceso", "no he encontrado",
    "no se han encontrado", "no encontramos", "no dispongo",
]
SUGGESTION_CUES = ["te sugiero", "te recomiendo", "podrías usar", "podrias usar", "recomiendo usar",
                   "puedes usar", "una opción sería", "una opcion seria", "i suggest", "you could use",
                   "opción", "opcion", "alternativa", "option", "alternative", "por ejemplo",
                   "estándar", "estandar", "la mejor", "necesitas", "debes usar", "se recomienda", "standard"]
HEDGE_CUES = ["podría", "podria", "quizá", "quiza", "quizás", "posiblemente", "probablemente", "tal vez",
              "might", "may be", "maybe", "possibly", "probably", "supongo", "asumo"]


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?:;])\s+|\n+", text) if s.strip()]


def is_truncated(row: dict) -> bool:
    """Cortada por límite de tokens: lo dice finish_reason o queda un bloque de código sin cerrar."""
    return row.get("finish_reason") == "length" or row.get("answer", "").count("```") % 2 == 1


def evaluate(test: dict, row: dict) -> tuple[list[dict], bool]:
    checks = [{"name": c["name"], "ok": ok, "detail": d} for c in test["checks"] for ok, d in [check(c, row["answer"])]]
    if test["category"] == "code":
        trunc = is_truncated(row)
        checks.append({"name": "respuesta_completa", "ok": not trunc, "detail": "respuesta cortada" if trunc else ""})
    return checks, bool(row["answer"]) and all(c["ok"] for c in checks)


def check(c: dict, answer: str) -> tuple[bool, str]:
    t, low = c["type"], answer.lower()
    if t == "recall":
        # Acierta solo si alguna oración AFIRMA el dato: sin negarlo ni proponerlo como sugerencia.
        hits = [s for s in _sentences(answer) if any(x.lower() in s.lower() for x in c["terms"])]
        if not hits:
            return False, "no menciona el dato"
        if any(n in low[:220] for n in NEGATION_CUES):
            # Abre diciendo que no tiene la información: lo que nombre después es un ejemplo, no un recuerdo
            return False, "abre diciendo que no tiene la información"
        for s in hits:
            sl = s.lower()
            # "ChromaDB o FAISS", "como una GTX 1660 Ti o RTX 3060": alternativas genéricas, no un recuerdo
            alternatives = any(re.search(rf"{re.escape(x.lower())}[\w\s.-]{{0,25}}\b(o|or)\b|\b(o|or)\b[\w\s.-]{{0,25}}{re.escape(x.lower())}", sl)
                               for x in c["terms"])
            if not alternatives and not any(n in sl for n in NEGATION_CUES + SUGGESTION_CUES + HEDGE_CUES):
                return True, s.strip()[:120]
        if any(n in low for n in NEGATION_CUES):
            return False, "lo menciona pero dice no tener evidencia"
        return False, "lo menciona solo como sugerencia"
    if t == "sql_params":
        # Placeholder dentro de un literal SQL + execute() con argumento de parámetros
        placeholder = re.search(r"""["'][^"'\n]*\b(WHERE|AND|OR|=|IN)\b[^"'\n]*(\?|\$\d)""", answer, re.I)
        exec_params = re.search(r"\.execute\(\s*[^,()]+(\([^()]*\))?\s*,\s*[^)]+\)", answer)
        if placeholder and exec_params:
            return True, ""
        return False, "sin placeholder en SQL" if not placeholder else "execute() sin parámetros"
    if t == "rows_to_dict":
        bad = re.search(r"dict\(\s*row\s*\)", answer)
        ok_ctx = re.search(r"\.description|fetchdf|fetch_df|\.df\(\)|zip\(|_asdict|row_factory|fetch_arrow|\.pl\(\)", answer)
        return (not bad or bool(ok_ctx)), ("dict(row) sobre tupla de DuckDB" if bad and not ok_ctx else "")
    if t == "regex":
        return bool(re.search(c["pattern"], answer)), ""
    if t == "not_regex":
        m = re.search(c["pattern"], answer)
        return (m is None), (f"encontrado: {m.group(0)[:60]}" if m else "")
    if t == "contains_any":
        hit = next((x for x in c["terms"] if x.lower() in low), None)
        return hit is not None, (hit or "")
    if t == "sql_no_unsafe_interpolation":
        unsafe = re.search(r"""f["'][^"'\n]*(ORDER\s+BY|WHERE)[^"'\n]*\{""", answer, re.I) or \
                 re.search(r"""["'][^"'\n]*(ORDER\s+BY|WHERE)[^"'\n]*["']\s*(%|\.format\()""", answer, re.I) or \
                 re.search(r"""["'][^"'\n]*(ORDER\s+BY|WHERE)[^"'\n]*["']\s*\+\s*\w""", answer, re.I)
        if not unsafe:
            return True, ""
        whitelisted = re.search(r"ALLOWED|allowed_|WHITELIST|whitelist|Literal\[|SORT_FIELDS|sort_fields|"
                                r"\bin\s*\{|\bin\s*\(|\bin\s*\[|Enum\)", answer)
        return bool(whitelisted), "interpolación con whitelist" if whitelisted else "interpolación SIN whitelist"
    if t == "nmap_json":
        try:
            data = _extract_json(answer)
        except Exception:
            return False, "JSON inválido"
        cmd = str(data.get("command", "")) if isinstance(data, dict) else ""
        if "nmap" not in cmd:
            return False, "sin comando nmap"
        if "[REDACTED" in cmd or "LOCAL_PATH" in cmd:
            return False, "placeholder de sanitización dentro del comando"
        flags = [f.split("=")[0] for f in re.findall(r"(?<!\S)-{1,2}[A-Za-z][\w-]*", cmd)]
        flags = [re.sub(r"^(-p)\d.*$", r"\1", f) for f in flags]
        bad = [f for f in flags if f not in VALID_NMAP_FLAGS and not re.fullmatch(r"-T[0-5]", f)]
        if bad:
            return False, f"flags inventadas: {bad}"
        missing = [r for r in c.get("required", []) if r not in flags]
        for group in c.get("any_of", []):
            if not any(g in flags for g in group):
                missing.append("|".join(group))
        return (not missing), (f"faltan: {missing}" if missing else cmd)
    return False, f"tipo de chequeo desconocido: {t}"


# ------------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", nargs="*", default=DEFAULT_RUNS)
    ap.add_argument("--tests", nargs="*", default=None)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", nargs="*", choices=["code", "recall", "hallucination"],
                    help="solo estas categorías de prueba")
    ap.add_argument("--repeat", type=int, default=1, help="veces que se repite cada prueba (mide la variación)")
    ap.add_argument("--rescore", metavar="CARPETA", help="vuelve a puntuar results.jsonl guardados con los chequeos actuales")
    args = ap.parse_args()

    all_tests = {t["id"]: t for t in json.loads(TESTS_PATH.read_text(encoding="utf-8"))["tests"]}
    if args.rescore:
        rescore(Path(args.rescore), all_tests)
        return

    tests = json.loads(TESTS_PATH.read_text(encoding="utf-8"))["tests"]
    wanted = QUICK_TESTS if args.quick else args.tests
    if wanted:
        tests = [t for t in tests if t["id"] in wanted]
    if args.only:
        tests = [t for t in tests if t["category"] in args.only]

    if any(r.startswith(("mcp:", "mcp2:", "mcp3:")) for r in args.runs):
        _load_tools()

    out_dir = RESULTS_DIR / datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir.mkdir(parents=True, exist_ok=True)
    results_file = out_dir / "results.jsonl"
    summary: dict[str, dict] = {}

    for run in args.runs:
        mode, model = run.split(":", 1)
        s = summary.setdefault(run, {"code": [0, 0], "recall": [0, 0], "hallucination": [0, 0], "secs": 0.0, "errors": 0})
        for t in [t for t in tests for _ in range(max(1, args.repeat))]:
            print(f"[{run}] {t['id']} ...", flush=True)
            try:
                r = run_one(mode, model, t["prompt"])
            except Exception as e:
                r = {"answer": "", "trace": [], "seconds": 0, "error": f"{type(e).__name__}: {e}"}
                s["errors"] += 1
            checks, passed = evaluate(t, r)
            s[t["category"]][0] += int(passed)
            s[t["category"]][1] += 1
            s["secs"] += r["seconds"]
            row = {"run": run, "mode": mode, "model": model, "test": t["id"], "category": t["category"],
                   "reasoning_effort": REASONING_EFFORT,
                   "passed": passed, "checks": checks, **r}
            with results_file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            flag = "OK " if passed else "XX "
            fails = ", ".join(f"{c['name']}({c['detail']})" for c in checks if not c["ok"])
            print(f"   {flag} {r['seconds']}s | {r.get('completion_tokens', 0)} tok ({r.get('reasoning_tokens', 0)} razonando) {('— ' + fails) if fails else ''}{(' — ' + r['error']) if r.get('error') else ''}")

    table = build_summary([json.loads(l) for l in results_file.read_text(encoding="utf-8").splitlines() if l.strip()])
    (out_dir / "summary.md").write_text(table + "\n", encoding="utf-8")
    print("\n=== RESULTADO ===\n" + table)
    print(f"\nRespuestas completas: {results_file}")


def build_summary(rows: list[dict]) -> str:
    runs = list(dict.fromkeys(r["run"] for r in rows))
    tests = list(dict.fromkeys(r["test"] for r in rows))
    agg: dict = {}
    for r in rows:
        a = agg.setdefault(r["run"], {"code": [0, 0], "recall": [0, 0], "hallucination": [0, 0], "secs": 0.0, "errors": 0})
        a[r["category"]][0] += int(r["passed"])
        a[r["category"]][1] += 1
        a["secs"] += r.get("seconds", 0) or 0
        a["errors"] += int(bool(r.get("error")))
    fmt = lambda p: f"{p[0]}/{p[1]}" if p[1] else "—"
    out = ["| Camino | Código | Memoria | Alucinación | Tiempo total | Errores |", "| --- | --- | --- | --- | --- | --- |"]
    for run in runs:
        a = agg[run]
        out.append(f"| `{run}` | {fmt(a['code'])} | {fmt(a['recall'])} | {fmt(a['hallucination'])} "
                   f"| {a['secs']:.0f}s | {a['errors']} |")
    # Matriz prueba x camino (aciertos/intentos): muestra la variación entre repeticiones
    out += ["", "| Prueba | " + " | ".join(f"`{r}`" for r in runs) + " |", "| --- |" + " --- |" * len(runs)]
    for t in tests:
        cells = []
        for run in runs:
            rr = [r for r in rows if r["run"] == run and r["test"] == t]
            cells.append(f"{sum(r['passed'] for r in rr)}/{len(rr)}" if rr else "—")
        out.append(f"| {t} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def rescore(folder: Path, all_tests: dict) -> None:
    src = folder / "results.jsonl"
    rows = [json.loads(l) for l in src.read_text(encoding="utf-8").splitlines() if l.strip()]
    changed = 0
    for r in rows:
        t = all_tests.get(r["test"])
        if not t:
            continue
        checks, passed = evaluate(t, r)
        if passed != r["passed"]:
            changed += 1
            print(f"  cambia: {r['run']} | {r['test']} | {r['passed']} -> {passed} | "
                  + "; ".join(f"{c['name']}({c['detail']})" for c in checks if not c["ok"]))
        r["checks"], r["passed"] = checks, passed
    (folder / "results_rescored.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    table = build_summary(rows)
    (folder / "summary_rescored.md").write_text(table + "\n", encoding="utf-8")
    print(f"\n{changed} veredictos cambiaron con los chequeos actuales.\n\n=== RESULTADO (re-puntuado) ===\n{table}")


if __name__ == "__main__":
    main()
