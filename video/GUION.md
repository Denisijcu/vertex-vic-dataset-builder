# Guion del video promo — *Everything We Talked About / Todo lo que hablamos*

Manim, ~86 s, una escena por bloque. Script: `video/memoria.py` (para copiar a `F:\vertex-videos\`), escena
`VertexMemoryPromo`. Inglés por defecto; español con `$env:LANG_PROMO="es"`. Sin LaTeX.
Todas las cifras están medidas (BITACORA días 1–3). Previews en 480p: `video/preview_en.mp4` y `video/preview_es.mp4`.

| # | Seg. | Visual | Texto EN | Texto ES |
| --- | --- | --- | --- | --- |
| 1 | 0–8 | Dos columnas de burbujas de chat cayendo: una con el logo de Gemini, otra con el de Claude. | Every conversation. From the first one. | Todas las conversaciones. Desde la primera. |
| 2 | 8–18 | Las burbujas se convierten en filas de una tabla DuckDB; contador que sube. | 9,136 from Gemini · 15,245 from Claude · **24,381 records**, each one sealed with SHA-256. | 9,136 de Gemini · 15,245 de Claude · **24,381 registros**, cada uno sellado con SHA-256. |
| 3 | 18–30 | Tres caminos que salen de la misma tabla: FINE-TUNING (pesos), RAG (vectores), MCP (herramientas). | Same memory. Three ways to give it to a model. | La misma memoria. Tres formas de dársela a un modelo. |
| 4 | 30–42 | Camino 1: "0 de 26" en rojo y la ruta inventada del proyecto falso, tachada. | Fine-tuning a 2B model: 0 out of 26. It even describes a project that doesn't exist. | Fine-tuning de 2B: 0 de 26. Hasta describe un proyecto que no existe. |
| 5 | 42–54 | Camino 2: nube de puntos (vectores) y barra de VRAM al 96% (5,877 / 6,144 MB). | RAG: 59,436 fragments · 1 h 47 min of indexing, on a 6 GB GPU | RAG: 59,436 fragmentos · 1 h 47 min indexando, en una GPU de 6 GB |
| 6 | 54–66 | Camino 3: el modelo llama `search_claude_vault` → hash → `integrity_verified: true` en verde. | MCP: the model asks, the vault answers, the hash proves it. | MCP: el modelo pregunta, la bóveda responde, el hash lo demuestra. |
| 7 | 66–78 | Barras de memoria (8 preguntas): base 12B 0/8 · fine-tune 2B 0/8 · MCP ingenuo 1/8 · RAG 4/8 · MCP corregido 5/8. | Memory: 8 questions about my own projects · *one memory tool + search first* | Memoria: 8 preguntas sobre mis propios proyectos · *una herramienta de memoria + buscar primero* |
| 8 | 78–86 | Frase grande sobre fondo oscuro. | Small models are for reasoning, not for remembering. | El modelo pequeño sirve para razonar, no para recordar. |
| 9 | 86–90 | Logo Vertex Coders + portada del libro. | Everything We Talked About — now on Amazon. | Todo lo que hablamos — ya en Amazon. |

## Notas

- Escena 5: la barra de VRAM usa la medición real (5,877 de 6,144 MB con el chat y los embeddings cargados a la vez).
- Escena 6: se puede añadir el "antes y después" del buscador (govsec 7.09 vs kaggle 3.15) si sobra tiempo.
- Opcional, si queda bien: un rótulo en la escena 4 o 7 con el dato del razonamiento (2,861 de 3,072 tokens pensando).
