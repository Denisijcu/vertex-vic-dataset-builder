"""
memoria.py — Vertex Coders LLC
Promo de "Everything We Talked About / Todo lo que hablamos" (~90 s). Todas las cifras están medidas
(BITACORA.md, días 1–3; bench/results).

Render (desde la carpeta donde esté este archivo, con el venv de Manim):
  manim -qh -p memoria.py VertexMemoryPromo            # inglés (principal)
  $env:LANG_PROMO="es"; manim -qh -p memoria.py VertexMemoryPromo   # español (PowerShell)
"""
import os

from manim import *

LANG = os.environ.get("LANG_PROMO", "en").lower()

T = {
    "en": {
        "s1": "Every conversation.\nFrom the first one.",
        "gem": "Gemini", "cla": "Claude",
        "rec": "records", "sealed": "each one sealed with SHA-256",
        "s3": "Same memory.\nThree ways to give it to a model.",
        "ft": "FINE-TUNING", "ft_sub": "into the weights",
        "rag": "RAG", "rag_sub": "paste fragments",
        "mcp": "MCP", "mcp_sub": "tools that read",
        "s4": "Fine-tuning a 2B model: 0 out of 26.",
        "s4b": "It even describes a project that doesn't exist:",
        "s5": "RAG: 59,436 fragments · 1 h 47 min of indexing",
        "s5b": "on a 6 GB GPU",
        "s6": "MCP: the model asks, the vault answers,\nthe hash proves it.",
        "s7": "Memory: 8 questions about my own projects",
        "rows": ["base 12B", "fine-tune 2B", "MCP (naive)", "RAG", "MCP (fixed)"],
        "fix": "one memory tool + search first",
        "s8": "Small models are for reasoning,\nnot for remembering.",
        "title": "Everything We Talked About",
        "sub": "Fine-Tuning, RAG or MCP",
        "cta": "Now on Amazon",
    },
    "es": {
        "s1": "Todas las conversaciones.\nDesde la primera.",
        "gem": "Gemini", "cla": "Claude",
        "rec": "registros", "sealed": "cada uno sellado con SHA-256",
        "s3": "La misma memoria.\nTres formas de dársela a un modelo.",
        "ft": "FINE-TUNING", "ft_sub": "en los pesos",
        "rag": "RAG", "rag_sub": "pegar fragmentos",
        "mcp": "MCP", "mcp_sub": "herramientas que leen",
        "s4": "Fine-tuning de 2B: 0 de 26.",
        "s4b": "Hasta describe un proyecto que no existe:",
        "s5": "RAG: 59,436 fragmentos · 1 h 47 min indexando",
        "s5b": "en una GPU de 6 GB",
        "s6": "MCP: el modelo pregunta, la bóveda responde,\nel hash lo demuestra.",
        "s7": "Memoria: 8 preguntas sobre mis propios proyectos",
        "rows": ["base 12B", "fine-tune 2B", "MCP (ingenuo)", "RAG", "MCP (corregido)"],
        "fix": "una herramienta de memoria + buscar primero",
        "s8": "El modelo pequeño sirve para razonar,\nno para recordar.",
        "title": "Todo lo que hablamos",
        "sub": "Fine-tuning, RAG o MCP",
        "cta": "Ya en Amazon",
    },
}[LANG if LANG in ("en", "es") else "en"]

BG = "#0B0F19"
CYAN = "#22D3EE"
VIOLET = "#A78BFA"
RED = "#F87171"
GREEN = "#34D399"
GREY = "#94A3B8"
FONT = "Sans"


def txt(s, size=36, color=WHITE, weight=NORMAL):
    return Text(s, font=FONT, font_size=size, color=color, weight=weight, line_spacing=1.1)


class VertexMemoryPromo(Scene):
    def construct(self):
        self.camera.background_color = BG
        self.s1_conversations()
        self.s2_vault()
        self.s3_three_paths()
        self.s4_finetune()
        self.s5_rag()
        self.s6_mcp()
        self.s7_results()
        self.s8_thesis()
        self.s9_close()

    def clear(self, t=0.6):
        self.play(*[FadeOut(m) for m in self.mobjects], run_time=t)

    # 1 — burbujas de chat (0–8 s)
    def s1_conversations(self):
        bubbles = VGroup()
        for i in range(14):
            left = i % 2 == 0
            b = RoundedRectangle(corner_radius=0.18, width=2.2, height=0.45,
                                 color=CYAN if left else VIOLET, fill_opacity=0.25, stroke_width=1.5)
            b.move_to([(-3.2 if left else 3.2) + np.random.uniform(-0.8, 0.8), 4.5 + i * 0.75, 0])
            bubbles.add(b)
        g = txt(T["gem"], 28, CYAN).to_corner(UL)
        c = txt(T["cla"], 28, VIOLET).to_corner(UR)
        self.add(bubbles)
        self.play(FadeIn(g), FadeIn(c), bubbles.animate.shift(DOWN * 13), run_time=4, rate_func=linear)
        self.play(FadeOut(bubbles), run_time=0.4)
        title = txt(T["s1"], 52, WHITE, BOLD)
        self.play(Write(title), run_time=2)
        self.wait(1.2)
        self.clear()

    # 2 — de burbujas a registros sellados (8–18 s)
    def s2_vault(self):
        gem = txt("9,136", 64, CYAN, BOLD)
        cla = txt("15,245", 64, VIOLET, BOLD)
        plus = txt("+", 56, GREY)
        row = VGroup(gem, plus, cla).arrange(RIGHT, buff=0.6).shift(UP * 1.2)
        lab = VGroup(txt(T["gem"], 24, CYAN).next_to(gem, DOWN), txt(T["cla"], 24, VIOLET).next_to(cla, DOWN))
        self.play(FadeIn(row, shift=UP), FadeIn(lab), run_time=1.2)
        # Contador sin LaTeX (Text + ValueTracker), para no depender de una instalación de LaTeX
        tracker = ValueTracker(0)
        total = always_redraw(lambda: VGroup(
            txt(f"{int(tracker.get_value()):,}", 96, WHITE, BOLD),
            txt(T["rec"], 30, GREY)).arrange(RIGHT, buff=0.3, aligned_edge=DOWN).move_to(DOWN * 1.0))
        self.add(total)
        self.play(tracker.animate.set_value(24381), run_time=2.5, rate_func=smooth)
        sha = txt(T["sealed"], 30, GREEN).next_to(total, DOWN, buff=0.6)
        hashline = txt("sha256: 3885a66a3c62b83b…", 24, GREEN).next_to(sha, DOWN, buff=0.25)
        self.play(Write(sha), FadeIn(hashline), run_time=1.5)
        self.wait(2.5)
        total.clear_updaters()
        self.clear()

    # 3 — tres caminos (18–30 s)
    def s3_three_paths(self):
        head = txt(T["s3"], 36, WHITE, BOLD).to_edge(UP, buff=0.4)
        db = VGroup(Ellipse(width=1.4, height=0.4, color=WHITE),
                    Rectangle(width=1.4, height=1.0, color=WHITE).shift(DOWN * 0.5),
                    Ellipse(width=1.4, height=0.4, color=WHITE).shift(DOWN * 1.0)).shift(DOWN * 0.4 + LEFT * 4.5)
        dbl = txt("DuckDB", 22, GREY).next_to(db, DOWN, buff=0.2)
        paths = VGroup()
        specs = [(T["ft"], T["ft_sub"], RED, 0.9), (T["rag"], T["rag_sub"], VIOLET, -0.8),
                 (T["mcp"], T["mcp_sub"], CYAN, -2.5)]
        arrows = VGroup()
        for name, sub, col, y in specs:
            box = RoundedRectangle(corner_radius=0.15, width=4.2, height=1.1, color=col, fill_opacity=0.12)
            box.move_to([2.2, y, 0])
            label = VGroup(txt(name, 30, col, BOLD), txt(sub, 22, GREY)).arrange(DOWN, buff=0.08).move_to(box)
            paths.add(VGroup(box, label))
            arrows.add(Arrow(db.get_right(), box.get_left(), color=col, buff=0.2, stroke_width=3))
        self.play(FadeIn(head), Create(db), FadeIn(dbl))
        for a, p in zip(arrows, paths):
            self.play(GrowArrow(a), FadeIn(p, shift=RIGHT * 0.3), run_time=1.0)
        self.wait(6)
        self.clear()

    # 4 — fine-tuning (30–42 s)
    def s4_finetune(self):
        h = txt(T["s4"], 42, RED, BOLD).to_edge(UP, buff=0.8)
        b = txt(T["s4b"], 30, WHITE).next_to(h, DOWN, buff=0.6)
        code = Code(code_string="vertex-quasar-pay\n/opt/vertex-coders/workspace/vertex-quasar-pay/",
                    language="text", background="rectangle",
                    background_config={"stroke_color": RED, "fill_color": "#1F1115"},
                    paragraph_config={"font": "Monospace", "font_size": 26},
                    add_line_numbers=False).next_to(b, DOWN, buff=0.5)
        cross = Cross(code, stroke_color=RED, stroke_width=6)
        self.play(Write(h), run_time=1.5)
        self.play(FadeIn(b))
        self.play(FadeIn(code, shift=UP * 0.2))
        self.wait(2)
        self.play(Create(cross), run_time=0.8)
        self.wait(4.5)
        self.clear()

    # 5 — RAG (42–54 s)
    def s5_rag(self):
        h = txt(T["s5"], 38, VIOLET, BOLD).to_edge(UP, buff=0.8)
        s = txt(T["s5b"], 28, GREY).next_to(h, DOWN, buff=0.3)
        dots = VGroup(*[Dot([np.random.uniform(-5, 5), np.random.uniform(-1.6, 0.9), 0], radius=0.03,
                            color=VIOLET, fill_opacity=np.random.uniform(0.3, 0.9)) for _ in range(500)])
        bar_bg = Rectangle(width=6, height=0.4, color=GREY).to_edge(DOWN, buff=0.6)
        bar = Rectangle(width=6 * 5877 / 6144, height=0.4, color=RED, fill_opacity=0.8, stroke_width=0)
        bar.align_to(bar_bg, LEFT).align_to(bar_bg, DOWN)
        vram = txt("VRAM 5,877 / 6,144 MB", 24, RED).next_to(bar_bg, UP, buff=0.15)
        self.play(Write(h), FadeIn(s))
        self.play(LaggedStart(*[FadeIn(d) for d in dots], lag_ratio=0.004), run_time=3)
        self.play(FadeIn(bar_bg), GrowFromEdge(bar, LEFT), FadeIn(vram), run_time=1.5)
        self.wait(5)
        self.clear()

    # 6 — MCP (54–66 s)
    def s6_mcp(self):
        h = txt(T["s6"], 38, CYAN, BOLD).to_edge(UP, buff=0.7)
        lines = [
            ("search_memory(\"vertex-rag-library\")", WHITE),
            ("get_memory_record(\"4c42cc4b34a5a896\")", WHITE),
            ("integrity_verified: true", GREEN),
            ("→ ChromaDB · PersistentClient · chroma_db", CYAN),
        ]
        group = VGroup(*[Text(s, font="Monospace", font_size=28, color=c) for s, c in lines])
        group.arrange(DOWN, aligned_edge=LEFT, buff=0.4).next_to(h, DOWN, buff=0.8)
        self.play(Write(h), run_time=1.5)
        for m in group:
            self.play(AddTextLetterByLetter(m), run_time=1.2)
        self.wait(4)
        self.clear()

    # 7 — resultados (66–78 s)
    def s7_results(self):
        h = txt(T["s7"], 34, WHITE, BOLD).to_edge(UP, buff=0.5)
        values = [0, 0, 1, 4, 5]
        colors = [GREY, RED, CYAN, VIOLET, GREEN]
        rows = VGroup()
        for name, v, col in zip(T["rows"], values, colors):
            lab = txt(name, 28, col).set_width(min(3.2, txt(name, 28).width))
            track = Rectangle(width=6, height=0.45, color=GREY, stroke_opacity=0.4)
            bar = Rectangle(width=max(0.001, 6 * v / 8), height=0.45, color=col, fill_opacity=0.85,
                            stroke_width=0)
            num = txt(f"{v}/8", 28, col)
            rows.add(VGroup(lab, track, bar, num))
        for i, r in enumerate(rows):
            lab, track, bar, num = r
            track.move_to([1.2, 1.6 - i * 0.9, 0])
            lab.next_to(track, LEFT, buff=0.4)
            bar.align_to(track, LEFT).align_to(track, UP)
            num.next_to(track, RIGHT, buff=0.3)
        self.play(FadeIn(h))
        for r in rows:
            lab, track, bar, num = r
            self.play(FadeIn(lab), FadeIn(track), GrowFromEdge(bar, LEFT), FadeIn(num), run_time=0.8)
        fix = txt(T["fix"], 26, GREEN).next_to(rows[-1], DOWN, buff=0.45)
        self.play(Write(fix), Indicate(rows[-1], color=GREEN))
        self.wait(4)
        self.clear()

    # 8 — tesis (78–86 s)
    def s8_thesis(self):
        t = txt(T["s8"], 50, WHITE, BOLD)
        self.play(Write(t), run_time=2.5)
        self.wait(4.5)
        self.clear()

    # 9 — cierre (86–90 s)
    def s9_close(self):
        brand = txt("Vertex Coders", 30, CYAN, BOLD).to_edge(UP, buff=0.8)
        title = txt(T["title"], 54, WHITE, BOLD)
        sub = txt(T["sub"], 32, VIOLET).next_to(title, DOWN, buff=0.3)
        cta = txt(T["cta"], 30, GREEN).next_to(sub, DOWN, buff=0.7)
        self.play(FadeIn(brand), Write(title), run_time=1.5)
        self.play(FadeIn(sub), FadeIn(cta))
        self.wait(2.5)
