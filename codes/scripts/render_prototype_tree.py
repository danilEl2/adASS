"""Скрин-схема дерева каталогов work/prototype → work/figures/png/fig_2_5a_prototype_tree.png."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "work" / "figures" / "png" / "fig_2_5a_prototype_tree.png"

LINES = [
    "work/prototype/",
    "├── README.md",
    "├── requirements.txt",
    "├── db_adapter.py",
    "├── ensure_env.py",
    "├── Запустить_программу.bat",
    "├── ИНСТРУКЦИЯ_ОПЕРАТОРА.md",
    "├── data/",
    "│   ├── sample_corpus.json",
    "│   ├── extended_corpus.json",
    "│   ├── bdu_corpus.json",
    "│   ├── scanoval_corpus.json",
    "│   ├── users.json           # учётки GUI (specialist / admin)",
    "│   ├── tactics.json",
    "│   ├── techniques.csv",
    "│   └── fixtures/          # мини-фикстуры для негативных тестов",
    "├── src/",
    "│   ├── preprocess.py",
    "│   ├── vectorize.py",
    "│   ├── similarity.py",
    "│   ├── graph_builder.py",
    "│   ├── pipeline.py",
    "│   ├── cli.py",
    "│   ├── auth_store.py       # локальные учётки data/users.json",
    "│   ├── audit_log.py       # журнал out/audit_log.jsonl",
    "│   ├── import_bdu.py",
    "│   ├── import_scanoval.py",
    "│   ├── import_oval.py",
    "│   ├── build_corpus.py",
    "│   ├── build_extended_corpus.py",
    "│   ├── negative_tests.py",
    "│   └── converters/        # единый слой входов → JSON-корпус",
    "├── gui/",
    "│   ├── main.py",
    "│   ├── main_window.py",
    "│   ├── login_dialog.py    # вход по логину/паролю",
    "│   ├── audit_dialog.py    # учётки и журнал (меню admin)",
    "│   ├── state.py",
    "│   ├── workers.py",
    "│   ├── load_tab.py",
    "│   ├── match_tab.py",
    "│   ├── report_tab.py",
    "│   └── graph_tab.py",
    "├── out/                   # результаты + audit_log.jsonl",
    "└── sql/",
    "    └── schema_pgvector.sql  # черновик DDL (не рабочий контур ВКР)",
]

FOLDER_MARKERS = (
    "work/prototype/",
    "├── data/",
    "├── src/",
    "├── gui/",
    "├── out/",
    "└── sql/",
    "│   └── fixtures/",
    "│   └── converters/",
)


def _font(size: int) -> ImageFont.ImageFont:
    for fp in (
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\cour.ttf",
        r"C:\Windows\Fonts\arial.ttf",
    ):
        if Path(fp).exists():
            return ImageFont.truetype(fp, size)
    return ImageFont.load_default()


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    font = _font(16)
    title_font = _font(18)

    pad_x, pad_y = 28, 24
    line_h = 22
    title = "Каталог прототипа work/prototype"
    title_h = 36
    width = 780
    height = pad_y * 2 + title_h + 8 + line_h * len(LINES)

    img = Image.new("RGB", (width, height), "#FFFFFF")
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, width - 1, height - 1], outline="#C8C8C8", width=1)
    draw.rectangle([0, 0, width - 1, title_h + pad_y // 2], fill="#F3F6FA")
    draw.text((pad_x, 14), title, fill="#1A1A1A", font=title_font)

    y = pad_y + title_h
    for line in LINES:
        is_folder = any(line.startswith(m) for m in FOLDER_MARKERS) or line.rstrip().endswith("/")
        color = "#0B5CAD" if is_folder else "#222222"
        if "#" in line:
            main, comment = line.split("#", 1)
            draw.text((pad_x, y), main, fill=color, font=font)
            bbox = draw.textbbox((pad_x, y), main, font=font)
            draw.text((bbox[2] + 4, y), "#" + comment, fill="#6B7280", font=font)
        else:
            draw.text((pad_x, y), line, fill=color, font=font)
        y += line_h

    img.save(OUT, "PNG")
    print(f"saved {OUT} ({width}x{height})")


if __name__ == "__main__":
    main()
