"""CLI единого слоя конвертеров.

Примеры::

  python -m src.converters --list
  python -m src.converters --detect path/to/file
  python -m src.converters path.json --out out/corpus.json
  python -m src.converters report.html --corpus --risk critical,high --out data/x.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detect import describe_source_kind, detect_source_kind
from .registry import convert_to_corpus, list_sources, write_corpus


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Конвертеры входа → JSON-корпус VU–TT–TH (C1). "
            "Алгоритмы сопоставления не вызываются."
        )
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        help=(
            "Входной файл (JSON / CSV / HTML ScanOVAL / OVAL XML / "
            "thrlist / vulxml / vullist)"
        ),
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Куда записать JSON (по умолчанию — stdout)",
    )
    parser.add_argument(
        "--detect",
        action="store_true",
        help="Только определить формат файла и выйти",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        dest="list_sources",
        help="Таблица «источник → конвертер → корпус» (C7)",
    )
    parser.add_argument(
        "--entity",
        default=None,
        help="Для частичных JSON/CSV: VU / TH / TT",
    )
    parser.add_argument(
        "--corpus",
        action="store_true",
        help=(
            "Полный корпус (+ thrlist + tactics): ScanOVAL / OVAL / vulxml / "
            "vullist или частичный CSV·JSON (C4)"
        ),
    )
    parser.add_argument(
        "--thrlist",
        type=Path,
        default=None,
        help="Путь к thrlist.xlsx (для --corpus)",
    )
    parser.add_argument(
        "--tactics",
        type=Path,
        default=None,
        help="Путь к tactics.json (для --corpus)",
    )
    parser.add_argument(
        "--threat-limit",
        type=int,
        default=None,
        help="Лимит угроз из thrlist при --corpus",
    )
    parser.add_argument(
        "--risk",
        default=None,
        help="Фильтр риска ScanOVAL/OVAL (например critical,high)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Лимит записей (ScanOVAL/OVAL top-N / выборка vulxml|vullist)",
    )
    parser.add_argument(
        "--enrich-bdu",
        action="store_true",
        help="Обогатить VU ScanOVAL/OVAL из локального БДУ",
    )
    parser.add_argument(
        "--no-dedup",
        action="store_true",
        help="Не дедуплицировать BDU в ScanOVAL/OVAL",
    )
    args = parser.parse_args(argv)

    if args.list_sources:
        rows = list_sources()
        print(
            f"{'Источник':<28} {'Формат':<26} {'Статус':<12} "
            f"{'→ корпус':<36} Конвертер"
        )
        print("-" * 130)
        for row in rows:
            print(
                f"{row['source']:<28} {row['format']:<26} "
                f"{row['status']:<12} {row.get('corpus', '—'):<36} "
                f"{row['converter']}"
            )
        return 0

    if args.path is None:
        parser.error("Укажите path или --list")

    if not args.path.exists():
        print(f"Ошибка: файл не найден: {args.path}", file=sys.stderr)
        return 1

    if args.detect:
        kind = detect_source_kind(args.path, entity_hint=args.entity)
        print(f"{kind.value}\t{describe_source_kind(kind)}\t{args.path}")
        return 0

    try:
        corpus = convert_to_corpus(
            args.path,
            entity_kind=args.entity,
            as_full_corpus=args.corpus,
            risk_filter=args.risk,
            limit=args.limit,
            dedup=not args.no_dedup,
            enrich_bdu=args.enrich_bdu,
            thrlist=args.thrlist,
            tactics_path=args.tactics,
            threat_limit=args.threat_limit,
        )
    except NotImplementedError as exc:
        print(f"Ещё не реализовано: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    meta = corpus.get("meta") or {}
    summary = (
        f"VU={meta.get('vulnerabilities_count', len(corpus.get('vulnerabilities') or []))}  "
        f"TH={meta.get('threats_count', len(corpus.get('threats') or []))}  "
        f"TT={meta.get('tactics_count', len(corpus.get('tactics') or []))}"
    )

    if args.out:
        written = write_corpus(corpus, args.out)
        print(summary)
        print(f"Корпус: {written}")
    else:
        print(summary, file=sys.stderr)
        json.dump(corpus, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
