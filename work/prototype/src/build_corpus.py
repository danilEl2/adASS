"""C4: частичные CSV/JSON выгрузки → полный JSON-корпус VU–TT–TH.

Дополняет недостающие стороны из локальных ``thrlist.xlsx`` (угрозы УБИ;
если файла по умолчанию нет — из ``data/bdu_corpus.json``)
и ``data/tactics.json`` (Приложение 11). Алгоритмы preprocess / vectorize /
similarity / graph_builder не вызываются — только нормализация в контракт корпуса.

Примеры::

  python -m src.build_corpus --vu data/fixtures/vu_partial.csv --out out/partial_corpus.json
  python -m src.build_corpus --vu vu.json --th th.csv --out out/corpus.json
  python -m src.converters vu.csv --entity VU --corpus --out out/corpus.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from .converters.contract import (
    assemble_corpus,
    is_full_corpus,
    normalize_entities,
    resolve_entity_key,
)
from .converters.detect import SourceKind, detect_source_kind
from .converters.partial import load_entity_csv, load_partial_json
from .host_sanitize import portable_path, sanitize_corpus_payload
from .import_bdu import (
    BUNDLED_THREAT_CORPUS,
    DEFAULT_TACTICS,
    DEFAULT_THRLIST,
    load_techniques_for_corpus,
    load_threats_or_bundled,
)

PROTO = Path(__file__).resolve().parents[1]


def _path_str(path: Path) -> str:
    return portable_path(path) or Path(path).name


def load_partial_side(path: Path, entity_kind: str) -> list[dict[str, Any]]:
    """Загрузить один список VU/TH/TT из CSV или JSON."""
    path = Path(path)
    key = resolve_entity_key(entity_kind)
    kind = detect_source_kind(path, entity_hint=entity_kind)

    if kind == SourceKind.CSV_PARTIAL or path.suffix.lower() == ".csv":
        return load_entity_csv(path)

    if kind == SourceKind.JSON_CORPUS:
        data = json.loads(path.read_text(encoding="utf-8"))
        items = data.get(key) or []
        if not isinstance(items, list) or not items:
            raise ValueError(
                f"В JSON-корпусе пустое или отсутствующее поле {key!r}: {path.name}"
            )
        return normalize_entities(items)

    if kind == SourceKind.JSON_PARTIAL or path.suffix.lower() == ".json":
        return load_partial_json(path, key)

    raise ValueError(
        f"C4 ожидает CSV или JSON частичную выгрузку, получено: {path.name} "
        f"({kind.value}). Для thrlist/vulxml/ScanOVAL используйте "
        "python -m src.converters … --corpus."
    )


def infer_entity_kind(path: Path, *, hint: str | None = None) -> str:
    """Угадать VU/TH/TT для частичного файла (или вернуть hint)."""
    if hint:
        return resolve_entity_key(hint)

    path = Path(path)
    kind = detect_source_kind(path)
    if kind == SourceKind.CSV_PARTIAL or path.suffix.lower() == ".csv":
        # CSV без подсказки: по умолчанию VU (типичный вход мониторинга).
        return "vulnerabilities"

    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            raise ValueError(
                "Корневой JSON-массив: укажите --entity VU|TH|TT "
                f"(файл: {path.name})"
            )
        if isinstance(data, dict):
            present = [
                key
                for key in ("vulnerabilities", "threats", "tactics")
                if isinstance(data.get(key), list) and data[key]
            ]
            if len(present) == 1:
                return present[0]
            if len(present) > 1:
                raise ValueError(
                    "В JSON несколько списков сущностей — укажите --entity "
                    f"или передайте файл как полный корпус ({path.name})"
                )
        raise ValueError(
            f"Не удалось определить тип сущности для {path.name}; "
            "укажите --entity VU|TH|TT"
        )

    raise ValueError(f"Не удалось определить тип сущности для {path.name}")


def build_corpus_from_partials(
    *,
    vulnerabilities: Sequence[Mapping[str, Any]] | None = None,
    threats: Sequence[Mapping[str, Any]] | None = None,
    tactics: Sequence[Mapping[str, Any]] | None = None,
    vu_path: Path | None = None,
    th_path: Path | None = None,
    tt_path: Path | None = None,
    thrlist: Path | None = None,
    tactics_path: Path | None = None,
    fill_threats: bool = True,
    fill_tactics: bool = True,
    threat_limit: int | None = None,
    published_only: bool = True,
    expert_links: Sequence[Mapping[str, Any]] | None = None,
    meta: Mapping[str, Any] | None = None,
    require_vulnerabilities: bool = True,
) -> dict[str, Any]:
    """Собрать полный корпус из готовых списков и/или частичных файлов.

    Недостающие TH → ``thrlist.xlsx``, недостающие TT → ``tactics.json``.
    """
    thrlist = Path(thrlist) if thrlist else DEFAULT_THRLIST
    tactics_path = Path(tactics_path) if tactics_path else DEFAULT_TACTICS

    vulns = normalize_entities(vulnerabilities) if vulnerabilities else []
    ths = normalize_entities(threats) if threats else []
    tts = normalize_entities(tactics) if tactics else []
    sources: list[str] = []

    if vu_path is not None:
        vulns = load_partial_side(Path(vu_path), "vulnerabilities")
        sources.append(f"vu:{Path(vu_path).name}")
    if th_path is not None:
        ths = load_partial_side(Path(th_path), "threats")
        sources.append(f"th:{Path(th_path).name}")
    if tt_path is not None:
        tts = load_partial_side(Path(tt_path), "tactics")
        sources.append(f"tt:{Path(tt_path).name}")

    filled_th = False
    filled_tt = False
    th_origin: str | None = None

    if not ths and fill_threats:
        ths, th_origin = load_threats_or_bundled(
            thrlist, limit=threat_limit, published_only=published_only
        )
        filled_th = True
        sources.append("th:thrlist" if th_origin == "thrlist" else "th:bdu_corpus")

    if not tts and fill_tactics:
        if not tactics_path.is_file():
            raise FileNotFoundError(
                f"Нет tactics.json для дополнения ТТ: {tactics_path}. "
                "Укажите --tactics или соберите data/tactics.json "
                "(extract_prilozhenie11.py)."
            )
        tts = load_techniques_for_corpus(tactics_path)
        filled_tt = True
        sources.append("tt:techniques")

    if require_vulnerabilities and not vulns:
        raise ValueError(
            "Для полного корпуса нужна хотя бы одна уязвимость (VU): "
            "укажите --vu / частичный CSV·JSON с VU или список vulnerabilities."
        )
    if not ths:
        raise ValueError(
            "Список угроз (TH) пуст: укажите --th или включите дополнение "
            "из thrlist (--fill-threats / без --no-fill-threats)."
        )
    if not tts:
        raise ValueError(
            "Список тактик (TT) пуст: укажите --tt или включите дополнение "
            "из tactics.json (--fill-tactics / без --no-fill-tactics)."
        )

    out_meta: dict[str, Any] = dict(meta or {})
    out_meta.setdefault(
        "description",
        "Корпус VU–TT–TH из частичных CSV/JSON + thrlist + tactics "
        "(C4). Готов для src.cli / gui.main.",
    )
    out_meta["source"] = "partial_csv_json+thrlist+tactics"
    if sources:
        out_meta["partial_sources"] = sources
    if filled_th:
        out_meta["threat_limit"] = threat_limit
        out_meta["threats_origin"] = th_origin
        if th_origin == "bdu_corpus":
            out_meta["source"] = "partial_csv_json+bdu_corpus+tactics"
            out_meta["description"] = (
                "Корпус VU–TT–TH из частичных CSV/JSON + угрозы "
                "data/bdu_corpus.json + tactics (C4). thrlist.xlsx не найден."
            )
            out_meta["source_thrlist"] = _path_str(BUNDLED_THREAT_CORPUS)
            out_meta["thrlist_missing"] = _path_str(thrlist)
            out_meta["filled_threats_from_thrlist"] = False
        else:
            out_meta["source_thrlist"] = _path_str(thrlist)
            out_meta["filled_threats_from_thrlist"] = True
    if filled_tt:
        out_meta["source_tactics"] = _path_str(tactics_path)
        out_meta["filled_tactics_from_prilozhenie11"] = True
    if vu_path is not None:
        out_meta["source_vu_partial"] = _path_str(Path(vu_path))
    if th_path is not None:
        out_meta["source_th_partial"] = _path_str(Path(th_path))
    if tt_path is not None:
        out_meta["source_tt_partial"] = _path_str(Path(tt_path))
    out_meta.setdefault(
        "note",
        "expert_links пуст, если не переданы: для метрик Acc/P/R/F1 нужна "
        "экспертная разметка (sample_corpus.json / extended_corpus.json)",
    )

    return assemble_corpus(
        vulnerabilities=vulns,
        threats=ths,
        tactics=tts,
        expert_links=expert_links or [],
        meta=out_meta,
        normalize=False,
    )


def build_from_partial_file(
    path: Path,
    *,
    entity_kind: str | None = None,
    base_corpus: Mapping[str, Any] | None = None,
    thrlist: Path | None = None,
    tactics_path: Path | None = None,
    fill_threats: bool = True,
    fill_tactics: bool = True,
    threat_limit: int | None = None,
    published_only: bool = True,
) -> dict[str, Any]:
    """Один частичный CSV/JSON → полный корпус (недостающие стороны из БДУ/прил. 11)."""
    path = Path(path)
    kind = detect_source_kind(path, entity_hint=entity_kind)

    if kind == SourceKind.JSON_CORPUS and is_full_corpus(
        json.loads(path.read_text(encoding="utf-8"))
    ):
        from .pipeline import load_corpus

        return load_corpus(path)

    key = infer_entity_kind(path, hint=entity_kind)
    items = load_partial_side(path, key)

    vulns = list((base_corpus or {}).get("vulnerabilities") or [])
    ths = list((base_corpus or {}).get("threats") or [])
    tts = list((base_corpus or {}).get("tactics") or [])
    links = list((base_corpus or {}).get("expert_links") or [])
    base_meta = dict((base_corpus or {}).get("meta") or {})

    if key == "vulnerabilities":
        vulns = items
    elif key == "threats":
        ths = items
    else:
        tts = items

    return build_corpus_from_partials(
        vulnerabilities=vulns,
        threats=ths,
        tactics=tts,
        thrlist=thrlist,
        tactics_path=tactics_path,
        fill_threats=fill_threats,
        fill_tactics=fill_tactics,
        threat_limit=threat_limit,
        published_only=published_only,
        expert_links=links,
        meta={
            **base_meta,
            "primary_partial": _path_str(path),
            "primary_entity": key,
        },
        require_vulnerabilities=True,
    )


def write_corpus(corpus: dict[str, Any], out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    corpus = sanitize_corpus_payload(corpus)
    out.write_text(
        json.dumps(corpus, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return out.resolve()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "C4: частичные CSV/JSON (VU/TH/TT) → полный корпус "
            "(+ thrlist + tactics.json). Сопоставление не запускается."
        )
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=None,
        help="Один частичный файл (CSV/JSON); тип — --entity или авто",
    )
    parser.add_argument(
        "--vu",
        type=Path,
        default=None,
        help="Частичная выгрузка уязвимостей (CSV/JSON)",
    )
    parser.add_argument(
        "--th",
        type=Path,
        default=None,
        help="Частичная выгрузка угроз (CSV/JSON); иначе — thrlist",
    )
    parser.add_argument(
        "--tt",
        type=Path,
        default=None,
        help="Частичная выгрузка тактик (CSV/JSON); иначе — tactics.json",
    )
    parser.add_argument(
        "--entity",
        default=None,
        help="Для одиночного path: VU / TH / TT",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Куда записать JSON-корпус",
    )
    parser.add_argument("--thrlist", type=Path, default=DEFAULT_THRLIST)
    parser.add_argument("--tactics", type=Path, default=DEFAULT_TACTICS)
    parser.add_argument(
        "--threat-limit",
        type=int,
        default=None,
        help="Лимит угроз из thrlist (по умолчанию — все опубликованные)",
    )
    parser.add_argument(
        "--no-fill-threats",
        action="store_true",
        help="Не подставлять TH из thrlist (нужен --th)",
    )
    parser.add_argument(
        "--no-fill-tactics",
        action="store_true",
        help="Не подставлять TT из tactics.json (нужен --tt)",
    )
    parser.add_argument(
        "--no-published-only",
        action="store_true",
        help="В thrlist брать и неопубликованные угрозы",
    )
    args = parser.parse_args(argv)

    fill_threats = not args.no_fill_threats
    fill_tactics = not args.no_fill_tactics

    try:
        if args.vu or args.th or args.tt:
            if args.path is not None:
                parser.error("Укажите либо path, либо --vu/--th/--tt, не оба сразу")
            corpus = build_corpus_from_partials(
                vu_path=args.vu,
                th_path=args.th,
                tt_path=args.tt,
                thrlist=args.thrlist,
                tactics_path=args.tactics,
                fill_threats=fill_threats,
                fill_tactics=fill_tactics,
                threat_limit=args.threat_limit,
                published_only=not args.no_published_only,
            )
        elif args.path is not None:
            corpus = build_from_partial_file(
                args.path,
                entity_kind=args.entity,
                thrlist=args.thrlist,
                tactics_path=args.tactics,
                fill_threats=fill_threats,
                fill_tactics=fill_tactics,
                threat_limit=args.threat_limit,
                published_only=not args.no_published_only,
            )
        else:
            parser.error("Укажите path или --vu / --th / --tt")
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    written = write_corpus(corpus, args.out)
    meta = corpus.get("meta") or {}
    print(
        f"VU={meta.get('vulnerabilities_count')}  "
        f"TH={meta.get('threats_count')}  "
        f"TT={meta.get('tactics_count')}"
    )
    print(f"Корпус: {written}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
