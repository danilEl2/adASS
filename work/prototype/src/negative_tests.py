"""Негативное тестирование прототипа (чеклист Ады, блок 8) + ScanOVAL (S7) + OVAL (C6)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Callable, List, Tuple

from .converters import (
    SourceKind,
    assemble_corpus,
    convert_to_corpus,
    detect_source_kind,
    normalize_entity,
)
from .converters.partial import load_entity_csv
from .import_oval import looks_like_oval_xml, parse_oval
from .import_scanoval import (
    looks_like_scanoval_html,
    parse_risk_filter,
    parse_scanoval,
)
from .pipeline import load_corpus, run_pipeline


Case = Tuple[str, Callable[[], None]]

FIXTURE_HTML = (
    Path(__file__).resolve().parents[1] / "data" / "fixtures" / "scanoval_mini.html"
)
FIXTURE_VULXML = (
    Path(__file__).resolve().parents[1] / "data" / "fixtures" / "vulxml_mini.xml"
)
FIXTURE_VU_CSV = (
    Path(__file__).resolve().parents[1] / "data" / "fixtures" / "vu_partial.csv"
)
FIXTURE_VU_JSON = (
    Path(__file__).resolve().parents[1] / "data" / "fixtures" / "vu_partial.json"
)
FIXTURE_OVAL_DEF = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "fixtures"
    / "oval_definitions_mini.xml"
)
FIXTURE_OVAL_RES = (
    Path(__file__).resolve().parents[1] / "data" / "fixtures" / "oval_results_mini.xml"
)


def _expect_error(fn: Callable[[], None], exc_types: tuple) -> str:
    try:
        fn()
    except exc_types as exc:
        return f"OK — {type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001
        return f"FAIL — неожиданное {type(exc).__name__}: {exc}"
    return "FAIL — ошибка не выброшена"


def _expect_ok(fn: Callable[[], None], detail: str = "") -> str:
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        return f"FAIL — {type(exc).__name__}: {exc}"
    return f"OK{(' — ' + detail) if detail else ''}"


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _run_converter_cases(lines: List[str], tmp_path: Path) -> None:
    """C1: единый слой converters → контракт корпуса."""
    lines.append("")
    lines.append("## Конвертеры (C1)")
    lines.append("")

    def _assemble_ok() -> None:
        corpus = assemble_corpus(
            vulnerabilities=[{"id": "V1", "name": "a", "text": "уязвимость"}],
            threats=[{"id": "T1", "description": "угроза"}],
            tactics=[{"id": "TT1", "name": "т", "text": "тактика"}],
            source="test",
        )
        _assert(corpus["meta"]["vulnerabilities_count"] == 1, "VU count")
        _assert(corpus["threats"][0]["text"] == "угроза", "text from description")
        _assert(corpus["threats"][0]["name"] == "T1", "name fallback to id")

    lines.append("- assemble_corpus: " + _expect_ok(_assemble_ok, "счётчики/нормализация"))

    def _normalize_bad() -> None:
        normalize_entity({"name": "без id"})

    lines.append(
        "- normalize без id: "
        + _expect_error(_normalize_bad, (ValueError,))
    )

    sample = Path(__file__).resolve().parents[1] / "data" / "sample_corpus.json"
    lines.append(
        "- detect sample_corpus: "
        + _expect_ok(
            lambda: _assert(
                detect_source_kind(sample) == SourceKind.JSON_CORPUS,
                f"ожидался json_corpus, получено {detect_source_kind(sample)}",
            ),
            "json_corpus",
        )
    )

    csv_path = tmp_path / "vu.csv"
    csv_path.write_text("id,name,text\nV9,n,t\n", encoding="utf-8")
    lines.append(
        "- CSV partial → корпус: "
        + _expect_ok(
            lambda: _assert(
                convert_to_corpus(csv_path, entity_kind="VU")["vulnerabilities"][0][
                    "id"
                ]
                == "V9",
                "ожидался V9",
            ),
            "V9",
        )
    )
    lines.append(
        "- CSV без entity_kind: "
        + _expect_error(
            lambda: convert_to_corpus(csv_path),
            (ValueError,),
        )
    )
    lines.append(
        "- CSV load_entity_csv: "
        + _expect_ok(
            lambda: _assert(load_entity_csv(csv_path)[0]["id"] == "V9", "V9"),
            "1 запись",
        )
    )

    if FIXTURE_HTML.is_file():
        lines.append(
            "- detect scanoval fixture: "
            + _expect_ok(
                lambda: _assert(
                    detect_source_kind(FIXTURE_HTML) == SourceKind.SCANOVAL_HTML,
                    "ожидался scanoval_html",
                ),
                "scanoval_html",
            )
        )
        lines.append(
            "- convert ScanOVAL fixture → VU: "
            + _expect_ok(
                lambda: _assert(
                    len(
                        convert_to_corpus(FIXTURE_HTML).get("vulnerabilities") or []
                    )
                    >= 1,
                    "пустой VU",
                ),
                "VU>0",
            )
        )

    vullist = (
        Path(__file__).resolve().parents[3] / "input" / "bdu" / "vullist.xlsx"
    )
    if vullist.is_file():
        lines.append(
            "- detect vullist.xlsx: "
            + _expect_ok(
                lambda: _assert(
                    detect_source_kind(vullist) == SourceKind.VULLIST_XLSX,
                    f"ожидался vullist_xlsx, получено {detect_source_kind(vullist)}",
                ),
                "vullist_xlsx",
            )
        )
        lines.append(
            "- convert vullist → VU (limit=3, no demo): "
            + _expect_ok(
                lambda: _assert(
                    len(
                        convert_to_corpus(
                            vullist, limit=3, include_demo=False
                        ).get("vulnerabilities")
                        or []
                    )
                    == 3,
                    "ожидалось ровно 3 VU",
                ),
                "3 VU",
            )
        )
    else:
        lines.append(f"- convert vullist.xlsx: SKIP — нет файла {vullist}")

    # C3: мини-фикстура vulxml → VU (без полного дампа БДУ).
    if FIXTURE_VULXML.is_file():
        lines.append(
            "- detect vulxml fixture: "
            + _expect_ok(
                lambda: _assert(
                    detect_source_kind(FIXTURE_VULXML) == SourceKind.VULXML,
                    f"ожидался vulxml, получено {detect_source_kind(FIXTURE_VULXML)}",
                ),
                "vulxml",
            )
        )
        lines.append(
            "- convert vulxml fixture → VU (limit=2, no demo): "
            + _expect_ok(
                lambda: _assert(
                    len(
                        convert_to_corpus(
                            FIXTURE_VULXML, limit=2, include_demo=False
                        ).get("vulnerabilities")
                        or []
                    )
                    == 2,
                    "ожидалось ровно 2 VU",
                ),
                "2 VU",
            )
        )
        lines.append(
            "- convert vulxml fixture ids: "
            + _expect_ok(
                lambda: _assert(
                    {
                        r["id"]
                        for r in (
                            convert_to_corpus(
                                FIXTURE_VULXML, limit=2, include_demo=False
                            ).get("vulnerabilities")
                            or []
                        )
                    }
                    == {"BDU:2099-00001", "BDU:2099-00002"},
                    "не те BDU-ID",
                ),
                "BDU:2099-00001/2",
            )
        )
    else:
        lines.append(f"- convert vulxml fixture: SKIP — нет файла {FIXTURE_VULXML}")

    # C6: OVAL definitions / results → VU.
    if FIXTURE_OVAL_DEF.is_file():
        lines.append(
            "- detect OVAL definitions fixture: "
            + _expect_ok(
                lambda: _assert(
                    detect_source_kind(FIXTURE_OVAL_DEF) == SourceKind.OVAL_XML,
                    f"ожидался oval_xml, получено {detect_source_kind(FIXTURE_OVAL_DEF)}",
                ),
                "oval_xml",
            )
        )
        lines.append(
            "- convert OVAL definitions → VU (2 vuln, skip inventory): "
            + _expect_ok(
                lambda: _assert(
                    {
                        r["id"]
                        for r in (
                            convert_to_corpus(FIXTURE_OVAL_DEF).get(
                                "vulnerabilities"
                            )
                            or []
                        )
                    }
                    == {"BDU:2099-10001", "BDU:2099-10002"},
                    "не те BDU-ID / inventory не отфильтрован",
                ),
                "BDU:2099-10001/2",
            )
        )
        lines.append(
            "- OVAL definitions risk=critical → 1 VU: "
            + _expect_ok(
                lambda: _assert(
                    len(
                        convert_to_corpus(
                            FIXTURE_OVAL_DEF, risk_filter="critical"
                        ).get("vulnerabilities")
                        or []
                    )
                    == 1,
                    "ожидалась 1 VU (Critical)",
                ),
                "1 VU",
            )
        )
    else:
        lines.append(
            f"- convert OVAL definitions: SKIP — нет файла {FIXTURE_OVAL_DEF}"
        )

    if FIXTURE_OVAL_RES.is_file():
        lines.append(
            "- detect OVAL results fixture: "
            + _expect_ok(
                lambda: _assert(
                    detect_source_kind(FIXTURE_OVAL_RES) == SourceKind.OVAL_XML,
                    "ожидался oval_xml",
                ),
                "oval_xml",
            )
        )
        lines.append(
            "- convert OVAL results (only true) → 1 VU: "
            + _expect_ok(
                lambda: _assert(
                    [
                        r["id"]
                        for r in (
                            convert_to_corpus(FIXTURE_OVAL_RES).get(
                                "vulnerabilities"
                            )
                            or []
                        )
                    ]
                    == ["BDU:2099-20001"],
                    "ожидался только BDU:2099-20001 (result=true)",
                ),
                "BDU:2099-20001",
            )
        )
    else:
        lines.append(
            f"- convert OVAL results: SKIP — нет файла {FIXTURE_OVAL_RES}"
        )

    # C4: частичный CSV/JSON VU → полный корпус (+ thrlist + tactics).
    from .build_corpus import build_from_partial_file
    from .import_bdu import DEFAULT_TACTICS, DEFAULT_THRLIST

    thrlist_ok = DEFAULT_THRLIST.is_file() and DEFAULT_TACTICS.is_file()
    if FIXTURE_VU_CSV.is_file() and thrlist_ok:
        def _c4_csv() -> None:
            corpus = build_from_partial_file(
                FIXTURE_VU_CSV,
                entity_kind="VU",
                threat_limit=5,
            )
            _assert(len(corpus["vulnerabilities"]) == 2, "ожидалось 2 VU")
            _assert(len(corpus["threats"]) == 5, "ожидалось 5 TH (threat_limit)")
            _assert(len(corpus["tactics"]) >= 1, "ожидались TT из tactics.json")
            _assert(
                corpus["meta"].get("source") == "partial_csv_json+thrlist+tactics",
                "неверный source meta",
            )

        lines.append(
            "- C4 CSV → полный корпус (threat_limit=5): "
            + _expect_ok(_c4_csv, "2 VU / 5 TH / TT>0")
        )
        lines.append(
            "- C4 converters --corpus CSV: "
            + _expect_ok(
                lambda: _assert(
                    len(
                        convert_to_corpus(
                            FIXTURE_VU_CSV,
                            entity_kind="VU",
                            as_full_corpus=True,
                            threat_limit=3,
                        ).get("threats")
                        or []
                    )
                    == 3,
                    "ожидалось 3 TH",
                ),
                "3 TH",
            )
        )
    elif FIXTURE_VU_CSV.is_file():
        lines.append(
            f"- C4 CSV → корпус: SKIP — нет thrlist/tactics "
            f"({DEFAULT_THRLIST.name} / {DEFAULT_TACTICS.name})"
        )
    else:
        lines.append(f"- C4 CSV fixture: SKIP — нет файла {FIXTURE_VU_CSV}")

    if FIXTURE_VU_JSON.is_file() and thrlist_ok:
        lines.append(
            "- C4 JSON partial → корпус (авто entity): "
            + _expect_ok(
                lambda: _assert(
                    len(
                        build_from_partial_file(
                            FIXTURE_VU_JSON, threat_limit=2
                        ).get("vulnerabilities")
                        or []
                    )
                    == 2,
                    "ожидалось 2 VU",
                ),
                "2 VU",
            )
        )
        th_only = tmp_path / "th_only.csv"
        th_only.write_text(
            "id,name,text\nUBI.001,t,угроза\n", encoding="utf-8"
        )
        lines.append(
            "- C4 TH-only без VU: "
            + _expect_error(
                lambda: build_from_partial_file(th_only, entity_kind="TH"),
                (ValueError,),
            )
        )
    elif FIXTURE_VU_JSON.is_file():
        lines.append("- C4 JSON partial: SKIP — нет thrlist/tactics")


def _run_oval_cases(lines: List[str], tmp_path: Path) -> None:
    """C6: фикстуры OVAL definitions/results + негатив парсера."""
    lines.append("")
    lines.append("## OVAL (C6)")
    lines.append("")

    if not FIXTURE_OVAL_DEF.is_file():
        lines.append(f"- фикстура definitions: FAIL — нет файла {FIXTURE_OVAL_DEF}")
        return

    lines.append(
        "- looks_like_oval definitions: "
        + _expect_ok(
            lambda: _assert(
                looks_like_oval_xml(FIXTURE_OVAL_DEF), "looks_like=False"
            ),
            "True",
        )
    )
    lines.append(
        "- vulxml не похож на OVAL: "
        + _expect_ok(
            lambda: _assert(
                not looks_like_oval_xml(FIXTURE_VULXML)
                if FIXTURE_VULXML.is_file()
                else True,
                "vulxml ошибочно детектится как OVAL",
            ),
            "не OVAL",
        )
    )

    missing = tmp_path / "no_such_oval.xml"
    lines.append(
        "- OVAL файл не найден: "
        + _expect_error(lambda: parse_oval(missing), (FileNotFoundError,))
    )

    junk = tmp_path / "not_oval.xml"
    junk.write_text("<root><item>x</item></root>\n", encoding="utf-8")
    lines.append(
        "- XML без OVAL: "
        + _expect_error(lambda: parse_oval(junk), (ValueError,))
    )

    def _defs_happy() -> None:
        payload = parse_oval(FIXTURE_OVAL_DEF)
        ids = {v["id"] for v in payload["vulnerabilities"]}
        _assert(ids == {"BDU:2099-10001", "BDU:2099-10002"}, "ids")
        _assert(payload["meta"].get("oval_flavor") == "definitions", "flavor")
        risks = {v.get("risk") for v in payload["vulnerabilities"]}
        _assert("Высокий" in risks and "Критический" in risks, "risk mapping")

    lines.append(
        "- definitions happy path: "
        + _expect_ok(_defs_happy, "2 VU, risk High/Critical")
    )

    if FIXTURE_OVAL_RES.is_file():

        def _res_happy() -> None:
            payload = parse_oval(FIXTURE_OVAL_RES)
            _assert(len(payload["vulnerabilities"]) == 1, "only true")
            _assert(
                payload["vulnerabilities"][0]["id"] == "BDU:2099-20001", "id"
            )
            _assert(payload["meta"].get("oval_flavor") == "results", "flavor")

        lines.append(
            "- results only_true: " + _expect_ok(_res_happy, "1 VU true")
        )

        def _res_all() -> None:
            payload = parse_oval(FIXTURE_OVAL_RES, only_true=False)
            _assert(len(payload["vulnerabilities"]) == 2, "true+false")

        lines.append(
            "- results --all-results: " + _expect_ok(_res_all, "2 VU")
        )
    else:
        lines.append(f"- results fixture: SKIP — нет {FIXTURE_OVAL_RES}")


def _run_scanoval_cases(lines: List[str], tmp_path: Path) -> None:
    """S7: фикстура HTML + негатив/регрессия парсера ScanOVAL."""
    lines.append("")
    lines.append("## ScanOVAL (S7)")
    lines.append("")

    if not FIXTURE_HTML.is_file():
        lines.append(
            f"- фикстура HTML: FAIL — нет файла {FIXTURE_HTML}"
        )
        return

    lines.append(
        "- автодетект фикстуры: "
        + _expect_ok(
            lambda: _assert(
                looks_like_scanoval_html(FIXTURE_HTML),
                "looks_like_scanoval_html=False",
            ),
            "looks_like_scanoval_html=True",
        )
    )

    lines.append(
        "- HTML без маркеров ScanOVAL: "
        + _expect_ok(
            lambda: _assert(
                not looks_like_scanoval_html(
                    "<html><body><p>просто страница</p></body></html>"
                ),
                "ложное срабатывание автодетекта",
            ),
            "False",
        )
    )

    missing = tmp_path / "no_such_scanoval.html"
    lines.append(
        "- ScanOVAL файл не найден: "
        + _expect_error(lambda: parse_scanoval(missing), (FileNotFoundError,))
    )

    empty_html = tmp_path / "empty_scanoval.html"
    empty_html.write_text("", encoding="utf-8")
    lines.append(
        "- пустой HTML (0 VU, без аварии): "
        + _expect_ok(
            lambda: _assert(
                len(parse_scanoval(empty_html)["vulnerabilities"]) == 0,
                "ожидалось 0 VU",
            ),
            "0 VU",
        )
    )

    junk = tmp_path / "junk.html"
    junk.write_text(
        "<html><body><h1>не отчёт</h1><p>BDU:1999-00001 без таблицы</p></body></html>",
        encoding="utf-8",
    )
    lines.append(
        "- не-ScanOVAL HTML (0 VU): "
        + _expect_ok(
            lambda: _assert(
                len(parse_scanoval(junk)["vulnerabilities"]) == 0,
                "ожидалось 0 VU",
            ),
            "0 VU",
        )
    )

    lines.append(
        "- неизвестный --risk: "
        + _expect_error(
            lambda: parse_risk_filter("critical,ultra"),
            (ValueError,),
        )
    )

    def _fixture_happy() -> None:
        payload = parse_scanoval(FIXTURE_HTML)
        vulns = payload["vulnerabilities"]
        meta = payload["meta"]
        if len(vulns) != 2:
            raise AssertionError(f"ожидалось 2 VU после дедупа, получено {len(vulns)}")
        ids = {v["id"] for v in vulns}
        if ids != {"BDU:2025-00362", "BDU:2025-03738"}:
            raise AssertionError(f"неожиданные id: {ids}")
        by_id = {v["id"]: v for v in vulns}
        v362 = by_id["BDU:2025-00362"]
        cpes = set(v362.get("cpe") or [])
        if len(cpes) < 2:
            raise AssertionError(f"дедуп должен склеить CPE, получено: {cpes}")
        if "CVE-2025-21178" not in (v362.get("cve") or []):
            raise AssertionError("из карточки ожидался CVE-2025-21178")
        if meta.get("report_id") != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee":
            raise AssertionError(f"report_id={meta.get('report_id')!r}")
        if meta.get("scan_date") != "2026-11-17":
            raise AssertionError(f"scan_date={meta.get('scan_date')!r}")
        if v362.get("report_id") != meta.get("report_id"):
            raise AssertionError("report_id не проставлен на VU")
        if v362.get("risk") != "Критический":
            raise AssertionError(f"risk 00362={v362.get('risk')!r}")
        if by_id["BDU:2025-03738"].get("risk") != "Высокий":
            raise AssertionError("risk 03738 ожидался Высокий")

    lines.append(
        "- фикстура: дедуп + meta + CVE: "
        + _expect_ok(_fixture_happy, "2 VU, 2 CPE, report_id/scan_date")
    )

    def _fixture_risk_filter() -> None:
        payload = parse_scanoval(FIXTURE_HTML, risk_filter="critical")
        vulns = payload["vulnerabilities"]
        if len(vulns) != 1 or vulns[0]["id"] != "BDU:2025-00362":
            raise AssertionError(f"фильтр critical → { [v['id'] for v in vulns] }")

    lines.append(
        "- фикстура: фильтр risk=critical: "
        + _expect_ok(_fixture_risk_filter, "1 VU")
    )

    def _fixture_limit() -> None:
        payload = parse_scanoval(FIXTURE_HTML, limit=1)
        vulns = payload["vulnerabilities"]
        if len(vulns) != 1:
            raise AssertionError(f"limit=1 → {len(vulns)} VU")
        # Top-N по риску: критический выше высокого.
        if vulns[0]["id"] != "BDU:2025-00362":
            raise AssertionError(f"ожидался критический первым, получено {vulns[0]['id']}")

    lines.append(
        "- фикстура: top-N limit=1: "
        + _expect_ok(_fixture_limit, "критический")
    )

    def _fixture_no_dedup() -> None:
        payload = parse_scanoval(FIXTURE_HTML, dedup=False)
        if len(payload["vulnerabilities"]) != 3:
            raise AssertionError(
                f"без дедупа ожидалось 3 строки, получено "
                f"{len(payload['vulnerabilities'])}"
            )

    lines.append(
        "- фикстура: --no-dedup (3 строки): "
        + _expect_ok(_fixture_no_dedup, "3 VU")
    )

    # Нет input/bdu/thrlist.xlsx (выгрузка без input/) — угрозы из bdu_corpus.json.
    def _thrlist_fallback() -> None:
        from openpyxl import Workbook

        from . import import_bdu

        from .build_corpus import build_corpus_from_partials
        from .import_bdu import (
            BUNDLED_THREAT_CORPUS,
            DEFAULT_TACTICS,
            load_threats_or_bundled,
        )
        from .import_scanoval import build_scanoval_corpus

        _assert(BUNDLED_THREAT_CORPUS.is_file(), "нет data/bdu_corpus.json")
        _assert(DEFAULT_TACTICS.is_file(), "нет data/tactics.json")

        xlsx = tmp_path / "mini_thrlist.xlsx"
        wb = Workbook()
        ws = wb.active
        ws.append(["id"])
        ws.append(["id"])
        ws.append([7, "Угроза из xlsx", "Текст из xlsx"])
        wb.save(xlsx)
        wb.close()

        got, origin = load_threats_or_bundled(xlsx, default_path=xlsx)
        _assert(origin == "thrlist", origin)
        _assert(got[0]["id"] == "UBI.007", got[0]["id"])

        vu = {
            "meta": {"source": "scanoval_html", "report_id": "fallback-test"},
            "vulnerabilities": [
                {"id": "BDU:2099-00001", "name": "n", "text": "t"}
            ],
        }
        direct = build_scanoval_corpus(
            vu, thrlist=xlsx, tactics_path=DEFAULT_TACTICS
        )
        _assert(direct["meta"].get("threats_origin") == "thrlist", "xlsx не в приоритете")
        _assert(
            direct["meta"].get("source") == "scanoval_html+thrlist+tactics",
            direct["meta"].get("source"),
        )
        _assert("scanoval" in str(direct["meta"].get("source")), "нет scanoval в source")
        _assert(direct["threats"][0]["id"] == "UBI.007", direct["threats"][0]["id"])

        missing = tmp_path / "no_thrlist.xlsx"
        saved_default = import_bdu.DEFAULT_THRLIST
        saved_bundle = import_bdu.BUNDLED_THREAT_CORPUS
        import_bdu.DEFAULT_THRLIST = missing
        try:
            bundled, bundled_origin = load_threats_or_bundled(missing, limit=2)
            _assert(bundled_origin == "bdu_corpus", bundled_origin)
            _assert(len(bundled) == 2, f"limit=2 → {len(bundled)}")
            _assert(bundled[0]["id"].startswith("UBI."), bundled[0]["id"])

            corpus = build_scanoval_corpus(
                vu,
                thrlist=missing,
                tactics_path=DEFAULT_TACTICS,
                threat_limit=2,
            )
            source = str(corpus["meta"].get("source"))
            _assert("scanoval" in source, source)
            _assert(source == "scanoval_html+bdu_corpus+tactics", source)
            _assert(corpus["meta"].get("threats_origin") == "bdu_corpus", "origin")
            _assert(len(corpus["threats"]) == 2, "срез threat_limit")
            _assert("thrlist_missing" in corpus["meta"], "нет thrlist_missing")

            partial = build_corpus_from_partials(
                vulnerabilities=vu["vulnerabilities"],
                thrlist=missing,
                threat_limit=1,
            )
            _assert(
                partial["meta"].get("source") == "partial_csv_json+bdu_corpus+tactics",
                partial["meta"].get("source"),
            )
            _assert(len(partial["threats"]) == 1, "partial limit")

            try:
                load_threats_or_bundled(missing, published_only=False)
            except FileNotFoundError as exc:
                text = str(exc)
                _assert("Неопубликованные" in text, text)
            else:
                raise AssertionError("published_only=False подменил xlsx корпусом")

            foreign = tmp_path / "foreign.xlsx"
            try:
                load_threats_or_bundled(foreign)
            except FileNotFoundError as exc:
                text = str(exc)
                _assert(text.startswith("Нет thrlist:"), text)
                _assert("встроенн" not in text, text)
            else:
                raise AssertionError("чужой путь не должен брать bdu_corpus")

            import_bdu.BUNDLED_THREAT_CORPUS = tmp_path / "missing_bdu_corpus.json"
            try:
                load_threats_or_bundled(missing)
            except FileNotFoundError as exc:
                text = str(exc)
                _assert("Нет thrlist:" in text, text)
                _assert("missing_bdu_corpus.json" in text, text)
            else:
                raise AssertionError("ожидались оба отсутствующих пути")

            broken = tmp_path / "broken_bdu.json"
            broken.write_text("{", encoding="utf-8")
            import_bdu.BUNDLED_THREAT_CORPUS = broken
            try:
                load_threats_or_bundled(missing)
            except ValueError as exc:
                _assert("повреждён" in str(exc), str(exc))
            except FileNotFoundError as exc:
                raise AssertionError(f"битый JSON не FileNotFound: {exc}") from exc
            else:
                raise AssertionError("битый JSON не вызвал ValueError")

            bad_xlsx = tmp_path / "bad.xlsx"
            bad_xlsx.write_bytes(b"not-a-workbook")
            try:
                load_threats_or_bundled(bad_xlsx, default_path=bad_xlsx)
            except FileNotFoundError as exc:
                raise AssertionError(
                    f"битый xlsx не должен считаться отсутствующим: {exc}"
                ) from exc
            except Exception:
                pass
            else:
                raise AssertionError("битый xlsx молча подменился корпусом")
        finally:
            import_bdu.DEFAULT_THRLIST = saved_default
            import_bdu.BUNDLED_THREAT_CORPUS = saved_bundle

    lines.append(
        "- нет thrlist.xlsx → угрозы из bdu_corpus.json: "
        + _expect_ok(_thrlist_fallback, "xlsx в приоритете, fallback, чужой путь")
    )


def run_cases() -> List[str]:
    lines: List[str] = ["# Негативное тестирование", "", "## Корпус / pipeline", ""]

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        empty = tmp_path / "empty.json"
        empty.write_text("", encoding="utf-8")
        lines.append(
            "- пустой файл: "
            + _expect_error(lambda: load_corpus(empty), (ValueError, json.JSONDecodeError))
        )

        bad = tmp_path / "bad.json"
        bad.write_text('{"vulnerabilities": []}', encoding="utf-8")
        lines.append(
            "- некорректная структура: "
            + _expect_error(lambda: load_corpus(bad), (ValueError,))
        )

        missing = tmp_path / "missing.json"
        lines.append(
            "- файл не найден: "
            + _expect_error(lambda: load_corpus(missing), (FileNotFoundError,))
        )

        ok_minimal = {
            "vulnerabilities": [{"id": "V1", "name": "a", "text": "уязвимость"}],
            "threats": [{"id": "T1", "name": "b", "text": "угроза"}],
            "tactics": [{"id": "TT1", "name": "c", "text": "тактика"}],
            "expert_links": [],
        }

        lines.append(
            "- порог вне [0;1]: "
            + _expect_error(
                lambda: run_pipeline(ok_minimal, threshold=1.5),
                (ValueError,),
            )
        )

        lines.append(
            "- сопоставление без данных (пустые списки): "
            + _expect_error(
                lambda: run_pipeline(
                    {
                        "vulnerabilities": [],
                        "threats": [],
                        "tactics": [],
                        "expert_links": [],
                    }
                ),
                (ValueError,),
            )
        )

        def _db_unavailable() -> None:
            # Целевой контур: адаптер без DSN/psycopg2 при require_postgres.
            import sys

            root = Path(__file__).resolve().parents[1]
            if str(root) not in sys.path:
                sys.path.insert(0, str(root))
            from db_adapter import create_db_adapter

            adapter = create_db_adapter(
                dsn=None, require_postgres=True, json_path=tmp_path / "db.json"
            )
            if adapter.is_available():
                raise AssertionError("ожидался недоступный адаптер БД")
            adapter.upsert_corpus(ok_minimal)

        lines.append(
            "- недоступность БД (адаптер): "
            + _expect_error(_db_unavailable, (ConnectionError,))
        )

        def _auth_and_audit() -> str:
            from src.audit_log import AuditLog
            from src.auth_store import AuthStore

            users_path = tmp_path / "users_neg.json"
            store = AuthStore(users_path)
            store.ensure_exists()
            if store.authenticate("admin", "admin") is None:
                raise AssertionError("демо-admin должен проходить аутентификацию")
            if store.authenticate("admin", "wrong") is not None:
                raise AssertionError("неверный пароль должен отклоняться")
            audit_path = tmp_path / "audit_neg.jsonl"
            log = AuditLog(audit_path)
            log.append("login_failed", login="admin", entity_type="user", entity_id="admin")
            rows = log.read_recent(10)
            if not rows or rows[-1].get("action") != "login_failed":
                raise AssertionError("журнал аудита не записал событие")
            return "OK"

        lines.append(
            "- учётки / аудит (неверный пароль + запись journal): "
            + _expect_ok(_auth_and_audit, "OK")
        )

        _run_converter_cases(lines, tmp_path)
        _run_scanoval_cases(lines, tmp_path)
        _run_oval_cases(lines, tmp_path)

    lines.append("")
    lines.append("Все сценарии обработаны без аварийного прерывания интерпретатора.")
    return lines


def main() -> int:
    lines = run_cases()
    text = "\n".join(lines) + "\n"
    print(text)
    out = Path(__file__).resolve().parents[1] / "out" / "negative_tests.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"Сохранено: {out}")
    return 0 if all("FAIL" not in line for line in lines if line.startswith("-")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
