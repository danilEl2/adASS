"""Сборка расширенного корпуса VU–TT–TH с экспертной разметкой для гл. 3.

Берёт выборку из data/bdu_corpus.json (или пересобирает через import_bdu),
сужает набор угроз до gold + дистракторов и добавляет expert_links,
согласованные с реальными описаниями УБИ из thrlist (не с демо-текстами
sample_corpus.json — там идентификаторы UBI условные).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .host_sanitize import sanitize_corpus_payload

PROTO = Path(__file__).resolve().parents[1]
DEFAULT_BDU = PROTO / "data" / "bdu_corpus.json"
DEFAULT_OUT = PROTO / "data" / "extended_corpus.json"

# Уязвимости расширенной выборки (демо + КИИ/телеком).
EXTENDED_VUL_IDS: tuple[str, ...] = (
    "BDU:2019-00122",
    "BDU:2019-00764",
    "BDU:2019-01861",
    "BDU:2021-02033",
    "BDU:2021-03092",
    "BDU:2015-00285",
    "BDU:2014-00001",
    "BDU:2014-00002",
    "BDU:2014-00015",
    "BDU:2014-00016",
    "BDU:2014-00020",
    "BDU:2014-00024",
    "BDU:2014-00033",
    "BDU:2014-00323",
    "BDU:2014-00046",
    "BDU:2014-00047",
)

# Seed-разметка под реальные формулировки thrlist.xlsx.
EXPERT_LINKS: list[dict[str, str]] = [
    # демо-ID, переразмеченные под thrlist
    {"vulnerability": "BDU:2019-00764", "threat": "UBI.073", "tactic": "T2"},
    {"vulnerability": "BDU:2019-00764", "threat": "UBI.034", "tactic": "T2"},
    {"vulnerability": "BDU:2019-01861", "threat": "UBI.031", "tactic": "T6"},
    {"vulnerability": "BDU:2019-01861", "threat": "UBI.073", "tactic": "T2"},
    {"vulnerability": "BDU:2021-02033", "threat": "UBI.140", "tactic": "T2"},
    {"vulnerability": "BDU:2021-02033", "threat": "UBI.012", "tactic": "T8"},
    {"vulnerability": "BDU:2021-03092", "threat": "UBI.006", "tactic": "T2"},
    {"vulnerability": "BDU:2021-03092", "threat": "UBI.031", "tactic": "T6"},
    {"vulnerability": "BDU:2015-00285", "threat": "UBI.192", "tactic": "T2"},
    {"vulnerability": "BDU:2015-00285", "threat": "UBI.006", "tactic": "T2"},
    {"vulnerability": "BDU:2019-00122", "threat": "UBI.033", "tactic": "T2"},
    {"vulnerability": "BDU:2019-00122", "threat": "UBI.023", "tactic": "T8"},
    # дополнительные VU выборки БДУ
    {"vulnerability": "BDU:2014-00001", "threat": "UBI.030", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00002", "threat": "UBI.033", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00002", "threat": "UBI.073", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00015", "threat": "UBI.030", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00015", "threat": "UBI.073", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00016", "threat": "UBI.073", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00020", "threat": "UBI.140", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00024", "threat": "UBI.140", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00033", "threat": "UBI.031", "tactic": "T6"},
    {"vulnerability": "BDU:2014-00033", "threat": "UBI.100", "tactic": "T6"},
    {"vulnerability": "BDU:2014-00323", "threat": "UBI.140", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00046", "threat": "UBI.140", "tactic": "T2"},
    {"vulnerability": "BDU:2014-00047", "threat": "UBI.100", "tactic": "T2"},
]

# Дистракторы (помимо угроз из expert_links) — конкуренция при ранжировании.
DISTRACTOR_THREAT_IDS: tuple[str, ...] = (
    "UBI.007",
    "UBI.008",
    "UBI.034",
    "UBI.069",
    "UBI.074",
    "UBI.098",
    "UBI.099",
    "UBI.001",
    "UBI.005",
    "UBI.048",
    "UBI.013",
    "UBI.020",
    "UBI.021",
    "UBI.094",
    "UBI.003",
)


def _index_by_id(items: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(x["id"]): x for x in items if x.get("id")}


def build_extended(
    bdu: dict[str, Any],
    *,
    vul_ids: Sequence[str] = EXTENDED_VUL_IDS,
    expert_links: Sequence[dict[str, str]] = EXPERT_LINKS,
    distractors: Sequence[str] = DISTRACTOR_THREAT_IDS,
    all_threats: bool = False,
) -> dict[str, Any]:
    vul_map = _index_by_id(bdu.get("vulnerabilities") or [])
    th_map = _index_by_id(bdu.get("threats") or [])
    tactics = list(bdu.get("tactics") or [])

    missing_vu = [vid for vid in vul_ids if vid not in vul_map]
    if missing_vu:
        raise ValueError(
            "В bdu_corpus нет уязвимостей: "
            + ", ".join(missing_vu)
            + ". Пересоберите: python -m src.import_bdu --vul-limit 50"
        )

    vulnerabilities = [vul_map[vid] for vid in vul_ids]

    gold_threats = {e["threat"] for e in expert_links}
    if all_threats:
        threats = list(bdu.get("threats") or [])
    else:
        want_th = list(dict.fromkeys([*sorted(gold_threats), *distractors]))
        missing_th = [tid for tid in want_th if tid not in th_map]
        if missing_th:
            raise ValueError("В thrlist/bdu_corpus нет угроз: " + ", ".join(missing_th))
        threats = [th_map[tid] for tid in want_th]

    # Оставить только связи, чьи VU/TH/TT есть в корпусе.
    tt_ids = {t["id"] for t in tactics}
    th_ids = {t["id"] for t in threats}
    vu_set = {v["id"] for v in vulnerabilities}
    links = [
        e
        for e in expert_links
        if e["vulnerability"] in vu_set
        and e["threat"] in th_ids
        and e["tactic"] in tt_ids
    ]
    if not links:
        raise ValueError("После фильтрации expert_links пуст")

    return {
        "meta": {
            "description": (
                "Расширенный корпус VU–TT–TH: выборка БДУ ФСТЭК + тактики "
                "Приложения 11 + экспертная разметка для метрик гл. 3"
            ),
            "source_bdu_corpus": "data/bdu_corpus.json",
            "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "vulnerabilities_count": len(vulnerabilities),
            "threats_count": len(threats),
            "tactics_count": len(tactics),
            "expert_links_count": len(links),
            "all_threats": all_threats,
            "note": (
                "expert_links согласованы с формулировками thrlist.xlsx; "
                "демо sample_corpus.json использует условные тексты УБИ"
            ),
            "parent_meta": bdu.get("meta"),
        },
        "vulnerabilities": vulnerabilities,
        "threats": threats,
        "tactics": tactics,
        "expert_links": links,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Сборка extended_corpus.json с expert_links для репрогона гл. 3"
    )
    parser.add_argument("--bdu", type=Path, default=DEFAULT_BDU)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--all-threats",
        action="store_true",
        help="Взять все угрозы из bdu_corpus (иначе gold + дистракторы)",
    )
    parser.add_argument(
        "--rebuild-bdu",
        action="store_true",
        help="Перед сборкой вызвать import_bdu (нужны input/bdu)",
    )
    parser.add_argument("--vul-limit", type=int, default=50)
    args = parser.parse_args(argv)

    if args.rebuild_bdu:
        from .import_bdu import build_corpus, DEFAULT_THRLIST, DEFAULT_VULXML, DEFAULT_TACTICS

        corpus_bdu = build_corpus(
            thrlist=DEFAULT_THRLIST,
            vulxml=DEFAULT_VULXML,
            tactics_path=DEFAULT_TACTICS,
            vul_limit=args.vul_limit,
        )
        args.bdu.parent.mkdir(parents=True, exist_ok=True)
        corpus_bdu = sanitize_corpus_payload(corpus_bdu)
        args.bdu.write_text(
            json.dumps(corpus_bdu, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"bdu_corpus: {args.bdu.resolve()}")
    else:
        if not args.bdu.is_file():
            print(
                f"Нет {args.bdu}. Сначала: python -m src.import_bdu "
                "или флаг --rebuild-bdu",
                file=sys.stderr,
            )
            return 1
        corpus_bdu = sanitize_corpus_payload(
            json.loads(args.bdu.read_text(encoding="utf-8"))
        )

    try:
        extended = build_extended(corpus_bdu, all_threats=args.all_threats)
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    extended = sanitize_corpus_payload(extended)
    args.out.write_text(
        json.dumps(extended, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    meta = extended["meta"]
    print(
        f"VU={meta['vulnerabilities_count']}  "
        f"TH={meta['threats_count']}  "
        f"TT={meta['tactics_count']}  "
        f"expert_links={meta['expert_links_count']}"
    )
    print(f"Корпус: {args.out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
