"""CLI прототипа сопоставления уязвимостей, угроз, тактик и техник."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if arguments == ["--version"]:
        from . import __version__

        print(f"СВУ {__version__}")
        return 0

    from ensure_env import ensure_runtime

    ensure_runtime(install=True)

    from .pipeline import export_results, load_corpus, run_pipeline
    from .similarity import applied_tau_triples, default_tau, default_tau_triples

    parser = argparse.ArgumentParser(
        description="Прототип автоматизированного сопоставления VU–TT–TH (Text Mining)"
    )
    root = _ROOT
    parser.add_argument(
        "--data",
        type=Path,
        default=root / "data" / "sample_corpus.json",
        help="Путь к JSON-корпусу",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=root / "out",
        help="Каталог результатов",
    )
    parser.add_argument("--model", default="tfidf", help="tfidf|rubert|sbert")
    parser.add_argument("--top_k", "--top-k", dest="top_k", type=int, default=5)
    parser.add_argument(
        "--tau",
        "--threshold",
        dest="tau",
        type=float,
        default=None,
        help="Порог балла s для пар VU–TH (по умолчанию 0.60 для TF-IDF и 0.80 для SBERT/ruBERT). "
        "Для SBERT и ruBERT дополнительно действует относительный порог s_max − 0.002",
    )
    parser.add_argument(
        "--tau_triples",
        type=float,
        default=None,
        help="Порог троек по баллу s; задаёт vu-th, vu-tt и th-tt "
        "(по умолчанию 0.40 для TF-IDF, 0.9659 для SBERT, 0.9635 для ruBERT)",
    )
    parser.add_argument("--theta-vu-th", type=float, default=None)
    parser.add_argument("--theta-vu-tt", type=float, default=None)
    parser.add_argument("--theta-th-tt", type=float, default=None)
    parser.add_argument("--seed", type=int, default=42)
    from . import __version__

    parser.add_argument("--version", action="version", version=f"СВУ {__version__}")
    args = parser.parse_args(argv)

    tau = default_tau(args.model) if args.tau is None else args.tau
    tau_triples = (
        default_tau_triples(args.model) if args.tau_triples is None else args.tau_triples
    )
    theta_vu_th = args.theta_vu_th if args.theta_vu_th is not None else tau_triples
    theta_vu_tt = args.theta_vu_tt if args.theta_vu_tt is not None else tau_triples
    theta_th_tt = args.theta_th_tt if args.theta_th_tt is not None else tau_triples
    adapt_tau_triples = (
        args.tau_triples is None
        and args.theta_vu_th is None
        and args.theta_vu_tt is None
        and args.theta_th_tt is None
    )

    try:
        corpus = load_corpus(args.data)
        result = run_pipeline(
            corpus,
            top_k=args.top_k,
            threshold=tau,
            theta_vu_th=theta_vu_th,
            theta_vu_tt=theta_vu_tt,
            theta_th_tt=theta_th_tt,
            model=args.model,
            seed=args.seed,
            adapt_tau_triples=adapt_tau_triples,
        )
        export_results(result, args.out)
    except (FileNotFoundError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    m = result["metrics"]
    applied = applied_tau_triples(result.get("params"), tau_triples)
    print(f"Модель: {args.model}")
    print(f"Порог троек: {applied:.4f}")
    print(f"Троек Vul-Th-TT: {len(result['triples'])}")
    print(
        f"Accuracy={m['accuracy']:.3f}  Precision={m['precision']:.3f}  "
        f"Recall={m['recall']:.3f}  F1={m['f1']:.3f}  MRR={m.get('mrr', 0):.3f}"
    )
    print(f"Результаты: {args.out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
