"""Векторизация текстовых описаний: TF-IDF (демо) + заготовка Transformer."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Sequence

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize

from .preprocess import preprocess_corpus

# Веса не лежат в репозитории: первый запуск CLI/GUI качает их сюда.
_WEIGHT_FILES = ("model.safetensors", "pytorch_model.bin")
_TRANSFORMER_MODELS = {
    "rubert": "DeepPavlov/rubert-base-cased",
    "sbert": "ai-forever/sbert_large_nlu_ru",
    "sentencerubert": "ai-forever/sbert_large_nlu_ru",
    "transformer": "DeepPavlov/rubert-base-cased",
}


def transformer_cache_dir() -> Path:
    """Каталог весов вне дерева git: ~/.cache/adass/huggingface."""
    return Path.home() / ".cache" / "adass" / "huggingface"


def _repo_cache_dir(cache: Path, model_name: str) -> Path:
    return cache / ("models--" + model_name.replace("/", "--"))


def weights_cached(model_name: str, cache: Path | None = None) -> bool:
    """True, если снимок весов уже лежит в локальном кэше."""
    root = _repo_cache_dir(cache or transformer_cache_dir(), model_name)
    if not root.is_dir():
        return False
    return any((root / name).exists() or any(root.rglob(name)) for name in _WEIGHT_FILES)


def _dist_version(dist_name: str) -> str | None:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _module_available(module_name: str) -> bool:
    return importlib.util.find_spec(module_name) is not None


@dataclass(frozen=True)
class TransformerRuntimeStatus:
    """Готовность стенда к ruBERT/SBERT: пакеты и локальный кэш весов."""

    model_key: str
    model_name: str
    torch_ok: bool
    transformers_ok: bool
    weights_ok: bool
    cache_dir: Path
    torch_version: str | None
    transformers_version: str | None

    @property
    def packages_ok(self) -> bool:
        return self.torch_ok and self.transformers_ok

    @property
    def selectable(self) -> bool:
        """Пакеты обязательны. Без весов GUI оставляет выбор: их можно скачать."""
        return self.packages_ok


def transformer_runtime_status(model: str) -> TransformerRuntimeStatus | None:
    """Проверить torch/transformers и кэш весов. Пакеты не импортирует и не качает."""
    key = (model or "").lower().strip()
    name = _TRANSFORMER_MODELS.get(key)
    if name is None:
        return None
    cache = transformer_cache_dir()
    torch_ver = _dist_version("torch")
    transformers_ver = _dist_version("transformers")
    return TransformerRuntimeStatus(
        model_key=key,
        model_name=name,
        torch_ok=_module_available("torch") and torch_ver is not None,
        transformers_ok=_module_available("transformers") and transformers_ver is not None,
        weights_ok=weights_cached(name, cache),
        cache_dir=cache,
        torch_version=torch_ver,
        transformers_version=transformers_ver,
    )


def transformer_runtime_report_lines() -> list[str]:
    """Строки для ensure_env: состояние SBERT и ruBERT без остановки TF-IDF."""
    lines: list[str] = []
    for key, title in (("sbert", "SBERT"), ("rubert", "ruBERT")):
        status = transformer_runtime_status(key)
        if status is None:
            continue
        torch_txt = (
            f"torch {status.torch_version}" if status.torch_ok else "torch нет"
        )
        transformers_txt = (
            f"transformers {status.transformers_version}"
            if status.transformers_ok
            else "transformers нет"
        )
        weights_txt = "веса есть" if status.weights_ok else "весов нет"
        if status.selectable:
            extra = (
                "GUI: модель можно выбрать"
                if status.weights_ok
                else "GUI: модель можно выбрать, веса скачаются при загрузке"
            )
        else:
            extra = "GUI: пункт выбрать нельзя, останется TF-IDF"
        lines.append(
            f"{title} ({status.model_name}): {torch_txt}, {transformers_txt}, "
            f"{weights_txt} в {status.cache_dir}. {extra}."
        )
    return lines


def transformer_unavailable_message(model: str) -> str | None:
    """Текст диалога, если модель нельзя выбрать. None — пакеты на месте."""
    status = transformer_runtime_status(model)
    if status is None or status.selectable:
        return None
    missing: list[str] = []
    if not status.torch_ok:
        missing.append("torch")
    if not status.transformers_ok:
        missing.append("transformers")
    title = "SBERT" if status.model_key == "sbert" else "ruBERT"
    return (
        f"Модель {title} на этом стенде недоступна.\n"
        f"В Python {sys.executable} не найдены пакеты: {', '.join(missing)}.\n"
        "Поставьте зависимости: pip install -r requirements.txt.\n"
        "Оставьте TF-IDF или установите torch и transformers в этот же Python."
    )


def transformer_weights_notice(model: str) -> str | None:
    """Предупреждение, если пакеты есть, а локальных весов ещё нет."""
    status = transformer_runtime_status(model)
    if status is None or not status.packages_ok or status.weights_ok:
        return None
    title = "SBERT" if status.model_key == "sbert" else "ruBERT"
    return (
        f"Пакеты для {title} найдены, но весов {status.model_name} в кэше нет:\n"
        f"{status.cache_dir}\n"
        "При загрузке корпуса программа скачает веса. Для этого нужен интернет."
    )


def vectorize_status(model: str) -> str:
    """Текст для CLI и строки прогресса GUI. Веса не читает и не качает."""
    key = (model or "tfidf").lower().strip()
    if key in {"tfidf", "tf-idf"}:
        return "Векторизация TF-IDF…"
    name = _TRANSFORMER_MODELS.get(key)
    if name is None:
        return "Векторизация…"
    cache = transformer_cache_dir()
    if weights_cached(name, cache):
        return (
            f"Веса {name} берутся из локального кэша {cache}. "
            "В репозиторий они не входят. Векторизация…"
        )
    return (
        f"Скачиваю веса {name} в {cache}. "
        "В репозиторий они не сохраняются. Векторизация…"
    )


class Embedder(ABC):
    """Единый интерфейс векторизации (чеклист Ады, блок 3)."""

    @abstractmethod
    def encode(self, texts: Sequence[str]) -> np.ndarray:
        raise NotImplementedError

    @abstractmethod
    def get_dimension(self) -> int:
        raise NotImplementedError

    @property
    @abstractmethod
    def model_name(self) -> str:
        raise NotImplementedError


@dataclass
class VectorSpace:
    ids: List[str]
    kinds: List[str]
    matrix: np.ndarray  # L2-normalized dense matrix (n_docs, n_features)
    vectorizer: object
    model_name: str = "tfidf"


class TfidfEmbedder(Embedder):
    def __init__(self, max_features: int = 5000) -> None:
        self._vectorizer = TfidfVectorizer(
            max_features=max_features,
            ngram_range=(1, 2),
            min_df=1,
            sublinear_tf=True,
        )
        self._fitted = False
        self._dim = 0

    @property
    def model_name(self) -> str:
        return "tfidf"

    def encode(self, texts: Sequence[str]) -> np.ndarray:
        processed = preprocess_corpus(texts)
        if not self._fitted:
            sparse = self._vectorizer.fit_transform(processed)
            self._fitted = True
        else:
            sparse = self._vectorizer.transform(processed)
        dense = normalize(sparse, norm="l2", axis=1).toarray()
        self._dim = int(dense.shape[1])
        return dense

    def get_dimension(self) -> int:
        return self._dim


class TransformerEmbedder(Embedder):
    """Заготовка целевого контура (ruBERT / SBERT).

    Без установленных torch/transformers поднимает понятную ошибку.
    """

    def __init__(self, model_name: str = "DeepPavlov/rubert-base-cased") -> None:
        self._name = model_name
        try:
            from transformers import AutoModel, AutoTokenizer  # type: ignore
            import torch  # type: ignore
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                "TransformerEmbedder требует пакеты torch и transformers. "
                "Для демо ВКР используйте --model tfidf."
            ) from exc
        cache = transformer_cache_dir()
        cache.mkdir(parents=True, exist_ok=True)
        print(vectorize_status(self._status_key(model_name)), file=sys.stderr, flush=True)
        try:
            self._tokenizer = AutoTokenizer.from_pretrained(
                model_name,
                cache_dir=cache,
            )
            self._model = AutoModel.from_pretrained(
                model_name,
                cache_dir=cache,
            )
        except OSError as exc:
            raise RuntimeError(
                f"Не удалось получить модель {model_name}. "
                f"При первом запуске нужен интернет: веса скачиваются в {cache} "
                "и в репозиторий не входят."
            ) from exc
        self._torch = torch
        self._model.eval()
        self._dim = int(self._model.config.hidden_size)

    @staticmethod
    def _status_key(model_name: str) -> str:
        for key, name in _TRANSFORMER_MODELS.items():
            if name == model_name:
                return key
        return model_name

    @property
    def model_name(self) -> str:
        return self._name

    def encode(self, texts: Sequence[str]) -> np.ndarray:
        vecs: List[np.ndarray] = []
        with self._torch.no_grad():
            for text in texts:
                inputs = self._tokenizer(
                    text,
                    return_tensors="pt",
                    truncation=True,
                    max_length=256,
                    padding=True,
                )
                out = self._model(**inputs)
                # mean pooling по токенам (без спецтокенов упрощённо — по всем)
                emb = out.last_hidden_state.mean(dim=1).squeeze(0).cpu().numpy()
                norm = np.linalg.norm(emb) or 1.0
                vecs.append(emb / norm)
        return np.vstack(vecs)

    def get_dimension(self) -> int:
        return self._dim


def make_embedder(model: str = "tfidf") -> Embedder:
    key = (model or "tfidf").lower().strip()
    if key in {"tfidf", "tf-idf"}:
        return TfidfEmbedder()
    if key in _TRANSFORMER_MODELS:
        return TransformerEmbedder(_TRANSFORMER_MODELS[key])
    raise ValueError(f"Неизвестная модель векторизации: {model!r}. Допустимо: tfidf|rubert|sbert")


def build_tfidf_space(
    ids: Sequence[str],
    texts: Sequence[str],
    kinds: Sequence[str],
    max_features: int = 5000,
) -> VectorSpace:
    embedder = TfidfEmbedder(max_features=max_features)
    matrix = embedder.encode(texts)
    return VectorSpace(
        ids=list(ids),
        kinds=list(kinds),
        matrix=matrix,
        vectorizer=embedder._vectorizer,
        model_name=embedder.model_name,
    )


def build_vector_space(
    ids: Sequence[str],
    texts: Sequence[str],
    kinds: Sequence[str],
    model: str = "tfidf",
) -> VectorSpace:
    embedder = make_embedder(model)
    matrix = embedder.encode(texts)
    return VectorSpace(
        ids=list(ids),
        kinds=list(kinds),
        matrix=matrix,
        vectorizer=embedder,
        model_name=embedder.model_name,
    )


def cosine_matrix(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Косинусная близость для L2-нормированных строк."""
    return a @ b.T


def subset_rows(space: VectorSpace, kind: str) -> tuple[List[str], np.ndarray]:
    idx = [i for i, k in enumerate(space.kinds) if k == kind]
    return [space.ids[i] for i in idx], space.matrix[idx]


def save_embeddings(path: str, space: VectorSpace) -> None:
    """Сохранение векторов для демо (npz-совместимый npz)."""
    np.savez_compressed(
        path,
        ids=np.array(space.ids),
        kinds=np.array(space.kinds),
        matrix=space.matrix,
        model_name=np.array([space.model_name]),
    )
