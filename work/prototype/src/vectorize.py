"""Векторизация текстовых описаний: TF-IDF (демо) + заготовка Transformer."""

from __future__ import annotations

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
