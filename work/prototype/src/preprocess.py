"""Предобработка русскоязычных текстовых описаний (NLP-pipe демо-прототипа)."""

from __future__ import annotations

import re
from typing import Iterable, List, Sequence, Set

_URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
_HTML_RE = re.compile(r"<[^>]+>")
_NON_WORD_RE = re.compile(r"[^\w\s:.\-]+", re.UNICODE)
_SPACE_RE = re.compile(r"\s+")

# Технические токены сохраняем как есть (CVE/CWE/BDU/версии).
_TECH_RE = re.compile(
    r"\b(BDU:\d{4}-\d+|CVE-\d{4}-\d+|CWE-\d+|CVSS[23]?|UBI\.\d+|TT\.\d+)\b",
    re.IGNORECASE,
)

STOPWORDS_RU: Set[str] = {
    "и", "в", "во", "не", "что", "он", "на", "я", "с", "со", "как", "а", "то",
    "все", "она", "так", "его", "но", "да", "ты", "к", "у", "же", "вы", "за",
    "бы", "по", "только", "ее", "мне", "было", "вот", "от", "меня", "еще",
    "о", "из", "ему", "теперь", "когда", "даже", "ну", "вдруг", "ли", "если",
    "уже", "или", "ни", "быть", "был", "него", "до", "вас", "нибудь", "опять",
    "уж", "вам", "ведь", "там", "потом", "себя", "ничего", "ей", "может",
    "они", "тут", "где", "есть", "надо", "ней", "для", "мы", "тебя", "их",
    "чем", "была", "сам", "чтоб", "без", "будто", "чего", "раз", "тоже",
    "себе", "под", "будет", "ж", "тогда", "кто", "этот", "того", "потому",
    "этого", "какой", "совсем", "ним", "здесь", "этом", "один", "почти",
    "мой", "тем", "чтобы", "нее", "сейчас", "были", "куда", "зачем",
    "сказать", "всех", "никогда", "можно", "при", "наконец", "два", "об",
    "другой", "хоть", "после", "над", "больше", "тот", "через", "эти",
    "нас", "про", "всего", "них", "какая", "много", "разве", "три", "эту",
    "моя", "впрочем", "хорошо", "свою", "этой", "перед", "иногда",
    "лучше", "чуть", "том", "нельзя", "такой", "им", "более", "всегда",
    "конечно", "всю", "между", "позволяющая", "позволяющий", "связанная",
}

# Специализированные стоп-слова предметной области (конфигурируемо).
STOPWORDS_DOMAIN: Set[str] = {
    "также", "является", "который", "которая", "которые", "данной", "данного",
}


def normalize(text: str) -> str:
    """Приведение к нижнему регистру, очистка, нормализация пробелов."""
    text = (text or "").lower().strip()
    tech_tokens = _TECH_RE.findall(text)
    text = _URL_RE.sub(" ", text)
    text = _HTML_RE.sub(" ", text)
    text = _NON_WORD_RE.sub(" ", text)
    text = _SPACE_RE.sub(" ", text).strip()
    if tech_tokens:
        text = f"{text} {' '.join(t.lower() for t in tech_tokens)}"
    return text


# Обратная совместимость со старым именем.
normalize_text = normalize


def tokenize(text: str) -> List[str]:
    """Токенизация с сохранением технических токенов."""
    return [t for t in normalize(text).split() if t]


def lemmatize(tokens: Sequence[str]) -> List[str]:
    """Лемматизация.

    В демо без тяжёлых зависимостей возвращает токены как есть.
    При наличии pymystem3 / spaCy можно заменить реализацию.
    """
    try:
        from pymystem3 import Mystem  # type: ignore

        m = Mystem()
        joined = " ".join(tokens)
        lemmas = [x for x in m.lemmatize(joined) if x.strip() and x.strip() != "\n"]
        return lemmas if lemmas else list(tokens)
    except Exception:  # noqa: BLE001 — демо допускает fallback
        return list(tokens)


def remove_stopwords(
    tokens: Sequence[str],
    *,
    extra_stopwords: Iterable[str] | None = None,
) -> List[str]:
    """Удаление стоп-слов с сохранением технических токенов."""
    stop = set(STOPWORDS_RU) | set(STOPWORDS_DOMAIN)
    if extra_stopwords:
        stop |= {s.lower() for s in extra_stopwords}
    out: List[str] = []
    for t in tokens:
        if _TECH_RE.fullmatch(t):
            out.append(t)
            continue
        if t in stop or len(t) <= 1:
            continue
        out.append(t)
    return out


def preprocess_text(text: str) -> str:
    """Полный пайп: normalize → tokenize → lemmatize → remove_stopwords."""
    tokens = remove_stopwords(lemmatize(tokenize(text)))
    return " ".join(tokens)


def tokenize_filtered(text: str) -> List[str]:
    """Прежняя точка входа для TF-IDF: токены без стоп-слов."""
    return remove_stopwords(lemmatize(tokenize(text)))


def preprocess_corpus(texts: Iterable[str]) -> List[str]:
    """Возвращает строки из токенов — удобно для TF-IDF."""
    return [preprocess_text(t) for t in texts]
