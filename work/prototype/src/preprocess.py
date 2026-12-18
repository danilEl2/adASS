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


_MORPH = None
_MORPH_TRIED = False


def _morph_analyzer():
    """Один MorphAnalyzer на процесс. Без пакета — None, токены не меняются."""
    global _MORPH, _MORPH_TRIED
    if _MORPH_TRIED:
        return _MORPH
    _MORPH_TRIED = True
    try:
        import pymorphy3

        _MORPH = pymorphy3.MorphAnalyzer()
    except Exception:  # noqa: BLE001 — демо живёт и без словаря
        _MORPH = None
    return _MORPH


def _needs_lemma(token: str) -> bool:
    """Русское слово. Идентификаторы CVE/BDU и латиница с цифрами остаются как есть."""
    if _TECH_RE.fullmatch(token):
        return False
    if any(ch.isdigit() for ch in token):
        return False
    return any("а" <= ch <= "я" or ch == "ё" for ch in token)


def lemmatize(tokens: Sequence[str]) -> List[str]:
    """Лемматизация словарём pymorphy3 (OpenCorpora, офлайн).

    Анализатор создаётся один раз. Если пакет не установлен, токены
    возвращаются без изменений.
    """
    morph = _morph_analyzer()
    if morph is None:
        return list(tokens)
    out: List[str] = []
    for token in tokens:
        if not _needs_lemma(token):
            out.append(token)
            continue
        # Точка конца предложения не входит в слово: «доступ.» → «доступ».
        # Внутренние точки не встречаются: токены с цифрами (версии) сюда не попадают.
        core = token.strip(".")
        if not core or not _needs_lemma(core):
            out.append(token)
            continue
        parsed = morph.parse(core)
        out.append(parsed[0].normal_form if parsed else token)
    return out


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
