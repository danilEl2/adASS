# Прототип модуля сопоставления VU–TT–TH

Исследовательский прототип практической части глав 2–3 ВКР (чеклист Ады):  
загрузка → предобработка → векторизация → сопоставление → тройки / граф → метрики.

При старте CLI и GUI модуль `ensure_env.py` проверяет версию Python (≥ 3.10) и пакеты из `requirements.txt`; недостающие или устаревшие зависимости ставятся через `pip` автоматически.

### Документация прототипа

| Документ | Назначение |
| --- | --- |
| [`ИНСТРУКЦИЯ_ПО_РАЗВЁРТЫВАНИЮ.md`](ИНСТРУКЦИЯ_ПО_РАЗВЁРТЫВАНИЮ.md) | **установка и запуск стенда** (Python, deps, GUI/CLI, учётки, проверки) |
| [`ИНСТРУКЦИЯ_ОПЕРАТОРА.md`](ИНСТРУКЦИЯ_ОПЕРАТОРА.md) | работа специалиста в GUI (вкладки, ScanOVAL, отчёты) |
| этот README | конвейер, корпуса, конвертеры, метрики, целевой контур |

Документированность кода: docstring’и модулей `src/` и `gui/` + листинги в Приложении Г ВКР.

## Инструкция по развёртыванию (кратко)

Полный текст — в [`ИНСТРУКЦИЯ_ПО_РАЗВЁРТЫВАНИЮ.md`](ИНСТРУКЦИЯ_ПО_РАЗВЁРТЫВАНИЮ.md). Ниже — сжатый блок установки/запуска.

## Установка

```powershell
cd work/prototype
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Минимально достаточно иметь Python 3.10+ и `pip`: при первом запуске недостающее доустановится само. Ручная установка (команда выше) удобна для офлайн-контура и воспроизводимости.

Проверка окружения без запуска конвейера:

```powershell
python ensure_env.py
```

## Запуск десктопного приложения

Нативный GUI на **PySide6** (без Electron / Tkinter / Kivy / веб): вход → четыре вкладки (загрузка, сопоставление, отчёты, граф сценария G').  
Конвейер `src/` (`preprocess` / `vectorize` / `similarity` / `graph_builder` / `pipeline`) вызывается как библиотека; алгоритмы и пороги по умолчанию не дублируются.

**Роли:** GUI — специалист по ИБ; CLI (`python -m src.cli`) — администратор и ИТ-развёртывание / сборка корпусов. Настройка \(\tau\) — на учётке admin. Совмещение ролей допускается (`admin` = admin+specialist).

**Учётки / аудит (без СУБД):** `data/users.json` + `out/audit_log.jsonl` (`src.auth_store`, `src.audit_log`). Демо: `admin`/`admin`, `specialist`/`specialist`.

### Зависимости GUI

Обязательные пакеты уже в `requirements.txt` и ставятся вместе с остальным прототипом:

| Пакет | Назначение |
| --- | --- |
| `PySide6-Essentials` | окна, вкладки, печать/PDF (`QtPrintSupport`) |
| `networkx` | граф G', GraphML |
| `matplotlib` | отрисовка графа во вкладке и PNG-экспорт |
| `numpy`, `scikit-learn` | TF-IDF / косинус (конвейер) |
| `pymorphy3` | лемматизация русских описаний перед TF-IDF |
| `openpyxl` | импортёр БДУ (XLSX), не обязателен для GUI-демо |

Опционально (HTML-экспорт графа через pyvis):

```powershell
pip install pyvis
```

Строка `# pyvis` в `requirements.txt` намеренно закомментирована: GraphML/PNG работают без него.

Ручная установка только GUI-стека (если окружение уже с CLI-deps):

```powershell
pip install "PySide6-Essentials>=6.6" "networkx>=3.1" "matplotlib>=3.7"
```

Проверка окружения:

```powershell
python ensure_env.py
```

### Запуск

```powershell
cd work/prototype
python -m gui.main
```

Каталог `gui/`:

| Файл | Роль |
| --- | --- |
| `main.py` | `QApplication`, точка входа |
| `main_window.py` | вкладки и меню |
| `load_tab.py` / `match_tab.py` / `report_tab.py` / `graph_tab.py` | экраны |
| `workers.py` | `QThread` для pipeline / пересчёта / графа |
| `state.py` | корпус, результаты, модель, τ, статусы валидации |

Долгие операции (векторизация, сопоставление, пересборка графа) идут в фоне — UI не должен «замирать».

### Порядок работы

1. **Загрузка** — JSON-корпус (`data/sample_corpus.json`, `extended_corpus.json`, `scanoval_corpus.json`, …) или частичная выгрузка VU/TH/TT (JSON/CSV) / **HTML ScanOVAL** (автотип «Уязвимости»; фильтры риска / Top-N / уникальные BDU); модель TF-IDF / ruBERT / SBERT; «Загрузить» в фоне (`QThread`); прогресс и счётчики.
2. **Сопоставление** — список VU, карточка, кандидаты; порог τ и «Пересчитать»; подтвердить/отклонить (в т.ч. пакетно); «Сохранить изменения» → JSON в `out/`.
3. **Отчёты** — фильтры (статус / объект / период VU; для ScanOVAL — **№ отчёта** и **дата скана** из `corpus.meta`), сводка с метаданными выгрузки; «Экспорт в CSV», печать/PDF.
4. **Граф** — G' (VU–TT–TH), легенда цветов, τ для троек, экспорт GraphML / PNG / HTML (pyvis).

Цвета сходства считаются по баллу \(s = c/(c+0{,}03)\): для TF-IDF зелёный ≥ 0,80, жёлтый 0,60–0,80, серый &lt; 0,60; для SBERT зелёный ≥ 0,9676, жёлтый 0,9660–0,9676, серый &lt; 0,9660. Сообщения об ошибках — на русском.

### Совместимость и ограничения

- ОС: Windows 10–11; целевой контур гл. 2.2 — также Astra Linux / ALT Linux / РЕД ОС (свободный стек Qt).
- Офлайн: без запросов к внешним API.
- Данные на первом этапе — память + JSON в `out/`. PostgreSQL + pgvector — целевой контур (`sql/schema_pgvector.sql` + `db_adapter.py`); GUI без БД работает на JSON-корпусе.

## Контрольный прогон CLI (обучающий контур)

```powershell
python -m src.cli --data data/sample_corpus.json --out out --model tfidf --top_k 5
```

Порог сравнивается с баллом \(s = c/(c+0{,}03)\). Если `--tau` и `--tau_triples` не заданы, CLI и GUI берут значения модели: TF-IDF — \(\tau = 0{,}60\) и порог троек \(0{,}40\); SBERT — \(\tau = 0{,}80\), относительный порог \(s_{\max}-0{,}002\) и порог троек \(0{,}9659\) (перевод косинуса \(0{,}85\)). Для SBERT, если все top-k кандидатов не ниже абсолютного порога, в выдачу добавляются следующие по рангу кандидаты с \(s \ge 0{,}60\) и не ниже \(s_{\max}-0{,}002\), ещё не больше top-k штук. В GUI администратор меняет порог пар на вкладке «Сопоставление» с шагом 0,01 и порог троек на вкладке «Граф» с четырьмя знаками после запятой.

Ожидаемые ориентиры на демо-корпусе (TF-IDF, \(\tau = 0{,}60\), порог троек \(0{,}40\)):

| Метрика | Ориентир |
| --- | ---: |
| Accuracy | 0,900 |
| Precision | 0,583 |
| Recall | 0,875 |
| F1 | 0,700 |
| Тройки | 27 |
| Граф | 19 вершин / 46 рёбер |

Ориентир снят 22.12.2026 на `data/sample_corpus.json` (6 VU, 10 TH, 5 TT), каталог `out/pravocka_2026-12-22_tfidf_demo/`.

Сравните выдачу с `expert_links` в `data/sample_corpus.json` и сводкой `out/summary.md`.

## Негативные проверки

```powershell
python -m src.negative_tests
```

## Выход (`out/`)

| Файл | Содержание |
| --- | --- |
| `matches_vu_th.md/.csv` | Ранжирование угроз для уязвимостей |
| `matches_vu_tt.md/.csv` | Ранжирование тактик для уязвимостей |
| `matches_th_tt.md/.csv` | Близость угроз и тактик |
| `triples.csv` | Сильно связанные тройки |
| `scenario.graphml` | Граф сценария |
| `embeddings.npz` | Векторы демо-прогона |
| `metrics.json` | Accuracy / Precision / Recall / F1 / MRR |
| `summary.md` | Параметры, версии, сводка |
| `negative_tests.md` | Результаты негативных сценариев |

## Данные

| Файл | Содержание |
| --- | --- |
| `data/sample_corpus.json` | Демо-корпус 6 VU / 10 TH / 5 TT + `expert_links` |
| `data/bdu_corpus.json` | Выборка БДУ: 50 VU / 243 TH / 10 TT (без expert_links) |
| `data/extended_corpus.json` | Расширенный: 16 VU / 25 TH / 10 TT + 25 `expert_links` |
| `data/scanoval_corpus.json` | Корпус из HTML ScanOVAL + thrlist + tactics (S3; пересборка — `import_scanoval --corpus`) |
| `data/fixtures/scanoval_mini.html` | Мини-фикстура отчёта для негативных тестов (S7) |
| `data/tactics.json` | Т1–Т10 + 145 техник (Приложение 11 Методики ФСТЭК). В отчётах, графе и `out/*.csv` выводятся эти обозначения (`T2`, `T2.3`), не внутренние `TT.02` |
| `data/techniques.csv` | Плоская выгрузка техник для таблиц/импорта |

Пересборка тактик из HTML (нужен `beautifulsoup4`):

```powershell
python ../../codes/scripts/extract_prilozhenie11.py
```

### Конвертеры входа (C1) и форматы (C7)

Единый слой `src/converters/`: любой штатный вход сводится к JSON-корпусу
`{vulnerabilities, threats, tactics}` **без** правок `preprocess` / `vectorize` /
`similarity`. Существующие `import_bdu` / `import_scanoval` сохранены; GUI и CLI
вызывают их через общий API.

**Контракт записи сущности:** `{ "id", "name", "text" }` (+ доп. поля без ломки
конвейера: `risk`, `cve`, `cpe`, `meta`, …). Полный корпус:
`{ meta, vulnerabilities, threats, tactics, expert_links? }`.

```powershell
python -m src.converters --list
python -m src.converters --detect data/sample_corpus.json
python -m src.converters data/sample_corpus.json --out out/from_converters.json
# ScanOVAL → полный корпус (как S3)
python -m src.converters ../../input/ScanOval_Report_….html --corpus --risk critical,high --out data/scanoval_corpus.json
```

#### Таблица «источник → конвертер → корпус» (C7)

Актуальная копия той же таблицы: `python -m src.converters --list`.

| Источник | Формат | Конвертер | → корпус | Статус |
| --- | --- | --- | --- | --- |
| Демо / размеченный корпус | JSON | `converters.partial` / `pipeline.load_corpus` | полный `{VU,TH,TT}` (+ `expert_links`) | есть |
| Частичные VU/TH/TT | JSON / CSV | `converters.partial` (+ `--entity`) | частичный (одна сторона) | есть |
| Частичные → полный | JSON/CSV + thrlist + tactics | `src.build_corpus` / `--corpus` | полный `{VU,TH,TT}` | есть (C4) |
| Угрозы УБИ | `thrlist.xlsx` | `converters.bdu.convert_thrlist` / `import_bdu` | частичный TH | есть |
| Уязвимости БДУ | `vulxml.xml` / `.xml.gz` | `converters.bdu` / `import_bdu` | VU; `--corpus` → полный | есть (C3) |
| Уязвимости БДУ | `vullist.xlsx` | `converters.bdu.convert_vullist` / `import_bdu --from-vullist` | VU; `--corpus` → полный | есть (C2) |
| Тактики/техники | `tactics.json` (прил. 11) | `import_bdu.load_tactics_for_corpus` | сторона TT (склейка) | есть |
| ScanOVAL (хост) | HTML-отчёт | `converters.scanoval` / `import_scanoval` | VU; `--corpus` → полный | есть (C5) |
| XML в GUI | `*.xml` / `*.xml.gz` | `convert_to_corpus(VULXML)` + GUI | VU или полный (тип «Корпус») | есть (C3) |
| OVAL / сканеры РФ | `oval_definitions` / `oval_results` XML | `converters.oval` / `import_oval` | VU; `--corpus` → полный | есть (C6) |

**Ограничения:** офлайн; полные дампы БДУ/HTML ScanOVAL **не** в git; конвертеры только нормализуют в JSON.

Импортёр БДУ → корпус (нужны локальные `../../input/bdu/thrlist.xlsx` и `vulxml.xml.gz`):

```powershell
python -m src.import_bdu --vul-limit 50 --out data/bdu_corpus.json
python -m src.build_extended_corpus --out data/extended_corpus.json
python -m src.cli --data data/extended_corpus.json --out out/extended --model tfidf
```

Параметры импортёра: `--vul-ids`, `--keyword`, `--threat-limit`, `--no-demo`, `--no-keywords`.  
C2 — альтернатива vulxml: `--from-vullist` или `--vullist path\to\vullist.xlsx` (тот же `--vul-limit` / keywords / демо-ID).  
CLI-конвертер: `python -m src.converters ../../input/bdu/vullist.xlsx --limit 50 --out out/vu.json` (+ `--corpus` → thrlist+tactics).  

**C3 — XML БДУ прямо в GUI/CLI** (без ручного `import_bdu` перед запуском):

```powershell
# CLI: выборка VU или полный корпус
python -m src.converters ../../input/bdu/vulxml.xml.gz --limit 50 --out out/vulxml_vu.json
python -m src.converters ../../input/bdu/vulxml.xml.gz --corpus --limit 50 --out data/bdu_from_xml.json
# регрессия: data/fixtures/vulxml_mini.xml
python -m src.converters data/fixtures/vulxml_mini.xml --limit 2 --out out/vulxml_mini.json
```

В GUI: выберите `vulxml.xml` / `vulxml.xml.gz` → тип **«Уязвимости (VU)»** (авто) или **«Корпус (VU+TH+TT)»** (сборка с thrlist + `tactics.json`, Top-N = лимит VU). Нужны локальные `input/bdu/thrlist.xlsx` и `data/tactics.json`.

**C4 — частичные CSV/JSON → полный корпус** (недостающие TH/TT из thrlist + `tactics.json`):

```powershell
# один файл VU (CSV или JSON со списком vulnerabilities)
python -m src.build_corpus --vu data/fixtures/vu_partial.csv --out out/partial_corpus.json
python -m src.build_corpus data/fixtures/vu_partial.json --out out/partial_from_json.json
# несколько сторон сразу (без автодополнения ненужных)
python -m src.build_corpus --vu vu.csv --th th.csv --tt tt.json --out out/corpus.json
# через единый слой конвертеров
python -m src.converters data/fixtures/vu_partial.csv --entity VU --corpus --threat-limit 50 --out out/partial_corpus.json
```

В GUI: тип **«Корпус (VU+TH+TT)»** + частичный `*.csv` / JSON только с VU — программа подтянет thrlist и `tactics.json`, затем запустит сопоставление. Фикстуры: `data/fixtures/vu_partial.csv`, `vu_partial.json`.

По умолчанию в выборку входят 6 демо-ID из `sample_corpus.json` и приоритет по ключевым словам КИИ/телеком.  
`bdu_corpus.json` без разметки — только smoke; метрики гл. 3 — на `sample_corpus.json` и `extended_corpus.json` (оценка только по VU с `expert_links`).

### ScanOVAL (HTML → VU / корпус)

Штатный вход непрерывного мониторинга: HTML-отчёт ScanOVAL (OVAL/БДУ) → список VU → (опц.) обогащение из локального БДУ → корпус VU+TH+TT для CLI/GUI.  
Пошагово для оператора GUI — `ИНСТРУКЦИЯ_ОПЕРАТОРА.md` (раздел «Отчёт ScanOVAL»).

**Откуда брать HTML**

1. В ScanOVAL откройте отчёт сканирования (профиль «Уязвимости»).
2. Браузер: «Сохранить как…» → **«Веб-страница, полностью»** (или HTML).
3. Типичное имя: `ScanOval_Report_<дата>_<uuid>.html` (~15 МБ на большой выгрузке).
4. Рабочая копия — в `../../input/` (локально, **не в git**). Мини-фикстура для регрессии: `data/fixtures/scanoval_mini.html`.

**Офлайн:** парсер не ходит на `bdu.fstec.ru` / cve.org; ссылки из отчёта — только текст. Обогащение описаний — из локальных `input/bdu/vulxml.xml.gz` и/или `vullist.xlsx`.

**Поток**

```text
ScanOval_Report_*.html
    → import_scanoval (VU, dedup, risk-filter)
    → [опц.] --enrich-bdu
    → [опц.] --corpus (+ thrlist + tactics.json)
    → data/scanoval_corpus.json
    → src.cli / gui.main
```

```powershell
# только VU (S1 + опц. S2)
python -m src.import_scanoval --html ../../input/ScanOval_Report_….html --risk critical,high --enrich-bdu --out data/scanoval_vulns.json

# полный корпус VU+TH+TT (S3)
python -m src.import_scanoval --html ../../input/ScanOval_Report_….html --risk critical,high --enrich-bdu --corpus --out data/scanoval_corpus.json
# имя *corpus* в --out включает режим S3 без явного --corpus
python -m src.cli --data data/scanoval_corpus.json --out out/scanoval --model tfidf
```

`--enrich-bdu` ищет BDU-ID в `vulxml.xml.gz`, недостающие — в `vullist.xlsx` (`--no-vullist` отключает Excel). Порог «короткого» текста: `--enrich-min-len` (по умолчанию 200). Параметры корпуса: `--thrlist`, `--tactics`, `--threat-limit`.

**Фильтры / лимиты:** `--risk critical,high`, `--limit N` (top-N по убыванию риска), дедуп по BDU по умолчанию (`--no-dedup` отключает). На больших отчётах (~15 МБ) в stderr — прогресс чтения/таблицы/фильтра.

**GUI:** вкладка «Загрузка» → `ScanOval_Report_*.html` → автотип «Уязвимости (VU)»; блок «Фильтры ScanOVAL» (риск, Top-N, уникальные BDU, опц. enrich); разбор в `QThread`. HTML даёт только VU; полный цикл удобнее с `data/scanoval_corpus.json` (S3).

**Мета в отчётах:** `report_id` / `scan_id` / окно скана / дата формирования → `corpus.meta` и поля VU; вкладка «Отчёты» — строка метаданных, фильтры «№ отчёта» / «Дата скана», поля в CSV/PDF.

**Проверка парсера:** `python -m src.negative_tests` (в т.ч. фикстура `data/fixtures/scanoval_mini.html`).

### OVAL XML (C6: definitions / results → VU / корпус)

Машиночитаемый вход сканеров РФ (контент ФСТЭК для ScanOVAL, результаты из Temp ScanOVAL / OpenSCAP-совместимые):

| Вид | Корень XML | Что берём |
| --- | --- | --- |
| Definitions | `oval_definitions` | определения `class=vulnerability` (+ BDU/CVE из `reference` / title) |
| Results | `oval_results` | по умолчанию только `result=true` (найденные на хосте) |

```text
oval_*.xml[.gz]
    → import_oval / converters.oval (VU, dedup, risk-filter)
    → [опц.] --enrich-bdu
    → [опц.] --corpus (+ thrlist + tactics.json)
    → data/oval_corpus.json
    → src.cli / gui.main
```

```powershell
# definitions → VU
python -m src.import_oval --xml data/fixtures/oval_definitions_mini.xml --out data/oval_vulns.json
# results → только найденные (result=true)
python -m src.import_oval --xml data/fixtures/oval_results_mini.xml --out data/oval_from_results.json
# полный корпус
python -m src.import_oval --xml data/fixtures/oval_definitions_mini.xml --corpus --out data/oval_corpus.json
python -m src.converters data/fixtures/oval_definitions_mini.xml --corpus --out data/oval_corpus.json
```

Фикстуры: `data/fixtures/oval_definitions_mini.xml`, `oval_results_mini.xml`.  
**GUI:** тот же диалог XML — автодетект OVAL vs vulxml; тип «Уязвимости» / «Корпус»; фильтры риска / Top-N / enrich.  
**Офлайн:** без сети; полные пакеты OVAL-контента ФСТЭК **не** класть в git.

## Целевой контур (заготовки)

- DDL PostgreSQL + pgvector: `sql/schema_pgvector.sql`
- Адаптер ORM-прослойки: `db_adapter.py` (по умолчанию JSON в `out/`; Postgres — опционально)
- Модель `--model rubert|sbert` — при установленных `torch` + `transformers`
- Полные выгрузки БДУ: `../../input/bdu/` (`thrlist.xlsx`, `vulxml.xml.gz`)

### Адаптер БД (`db_adapter.py`)

GUI **не требует** PostgreSQL: статусы валидации пишутся в `out/match_validation.json`.  
Адаптер подключается мягко (`AppState.db_adapter`, иначе `None`).

```powershell
# Smoke без БД (JSON-хранилище)
python -m db_adapter

# Postgres (опционально): pip install psycopg2-binary
# $env:ADASS_DATABASE_URL = "postgresql://user:pass@localhost:5432/adass"
python -m db_adapter --postgres
```

| Класс | Когда |
| --- | --- |
| `JsonDBAdapter` | демо / офлайн, файл `out/db_store.json` |
| `PostgresDBAdapter` | DSN + `psycopg2`, схема из `sql/schema_pgvector.sql` |
| `create_db_adapter(...)` | фабрика: без DSN → JSON; с DSN → Postgres |

Порог сравнивается с баллом \(s = c/(c+0{,}03)\): для TF-IDF по умолчанию \(\tau = 0{,}60\), для SBERT — \(\tau = 0{,}80\) и относительный порог \(s_{\max}-0{,}002\). Для SBERT абсолютный порог top-k пар VU–TH не отсекает, поэтому к угрозам по уязвимости добираются следующие кандидаты с \(s \ge 0{,}60\) и не ниже \(s_{\max}-0{,}002\). Связи VU–TT и TH–TT добором не расширяются.
