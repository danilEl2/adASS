# Прототип модуля сопоставления VU–TT–TH

Исследовательский прототип практической части глав 2–3 ВКР (чеклист Ады):  
загрузка → предобработка → векторизация → сопоставление → тройки / граф → метрики.

При старте CLI и GUI модуль `ensure_env.py` проверяет версию Python (≥ 3.10) и пакеты из `requirements.txt`; недостающие или устаревшие зависимости ставятся через `pip` автоматически. В `requirements.txt` входят `torch` и `transformers` для SBERT и ruBERT. Дополнительно `ensure_env.py` сообщает, есть ли кэш весов этих моделей. Если пакеты поставить не удалось, TF-IDF всё равно запускается, а пункты **SBERT** и **ruBERT** в GUI выбрать нельзя.

Если при старте видно `torch нет, transformers нет`, программа не сломана: можно работать на TF-IDF. Чтобы включить SBERT или ruBERT:

1. Закройте GUI.
2. Поставьте зависимости тем же Python, которым запускается программа: `python -m pip install -r requirements.txt`.
3. Повторите `ensure_env.py --no-install` тем же Python. В строках SBERT и ruBERT должны появиться версии пакетов.
4. Если написано `веса есть`, снимок модели уже скачан: SBERT и ruBERT грузятся из локального кэша без интернета. Если `весов нет`, первый запуск модели скачает веса, нужен интернет.
5. Войдите как `admin` и выберите модель на вкладке **«Загрузка»**.

Подробности — в корневом `README.md`, раздел 9.1.1.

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

**Роли и доступ:**

- `specialist` — загрузка готовых корпусов, сопоставление с TF-IDF, подтверждение и отклонение связей, отчёты и построение графа. Изменение порогов пар и троек, пересчёт и загрузка XML БДУ (vulxml) недоступны.
- `admin` — функции специалиста, настройка порогов пар и троек, пересчёт, загрузка XML БДУ, управление учётными записями и просмотр журнала аудита. Учётная запись совмещает роли администратора и специалиста.
- CLI (`python -m src.cli`) — запуск конвейера из командной строки без запроса пароля. Модель и параметры сопоставления задаются аргументами командной строки.

В GUI для `specialist` до первой загрузки список моделей активен. При запуске загрузки программа принудительно устанавливает TF-IDF, после загрузки выбор модели блокируется.

**Учётки / аудит (без СУБД):** `data/users.json` и журнал аудита (`src.auth_store`, `src.audit_log`). Демо: `admin`/`admin`, `specialist`/`specialist`.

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
| `torch`, `transformers` | SBERT и ruBERT; без них GUI оставляет TF-IDF |

HTML-экспорт графа пишется самой программой (SVG в одном файле, без сети). Строка `# pyvis` в `requirements.txt` остаётся закомментированной: vis.js у pyvis грузится с CDN, для офлайн-стенда этот пакет не нужен.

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

1. **Загрузка** — готовый JSON-корпус (`data/sample_corpus.json`, `data/extended_corpus.json`, `data/bdu_corpus.json`, `data/scanoval_corpus.json`), частичная выгрузка VU/TH/TT (JSON/CSV) или HTML ScanOVAL. Для HTML ScanOVAL автоматически устанавливается тип **«Корпус (VU+TH+TT)»**; доступны фильтры риска, Top-N и уникальности BDU. Для специалиста при загрузке устанавливается TF-IDF. Кнопка **«Загрузить»** запускает обработку в фоне (`QThread`). После завершения открываются вкладка **«Сопоставление»** и информационное окно **«Загрузка»**.
2. **Сопоставление** — список VU, карточка, кандидаты; кнопки **«Подтвердить выбранные»**, **«Отклонить выбранные»**, **«Подтвердить все (≥τ)»**. Кнопка **«Сохранить изменения»** сохраняет решения в `match_validation.json`. Изменение порога пар τ и кнопка **«Пересчитать»** доступны администратору.
3. **Отчёты** — фильтры по статусу, объекту и периоду VU; для ScanOVAL — **«№ отчёта»** и **«Дата скана»** из `corpus.meta`. На вкладке отображаются метаданные отчёта ScanOVAL. Доступны **«Экспорт в CSV»** и **«Печать / PDF»**.
4. **Граф** — граф G' (VU–TT–TH), цветовая легенда, кнопки **«Построить»** и **«Экспорт»**. Изменение порога троек τ доступно администратору. Форматы экспорта: GraphML, PNG и HTML.

Цвета сходства считаются по баллу \(s = c/(c+0{,}03)\) от порога пар \(\tau\) текущей модели: серый ниже \(\tau\), жёлтый от \(\tau\), зелёный от середины отрезка \([\tau; 1]\). Если вся текущая выдача VU–TH попадает в одну зону, а баллы различаются, границы пересчитываются по третям диапазона этой выдачи. Смена модели, порога или корпуса пересчитывает шкалу. Сообщения об ошибках — на русском.

### Совместимость и ограничения

- ОС: Windows 10–11; целевой контур гл. 2.2 — также Astra Linux / ALT Linux / РЕД ОС (свободный стек Qt).
- Офлайн: без запросов к внешним API.
- Данные на первом этапе — память + JSON. PostgreSQL + pgvector — целевой контур (`sql/schema_pgvector.sql` + `db_adapter.py`); GUI без БД работает на JSON-корпусе.

## Контрольный прогон CLI (обучающий контур)

```powershell
python -m src.cli --data data/sample_corpus.json --model tfidf --top_k 5
```

CLI запускается без запроса пароля. Основные параметры:

| Параметр | Назначение |
| --- | --- |
| `--data` | Входной JSON-корпус |
| `--out` | Каталог результатов |
| `--model` | Модель векторизации: `tfidf`, `rubert` или `sbert` |
| `--tau` | Порог сопоставления пар |
| `--tau_triples` | Порог формирования троек |
| `--top_k` | Параметр top-k для ранжирования кандидатов |

Порог сравнивается с баллом \(s = c/(c+0{,}03)\). Если `--tau` и `--tau_triples` не заданы, CLI и GUI берут значения модели: TF-IDF — \(\tau = 0{,}60\) и порог троек \(0{,}40\); SBERT — \(\tau = 0{,}80\), относительный порог \(s_{\max}-0{,}002\) и порог троек \(0{,}9659\) (перевод косинуса \(0{,}85\)); ruBERT — \(\tau = 0{,}80\) и стартовый порог троек \(0{,}9635\). Если этот порог выше всех троек текущей выдачи, конвейер снижает его до сильнейших троек корпуса. В GUI автоматический порог троек определяется заново при каждой загрузке корпуса и пересчёте; порог, заданный администратором вручную, сохраняется. Для SBERT и ruBERT, если все top-k кандидатов не ниже абсолютного порога, в выдачу добавляются следующие по рангу кандидаты с \(s \ge 0{,}60\) и не ниже \(s_{\max}-0{,}002\), ещё не больше top-k штук. В GUI администратор меняет порог пар на вкладке «Сопоставление» с шагом 0,01 и порог троек на вкладке «Граф» с четырьмя знаками после запятой.

Ожидаемые ориентиры на демо-корпусе (TF-IDF, \(\tau = 0{,}60\), порог троек \(0{,}40\)):

| Метрика | Ориентир |
| --- | ---: |
| Accuracy | 0,900 |
| Precision | 0,583 |
| Recall | 0,875 |
| F1 | 0,700 |
| MRR | 0,833 |
| Тройки | 27 |
| Граф | 19 вершин / 46 рёбер |

Исходный контрольный прогон выполнен 22.12.2026 на `data/sample_corpus.json` (6 VU, 10 TH, 5 TT). Повторная проверка 27.12.2026 на Windows с системным Python 3.11.0 подтвердила контрольные показатели TF-IDF.

Сравните выдачу с `expert_links` в `data/sample_corpus.json` и сводкой `summary.md`.

### Результаты перепроверки CLI 27.12.2026

Стенд: Windows, системный Python 3.11.0. Для SBERT использованы веса из локального кэша.

| Модель | Корпус | Accuracy | Precision | Recall | F1 | MRR | Троек | Граф: вершины / рёбра |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| TF-IDF | `sample_corpus.json` | 0,900 | 0,583 | 0,875 | 0,700 | 0,833 | 27 | 19 / 46 |
| TF-IDF | `extended_corpus.json` | 0,930 | 0,364 | 0,160 | 0,222 | 0,250 | 12 | 23 / 31 |
| TF-IDF | `bdu_corpus.json` | 0,992 | 0 | 0 | 0 | 0 | 360 | 137 / 567 |
| TF-IDF | `scanoval_corpus.json` | 0,993 | 0 | 0 | 0 | 0 | 157 | 122 / 312 |
| SBERT | `sample_corpus.json` | 0,800 | 0,333 | 0,500 | 0,400 | 0,542 | 86 | 18 / 86 |

Для SBERT на демо-корпусе использован порог пар τ = 0,80.

**Интерпретация метрик.** Для оценки качества сопоставления используются размеченные `sample_corpus.json` и `extended_corpus.json`. В поставляемых `bdu_corpus.json` и `scanoval_corpus.json` экспертная разметка отсутствует. Выводимые для них значения Accuracy, Precision, Recall, F1 и MRR нельзя использовать для оценки качества сопоставления. Эти корпуса позволяют проверить выполнение конвейера, формирование троек и построение графа.

## Негативные проверки

```powershell
python -m src.negative_tests
```

Результаты сохраняются в `negative_tests.md`. В контрольном прогоне 27.12.2026 команда завершилась с кодом `0`; строки `FAIL` в отчёте отсутствовали.

При наличии локальных выгрузок БДУ проверки `vullist` и сборки корпуса из частичных данных (C4) завершились со статусом `OK`. При отсутствии необходимых внешних данных отдельные проверки могут получить статус `SKIP`.

Отдельно подтверждено, что CLI при отсутствии входного файла или при значении `--tau 1.5` завершается с кодом `1` и выводит сообщение об ошибке на русском языке.

## Выход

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
| `data/sample_corpus.json` | Демо-корпус: 6 VU / 10 TH / 5 TT, 8 `expert_links` |
| `data/bdu_corpus.json` | Выборка БДУ из поставки: 50 VU / 243 TH / 10 тактик (TT), без экспертной разметки |
| `data/extended_corpus.json` | Расширенный корпус: 16 VU / 25 TH / 10 TT, 25 `expert_links` |
| `data/scanoval_corpus.json` | Корпус из HTML ScanOVAL + thrlist + `tactics.json`: 50 VU / 243 TH / 145 TT, без экспертной разметки (S3; пересборка — `import_scanoval --corpus`) |
| `data/fixtures/scanoval_mini.html` | Мини-фикстура отчёта для негативных тестов (S7) |
| `data/tactics.json` | Т1–Т10 + 145 техник (Приложение 11 Методики ФСТЭК). В отчётах, графе и CSV выводятся эти обозначения (`T2`, `T2.3`), не внутренние `TT.02` |
| `data/techniques.csv` | Плоская выгрузка техник для таблиц/импорта |

**Состав TT при импорте БДУ.** Готовый `data/bdu_corpus.json` содержит 10 тактик. При повторной сборке через `src.import_bdu` с `--vul-limit 50` в прогоне 27.12.2026 получено 50 VU / 243 TH / 145 техник (TT). Одинаковый состав получен при импорте из XML БДУ и из `vullist.xlsx` с параметром `--from-vullist`. В обе выборки вошли все 6 демо-ID.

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
python -m src.converters data/sample_corpus.json --out data/from_converters.json
# ScanOVAL → полный корпус (как S3)
python -m src.converters data/fixtures/scanoval_mini.html --corpus --risk critical,high --out data/scanoval_corpus.json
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
| XML БДУ в GUI | `*.xml` / `*.xml.gz` | `convert_to_corpus(VULXML)` + GUI | VU или полный корпус (тип «Корпус»); загрузка доступна администратору | есть (C3) |
| OVAL / сканеры РФ | `oval_definitions` / `oval_results` XML | `converters.oval` / `import_oval` | VU; `--corpus` → полный | есть (C6) |

**Ограничения:** офлайн; полные дампы БДУ/HTML ScanOVAL **не** в git; конвертеры только нормализуют в JSON.

Импортёр БДУ → новый корпус. В примере результат импорта сохраняется в `data/bdu_from_xml.json` отдельно от поставляемого `data/bdu_corpus.json`:

```powershell
python -m src.import_bdu --vulxml data/fixtures/vulxml_mini.xml --vul-limit 50 --out data/bdu_from_xml.json
python -m src.build_extended_corpus --out data/extended_corpus.json
python -m src.cli --data data/extended_corpus.json --model tfidf
```

Параметры импортёра: `--vul-ids`, `--keyword`, `--threat-limit`, `--no-demo`, `--no-keywords`.  
C2 — альтернатива vulxml: `--from-vullist` или `--vullist path\to\vullist.xlsx` (тот же `--vul-limit` / keywords / демо-ID).  
CLI-конвертер: `python -m src.converters data/fixtures/vulxml_mini.xml --limit 2 --out data/vulxml_mini.json` (+ `--corpus` → thrlist+tactics).  

**C3 — XML БДУ прямо в GUI/CLI** (без ручного `import_bdu` перед запуском):

```powershell
# CLI: выборка VU или полный корпус
python -m src.converters data/fixtures/vulxml_mini.xml --limit 2 --out data/vulxml_mini.json
python -m src.converters data/fixtures/vulxml_mini.xml --corpus --limit 2 --out data/bdu_from_xml.json
```

В GUI загрузка XML БДУ (vulxml) доступна администратору. Для пользователя `specialist` загрузка vulxml заблокирована. Тип **«Уязвимости (VU)»** используется для выборки VU, тип **«Корпус (VU+TH+TT)»** — для сборки полного корпуса с добавлением TH и TT из thrlist и `data/tactics.json`. Top-N задаёт лимит VU.

При проверке 27.12.2026 администратор загрузил `data/fixtures/vulxml_mini.xml` с типом **«Корпус (VU+TH+TT)»**. Получено 2 VU / 243 TH / 145 TT, сформирована 1 тройка.

**C4 — частичные CSV/JSON → полный корпус** (недостающие TH/TT из thrlist + `tactics.json`):

```powershell
# один файл VU (CSV или JSON со списком vulnerabilities)
python -m src.build_corpus --vu data/fixtures/vu_partial.csv --out data/partial_corpus.json
python -m src.build_corpus data/fixtures/vu_partial.json --out data/partial_from_json.json
# несколько сторон сразу (без автодополнения ненужных)
python -m src.build_corpus --vu vu.csv --th th.csv --tt tt.json --out data/corpus.json
# через единый слой конвертеров
python -m src.converters data/fixtures/vu_partial.csv --entity VU --corpus --threat-limit 50 --out data/partial_corpus.json
```

В GUI: тип **«Корпус (VU+TH+TT)»** + частичный `*.csv` / JSON только с VU — программа подтянет thrlist и `tactics.json`, затем запустит сопоставление. Фикстуры: `data/fixtures/vu_partial.csv`, `vu_partial.json`.

При контрольной сборке корпуса из CSV через `src.build_corpus` 27.12.2026 получено 2 VU / 243 TH / 145 TT.

По умолчанию в выборку входят 6 демо-ID из `sample_corpus.json` и приоритет по ключевым словам КИИ/телеком.  
`bdu_corpus.json` без разметки — только smoke; метрики гл. 3 — на `sample_corpus.json` и `extended_corpus.json` (оценка только по VU с `expert_links`).

### ScanOVAL (HTML → VU / корпус)

Штатный вход непрерывного мониторинга: HTML-отчёт ScanOVAL (OVAL/БДУ) → список VU → (опц.) обогащение из локального БДУ → корпус VU+TH+TT для CLI/GUI.  
Пошагово для оператора GUI — `ИНСТРУКЦИЯ_ОПЕРАТОРА.md` (раздел «Отчёт ScanOVAL»).

**Откуда брать HTML**

1. В ScanOVAL откройте отчёт сканирования (профиль «Уязвимости»).
2. Браузер: «Сохранить как…» → **«Веб-страница, полностью»** (или HTML).
3. Типичное имя: `ScanOval_Report_<дата>_<uuid>.html` (~15 МБ на большой выгрузке).
4. Мини-фикстура для регрессии: `data/fixtures/scanoval_mini.html`.

**Офлайн:** парсер не ходит на `bdu.fstec.ru` / cve.org; ссылки из отчёта — только текст. Обогащение описаний — из локальных `vulxml.xml.gz` и/или `vullist.xlsx`.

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
python -m src.import_scanoval --html data/fixtures/scanoval_mini.html --risk critical,high --enrich-bdu --out data/scanoval_vulns.json

# полный корпус VU+TH+TT (S3)
python -m src.import_scanoval --html data/fixtures/scanoval_mini.html --risk critical,high --enrich-bdu --corpus --out data/scanoval_corpus.json
# имя *corpus* в --out включает режим S3 без явного --corpus
python -m src.cli --data data/scanoval_corpus.json --model tfidf
```

`--enrich-bdu` ищет BDU-ID в `vulxml.xml.gz`, недостающие — в `vullist.xlsx` (`--no-vullist` отключает Excel). Порог «короткого» текста: `--enrich-min-len` (по умолчанию 200). Параметры корпуса: `--thrlist`, `--tactics`, `--threat-limit`.

**Фильтры / лимиты:** `--risk critical,high`, `--limit N` (top-N по убыванию риска), дедуп по BDU по умолчанию (`--no-dedup` отключает). На больших отчётах (~15 МБ) в stderr — прогресс чтения/таблицы/фильтра.

**GUI:** на вкладке **«Загрузка»** выберите HTML-отчёт `ScanOval_Report_*.html`. Программа автоматически устанавливает тип **«Корпус (VU+TH+TT)»**. В блоке **«Фильтры ScanOVAL»** доступны настройки риска, Top-N, уникальности BDU и дополнительного обогащения описаний. Разбор отчёта выполняется в `QThread`.

При типе **«Корпус (VU+TH+TT)»** программа извлекает уязвимости из HTML и дополняет их угрозами и техниками из локальных данных thrlist и `tactics.json`.

При проверке 27.12.2026 для `data/fixtures/scanoval_mini.html` автоматически установился тип **«Корпус (VU+TH+TT)»**. При загрузке получено 2 VU и 243 TH.

Для работы с заранее собранным корпусом можно открыть `data/scanoval_corpus.json` (S3). Поставляемый файл содержит 50 VU / 243 TH / 145 TT. Метаданные отчёта отображаются на вкладке **«Отчёты»**.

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
- Адаптер ORM-прослойки: `db_adapter.py` (по умолчанию JSON; Postgres — опционально)
- SBERT (`--model sbert`) — дополнительный режим векторизации. В контрольном прогоне CLI 27.12.2026 на `data/sample_corpus.json` использованы веса из локального кэша и порог пар τ = 0,80.
- ruBERT (`--model rubert`) — дополнительный режим векторизации. Пакеты `torch` и `transformers` входят в `requirements.txt`.

### Адаптер БД (`db_adapter.py`)

GUI **не требует** PostgreSQL: статусы валидации пишутся в `match_validation.json`.  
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
| `JsonDBAdapter` | демо / офлайн, файл `db_store.json` |
| `PostgresDBAdapter` | DSN + `psycopg2`, схема из `sql/schema_pgvector.sql` |
| `create_db_adapter(...)` | фабрика: без DSN → JSON; с DSN → Postgres |

Порог сравнивается с баллом \(s = c/(c+0{,}03)\): для TF-IDF по умолчанию \(\tau = 0{,}60\), для SBERT — \(\tau = 0{,}80\) и относительный порог \(s_{\max}-0{,}002\). Для SBERT абсолютный порог top-k пар VU–TH не отсекает, поэтому к угрозам по уязвимости добираются следующие кандидаты с \(s \ge 0{,}60\) и не ниже \(s_{\max}-0{,}002\). Связи VU–TT и TH–TT добором не расширяются.
