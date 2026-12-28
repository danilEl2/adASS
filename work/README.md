# work

Практические материалы ВКР для репозитория: прототип и документы в **`.docx`**.

Рабочие черновики глав в Markdown лежат **только** в `localdocs/` (локально, не в git). Здесь — код и сдаваемые `.docx`.

## Структура

| Путь | Содержание |
| --- | --- |
| `prototype/` | Рабочий прототип сопоставления VU–TT–TH (Python) |
| `figures/` | UML/ERD/сетевой график: PlantUML + PNG (рис. 2.6–2.11, 2.17, 3.1; экраны 2.12–2.16) |
| `Glava_2_Konstruktorskaya_chast.docx` | Глава 2 (сдаваемая копия) |
| `Glava_3_Eksperimentalnaya_chast.docx` | Глава 3 (сдаваемая копия) |
| `Prakticheskaya_chast_glavy_2_3.docx` | Главы 2–3 одним файлом |

Черновики: `localdocs/glava2/`, `localdocs/glava3/`.  
Источники структуры/аналитики: `codes/extracted/`.  
Внутренние копии `Glava_*.docx` / `Prilozhenie_*.docx`: `python codes/scripts/md_to_docx.py`.  
Пакет Ады с русскими именами файлов этим скриптом не пересобирать: править текст в её docx (`python codes/scripts/patch_docx_text.py`) и сверять оформление (`python codes/scripts/check_docx_preserve.py`).

## Быстрый старт прототипа

```powershell
cd work/prototype
pip install -r requirements.txt
python -m src.cli
```

## Релиз для стороннего ПК

Автономные комплекты Windows x64 и Linux x64 собираются командой:

```powershell
python codes/scripts/build_release.py
```

В Windows эта команда собирает оба комплекта (для Linux нужен WSL Ubuntu), в Linux — только Linux-комплект.

В GitHub сборка запускается workflow `.github/workflows/release.yml` при отправке тега `v*` и публикует проверенные архивы Windows и Linux в GitHub Releases. Ручной запуск на вкладке **Actions** сохраняет архивы как артефакты без публикации релиза.

### Версии

Релизы используют семантические версии `MAJOR.MINOR.PATCH`:

- **PATCH** — исправления ошибок: `0.1.0` → `0.1.1`;
- **MINOR** — новые совместимые возможности: `0.1.1` → `0.2.0`;
- **MAJOR** — несовместимые изменения: `0.2.0` → `1.0.0`.

Предварительную версию можно задать суффиксом, например `0.2.0-rc.1`: такой релиз публикуется как предварительный.

```powershell
python codes/scripts/release_version.py          # показать текущую версию
python codes/scripts/release_version.py minor    # или patch / minor / major
python codes/scripts/release_version.py --set 0.2.0-rc.1
```

Скрипт обновляет версию в `work/prototype/src/__init__.py` и `work/prototype/gui/__init__.py`. Версия отображается в заголовке главного окна и по команде `python -m src.cli --version`, а также входит в имена архивов.

После изменения версии закоммитьте и отправьте изменения. Затем создайте и отправьте тег, совпадающий с версией:

```powershell
$version = python codes/scripts/release_version.py
git tag "v$version"
git push origin "v$version"
```

Если тег не совпадает с версией программы, сборка в GitHub остановится до начала создания архивов. Ранее опубликованные релизы с датами в названиях сохраняются.

Готовые архивы локальной сборки появляются в `work/release/` (каталог локальный, в git не кладётся). На целевом компьютере не нужны Git и установленный Python: внутри архива уже есть `runtime/` и `app/`. Запуск: `Zapustit.bat` или `./zapustit.sh`.
