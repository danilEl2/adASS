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

```powershell
git tag v2026.12.28
git push origin v2026.12.28
```

Готовые архивы локальной сборки появляются в `work/release/` (каталог локальный, в git не кладётся). На целевом компьютере не нужны Git и установленный Python: внутри архива уже есть `runtime/` и `app/`. Запуск: `Zapustit.bat` или `./zapustit.sh`.
