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
Пересборка docx: `python codes/scripts/md_to_docx.py`.

## Быстрый старт прототипа

```powershell
cd work/prototype
pip install -r requirements.txt
python -m src.cli
```
