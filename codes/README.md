# codes

Папка, которая попадает в репозиторий. Остальные локальные файлы проекта игнорируются через корневой `.gitignore`.

## Извлечение `input/` → текст

Локальные исходники ВКР (`input/*.docx`, `input/*.pdf`) не в git. Для работы с текстом:

```powershell
python codes/scripts/extract_input.py
# или
.\codes\scripts\extract_input.ps1
```

Результат: `codes/extracted/` — Markdown + `index.json` + README-каталог.
