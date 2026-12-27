# adASS

Настольное приложение **СВУ** сопоставляет уязвимости (VU), тактики и техники (TT) и угрозы безопасности информации (TH). Код находится в `work/prototype/`. Основной режим работы — TF-IDF с лемматизацией `pymorphy3` и хранением данных в локальных файлах.

## Развёртывание на новом стенде

### 1. Требования

| Параметр | Требование |
| --- | --- |
| ОС | Windows 10/11 или Linux (Astra Linux, ALT Linux, РЕД ОС) с графической средой для запуска GUI |
| Python | 3.10 или новее, с модулями `venv` и `pip`. Контрольный запуск выполнен на Python 3.11 |
| Диск | Не менее 1 ГБ свободного места для приложения и зависимостей; дополнительные выгрузки БДУ занимают отдельное место |
| Права | Право записи в каталог приложения |
| Сеть | Доступ к GitHub и индексу пакетов Python при установке. Для изолированного стенда см. раздел «Установка без интернета» |

В репозитории уже есть демонстрационные корпуса и учётные записи. После установки зависимостей приложение работает локально с TF-IDF.

### 2. Установка Python и Git

**Windows.** Скачайте и установите:

- Python 3.11 с [python.org](https://www.python.org/downloads/windows/). В установщике отметьте **Add python.exe to PATH**;
- Git с [git-scm.com](https://git-scm.com/downloads).

Откройте новое окно PowerShell и проверьте установку:

```powershell
python --version
python -m pip --version
git --version
```

**Linux на базе Debian/Ubuntu.**

```bash
sudo apt update
sudo apt install git python3 python3-venv python3-pip
python3 --version
git --version
```

**Linux с пакетным менеджером DNF (например, РЕД ОС).**

```bash
sudo dnf install git python3 python3-pip
python3 --version
git --version
```

В ALT Linux используйте `apt-get` для установки `git` и `python3`. Если версия системного Python ниже 3.10, установите более новую версию и используйте её команду вместо `python3` во всех дальнейших шагах.

### 3. Получение приложения

Откройте терминал в каталоге, доступном пользователю для записи, например в домашнем каталоге, и выполните:

```text
git clone -b main https://github.com/danilEl2/adASS.git
cd adASS
```

Если репозиторий закрыт, Git запросит учётные данные GitHub. При запросе пароля используйте персональный токен доступа с правом чтения репозитория.

Можно также скачать ZIP-архив ветки `main` через **Code → Download ZIP** на странице репозитория и распаковать его. Для переноса вручную достаточно скопировать весь каталог `work/prototype/`, включая `src/`, `gui/`, `data/`, `ensure_env.py` и `requirements.txt`. Сохраните структуру `adass/work/prototype/`, чтобы дополнительные данные из `adass/input/` находились по ожидаемым путям. Виртуальное окружение создайте заново на новом стенде.

### 4. Создание окружения и установка зависимостей

**Windows (PowerShell):**

```powershell
cd work\prototype
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe ensure_env.py --no-install
```

**Linux:**

```bash
cd work/prototype
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python ensure_env.py --no-install
```

Последняя команда должна вывести версии пакетов и сообщение `Зависимости OK`. Команды ниже вызывают интерпретатор из `.venv` напрямую, поэтому активировать окружение не требуется. Все они выполняются из `work/prototype/`.

### 5. Контрольный запуск

**Windows:**

```powershell
.\.venv\Scripts\python.exe -c "import pymorphy3; print(pymorphy3.MorphAnalyzer().parse('уязвимости')[0].normal_form)"
.\.venv\Scripts\python.exe -m src.cli --data data/sample_corpus.json --out out/check --model tfidf --top_k 5
.\.venv\Scripts\python.exe -m src.negative_tests
```

**Linux:**

```bash
.venv/bin/python -c "import pymorphy3; print(pymorphy3.MorphAnalyzer().parse('уязвимости')[0].normal_form)"
.venv/bin/python -m src.cli --data data/sample_corpus.json --out out/check --model tfidf --top_k 5
.venv/bin/python -m src.negative_tests
```

Первая команда должна вывести `уязвимость`: это подтверждает работу словаря лемматизации. Контрольный прогон CLI не запрашивает пароль и должен завершиться с результатом:

```text
Модель: tfidf
Троек Vul-Th-TT: 27
Accuracy=0.900  Precision=0.583  Recall=0.875  F1=0.700  MRR=0.833
```

Результаты сохраняются в `work/prototype/out/check/`:

| Файл | Содержание |
| --- | --- |
| `summary.md` | Параметры запуска, версии и сводка. В графе ожидаются 19 вершин и 46 рёбер |
| `metrics.json` | Метрики качества |
| `matches_vu_th.csv`, `matches_vu_tt.csv`, `matches_th_tt.csv` | Результаты сопоставления; те же данные сохраняются в `.md` |
| `triples.csv` | Найденные тройки |
| `scenario.graphml` | Граф сценария |
| `embeddings.npz` | Векторные представления |

В отчёте `work/prototype/out/negative_tests.md` проверьте, что нет строк `FAIL`. Если внешние выгрузки БДУ не перенесены, отдельные проверки получат статус `SKIP` — это ожидаемо.

### 6. Запуск графического интерфейса

**Windows:**

```powershell
.\.venv\Scripts\python.exe -m gui.main
```

**Linux** (в графическом сеансе):

```bash
.venv/bin/python -m gui.main
```

В окне **«Вход — СВУ»** введите одну из демонстрационных учётных записей и нажмите **«Войти»**:

| Логин | Пароль | Доступ |
| --- | --- | --- |
| `admin` | `admin` | Работа специалиста и меню «Администрирование»: учётные записи и журнал аудита |
| `specialist` | `specialist` | Загрузка готовых корпусов, сопоставление, отчёты и граф |

Проверка интерфейса:

1. Убедитесь, что открылось главное окно с вкладками **«Загрузка»**, **«Сопоставление»**, **«Отчёты»** и **«Граф»**.
2. На вкладке **«Загрузка»** нажмите **«Демо-корпус»**, выберите модель **TF-IDF** и нажмите **«Загрузить»**.
3. После завершения откроется вкладка **«Сопоставление»**. Проверьте результаты на вкладке **«Отчёты»**, затем на вкладке **«Граф»** нажмите **«Построить»**.
4. Закройте приложение через **«Файл» → «Выход»**. Для проверки второй роли запустите его снова под другой учётной записью. Записи о входе появятся в `work/prototype/out/audit_log.jsonl`.

В Windows есть также файл `work/prototype/Запустить_программу.bat`. Он запускает системный Python (`py -3` или `python`) и при отсутствии пакетов устанавливает их в это окружение. Для работы в созданном `.venv` используйте команду запуска из этого раздела.

Перед передачей стенда пользователям войдите как `admin` и смените демонстрационные пароли в **«Администрирование» → «Учётные записи…»**. Введите существующий логин, отображаемое имя, новый пароль и выберите соответствующую роль: для `admin` — **«администратор + специалист»**, для `specialist` — **«специалист»**. Нажмите **«Сохранить учётную запись»**. Там же создаются новые пользователи.

### 7. Установка без интернета

На компьютере с доступом к интернету, **той же ОС, архитектурой и версией Python**, что и на целевом стенде, получите репозиторий и скачайте зависимости:

```text
cd adASS/work/prototype
python -m pip download -r requirements.txt -d wheelhouse
```

В Linux вместо `python` используйте `python3`. Перенесите на целевой стенд репозиторий вместе с каталогом `work/prototype/wheelhouse/`, а также установочные файлы Python. Создайте виртуальное окружение на целевом стенде, как описано в шаге 4, и установите пакеты из локального каталога.

**Windows:**

```powershell
.\.venv\Scripts\python.exe -m pip install --no-index --find-links wheelhouse -r requirements.txt
.\.venv\Scripts\python.exe ensure_env.py --no-install
```

**Linux:**

```bash
.venv/bin/python -m pip install --no-index --find-links wheelhouse -r requirements.txt
.venv/bin/python ensure_env.py --no-install
```

Затем выполните шаги 5 и 6.

### 8. Дополнительные данные БДУ

Для первого запуска достаточно готовых корпусов: `data/sample_corpus.json`, `data/extended_corpus.json`, `data/bdu_corpus.json` и `data/scanoval_corpus.json` внутри `work/prototype/`.

Чтобы собрать новый корпус из [Банка данных угроз ФСТЭК](https://bdu.fstec.ru/), поместите выгрузки в корень репозитория:

```text
adass/
  input/
    bdu/
      thrlist.xlsx
      vulxml.xml.gz
  work/
    prototype/
```

Каталог `input/` не входит в Git. Если скачан несжатый `vulxml.xml`, сожмите его в формате gzip или используйте выгрузку `vullist.xlsx`.

Из `work/prototype/` выполните импорт. В Windows замените `python` на `.\.venv\Scripts\python.exe`, в Linux — на `.venv/bin/python`:

```text
python -m src.import_bdu --vul-limit 50 --out out/bdu_corpus.json
python -m src.cli --data out/bdu_corpus.json --out out/bdu --model tfidf
```

Вариант с XLSX, если `input/bdu/vullist.xlsx` и `input/bdu/thrlist.xlsx` находятся на месте:

```text
python -m src.import_bdu --from-vullist --vul-limit 50 --out out/bdu_corpus.json
```

Полученный корпус можно открыть в GUI кнопкой **«Обзор…»** на вкладке **«Загрузка»**. Остальные форматы, включая ScanOVAL и OVAL, описаны в [README прототипа](work/prototype/README.md).

### 9. Резервное копирование и обновление

Закройте приложение и сохраните:

- `work/prototype/data/` — корпуса и учётные записи (`data/users.json`);
- `work/prototype/out/` — результаты, журнал аудита (`audit_log.jsonl`) и сохранённые решения специалиста (`match_validation.json`);
- `input/` — внешние выгрузки, если они использовались.

Для обновления установки, полученной через Git, выполните из корня `adass/`:

```text
git status --short
git pull --ff-only origin main
```

Изменения учётных записей и корпусов затрагивают отслеживаемые файлы в `data/`. Если Git сообщает о локальных изменениях или конфликте, сохраните эти файлы отдельно и согласуйте их с новой версией перед обновлением. После обновления повторно установите зависимости из `requirements.txt` (шаг 4) и выполните контрольный запуск.

### 10. Устранение неполадок

| Проблема | Решение |
| --- | --- |
| Команда `python` или `python3` не найдена | Проверьте установку Python и PATH, затем откройте новый терминал. В Windows можно проверить наличие запускателя командой `py -3 --version` и создать окружение через `py -3 -m venv .venv` |
| Linux не создаёт виртуальное окружение | Установите пакет `python3-venv` для используемой версии Python |
| `No module named src` или `gui` | Перейдите в каталог `adass/work/prototype/` и повторите команду |
| Не устанавливаются зависимости | Проверьте доступ к индексу пакетов или используйте локальный `wheelhouse`. Повторите установку интерпретатором из `.venv` |
| В Linux GUI сообщает об ошибке Qt/X11 или `xcb` | Запускайте приложение в графическом сеансе и установите системную библиотеку, указанную в сообщении об ошибке. Например, для `libxcb-cursor.so.0` в Debian/Ubuntu нужен пакет `libxcb-cursor0` |
| `Неверный логин или пароль` | Проверьте учётные данные. Учётные записи хранятся в `work/prototype/data/users.json`; при наличии резервной копии восстановите файл из неё |
| Не удаётся записать результаты | Проверьте права записи в `work/prototype/out/` и `work/prototype/data/` |

## Дополнительная документация

- [Руководство оператора](work/prototype/ИНСТРУКЦИЯ_ОПЕРАТОРА.md)
- [Описание прототипа, форматов входных данных и конвертеров](work/prototype/README.md)
