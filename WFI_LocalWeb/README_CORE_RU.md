> Архивная инструкция CLI 1.0. Упоминания evidence и DOCX относятся к исходному пакету Assignment 4; в веб-пакет они не включены. Для запуска этой версии используйте README_RU.md.

# Windows Forensic Investigator — Assignment 4

Учебный многофайловый инструмент Python 3.11+ для локального сбора и анализа. Работает без pip-зависимостей, установки пакета и сети. Реальный сбор на Windows 11 в этой работе НЕ выполнялся. `evidence/` содержит исключительно synthetic fixtures, измерения и отчёты выполненных тестов. DOCX описывает исследование проверки конвейера, а не эксперимент с повреждёнными дисками из предыдущей темы. Исходная рубрика Assignment 4 не предоставлена; соответствие конкретным требованиям преподавателя не подтверждается.

## 1 Подготовка Windows 11 и VS Code

Распакуйте ZIP в отдельную локальную папку вне OneDrive/Dropbox и сетевых дисков. Установите Python 3.11+ и VS Code заранее; программе интернет не нужен. В VS Code: File → Open Folder → папка с README, Terminal → New Terminal → PowerShell. Проверьте Python:

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m wfi --help
```

Активация окружения и изменение ExecutionPolicy не требуются. Если `py` отсутствует, укажите полный путь к установленному python.exe. В VS Code выберите Python: Select Interpreter → `.venv\Scripts\python.exe`. Команды выполняются из папки проекта.

## 2 Безопасная демонстрация без доступа к системным данным

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m wfi fixtures --out demo_case
.\.venv\Scripts\python.exe -m wfi verify --case demo_case
.\.venv\Scripts\python.exe -m wfi analyze --case demo_case --out demo_report
Start-Process .\demo_report\report.html
.\.venv\Scripts\python.exe tools\evaluate.py --out experiment_new
```

Каждый каталог вывода должен быть новым: повторный запуск с тем же именем намеренно запрещён. Для сценариев используйте `--scenario missing` или `--scenario malformed`. Ожидается 7, 5 и 3 строки соответственно. Это сохранённые строки от условного полного набора из 7, а не процент восстановления реального диска. `malformed` содержит испорченный XML, но корректный manifest: тестируется обработка повреждённого источника; изменение файла ПОСЛЕ manifest проверяется отдельно и блокирует анализ.

## 3 Реальный сбор только с разрешением владельца

Журналы могут содержать имена пользователей, компьютеров, пути и параметры процессов; Registry и PF также чувствительны. Получите разрешение владельца с указанием цели, каналов, срока хранения и места хранения. Флаг `--consent` означает ваше подтверждение такого разрешения; он не доказывает юридическое согласие. Без флага программа прекращает работу до доступа к источникам. Ниже команды только для ручного выполнения на разрешённой машине. Не запускайте их для демонстрации synthetic.

```powershell
.\.venv\Scripts\python.exe -m wfi collect --out case_local_01 --consent
.\.venv\Scripts\python.exe -m wfi verify --case case_local_01
.\.venv\Scripts\python.exe -m wfi analyze --case case_local_01 --out report_local_01
```

По умолчанию: System и Application, Registry HKCU текущего процесса и HKLM Run/RunOnce в 32/64-bit views, только метаданные `.pf` в `%SystemRoot%\Prefetch`. Опциональный расширенный запуск после отдельного согласования Security и содержимого PF:

```powershell
.\.venv\Scripts\python.exe -m wfi collect --out case_local_02 --consent --security --copy-prefetch
```

Security и Prefetch могут требовать Terminal/VS Code Run as administrator. Не повышайте права автоматически: сначала просмотрите `acquisition.json`. Access denied записывается как ошибка источника, отсутствующий ключ как `absent`, пустой ключ как `ok` с 0 значений. При ошибках команда сбора всё равно сохраняет частичный набор: успешное завершение команды не означает полноту. Проверяйте все `statuses`, а также `issues` в summary.json. Экспорт/декодирование каналов ограничено таймаутом 120 секунд на команду. Большие журналы могут потребовать другой инструмент; XML свыше 64 MiB анализатор отклоняет.

`wevtutil epl` экспортирует EVTX, затем `qe /lf:true` читает экспорт в XML; EVTX остаётся исходным evidence, анализ идёт по XML. Программа не очищает журналы, не меняет Registry и не исполняет строки автозапуска. Нет удалённых запросов или отправки файлов. Экспортируются целые выбранные каналы без фильтра по дате. Только текущий HKCU, не все профили и не offline hives. На 32-bit ОС views могут совпадать; записи не следует считать независимыми находками.

## 4 Интерпретация и ограничения

* Timeline приводит даты к UTC. `event_time` — SystemTime события; `observation_time` — момент чтения значения Registry, НЕ время создания/изменения ключа; `filesystem_mtime` — время изменения PF, НЕ время запуска приложения. Время машины может быть неверным.
* Prefetch здесь НЕ парсится: нет проверки версии, декомпрессии MAM, run count, embedded last-run times или списков зависимостей. Наличие PF само по себе не доказывает пользователя, точное время и злонамеренность. Отсутствие PF не доказывает отсутствие запуска. Synthetic `.pf` — явно маркированные фиктивные байты, не валидный Windows PF.
* Сбор read-only относится к отсутствию преднамеренных записей в источники. Python и Windows при запуске меняют состояние живой системы: создаются процессы, возможны новые события/Prefetch и изменения access time. Это не write-blocked acquisition и не атомарный snapshot. Источники могут изменяться во время сбора; простая проверка size/mtime PF не исключает все гонки. Hash копии не доказывает неизменность исходника.
* Флаги review для Event ID 4625, 7045, 1102 и autostart_review — эвристические поводы ручного просмотра; провайдер и контекст должны проверяться по EVTX. Нет оценки malware detection, false positive rate или атрибуции. Ключ Run не является доказательством вредоносности.
* SHA256 manifest фиксирует относительные пути, размеры и содержимое всех файлов набора кроме самого manifest.json. verify замечает добавление/удаление/изменение файлов. Это не подпись: заменив данные вместе с manifest, можно скрыть подмену. Сохраните hash manifest отдельно в доверенном журнале; описывайте chain of custody, оператора и переносы самостоятельно. HTML/CSV не заменяют evidence.
* HTML экранирует данные, не загружает внешние ресурсы; CSV защищает начальные формулы апострофом, JSON сохраняет исходный текст. Не открывайте недоверенные исходники как программы. Нет гарантии безопасного анализа произвольных враждебных файлов, используйте отдельную среду.

## 5 Структура и воспроизводимость

`wfi/collect.py` — Windows collector; `integrity.py` — SHA256; `analyze.py` — XML/JSON, timeline, HTML/CSV; `fixtures.py` — безопасные данные; `__main__.py` — CLI; `tests/` — unit tests с mock Windows APIs; `tools/evaluate.py` — 30 synthetic runs (3 сценария × 10), 15 пар повторов; `evidence/` — фактические измерения и все synthetic case/report; `Assignment4_Report.docx` — английский научный отчёт.

Результаты конкретного запуска: `evidence/environment.json`, `measurements.csv`, `unit-tests.txt`. Время измеряет анализ с проверкой hash и созданием отчётов, без генерации fixture; оно зависит от среды и не характеризует скорость сбора EVTX. Для новой оценки укажите новый каталог. Runtime не использует сеть. Пакет не включает реальные evidence с вашей машины. Не публикуйте реальные сборы; храните на защищённом локальном носителе с ограниченными правами и удаляйте по согласованному сроку хранения.

Коды выхода: 0 — команда завершена (проверьте source statuses/issues), 1 — verify нашёл нарушения, 2 — ошибка CLI/целостности/пути. При повреждении manifest анализ останавливается. Не пересоздавайте manifest реального evidence для обхода ошибки.

## Источники

Microsoft wevtutil: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil

Microsoft Run and RunOnce: https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys

Microsoft Incident Response Guidebook: https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf
