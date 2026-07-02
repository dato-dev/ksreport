# ksreport — отчёты по аудиту Kubernetes (kubescape → PDF / XLSX / HTML)

Утилита превращает JSON-вывод [kubescape](https://github.com/kubescape/kubescape)
в развёрнутый отчёт безопасности кластера в форматах **PDF**, **XLSX** и **HTML**,
с опциональным разделом по уязвимостям образов (CVE) из grype или Trivy.

> ## 🐳 Рекомендуемый способ запуска — Docker
> В образе уже собрано всё: kubescape + grype + trivy + kubectl + ksreport. Локальная
> установка возможна, но требует вручную поставить и состыковать 3–4 инструмента
> разных версий — это заметно сложнее. **Если нет веской причины — используйте
> Docker:** см. [Запуск в Docker](#запуск-в-docker).
>
> ```bash
> docker pull dato1/ksreport:latest        # или ghcr.io/dato-dev/ksreport:latest
> # отчёт по кластеру (PDF+XLSX+HTML):
> docker run --rm -v "$PWD/kubeconfig:/kubeconfig:ro" -v "$PWD/out:/work/out" \
>   -e KUBECONFIG=/kubeconfig dato1/ksreport:latest ./scan-and-report.sh -n prod --html
> ```

---

## Содержание

- [Что внутри отчёта](#что-внутри-отчёта)
- [Примеры сканирования](#примеры-сканирования)
- [**Запуск в Docker** (рекомендуется)](#запуск-в-docker)
- [Уязвимости образов (CVE)](#уязвимости-образов-cve)
- [Все ключи CLI](#все-ключи-cli)
- [Запуск в CI/CD](#запуск-в-cicd)
- [Локальная установка (продвинутый вариант)](#локальная-установка-продвинутый-вариант)
- [Решение проблем](#решение-проблем)
- [Структура проекта](#структура-проекта)

---

## Что внутри отчёта

**PDF** (титул + резюме для руководства + 8–9 разделов):
- Резюме для руководства — светофор по фреймворкам и топ-5 рисков простым языком
- Краткое резюме — compliance score, распределение по критичности
- Соответствие фреймворкам (NSA, MITRE, CIS, ArmoBest…)
- Проблемы по namespace
- Топ проблемных контролей
- Детализация контролей (Control ID — ссылка на документацию)
- **Пути исправления** — конкретное место в манифесте и рекомендуемое значение
- Затронутые ресурсы
- Покрытие скана (что не проверено и почему)
- Уязвимости образов (CVE) — при `--vuln`; с колонкой **БДУ ФСТЭК** при `--bdu`
- Раздел «Динамика» — при `--compare`

**XLSX** — до 8 листов с автофильтрами, подсветкой по severity и кликабельными ссылками.

**HTML** (`--html`) — один самодостаточный файл: липкая навигация с якорями,
фильтры по severity и поиск в таблицах. Удобно класть на внутренний портал.

---

## Примеры сканирования

Справочник по всем сценариям — на **Docker** (приоритетный способ, всё уже в образе).
Локальные аналоги через `uv run` — в конце раздела.

Готовый образ публикуется в два реестра (semver-теги + `latest`):

```bash
docker pull dato1/ksreport:latest             # Docker Hub
docker pull ghcr.io/dato-dev/ksreport:latest  # GitHub Container Registry
```

Либо собери сам из исходников:

```bash
docker build --provenance=false -t ksreport .
```

> **Для воспроизводимости в CI закрепляй версию** (`dato1/ksreport:1.0.1`, не `latest`).
> Если собираешь локально — **пересобирай образ после обновления кода/скриптов**,
> иначе в контейнере останется старая версия (типичный признак: трейсбек со
> ссылкой на `/opt/venv/...`).

Команды по кластеру используют общий набор томов (kubeconfig + каталог вывода).
Чтобы не повторять его, заведём shell-функцию (работает в bash и zsh):

```bash
ksrun() {
  docker run --rm \
    -v "$PWD/kubeconfig:/kubeconfig:ro" \
    -v "$PWD/out:/work/out" \
    -e KUBECONFIG=/kubeconfig ksreport "$@"
}
```

> Каталог `./out` на хосте — туда попадут отчёты. По умолчанию строятся PDF + XLSX;
> добавь `--html` для интерактивного HTML.

### 1. Без CVE — только аудит конфигурации кластера

```bash
# а) из готового JSON kubescape (кластер не нужен; монтируем текущий каталог)
docker run --rm -v "$PWD:/work" ksreport \
  ksreport -i ks-results.json -o out -n prod --cluster prod-eu

# б) полный цикл по кластеру (скан + отчёты)
ksrun ./scan-and-report.sh -n prod

# в) только конкретный фреймворк (NSA / MITRE / CIS …)
ksrun ./scan-and-report.sh -n prod -f nsa
```

### 2. С CVE — добавить уязвимости образов

Сканер (grype/Trivy) уже в образе; `scan-and-report.sh --with-cve` сам соберёт
образы кластера и просканирует каждый **напрямую из реестра** (образы не оседают
в локальном docker). Формат CVE-JSON определяется автоматически.

> Первый прогон качает БД уязвимостей сканера. Чтобы не качать её каждый раз,
> добавь кэш-том: `-v grype-db:/root/.cache/grype` или `-v trivy-cache:/root/.cache/trivy`.

```bash
# а) скан кластера + CVE по всем образам (grype по умолчанию)
ksrun ./scan-and-report.sh -n prod --with-cve

# б) то же, но сканер Trivy (+ кэш БД, чтобы ускорить повторные прогоны)
docker run --rm \
  -v "$PWD/kubeconfig:/kubeconfig:ro" -v "$PWD/out:/work/out" \
  -v trivy-cache:/root/.cache/trivy -e KUBECONFIG=/kubeconfig ksreport \
  ./scan-and-report.sh -n prod --with-cve --scanner trivy

# в) один образ вручную (grype внутри контейнера) → отчёт
docker run --rm -v "$PWD:/work" ksreport sh -c \
  'grype nginx:1.25 -o json > out/nginx.json &&
   ksreport -i ks-results.json -o out -n prod --vuln out/nginx.json'

# г) из заранее собранных CVE-JSON (лежат в ./out/vuln-reports)
docker run --rm -v "$PWD:/work" ksreport \
  ksreport -i ks-results.json -o out -n prod --vuln out/vuln-reports/*.json
```

### 3. С БДУ ФСТЭК — сопоставить CVE с идентификаторами БДУ России

Нужна выгрузка ФСТЭК `vulxml.zip` (см. [раздел про БДУ](#сопоставление-с-бду-фстэк-россии)),
положи её в текущий каталог. Флаг `--bdu` работает поверх любого CVE-сценария.

> ⚠️ **Файл `vulxml.zip` должен существовать как файл** до запуска. Если его нет,
> Docker создаст на его месте пустую папку и БДУ-загрузка упадёт. Проверь:
> `ls -la vulxml.zip`.

Полная команда — скан кластера + CVE (Trivy) + БДУ + HTML, с кэшем БД Trivy:

```bash
docker run --rm \
  -v "$PWD/kubeconfig:/kubeconfig:ro" \
  -v "$PWD/out:/work/out" \
  -v "$PWD/vulxml.zip:/work/vulxml.zip:ro" \
  -v trivy-cache:/root/.cache/trivy \
  -e KUBECONFIG=/kubeconfig ksreport \
  ./scan-and-report.sh -n prod --with-cve --scanner trivy --bdu /work/vulxml.zip --html
# для grype вместо Trivy: убери --scanner и замени кэш на -v grype-db:/root/.cache/grype
```

Без скана кластера — из готовых файлов:

```bash
docker run --rm -v "$PWD:/work" ksreport \
  ksreport -i ks-results.json -o out -n prod \
    --vuln out/vuln-reports/*.json --bdu vulxml.zip
```

### Полезные модификаторы (к любому сценарию)

```bash
--html                       # + интерактивный HTML-отчёт
--html-only / --pdf-only / --xlsx-only   # только один формат
--min-severity High          # в детальные таблицы только ≥ High
--fail-on 70                 # exit-код 2, если compliance < 70 (для CI)
--compare prev/ks-results.json   # раздел «Динамика» относительно прошлого скана
-v / --verbose               # подробный лог (DEBUG); -q / --quiet — только ошибки
```

### Локально, без Docker (`uv run`)

Те же сценарии без контейнера — нужны установленные kubescape/grype/Trivy
(см. [Локальная установка](#локальная-установка-продвинутый-вариант)):

```bash
# без CVE
uv run ksreport -i ks-results.json -o out -n prod
KUBECONFIG=./kubeconfig ./scan-and-report.sh -n prod

# с CVE (все образы кластера) и с БДУ
KUBECONFIG=./kubeconfig ./scan-images.sh vuln-reports            # или --scanner trivy
uv run ksreport -i ks-results.json -o out -n prod \
  --vuln vuln-reports/*.json --bdu vulxml.zip --html
```

---

## Запуск в Docker

**Рекомендуемый способ.** Образ содержит **всё**: kubescape + grype + trivy + kubectl +
ksreport. Локально нужен только Docker — не нужно вручную ставить и согласовывать
версии четырёх инструментов.

### Сборка

```bash
docker build --provenance=false -t ksreport .
```

`--provenance=false` отключает sbom/provenance-аттестации — образ компактнее
(~1 ГБ с обоими сканерами; без Trivy было бы ~790 МБ).
На Apple Silicon образ собирается под linux/amd64 через эмуляцию.

### Режим A. Превратить готовый JSON в отчёты

Самый простой режим — кластер не нужен. Монтируем текущий каталог в `/work`:

```bash
docker run --rm -v "$PWD:/work" ksreport \
  ksreport -i results.json -o out -n my-cluster
# отчёты появятся в ./out
```

### Режим B. Полный цикл по кластеру (скан + отчёты)

Нужно прокинуть kubeconfig внутрь и каталог для вывода:

```bash
docker run --rm \
  -v "$PWD/kubeconfig:/kubeconfig:ro" \
  -v "$PWD/out:/work/out" \
  -e KUBECONFIG=/kubeconfig \
  ksreport ./scan-and-report.sh -n prod
```

### Режим C. Полный цикл + CVE по образам кластера

```bash
docker run --rm \
  -v "$PWD/kubeconfig:/kubeconfig:ro" \
  -v "$PWD/out:/work/out" \
  -e KUBECONFIG=/kubeconfig \
  ksreport ./scan-and-report.sh -n prod --with-cve --html
# сканер CVE по умолчанию grype; для Trivy добавьте: --scanner trivy
```

### Что важно знать про Docker-режим

- **kubeconfig** монтируйте как файл (`-v .../kubeconfig:/kubeconfig:ro`) и
  указывайте `-e KUBECONFIG=/kubeconfig`. Путь внутри контейнера — `/kubeconfig`.
- **Вывод**: монтируйте `-v "$PWD/out:/work/out"`, иначе отчёты останутся внутри
  контейнера и исчезнут после `--rm`. Рабочий каталог в образе — `/work`.
- **Сетевой доступ к кластеру.** Контейнер должен достучаться до API-сервера.
  Если кластер в той же LAN (напр. `https://192.168.1.11:6443`), обычно работает
  через обычный исходящий NAT Docker. Если API на `127.0.0.1`/`localhost` хоста —
  на Linux добавьте `--network host`, на Docker Desktop (Mac/Win) используйте
  `host.docker.internal` в kubeconfig.
- **Выбор сканера CVE**: по умолчанию grype. Для Trivy добавьте `--scanner trivy`
  к `scan-and-report.sh` (оба сканера есть в образе).
- **Кэш БД уязвимостей**: при `--with-cve` сканер скачивает базу при первом запуске.
  Чтобы не качать каждый раз, прокиньте кэш:
  `-v grype-db:/root/.cache/grype` (grype) или `-v trivy-cache:/root/.cache/trivy` (Trivy).

### Передать готовый kubescape-JSON внутрь (без скана из контейнера)

```bash
docker run --rm -v "$PWD:/work" ksreport \
  ksreport -i results.json -o out -n prod --html
```

---

## Уязвимости образов (CVE)

Раздел CVE строится из вывода **grype** или **Trivy** (формат определяется
автоматически по структуре JSON).

Поддержаны **оба сканера** — формат JSON определяется автоматически.
По умолчанию используется **grype** (тот же движок, что kubescape применяет внутри),
**Trivy** доступен опцией `--scanner trivy`.

> ⚠️ `kubescape scan image` в v4.0.9 падает с panic
> ([kubescape#2445](https://github.com/kubescape/kubescape/issues/2445)),
> поэтому собственный image-scan kubescape не используется.

```bash
# один образ через grype
grype nginx:1.25 -o json > nginx.json
uv run ksreport -i results.json --vuln nginx.json

# один образ через Trivy (формат распознается сам)
trivy image -f json -o nginx.json nginx:1.25
uv run ksreport -i results.json --vuln nginx.json

# все образы кластера разом — grype (по умолчанию)
KUBECONFIG=./kubeconfig ./scan-images.sh vuln-reports
# …или через Trivy:
KUBECONFIG=./kubeconfig ./scan-images.sh vuln-reports --scanner trivy
uv run ksreport -i ks-results.json -n cluster --vuln vuln-reports/*.json
```

`scan-images.sh` берёт уникальные образы из всех подов кластера и сканирует каждый
выбранным сканером, складывая JSON в указанный каталог; недоступные/приватные
образы пропускает. В Docker/одной командой выбор сканера — `--scanner trivy` у
`scan-and-report.sh` (или переменная `SCANNER=trivy`).

> **Образы тянутся напрямую из реестра** (`grype registry:` / `trivy --image-src
> remote`), а не через локальный Docker-демон — они **не оседают в `docker images`**
> и docker для скана не нужен. Приватные образы требуют логина в реестр
> (`~/.docker/config.json`). Если уже сканировали по-старому и образы кластера
> накопились локально — почистить можно выборочно (`docker image rm …`) или
> `docker image prune` (осторожно: затрагивает неиспользуемые образы).

### Сопоставление с БДУ ФСТЭК России

Для аудитов по требованиям ФСТЭК нужны не CVE, а идентификаторы **БДУ**
(`BDU:ГГГГ-NNNNN`). ksreport обогащает найденные CVE ссылками на
[БДУ ФСТЭК](https://bdu.fstec.ru): в таблицах CVE (PDF/XLSX/HTML) появляется
колонка «БДУ ФСТЭК» с кликабельным идентификатором и **оценкой ФСТЭК**
(уровень опасности + CVSS), а в сводке раздела — сколько уязвимостей
сопоставлено. Один BDU может покрывать несколько CVE. В XLSX оценка ФСТЭК —
отдельными колонками «Крит. ФСТЭК» / «CVSS ФСТЭК» (удобно фильтровать).

Где взять файл и почему ksreport не качает его сам:

- Официальная выгрузка: **https://bdu.fstec.ru/files/documents/vulxml.zip**
  (внутри `export/vulxml.xml`, UTF-8; ~80 тыс. связок CVE→БДУ).
- Сайт ФСТЭК **блокирует не-RU IP** — скачать можно только из российской сети
  (браузером, `curl`, или с любой машины с доступом и перенести файл).
  Поэтому базу подкладывает пользователь, а не утилита.

Передавайте архив как есть (распаковывать не нужно):

```bash
# из готового JSON
uv run ksreport -i ks-results.json -n cluster \
  --vuln vuln-reports/*.json --bdu vulxml.zip --html

# одной командой по кластеру
KUBECONFIG=./kubeconfig ./scan-and-report.sh -n prod --with-cve --html --bdu vulxml.zip

# в Docker — подложить томом
docker run --rm -v "$PWD:/work" ... ksreport ... --bdu /work/vulxml.zip
```

> Проверено на реальной выгрузке ФСТЭК (587 МБ XML): парсер читает архив потоково
> (`iterparse`), память не растёт; разбор устойчив к структуре (regex по `<vul>`).
> См. [bdu.py](ksreport/bdu.py).

---

## Все ключи CLI

| Ключ | Описание |
|------|----------|
| `-i, --input FILE` | путь к JSON-выводу `kubescape scan --format json` |
| `--config ksreport.yaml` | файл конфигурации (по умолчанию ищется `ksreport.yaml` в текущем каталоге) |
| `--scan [FRAMEWORK]` | запустить `kubescape scan` самому (`all`, `nsa`, `mitre`, …) |
| `-o, --output-dir DIR` | каталог для отчётов (по умолчанию текущий) |
| `-n, --name NAME` | базовое имя файлов (`<name>.pdf`, `.xlsx`, `.html`) |
| `--cluster NAME` | имя кластера на титульной странице |
| `--min-severity LEVEL` | в детальные таблицы только нарушения ≥ severity (`Critical`/`High`/`Medium`/`Low`) |
| `--fail-on SCORE` | exit-код 2, если compliance ниже порога (для CI/CD) |
| `--compare baseline.json` | раздел «Динамика» — сравнение с предыдущим сканом |
| `--vuln vuln.json` | раздел CVE (grype/Trivy); можно указывать несколько раз |
| `--bdu vulxml.zip` | сопоставить CVE с идентификаторами БДУ ФСТЭК России |
| `--html` | дополнительно сгенерировать интерактивный HTML |
| `--pdf-only` / `--xlsx-only` / `--html-only` | сгенерировать только один формат |
| `-v, --verbose` | подробный вывод (DEBUG): счётчики разбора, прогресс БДУ, запись файлов |
| `-q, --quiet` | только предупреждения и ошибки |

Примеры:

```bash
# только критичное и высокое, провалить пайплайн при compliance < 70
uv run ksreport -i results.json --min-severity High --fail-on 70

# динамика между двумя сканами + HTML
uv run ksreport -i new.json --compare old.json -n cluster --html
```

### Конфиг-файл `ksreport.yaml`

Чтобы не плодить флаги, настройки можно задать в `ksreport.yaml` (ищется в текущем
каталоге автоматически, либо укажи `--config путь`). **Приоритет: флаг CLI >
конфиг > дефолт** — конфиг задаёт базу, а разовый флаг её перекрывает.

```yaml
output_dir: reports
name: prod
cluster: prod-eu
min_severity: High
fail_on: 70
formats: [pdf, xlsx, html]      # какие форматы строить
bdu: vulxml.zip

scan:                            # параметры прогона scan-and-report.sh
  framework: all                 # all | nsa | mitre | cis-…
  with_cve: true                 # сканировать образы на CVE
  scanner: trivy                 # grype | trivy

vuln:                            # либо готовые CVE-JSON (grype/Trivy)
  - out/vuln-reports/a.json

brand:                           # оформление отчёта
  title: "Аудит безопасности кластера"   # заголовок обложки/шапки
  footer: "ООО «Ромашка» · конфиденциально"  # подпись внизу PDF/HTML
  color: "#B71C1C"               # акцентный цвет: заголовки, шапки таблиц (PDF/XLSX/HTML)
  logo: /work/logo.png           # логотип на титуле PDF и в шапке HTML

exceptions:                      # принятые риски — убрать из детализации
  controls: [C-0016, C-0034]     # (compliance-score не пересчитывается)
  cves: [CVE-2021-3711]
```

Секцию `scan:` читает `scan-and-report.sh` (полный прогон), остальное — команда
`ksreport` (генерация отчёта). Так весь пайплайн можно описать одним файлом.

Локально:

```bash
uv run ksreport -i ks-results.json        # подхватит ./ksreport.yaml
uv run ksreport -i ks-results.json --config audit.yaml --html   # свой файл + override
```

#### Конфиг в Docker (приоритетный способ)

Главное правило: **файл конфига и все пути внутри него — со стороны контейнера**
(рабочий каталог образа — `/work`). То есть `bdu: vulxml.zip` в конфиге означает
`/work/vulxml.zip` внутри контейнера, `output_dir: reports` → `/work/reports`,
`brand.logo: /work/logo.png` — примонтированный файл логотипа.
Проще всего примонтировать проект целиком в `/work` — тогда `ksreport.yaml` и
относительные пути в нём разрешатся сами:

```bash
# А) готовый JSON + конфиг (монтируем каталог в /work, конфиг подхватится сам)
docker run --rm -v "$PWD:/work" dato1/ksreport:latest \
  ksreport -i ks-results.json --config ksreport.yaml
```

Полный прогон по кластеру — **весь пайплайн из одного конфига** (`scan-and-report.sh`
читает секцию `scan:` — framework/with_cve/scanner — и прокидывает остальное в отчёт).
Смонтируй конфиг и файлы, на которые он ссылается, в `/work`:

```bash
# Б) всё из конфига: framework, CVE+сканер, бренд, exceptions, пороги, форматы, БДУ
docker run --rm \
  -v "$PWD/kubeconfig:/kubeconfig:ro" \
  -v "$PWD/out:/work/out" \
  -v "$PWD/ksreport.yaml:/work/ksreport.yaml:ro" \
  -v "$PWD/vulxml.zip:/work/vulxml.zip:ro" \
  -v trivy-cache:/root/.cache/trivy \
  -e KUBECONFIG=/kubeconfig dato1/ksreport:latest \
  ./scan-and-report.sh --config /work/ksreport.yaml
```

(конфиг для примера Б — с `scan: {with_cve: true, scanner: trivy}`, `bdu: /work/vulxml.zip`,
`output_dir: /work/out`, `formats: [...]` и т.д. — см. пример выше)

Нюансы:
- **Приоритет CLI > конфиг > дефолт** сохраняется: любой явный флаг (`-n`, `--scanner`,
  `--with-cve`, `-f`, …) перекрывает значение из конфига.
- Пути в конфиге — **со стороны контейнера** (`bdu: /work/vulxml.zip`,
  `output_dir: /work/out`).
- `ksreport.yaml` и `vulxml.zip` должны существовать как файлы до запуска (иначе
  Docker создаст на их месте пустые папки).
- Если `ksreport.yaml` лежит в `/work` (примонтирован), `--config` можно вообще
  опустить — он подхватится автоматически.

---

## Запуск в CI/CD

`--fail-on` возвращает код выхода 2 при недостаточном compliance — этого достаточно,
чтобы «уронить» пайплайн. Пример (GitLab CI) с Docker-образом:

```yaml
k8s-security-report:
  image: ksreport            # ваш собранный образ
  script:
    - ./scan-and-report.sh -n $CI_PROJECT_NAME --with-cve --html
    - ksreport -i out/ks-results.json --fail-on 70 --xlsx-only   # gate
  artifacts:
    paths: [out/]
  variables:
    KUBECONFIG: $KUBECONFIG   # из защищённой переменной CI
```

---

## Локальная установка (продвинутый вариант)

> Подходит, если вы не хотите Docker или уже работаете с готовым JSON. Имейте в
> виду: для самостоятельного скана придётся вручную поставить kubescape, kubectl и
> grype/Trivy совместимых версий и держать их в PATH — это та сложность, ради
> ухода от которой и сделан Docker-образ.

### Что нужно установить

| Инструмент | Зачем | Обязателен? |
|------------|-------|-------------|
| **Python 3.9+** | сам ksreport | да |
| **kubescape** | скан кластера (если не передаёте готовый JSON) | для скана |
| **kubectl** | доступ к кластеру + список образов для CVE | для скана/CVE |
| **grype** или **Trivy** | скан образов на CVE | только для CVE |

Минимум — только Python: если у вас уже есть `results.json` от kubescape, больше
ничего не нужно. Внешние инструменты (macOS / Linux):

```bash
curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash
brew install grype     # или install.sh из репозитория anchore/grype
```

### Установка ksreport (через uv)

Проект использует [uv](https://docs.astral.sh/uv/). Установка — одна команда,
она создаёт `.venv` и ставит зависимости строго по `uv.lock`:

```bash
# uv, если ещё нет: brew install uv  (или https://astral.sh/uv)
uv sync
```

После этого запускайте через `uv run ksreport …` (uv сам активирует окружение).

<details><summary>Без uv — обычный pip (fallback)</summary>

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt   # пиннинг из uv.lock
.venv/bin/pip install .                      # команда `ksreport`
```
</details>

### Запуск

```bash
# 1) из готового JSON (доступ к кластеру не нужен)
kubescape scan --format json --output results.json
uv run ksreport -i results.json -o out -n my-cluster --cluster prod-eu

# 2) ksreport сам запускает скан
KUBECONFIG=./kubeconfig uv run ksreport --scan all -o out -n my-cluster

# 3) всё одной командой (скан + опц. CVE + отчёты)
KUBECONFIG=./kubeconfig ./scan-and-report.sh -n prod --with-cve --html

# демо без кластера
uv run python make_sample.py sample_results.json
uv run ksreport -i sample_results.json -o out -n demo
```

`scan-and-report.sh` использует `.venv` (его создаёт `uv sync`); понимает
переменные `KUBECONFIG`, `KUBESCAPE`, `PYTHON`, `SCANNER` и флаги
`-n/-o/-f/--with-cve/--scanner/--bdu/--html/--compare`.

---

## Решение проблем

**`kubescape not found`.** Бинарь часто ставится в `~/.kubescape/bin/kubescape` и
не попадает в PATH. Укажите явно: `KUBESCAPE=~/.kubescape/bin/kubescape ./scan-and-report.sh …`
или добавьте каталог в PATH.

**`Unable to connect to the server … host is down`.** Нет сети до API-сервера
кластера. Проверьте `kubectl --kubeconfig ./kubeconfig get nodes`. Для Docker см.
раздел про сетевой доступ выше.

**`kubescape scan image` падает с panic.** Это баг kubescape v4.0.9
([#2445](https://github.com/kubescape/kubescape/issues/2445)). Используйте grype
или Trivy для CVE — ksreport ест их вывод через `--vuln`.

**Контроли `C-0069` / `C-0070` «не оценены».** Нормально: им нужен kubescape-оператор
в кластере, CLI их не проверяет. Видно в разделе «Покрытие скана».

**Кириллица в PDF — квадраты.** ksreport регистрирует шрифт DejaVuSans из пакета
matplotlib; если он недоступен — откатывается на Helvetica (без кириллицы).
Убедитесь, что зависимости установлены (`uv sync`).

---

## Разработка и тесты

Тесты (pytest) прогоняются на зафиксированных фикстурах схем kubescape (v4 и
legacy), grype, Trivy (в т.ч. без `Results`) и БДУ — защищают от регрессий,
которые уже случались (v4-счётчики severity, Trivy без `Results`).

```bash
uv sync            # включает dev-зависимости (pytest)
uv run pytest      # 39 тестов: парсеры, конфиг, exceptions, сравнение, дым-тест отчётов
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)): на каждый push/PR —
pytest на Python 3.9/3.11/3.12 + сборка Docker-образа с дым-тестом инструментов.
Dependabot ([.github/dependabot.yml](.github/dependabot.yml)) еженедельно обновляет
Python-зависимости (uv), базовый образ Dockerfile и GitHub Actions.

### Релиз

Релизы автоматизированы через **release-please**
([release-please.yml](.github/workflows/release-please.yml)) по
[conventional commits](https://www.conventionalcommits.org/ru/):

1. Коммить в `main` с префиксами: `fix:` → patch (1.0.2), `feat:` → minor (1.1.0),
   `feat!:`/`BREAKING CHANGE` → major. `chore:`/`docs:` релиз не создают.
2. release-please сам ведёт **релизный PR** (bump версии в `pyproject.toml` +
   `CHANGELOG.md`). Мерж этого PR = релиз: создаются git-тег `vX.Y.Z` и GitHub
   Release, затем образ публикуется в
   [Docker Hub](https://hub.docker.com/r/dato1/ksreport/tags) и
   [GHCR](https://github.com/dato-dev/ksreport/pkgs/container/ksreport)
   ([release.yml](.github/workflows/release.yml), вызывается как reusable —
   тег из `GITHUB_TOKEN` не триггерит `push: tags`).

Ручной путь тоже работает: `git tag v1.0.2 && git push origin v1.0.2`.
Для публикации нужны секреты `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN`.

## Структура проекта

```
ksreport/
  model.py        — парсер JSON kubescape + модель данных
  vulns.py        — парсеры CVE (grype / Trivy)
  bdu.py          — сопоставление CVE с БДУ ФСТЭК
  compare.py      — сравнение двух сканов (динамика)
  config.py       — конфиг ksreport.yaml (бренд, exceptions, пороги)
  charts.py       — графики (matplotlib)
  pdf_report.py   — сборка PDF (reportlab)
  xlsx_report.py  — сборка XLSX (openpyxl)
  html_report.py  — сборка интерактивного HTML
  fonts.py        — кириллический шрифт для PDF
  cli.py          — точка входа
tests/            — pytest + фикстуры схем
make_sample.py    — генератор демо-JSON
scan-images.sh    — скан всех образов кластера на CVE (kubectl + grype/trivy)
scan-and-report.sh— всё одной командой: скан + CVE + отчёты
Dockerfile        — образ с kubescape + grype + trivy + kubectl + ksreport
pyproject.toml    — пакет + dev-группа (pytest)
```
