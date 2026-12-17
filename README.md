# InfoSec Audit Skill

![InfoSec Audit — локальный аудит веб-проектов для Codex](docs/cover.svg)

[![Tests](https://github.com/nikitaigsergienko-stack/infosec-audit-skill/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/nikitaigsergienko-stack/infosec-audit-skill/actions/workflows/tests.yml)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-24577a)
![Codex Skill](https://img.shields.io/badge/Codex-Skill-13695b)
![Offline audit](https://img.shields.io/badge/Audit-offline-13695b)

**Проверьте проект перед деплоем одной командой.** Скилл сверит зависимости с локальной базой уязвимостей, проверит конфигурацию и покажет, что исправить в первую очередь.

[Установка](#install) · [Что проверяется](#coverage) · [Команды](#commands) · [Данные о сервере](infosec-audit/references/evidence.md)

После установки откройте проект в Codex и отправьте

```text
$infosec-audit
```

### Пример отчёта

| Что выявлено | Как исправить |
|---|---|
| Контейнер базы данных запущен с расширенными правами | Уберите `privileged` и проверьте, что сервис работает с нужными ему разрешениями. |
| Порт базы данных опубликован на всех интерфейсах | Если к базе обращаются только контейнеры приложения, уберите публикацию порта и используйте внутреннюю сеть Compose. |
| Включён режим отладки | Отключите его в production и проверьте, какие данные видит пользователь при ошибке. |

Краткий отчёт сохраняется в Markdown. При повторном запуске скилл сравнивает результаты и отмечает, какие исправления удалось подтвердить. Если данных для проверки не хватило, в отчёте появится предупреждение.

<a id="install"></a>
## Установка

Понадобятся Codex, Git, Python 3.12+ с SQLite и около 3 ГБ места для первой сборки базы. Устанавливайте скилл **вне проверяемого проекта**. Для загрузки справочников нужен интернет.

<details open>
<summary><strong>Windows · PowerShell</strong></summary>

```powershell
git clone https://github.com/nikitaigsergienko-stack/infosec-audit-skill.git
Set-Location infosec-audit-skill
python -m pip install -r infosec-audit/requirements.txt
python -I -B -c "import yaml, sqlite3"

$skill = "$HOME\.agents\skills\infosec-audit"
if (Test-Path -LiteralPath $skill) { throw "Скилл уже установлен" }
New-Item -ItemType Directory -Force "$HOME\.agents\skills" | Out-Null
Copy-Item -LiteralPath .\infosec-audit -Destination $skill -Recurse

python -I -B "$skill\scripts\audit.py" update
python -I -B "$skill\scripts\audit.py" status
```

</details>

<details>
<summary><strong>macOS и Linux · Bash</strong></summary>

```bash
git clone https://github.com/nikitaigsergienko-stack/infosec-audit-skill.git
cd infosec-audit-skill
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r infosec-audit/requirements.txt
python -I -B -c "import yaml, sqlite3"

skill="$HOME/.agents/skills/infosec-audit"
mkdir -p "$HOME/.agents/skills"
mkdir "$skill" && cp -R infosec-audit/. "$skill/"

python -I -B "$skill/scripts/audit.py" update
python -I -B "$skill/scripts/audit.py" status
```

Запускайте Codex из терминала с активным окружением, чтобы команда `python` находила PyYAML.

</details>

Когда `status` показывает `"available": true` и `"stale": []`, откройте новую сессию Codex в каталоге своего приложения. Для первого запуска достаточно `$infosec-audit`. Среда по умолчанию — `production`.

> [!TIP]
> Если `import yaml` не проходит, проверьте, что Codex использует тот же Python, куда установлен PyYAML. Изолированный режим `-I` исключает пользовательский каталог пакетов.

<a id="coverage"></a>
## Что проверяется

| Область | Что ищет скилл |
|---|---|
| **npm** | Совпадения прямых и транзитивных зависимостей из `package-lock.json` v2/v3 с диапазонами затронутых версий |
| **Docker Compose** | Публикацию портов, привилегированные контейнеры и доступ к Docker socket |
| **Nginx** | Явные настройки протоколов TLS и маршруты проксирования |
| **Код и CI** | Признаки открытых секретов, включённую отладку и права записи в GitHub Actions |
| **Рабочая среда** | По [данным владельца](infosec-audit/references/evidence.md) — состав сервисов, версии серверных пакетов, права доступа и результаты восстановления |

Скилл не запускает код проверяемого проекта, не подключается по SSH и не меняет инфраструктуру. Совпадение версии требует проверки условий применения уязвимости. Публикация порта сама по себе не доказывает доступ из интернета.

<a id="commands"></a>
## Команды

| Запрос в Codex | Результат |
|---|---|
| `$infosec-audit` | Полная локальная проверка текущего каталога |
| `$infosec-audit Объясни CVE-2021-23337` | Справка по записи из локальной базы |
| `$infosec-audit Обнови базу` | Загрузка справочников и пересборка SQLite |
| `$infosec-audit Повтори проверку и покажи изменения` | Сравнение с предыдущим запуском для той же среды и профиля |

<details>
<summary><strong>Запуск без Codex и формат результата</strong></summary>

Пример для PowerShell из каталога проверяемого приложения

```powershell
$audit = "$HOME\.agents\skills\infosec-audit\scripts\audit.py"
$result = python -I -B $audit | ConvertFrom-Json
Get-Content -LiteralPath $result.markdown -Encoding UTF8
```

Другую среду и файл подтверждений можно указать явно

```powershell
python -I -B $audit audit . --environment staging --evidence "$HOME\staging.json"
```

Код возврата 0 означает, что проверка завершилась. Поле `summary.verdict` содержит рекомендацию — `ready` (критерии выполнены), `hold` (отложить выпуск) или `incomplete` (не хватает данных).

[Как рассчитывается оценка](docs/guide.md#score) · [Пример подтверждений](infosec-audit/references/evidence.md)

</details>

<details>
<summary><strong>Хранение данных и обновления</strong></summary>

Аудит читает локальную базу. Только команда `update` загружает [CVE List](https://github.com/CVEProject/cvelistV5/releases), [OSV для npm](https://google.github.io/osv.dev/data/) и [CISA KEV](https://github.com/cisagov/kev-data). Состав проекта в эти сервисы не отправляется. Если базы ещё нет, проверки конфигурации продолжат работать.

По умолчанию база, архивы и история находятся в `%LOCALAPPDATA%\infosec-audit` на Windows и `~/.local/share/infosec-audit` на macOS и Linux. Через `INFOSEC_AUDIT_HOME` можно задать другой каталог за пределами проекта.

Храните историю локально. Подробный JSON содержит имена файлов, сервисов и пакетов, результаты проверок и план исправлений.

</details>

## Разработка

Из корня репозитория в окружении с установленным PyYAML

```bash
python -B -m unittest discover -s tests -v
```

Тесты используют временные проекты и локальные данные. Ожидаемый результат — `OK`.

[Инструкции для Codex](infosec-audit/SKILL.md) · [Устройство и ограничения](docs/guide.md) · [Тесты](tests/)
