"""Static configuration policy. No shell evaluation or secret values in results."""
import re
from pathlib import PurePosixPath

from findings import issue, result


def container_issues(source, config):
    caps = {str(c).upper().removeprefix('CAP_') for c in config.get('cap_add', []) or []}
    if caps.intersection({'ALL','SYS_ADMIN','SYS_MODULE','SYS_PTRACE'}):
        yield issue(source+'#cap_add', 'high', 'Контейнеру выданы расширенные возможности ядра',
                    'Убрать лишние cap_add и проверить работу с минимальными правами')
    for option in config.get('security_opt', []) or []:
        if str(option).lower().replace('=', ':') in ('seccomp:unconfined','apparmor:unconfined','label:disable'):
            yield issue(source+'#security_opt', 'medium', 'Отключён защитный профиль контейнера',
                        'Вернуть штатный профиль или назначить ограниченный профиль для сервиса')
            break
    if config.get('pid') == 'host':
        yield issue(source+'#pid', 'medium', 'Контейнер видит процессы хоста',
                    'Убрать pid: host, если доступ к процессам хоста не требуется')


def workflow_issues(path, jobs):
    for index, job in enumerate(jobs.values()):
        for step, action in enumerate([job, *job.get('steps', [])]):
            uses = action.get('uses','')
            if not uses or uses.startswith(('./','docker://')):
                continue
            if not re.search(r'@[a-fA-F0-9]{40}$', uses):
                yield issue(f'{path}#job{index+1}/step{step}', 'medium',
                            'Внешний компонент CI не закреплён за конкретным коммитом',
                            'Проверить репозиторий и закрепить uses за полным SHA коммита')


def dockerfile(path):
    name = PurePosixPath(path).name.lower()
    return name in ('dockerfile','containerfile') or name.startswith('dockerfile.') or name.endswith('.dockerfile')


def builds(project):
    issues, missing = [], []
    paths = [p for p in project.files if dockerfile(p)]
    missing.extend(p for p in project.public['gaps'] if dockerfile(p))
    for path in paths:
        user = None
        for number, line in enumerate(project.files[path].splitlines(),1):
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            command, value = parts[0].upper(), parts[1]
            if command == 'FROM':
                user = None
            if command == 'USER':
                user = value.split(':')[0].strip()
            if command in ('ARG','ENV') and re.search(
                    r'(?i)(?:^|\s)[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY)(?:=|\s|$)', value):
                issues.append(issue(f'{path}:{number}', 'medium', 'Возможный секрет в ARG или ENV образа',
                                    'Передавать секрет через BuildKit secret или при запуске', 'medium'))
        if user in ('0','root'):
            issues.append(issue(path+'#USER', 'medium', 'В финальном слое явно выбран root',
                                'Выбрать непривилегированного пользователя и проверить права файлов'))
        elif not user or '$' in user:
            missing.append('Уточнить пользователя итогового образа — '+path)
    return result(issues, missing, paths, None if paths else 'Нет Dockerfile')


def nginx(project):
    paths = project.public['nginx']
    issues = []
    for path in paths:
        text = re.sub(r'#[^\n]*','',project.files[path])
        if re.search(r'\bautoindex\s+on\s*;', text):
            issues.append(issue(path+'#autoindex', 'medium', 'Разрешён вывод списка файлов каталога',
                                'Отключить autoindex, если публикация списка не предусмотрена'))
        if re.search(r'\bproxy_ssl_verify\s+off\s*;', text):
            issues.append(issue(path+'#proxy_ssl_verify','medium','Отключена проверка сертификата HTTPS-бэкенда',
                                'Настроить доверенный центр сертификации и включить проверку'))
    return result(issues, observations=paths, excluded=None if paths else 'Нет конфигурации Nginx')


def cookie_issues(project):
    pattern = re.compile(r'(?im)^\s*(?:export\s+)?SESSION_COOKIE_(SECURE|HTTPONLY)\s*=\s*["\x27]?(false|0|off|no)\b')
    for path, text in project.files.items():
        name = PurePosixPath(path).name
        if not (name.startswith('.env') or name == 'settings.py'):
            continue
        for match in pattern.finditer(text):
            flag = 'Secure' if match[1].upper() == 'SECURE' else 'HttpOnly'
            yield issue(path+'#'+flag,'medium','Явно отключён флаг '+flag+' для cookie сеанса',
                        'Включить '+flag+' в рабочей среде и проверить заголовок Set-Cookie')
