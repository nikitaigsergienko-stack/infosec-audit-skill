"""Optional owner-approved policy review. No discovery or arbitrary remote commands."""
import json
import os
import re
import subprocess
from pathlib import Path

from findings import issue, result

# No project data, arguments or credentials are interpolated in the remote command.
REVIEW = r"""PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH LC_ALL=C
awk -F= '$1=="ID"{os=$2} $1=="VERSION_ID"{v=$2} END{gsub(/"/,"",os);gsub(/"/,"",v);print os,v}' /etc/os-release
awk 'tolower($1)=="match"{exit} tolower($1) ~ /^(permitrootlogin|permitemptypasswords|passwordauthentication)$/ && $2 ~ /^(yes|no)$/ {print tolower($1),$2}' /etc/ssh/sshd_config 2>/dev/null
printf '%s\n' '---'
if [ -x /usr/bin/pro ]; then /usr/bin/pro security-status --format json 2>/dev/null | head -c 1048576; fi
"""
SSH_RULES = {
    'permitrootlogin': ('Включён прямой вход root', 'Проверить резервный доступ и ограничить вход root'),
    'permitemptypasswords': ('Разрешены пустые пароли SSH', 'Запретить пустые пароли'),
    'passwordauthentication': ('Разрешён вход по паролю SSH',
                               'Проверить резервный вход по ключу и возможность отключения паролей'),
}


def authorize(target, port, consent):
    if not re.fullmatch(r'[a-z_][\w-]{0,31}@[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}', target, re.ASCII):
        raise ValueError('Нужны пользователь и имя хоста')
    if target.startswith('root@') or not 1 <= port <= 65535 or consent != f'{target}:{port}':
        raise ValueError('Требуется согласие на конкретный сервер и порт')


def fetch(target, port):
    if os.name == 'nt':
        ssh = Path(os.environ['SystemRoot'])/'System32'/'OpenSSH'/'ssh.exe'
    else:
        ssh = Path('/usr/bin/ssh')
    command = [str(ssh), '-F', 'none', '-T', '-n', '-a', '-x', '-p', str(port),
               '-oBatchMode=yes', '-oStrictHostKeyChecking=yes', '-oUpdateHostKeys=no',
               '-oClearAllForwardings=yes', '-oConnectTimeout=8', '-oConnectionAttempts=1',
               target, REVIEW]
    reply = subprocess.run(command, check=True, timeout=35, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, cwd=ssh.parent)
    if len(reply.stdout) > 1_100_000:
        raise ValueError('Размер ответа')
    return reply.stdout.decode('utf8')


def policy(text):
    header, _, payload = text.partition('\n---\n')
    lines = header.splitlines()
    issues, observations, missing = [], [], []
    if not lines or not re.fullmatch(r'[a-z0-9_-]{1,25} [0-9.]{1,20}', lines[0]):
        return result(missing=['Не удалось подтвердить версию ОС'])
    observations.append(dict(os=lines[0]))
    missing.append('Сверить действующие настройки SSH с учётом Include и Match')
    for line in sorted(set(lines[1:])):
        key, _, value = line.partition(' ')
        if key in SSH_RULES and value == 'yes':
            detail, action = SSH_RULES[key]
            issues.append(issue('SSH#'+key, 'medium', detail+' в основном файле', action, 'medium'))
    try:
        summary = json.loads(payload)['summary']
        counts = [summary[k] for k in ('num_standard_security_updates','num_esm_apps_updates','num_esm_infra_updates')]
        if not lines[0].startswith('ubuntu ') or any(type(n) is not int or n < 0 for n in counts):
            raise ValueError
        observations.append(dict(security_updates=sum(counts)))
        if sum(counts):
            issues.append(issue('Ubuntu', 'high', f'По отчёту поставщика ожидают установки обновления безопасности ({sum(counts)})',
                                'Сверить список обновлений и доступность ESM, проверить резервную копию и запланировать установку'))
        else:
            missing.append('Подтвердить свежесть локальных данных Ubuntu')
    except (ValueError, KeyError, TypeError, RecursionError):
        missing.append('Недоступен отчёт Ubuntu о состоянии обновлений')
    return result(issues, missing, observations)


def review(target, port, consent):
    authorize(target, port, consent)
    try:
        return policy(fetch(target, port))
    except (OSError, ValueError, subprocess.SubprocessError):
        return result(missing=['Сервер не проверен. Сверить доступ, ключ сервера и права учётной записи'])
