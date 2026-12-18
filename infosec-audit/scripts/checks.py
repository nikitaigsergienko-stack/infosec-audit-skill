import ipaddress
import re

from inventory import StrictLoader
from findings import issue, result
import hardening


def binding(entry):
    if isinstance(entry, dict):
        ip, port, target = entry.get('host_ip', ''), entry.get('published', 'auto'), entry['target']
    else:
        pieces = entry.split('/')[0].rsplit(':', 2)
        ip, port, target = ['', 'auto'][:3-len(pieces)] + pieces
    if not target.isdigit() or (port != 'auto' and not port.isdigit()):
        raise ValueError
    address = ipaddress.ip_address(ip.strip('[]') or '0.0.0.0')
    kind = 'wildcard' if address.is_unspecified else 'local' if address.is_loopback else 'specific'
    return dict(binding=kind, published=port, target=target)


def perimeter(project):
    inv = project.public
    absent = [] if project.compose else ['Нужен итоговый Compose или обоснование его неприменимости']
    if len(inv['compose']) > 1 or set(inv['compose']).intersection(inv['gaps']):
        absent.append('Сверить объединённую конфигурацию Compose')
    ports, container, seen, routes, missing = [], [], [], [], []
    for source, config in project.compose.items():
        if any(not isinstance(config.get(k, []), list) for k in ('cap_add','security_opt')):
            absent.append(source)
        else:
            container.extend(hardening.container_issues(source,config))
        if any(k in config for k in ('extends', '<<', 'profiles')):
            absent.append(source)
        if config.get('network_mode'):
            missing.append(source)
        volumes = str(config.get('volumes', []))
        privileged = str(config.get('privileged', 'false')).lower()
        if privileged not in ('false', 'no', '0', 'true', 'yes', '1') or '$' in volumes:
            absent.append(source)
        if privileged in ('true', 'yes', '1') or 'docker.sock' in volumes:
            container.append(issue(source, 'high', 'Расширенные права на хосте через privileged или Docker socket',
                                   'Убрать привилегии и сокет, проверить необходимые операции сервиса'))
        entries = config.get('ports', [])
        if not isinstance(entries, list):
            missing.append(source)
            continue
        if not entries and not config.get('network_mode'):
            seen.append(dict(source=source, binding='internal'))
        for raw in entries:
            try:
                item = binding(raw)
            except (ValueError, KeyError, AttributeError, TypeError):
                missing.append(source)
                continue
            seen.append(dict(item, source=source))
            if item['binding'] == 'wildcard' and item['target'] not in ('80', '443'):
                ports.append(issue(source+'#'+item['target'], 'medium',
                                   'Публикация на всех интерфейсах расширяет доступ. Доступ из интернета не установлен',
                                   'Уточнить клиентов, сохранить доступ приложения и администратора. Для внутренней связи убрать публикацию, для локальной ограничить loopback'))
    for path in inv['nginx']:
        text = re.sub(r'#[^\n]*', '', project.files[path])
        for host in re.findall(r'\bproxy_pass\s+https?://([\w.-]+)(?=[:/;])', text):
            routes.append(dict(source=path, upstream=host))
    return {
        'ports': result(ports, absent+missing, seen),
        'containers': result(container, absent, list(project.compose)),
        'network': access_check(project, routes, absent+missing)
    }


def access_check(project, routes, uncertainties):
    data = project.evidence
    services = (project.public['server'] or {}).get('services', [])
    access = data.get('access', {})
    internal = data.get('internal')
    gap = 'Сверить публикации, маршруты, IPv4/IPv6, firewall и разрешённых клиентов'
    if not isinstance(access, dict) or not isinstance(internal, list) or not data.get('network_ref'):
        return result(missing=[gap], observations=routes)
    issues = []
    for name in services:
        if name in internal and access.get(name) == 'public':
            issues.append(issue(name, 'high', 'Владелец подтвердил публичный доступ к внутреннему сервису',
                                'Ограничить доступ доверенными клиентами, сохранить резервный канал управления'))
    complete = services and not uncertainties and not project.public['drift'] and all(
        access.get(name) in ('public', 'restricted') for name in services)
    return result(issues, [] if complete else [gap]+uncertainties,
                  routes + [dict(source=data['network_ref'], access=access)])


SECRET = re.compile(
    r"""(?i)(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"""
    r"""\b(?:gh[pousr]_[a-z0-9]{30,}|AKIA[A-Z0-9]{16})|"""
    r"""(?:password|passwd|api[_-]?key|secret|token)["']?\s*[:=]\s*["']?(?![$<{])[\w+/=.-]{8,})""")
DEBUG = re.compile(r"""(?i)\b(?:\w+_)?debug["']?\s*[:=]\s*["']?(?:true|1|yes|on)\b""")


def application(project):
    inv = project.public
    secret, debug = [], []
    for path, text in project.files.items():
        for number, line in enumerate(text.splitlines(), 1):
            if SECRET.search(line):
                secret.append(issue(f'{path}:{number}', 'high', 'Возможна утечка учётных данных',
                                    'Проверить без раскрытия значения. Для настоящего секрета выпустить замену, переключить клиентов и отозвать старый ключ', 'medium'))
            if DEBUG.search(line):
                debug.append(issue(f'{path}:{number}', 'medium', 'Отладка может раскрывать данные приложения',
                                   'Отключить отладку в production, проверить ответы об ошибках'))
    gaps = inv['gaps'] + ([] if project.files else ['Нет читаемых файлов'])
    return dict(secrets=result(secret, gaps, [len(project.files)]),
                debug=result(debug, gaps, [len(project.files)]),
                tls=tls_check(project), actions=actions_check(project))


def tls_check(project):
    paths = project.public['nginx']
    issues, missing = [], []
    for path in paths:
        text = re.sub(r'#[^\n]*', '', project.files[path])
        protocols = re.findall(r'\bssl_protocols\s+([^;]+);', text)
        if not protocols or re.search(r'\binclude\s+', text):
            missing.append(path)
        for directive in protocols:
            if set(directive.split()) - {'TLSv1.2', 'TLSv1.3'}:
                issues.append(issue(path, 'medium', 'Нужно проверить устаревшие протоколы TLS',
                                    'Ограничить список TLSv1.2 и TLSv1.3 после проверки клиентов'))
    if not paths:
        missing.append('Предоставить настройки точки завершения TLS')
    return result(issues, missing, paths)


def actions_check(project):
    import yaml
    paths = project.public['workflows']
    issues, missing = [], []
    for path in paths:
        try:
            workflow = yaml.load(project.files[path], Loader=StrictLoader)
            default = workflow.get('permissions')
            issues.extend(hardening.workflow_issues(path, workflow['jobs']))
            scopes = [default] + [job.get('permissions', default) for job in workflow['jobs'].values()]
            for scope in scopes:
                if scope == 'write-all' or isinstance(scope, dict) and 'write' in scope.values():
                    issues.append(issue(path, 'medium', 'Права записи увеличивают последствия ошибки CI',
                                        'Ограничить права workflow чтением и обосновать исключения по заданиям'))
                    break
                if scope != 'read-all' and not (isinstance(scope, dict) and
                                                all(v in ('read', 'none') for v in scope.values())):
                    missing.append(path)
        except (AttributeError, KeyError, TypeError, yaml.YAMLError, RecursionError):
            missing.append(path)
    if not paths:
        missing.append('Уточнить использование GitHub Actions')
    return result(issues, missing, paths)


PROOFS = {
    'auth': 'Предоставить протокол проверки входа и MFA администратора',
    'roles': 'Проверить запрет доступа к чужим данным и операциям администратора',
    'sessions': 'Подтвердить завершение сессии при выходе и по таймауту',
    'logs': 'Проверить наличие событий входа и маскирование секретов в журнале',
    'backup': 'Подтвердить последнюю успешную копию и её целостность',
    'restore': 'Приложить результаты восстановления в изолированной среде и проверки данных',
}


def dependencies(inv, db, info):
    import sqlite3
    from matching import check_packages
    gaps = ['Подключить проверку формата — '+path for path in inv['unsupported']]
    locks = inv['locks']
    from packages import FORMATS
    gaps.extend(p for p in inv['gaps'] if p.split('/')[-1] in FORMATS)
    gaps.extend('Не все версии определены — '+p for p in inv['dependency_gaps'])
    for path in inv['manifests']:
        folder, _, name = path.rpartition('/')
        ecosystem = 'npm' if name == 'package.json' else 'PyPI'
        if not any(p.rpartition('/')[0] == folder and FORMATS[p.split('/')[-1]] == ecosystem for p in locks):
            gaps.append('Сверить манифест с lock-файлом — '+path)
    if not locks:
        gaps.append('Нужны зафиксированные версии зависимостей')
    if not info['available']:
        return result(missing=gaps+['Загрузить или восстановить базу'])
    absent = set(inv['ecosystems']) - set(info.get('ecosystems',['npm']))
    gaps.extend('Нет данных OSV для '+key for key in sorted(absent))
    if info['stale']:
        gaps.append('Обновить ' + ', '.join(info['stale']))
    try:
        clearances = {}
        hits, unknown = check_packages(db, inv['packages'], clearances)
    except (sqlite3.Error, ValueError, TypeError, KeyError):
        return result(missing=gaps+['Ошибка чтения индекса'])
    gaps.extend(f"{p['name']} {p['version']} ({p['reason']})" for p in unknown)
    problems = []
    for hit in hits:
        target = f"{hit['source']}#{hit['location']}#{hit['id']}"
        risk = 'critical' if hit['kev'] else hit['severity'].lower()
        fix = ('Границы исправления по OSV — '+', '.join(hit['fixed']) if hit['fixed']
               else 'Уточнить исправленную версию у поставщика')
        problems.append(issue(target, risk if risk in ('critical','high','low') else 'medium',
                              f"{hit['name']} {hit['version']} совпадает с {hit['url']}"
                              + (' (CISA KEV)' if hit['kev'] else '') + '. Эксплуатируемость не установлена',
                              fix+'. Проверить совместимость, обновить пакет и lock-файл, повторить тесты'))
    return dict(result(problems, gaps, hits), reviews=unknown,
                cleared={} if info['stale'] or absent else clearances)


def evaluate(project, db, info):
    from server import assess_software
    from priority import enrich
    inv = project.public
    server = inv['server']
    scope = []
    if not server or not all(server.values()) or inv['drift']:
        scope.append('Сверить ОС, платформу и полный перечень сервисов с развёрнутой средой')
    controls = project.evidence.get('controls', {})
    checks = dict(scope=result(missing=scope, observations=[server] if server else []),
                  build=hardening.builds(project), nginx=hardening.nginx(project),
                  npm=dependencies(inv, db, info), software=assess_software(db, project.evidence, info),
                  **perimeter(project), **application(project))
    for name, proof in PROOFS.items():
        item = controls.get(name, {})
        ref = item.get('ref')
        if ref and item.get('state') == 'fail':
            checks[name] = result([issue(ref, 'high' if inv['profile'][name]['required'] else 'medium',
                                         inv['profile'][name]['title'] + ' — нарушение по данным владельца', proof)])
        elif ref and item.get('state') == 'pass':
            checks[name] = result(observations=[ref])
        elif name in ('backup', 'restore') and project.evidence.get('persistent') is False and project.evidence.get('stateless_ref'):
            checks[name] = result(excluded='Нет постоянных данных, '+project.evidence['stateless_ref'])
        else:
            checks[name] = result(missing=[proof])
    cookies = list(hardening.cookie_issues(project))
    if cookies:
        session = checks['sessions']
        checks['sessions'] = result(session['issues'] + cookies, session['missing'], session['observations'])
    if not inv['workflows'] and project.evidence.get('no_actions_ref') and not any(
            path.startswith('.github/workflows/') for path in inv['gaps']):
        checks['actions'] = result(excluded='Нет GitHub Actions, '+project.evidence['no_actions_ref'])
    if info['available']:
        enrich(checks, db, project.evidence)
    return checks
