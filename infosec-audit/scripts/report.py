import html
import json

from assessment import PRIORITY, plan, score


def identities(report):
    return {name+'|'+item['target'] for name, row in report['checks'].items() for item in row['issues']}


def npm_sources(report):
    sources = {}
    for hit in report['checks']['npm']['observations']:
        target = f"{hit['source']}#{hit['location']}#{hit['id']}"
        sources[target] = hit['advisories'] + (['direct-cve'] if hit.get('direct_cve') else [])
    return sources


def compare(report, previous):
    if not previous or any(report[k] != previous[k] for k in ('profile', 'environment', 'project')):
        return dict(comparable=False, reason='Первый запуск' if not previous else 'Другая среда или профиль')
    old = identities(previous) | set(previous['changes'].get('unverified', []))
    current = identities(report)
    fixed = set()
    prior = {**previous['changes'].get('pending_sources', {}), **npm_sources(previous)}
    pending = {}
    for key in old - current:
        rule, target = key.split('|', 1)
        check = report['checks'][rule]
        if rule == 'npm':
            needed = prior.get(target, [])
            if needed and set(needed).issubset(check.get('cleared', {}).get(target, [])):
                fixed.add(key)
            else:
                pending[target] = needed
            continue
        if rule == 'software':
            if not report['catalog']['stale'] and any(
                    item['target'] == target and item['state'] in ('fixed','unaffected')
                    for item in check['observations']):
                fixed.add(key)
            continue
        if check['missing'] or check['state'] != 'pass':
            continue
        if rule in ('secrets', 'debug', 'containers', 'ports', 'actions', 'tls', 'build', 'nginx'):
            file = target.split('#')[0].rsplit(':', 1)[0]
            if file not in report['sources']:
                continue
        fixed.add(key)
    return dict(comparable=True, previous=previous['time'], pending_sources=pending, new=sorted(current-old),
                open=sorted(old & current), fixed=sorted(fixed), unverified=sorted(old-current-fixed))


def safe(value):
    value = html.escape(str(value), quote=False).replace('\n', ' ').replace('\r', ' ')
    return ''.join('\\'+c if c in '\\[]*_|' + chr(96) else c for c in value)


def package_rows(key, check):
    risks = {item['target']: PRIORITY.get(item['risk'], 2) for item in check['issues']}
    groups = {}
    for hit in check['observations']:
        if hit.get('state', 'affected') != 'affected':
            continue
        name = ('PyPI · ' if hit.get('ecosystem') == 'PyPI' else '') + hit['name']+' '+hit['version']
        if hit.get('service'):
            name += ' ('+hit['service']+')'
        if key == 'npm':
            target = f"{hit['source']}#{hit['location']}#{hit['id']}"
            fixes = hit['fixed']
        else:
            target = hit['target']
            fixes = [row.get('fixed') for row in hit['proof']]
        group = groups.setdefault(name, dict(ids=set(), versions=set(), rank=PRIORITY['low']))
        group['ids'].add(hit['id'])
        group['versions'].update(fixes or [None])
        group['rank'] = min(group['rank'], risks.get(target, 2))
    for name, group in groups.items():
        versions = group['versions']
        version = next(iter(versions)) if len(versions) == 1 else None
        action = (f'Проверить совместимость и обновить до {version}' if version else
                  'Уточнить версию, устраняющую все найденные проблемы, и обновить пакет')
        if key == 'npm':
            action += '. Обновить фиксацию версий и запустить тесты'
        else:
            action += '. Проверить установленную сборку'
        count = len(group['ids'])
        yield group['rank'], f'{name} · Известные уязвимости ({count})', action


def findings(checks):
    for key, check in checks.items():
        if key in ('npm', 'software'):
            yield from package_rows(key, check)
            continue
        for item in check['issues']:
            target = item['target'].replace('#', ' · ')
            problem = target+' — '+item['detail']
            if key in ('roles','auth','sessions','backup','restore','logs') and '#' not in item['target']:
                problem = 'Проверка не пройдена — '+item['detail'].split(' — ')[0]
            yield PRIORITY.get(item['risk'], 2), problem, item['action']


def markdown(report):
    lines = [f"# Аудит · {safe(report['project'])}", '']
    catalog = report.get('catalog', {})
    missing_db = catalog.get('available') is False
    inventory = report.get('inventory', {})
    absent = set(inventory.get('ecosystems', [])) - set(catalog.get('ecosystems', ['npm']))
    if not missing_db:
        if absent:
            lines.append('Нет данных для '+', '.join(sorted(absent))+'. Повторите аудит с доступом к сети.')
        if catalog.get('stale'):
            lines.append('Данные устарели. Обновите базу и повторите проверку.')
        for path in inventory.get('unsupported', []) + inventory.get('dependency_gaps', []):
            lines.append('Не все версии проверены — '+safe(path)+'. Сверьте состав поставки.')
    if missing_db:
        lines += ['Аудит неполный. База уязвимостей недоступна. Сверка версий пропущена. '
                  'При наличии интернета выполните `$infosec-audit Обнови базу` и повторите аудит.']
    rows = sorted(findings(report['checks']), key=lambda row: row[0])
    if rows:
        if lines[-1]:
            lines.append('')
        lines += ['| Что выявлено | Как исправить |', '|---|---|']
        for _, problem, action in dict.fromkeys(rows):
            lines.append(f'| {safe(problem)} | {safe(action)} |')
    elif not lines[-1]:
        lines.append('В выполненных проверках проблем не выявлено.')
    if not missing_db and any(check['missing'] for check in report['checks'].values()):
        areas = {'scope':'среда', 'npm':'зависимости', 'software':'серверные пакеты',
                 'network':'доступ', 'roles':'роли', 'restore':'восстановление', 'logs':'журналы',
                 'auth':'вход', 'sessions':'сеансы', 'backup':'резервные копии', 'actions':'CI',
                 'tls':'TLS', 'containers':'контейнеры', 'ports':'порты', 'build':'сборка',
                 'secrets':'секреты','debug':'отладка','host':'сервер'}
        gaps = [areas.get(k,k) for k,c in report['checks'].items() if c['missing']]
        lines += ['', 'Проверены не полностью — '+', '.join(gaps)+'.']
    host = report['checks'].get('host')
    if host and not host['observations']:
        lines.append('Сервер не проверен. Проверьте доступ по SSH и ключ сервера.')
    elif host and any('Ubuntu' in gap for gap in host['missing']):
        lines.append('Сведения об обновлениях сервера требуют проверки.')
    return '\n'.join(lines)+'\n'


def finalize(report, folder):
    """Account for coverage lost since the previous run before scoring."""
    files = sorted(folder.glob('*.json'))
    previous = json.loads(files[-1].read_bytes()) if files else None
    report['changes'] = compare(report, previous)
    checks = report['checks']
    for key in report['changes'].get('unverified', []):
        rule, target = key.split('|', 1)
        check = checks[rule]
        if check['state'] == 'pass':
            check['state'] = 'unknown'
            check['missing'].append('Подтвердить устранение предыдущей находки — '+target)
    profile = report['inventory']['profile']
    report['summary'] = score(profile, checks)
    report['plan'] = plan(profile, checks)


def save(report, folder):
    folder.mkdir(parents=True, exist_ok=True)
    finalize(report, folder)
    filename = report['time'].replace(':', '-')
    md, data = (folder / (filename+ext) for ext in ('.md', '.json'))
    md.write_text(markdown(report), encoding='utf8')
    data.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf8')
    return dict(markdown=str(md), json=str(data), summary=report['summary'])
