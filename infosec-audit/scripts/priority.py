"""Separate version evidence, environmental assertions and decision policy."""
import contextlib
import sqlite3

from cards import describe
from catalog import read_record


def context(hit, evidence):
    rows = [row for row in evidence.get('contexts', [])
            if all(row[k] == hit[k] for k in ('id','name','version'))
            and (not hit.get('service') or hit['service'] == row['service'])]
    entry = rows[0] if len(rows) == 1 else {}
    service = entry.get('service') or hit.get('service')
    network = evidence.get('network_ref') if service in evidence.get('services', []) else None
    access = evidence.get('access', {}).get(service,'unknown') if network else 'unknown'
    return dict(service=service, access=access, network_ref=network, usage=entry.get('usage','unknown'),
                conditions=entry.get('conditions','unknown'), ref=entry.get('ref'))


def prioritize(item, hit, card, ctx):
    scores = [m['score'] for m in card.get('cvss', []) if isinstance(m['score'], (int,float))]
    impacts = sorted({impact for m in card.get('cvss', []) for impact in m['impacts']})
    reasons = []
    if scores:
        score = max(scores)
        reasons.append(f'максимальный базовый CVSS {score:g}')
        if score >= 9 or score >= 7 and item['risk'] not in ('high','critical'):
            item['risk'] = 'critical' if score >= 9 else 'high'
    if card.get('kev') or hit.get('kev'):
        item['risk'] = 'critical'
        reasons.append('есть в KEV')
    if ctx['conditions'] == 'met' and ctx['access'] == 'public' and ctx['usage'] == 'runtime':
        reasons.append('условия подтверждены для публичного сервиса')
        if item['risk'] != 'critical':
            item['risk'] = 'high'
        step = 'Сначала ограничить внешний доступ к затронутой функции с сохранением администрирования'
    elif ctx['conditions'] == 'absent':
        step = 'Зафиксировать исключающие условия и проверить их после деплоя'
    elif ctx['usage'] in ('build','test'):
        step = 'Проверить изоляцию CI и содержимое поставляемой сборки'
    elif ctx['conditions'] == 'unknown':
        step = 'Проверить условия бюллетеня и использование компонента'
    else:
        step = 'Проверить доступ внутренних клиентов и границы сервиса'
    usage = {'runtime':'рабочий сервис','build':'сборка','test':'тесты','unknown':'назначение неизвестно'}
    access = {'restricted':'ограниченный доступ','public':'публичный доступ','unknown':'доступ неизвестен'}
    conditions = {'met':'условия выполнены','absent':'условия исключены','unknown':'условия не проверены'}
    reasons.extend([usage[ctx['usage']], access[ctx['access']], conditions[ctx['conditions']]])
    if impacts:
        reasons.append('возможны '+', '.join(impacts))
    item['detail'] += '. ' + ' · '.join(reasons)
    item['action'] = step + '. ' + item['action']
    item['confidence'] = 'high' if ctx['conditions'] != 'unknown' else 'medium'


def enrich(checks, db, evidence):
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        for rule in ('npm','software'):
            check = checks[rule]
            issues = {issue['target']:issue for issue in check['issues']}
            for hit in check['observations']:
                if hit.get('state','affected') != 'affected' or not hit['id'].startswith('CVE-'):
                    continue
                target = hit.get('target') or f"{hit['source']}#{hit['location']}#{hit['id']}"
                card = describe(read_record(conn, hit['id']))
                hit['card'] = card
                ctx = hit['context'] = context(hit, evidence)
                if card['state'] != 'PUBLISHED':
                    check['missing'].append(target+' — отсутствует активная карточка CVE')
                if ctx['conditions'] == 'unknown' or ctx['access'] == 'unknown':
                    check['missing'].append(target+' — подтвердить условия применимости и доступ к компоненту')
                prioritize(issues[target], hit, card, ctx)
