"""Review owner-supplied package inventory and vendor attestations, without probing hosts."""
import contextlib
import sqlite3

from cards import blocks
from catalog import read_record
from checks import result, issue
from matching import semver
from products import candidates, keys, version_status


def upstream(record, key, item):
    vendor = item.get('vendor', '').casefold()
    if vendor in ('', 'n/a', 'unknown') or not item.get('version'):
        return 'unknown'
    states = {version_status(product, item['version'], semver)
              for _, block in blocks(record['containers'])
              for product in block.get('affected', [])
              if key in keys(product) and product.get('vendor','').casefold() == vendor}
    return states.pop() if len(states) == 1 else 'unknown'


def decision(record, key, item):
    rows = [b for b in item['bulletins'] if b['id'] == record['id']
            and b['version'] == item.get('version')]
    states = {b['state'] for b in rows}
    if record['state'] != 'PUBLISHED' or len(states) > 1:
        return 'unknown', rows
    if item.get('distro'):
        # The distribution may have backported a fix. Require its verdict for this build.
        return (rows[0]['state'] if rows else 'unknown'), rows
    state = upstream(record, key, item)
    if rows and (state == 'affected') != (rows[0]['state'] == 'affected') and state != 'unknown':
        return 'unknown', rows
    return (rows[0]['state'] if rows else state), rows


def assess_software(db, evidence, info=None):
    items = evidence.get('software', [])
    if not items:
        return result(missing=['Предоставить версии Nginx, PostgreSQL и системных пакетов с поставщиком'])
    issues, missing, observations = [], [], []
    if info and (not info['available'] or info.get('schema') not in (2, 3)):
        return result(missing=['Нужен индекс CVE'])
    if info and info['stale']:
        missing.append('Обновить справочники серверных пакетов')
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        for item in items:
            name = item['name']
            key = 'server/'+name.lower()
            ids = set(candidates(conn, key)) | {b['id'] for b in item['bulletins']}
            if not ids:
                missing.append(name+' — нужен бюллетень для этой сборки')
            for cid in sorted(ids):
                record = read_record(conn, cid)
                state, proof = decision(record, key, item)
                target = item.get('service', 'host')+'#'+name+'#'+cid
                observations.append(dict(name=name, target=target, version=item.get('version'), id=cid, state=state,
                                         proof=proof, vendor=item.get('vendor'), distro=item.get('distro'),
                                         service=item.get('service'), ref=item.get('ref')))
                if state == 'affected':
                    action = 'Сверить исправленную сборку с поставщиком'
                    if proof and proof[0].get('fixed'):
                        action = 'Проверить обновление до '+proof[0]['fixed']+' по '+proof[0]['ref']
                    issues.append(issue(target, 'critical' if record['kev'] else 'medium',
                                        'Затронута поставка '+name+' '+item['version'], action))
                elif state not in ('fixed', 'unaffected'):
                    missing.append(target+' — уточнить продукт, диапазон или бюллетень поставщика')
    return result(issues, missing, observations)
