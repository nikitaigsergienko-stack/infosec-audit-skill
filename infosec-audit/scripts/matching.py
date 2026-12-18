"""Defensive dependency check for exact package-lock versions."""
import contextlib
import json
import re
import sqlite3
from packaging.version import Version

from catalog import read_record
from products import candidates, consensus


def semver(value):
    m = re.fullmatch(r'v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)'
                     r'(?:-([A-Za-z0-9.-]+))?(?:\+[A-Za-z0-9.-]+)?', value)
    if not m:
        raise ValueError
    pre = (m[4] or '').split('.') if m[4] else []
    if any(not p or (p.isdigit() and p.startswith('0') and len(p)>1) for p in pre):
        raise ValueError
    suffix = tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre)
    return int(m[1]), int(m[2]), int(m[3]), not pre, suffix


def interval(events, version, parse=semver):
    active = False
    if not events:
        raise ValueError
    for event in events:
        ((key, value),) = event.items()
        if key == 'introduced':
            active = value == '0' or version >= parse(value)
        elif key in ('fixed', 'last_affected', 'limit'):
            end = parse(value)
            if active and (version < end or (key == 'last_affected' and version == end)):
                return True, value if key == 'fixed' else None
            active = False
        else:
            raise ValueError
    return active, None


def affected(spec, value, parse=semver):
    ranges = spec.get('ranges', [])
    explicit = value in spec.get('versions', [])
    unknown = not ranges and not spec.get('versions')
    if parse is Version and not explicit:
        for raw in spec.get('versions', []):
            try:
                if Version(value) == Version(raw):
                    explicit = True
                    break
            except (ValueError, TypeError):
                unknown = True
    for r in ranges:
        if r.get('type') not in ('SEMVER', 'ECOSYSTEM'):
            unknown = True
            continue
        try:
            hit, fix = interval(r['events'], parse(value), parse)
            if hit:
                return True, fix
        except (ValueError, TypeError, KeyError):
            unknown = True
    return (True if explicit else None if unknown else False), None


def verify_fixes(record, key, entry, gaps, parse):
    supported = []
    for fix in entry['fixed']:
        status = consensus(record, key, fix, parse)
        if status == 'unaffected':
            supported.append(fix)
            continue
        message = ('CVE по-прежнему отмечает версию как затронутую' if status == 'affected'
                   else 'запись CVE не позволяет подтвердить исправление')
        gaps.append(dict(name=entry['name'], version=entry['version'], source=entry['source'],
                         location=entry['location'], id=record['id'], disputed=fix,
                         reason=f"{record['id']} — сверить границу OSV {fix} с поставщиком, {message}"))
    entry['fixed'] = supported


def check_packages(db, packages, clearances=None):
    matches, gaps = [], []
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        modern = conn.execute('PRAGMA user_version').fetchone()[0] == 3
        for package in packages:
            ecosystem = package.get('ecosystem','npm')
            parse = Version if ecosystem == 'PyPI' else semver
            if not modern and ecosystem != 'npm':
                gaps.append(dict(package,reason='Обновить базу'))
                continue
            try:
                parse(package['version'])
            except ValueError:
                gaps.append(dict(package, reason='version'))
                continue
            merged = {}
            reviewed = set()
            negative = {}
            if modern:
                rows = conn.execute('SELECT id,aliases,severity,spec FROM packages WHERE ecosystem=? AND name=?',
                                    (ecosystem,package['name']))
            else:
                rows = conn.execute('SELECT id,aliases,severity,spec FROM npm WHERE name=?', (package['name'],))
            for osv, aliases, severity, spec in rows:
                ids = json.loads(aliases)
                reviewed.update(ids)
                hit, fixed = affected(json.loads(spec), package['version'], parse)
                if hit is None:
                    gaps.append(dict(package, reason=osv))
                elif not hit and clearances is not None:
                    for identifier in ids or [osv]:
                        negative.setdefault(identifier, set()).add(osv)
                if not hit:
                    continue
                active = [i for i in ids if not conn.execute(
                    "SELECT 1 FROM cve WHERE id=? AND state='REJECTED'", (i,)).fetchone()]
                if ids and not active:
                    continue
                for identifier in active or [osv]:
                    kev = bool(conn.execute('SELECT 1 FROM kev WHERE id=?', (identifier,)).fetchone())
                    link = ('https://www.cve.org/CVERecord?id=' if active else 'https://osv.dev/vulnerability/') + identifier
                    entry = merged.setdefault(identifier, dict(package, id=identifier, kev=kev,
                                                url=link, advisories=[], fixed=[], severity='UNKNOWN'))
                    if fixed and fixed not in entry['fixed']:
                        entry['fixed'].append(fixed)
                    if osv not in entry['advisories']:
                        entry['advisories'].append(osv)
                    rank = {'CRITICAL': 4, 'HIGH': 3, 'MODERATE': 2, 'LOW': 1}
                    if rank.get(severity, 0) > rank.get(entry['severity'], 0):
                        entry['severity'] = severity
            key = ecosystem+'/'+package['name']
            exact = set(candidates(conn, key))
            for cid in sorted(exact):
                record = read_record(conn, cid)
                state = consensus(record, key, package['version'], parse)
                if state == 'unknown':
                    gaps.append(dict(package, id=cid, reason=cid+' — проверить условия CVE'))
                    negative.pop(cid, None)
                elif cid in reviewed and (state == 'affected') != (cid in merged):
                    merged.pop(cid, None)
                    negative.pop(cid, None)
                    gaps.append(dict(package, id=cid, reason=cid+' — расхождение OSV и CVE'))
                elif state == 'affected':
                    entry = merged.setdefault(cid, dict(package, id=cid, kev=record['kev'],
                                      url='https://www.cve.org/CVERecord?id='+cid,
                                      advisories=[], fixed=[], severity='UNKNOWN'))
                    entry['direct_cve'] = True
                elif state == 'unaffected':
                    negative.setdefault(cid, set()).add('direct-cve')
                if cid in merged:
                    verify_fixes(record, key, merged[cid], gaps, parse)
            if clearances is not None:
                for identifier, refs in negative.items():
                    if identifier.startswith('CVE-') and not conn.execute(
                            "SELECT 1 FROM cve WHERE id=? AND state='PUBLISHED'", (identifier,)).fetchone():
                        continue
                    target = f"{package['source']}#{package['location']}#{identifier}"
                    clearances[target] = sorted(refs)
            weak = candidates(conn, 'name/'+package['name'].lower())
            weak += candidates(conn, 'coordinate/pkg:'+key.lower())
            for cid in sorted(set(weak)-exact-reviewed):
                gaps.append(dict(package, id=cid, reason=cid+' — уточнить идентификатор пакета'))
            matches.extend(merged.values())
    return matches, gaps
