"""Build a complete replacement in the same filesystem as the active catalog."""
import contextlib
import datetime as dt
import hashlib
import json
import re
import shutil
import sqlite3
import tempfile
import zipfile
import zlib
import time
from pathlib import Path

from products import index_keys
from packaging.utils import canonicalize_name


def digest(path):
    with path.open('rb') as src:
        return hashlib.file_digest(src, 'sha256').hexdigest()


def verified_time(base, delta, hashes):
    day = base.name[:10]
    expected = re.fullmatch(r'(\d{4}-\d\d-\d\d)_delta_CVEs_at_(\d{4})Z\.zip', delta.name)
    if not expected or expected[1] != day or base.name != day + '_all_CVEs_at_midnight.zip.zip':
        raise ValueError('Несовместимая пара CVE')
    if [digest(base), digest(delta)] != list(hashes):
        raise ValueError('SHA-256 CVE')
    return dt.datetime.strptime(day+expected[2], '%Y-%m-%d%H%M').replace(tzinfo=dt.UTC).isoformat()


def cve_rows(archive, source, conn):
    seen = set()
    for item in archive.infolist():
        name = Path(item.filename).name
        if not name.startswith('CVE-') or not name.endswith('.json'):
            continue
        record = json.loads(archive.read(item))
        meta = record['cveMetadata']
        state = meta['state']
        if name in seen or name != meta['cveId']+'.json' or state not in ('PUBLISHED', 'REJECTED'):
            raise ValueError('CVE ID/state')
        seen.add(name)
        containers = record.get('containers', {})
        if source:
            conn.execute('DELETE FROM products WHERE id=?', (meta['cveId'],))
        if state == 'PUBLISHED':
            indexed = index_keys(containers) or {'unindexed/no-usable-identifier'}
            conn.executemany('INSERT OR IGNORE INTO products VALUES (?,?)',
                             ((key, meta['cveId']) for key in indexed))
        for block in [containers.get('cna', {}), *containers.get('adp', [])]:
            block.pop('x_legacyV4Record', None)
        payload = json.dumps(containers, ensure_ascii=False, separators=(',', ':')).encode()
        yield meta['cveId'], state, meta.get('dateUpdated'), source, zlib.compress(payload, 1)


def load_cves(conn, path, source):
    with zipfile.ZipFile(path) as outer, contextlib.ExitStack() as stack:
        archive = outer
        if 'cves.zip' in outer.namelist():
            tmp = stack.enter_context(tempfile.TemporaryFile())
            with outer.open('cves.zip') as stream:
                shutil.copyfileobj(stream, tmp)
            archive = stack.enter_context(zipfile.ZipFile(tmp))
        rows = conn.executemany('INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?)', cve_rows(archive, source, conn))
        if source == 0 and not rows.rowcount:
            raise ValueError('Пустой снимок CVE')
        return rows.rowcount


def read_record(conn, identifier):
    if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', identifier):
        raise ValueError('CVE ID')
    row = conn.execute("""SELECT state, modified, sha, payload FROM cve
                          JOIN archives ON source=archives.seq WHERE id=?""", (identifier,)).fetchone()
    if not row:
        return dict(id=identifier, state='UNKNOWN')
    kev = conn.execute('SELECT * FROM kev WHERE id=?', (identifier,)).fetchone()
    return dict(id=identifier, state=row[0], modified=row[1], sha256=row[2],
                containers=json.loads(zlib.decompress(row[3])),
                kev=bool(kev), kev_details=json.loads(kev[1]) if kev and len(kev)>1 else None)


def lookup(db, identifier):
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        return read_record(conn, identifier)


def advisory(db, identifier):
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        rows = conn.execute('''SELECT payload FROM aliases JOIN advisories USING(ecosystem,id)
                               WHERE alias=? ORDER BY ecosystem,id''', (identifier,))
        return [json.loads(zlib.decompress(row[0])) for row in rows]


def find_products(db, key):
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        return [r[0] for r in conn.execute('SELECT id FROM products WHERE key=? ORDER BY id', (key,))]


def advisories(archive, ecosystem, conn, stats):
    for item in archive.infolist():
        if not item.filename.endswith('.json'):
            continue
        raw = archive.read(item)
        record = json.loads(raw)
        stats['records'] += 1
        if record.get('withdrawn'):
            stats['withdrawn'] += 1
            continue
        stats['active'] += 1
        conn.execute('INSERT INTO advisories VALUES (?,?,?)', (ecosystem, record['id'], zlib.compress(raw, 1)))
        conn.executemany('INSERT INTO aliases VALUES (?,?,?)',
                         ((a, ecosystem, record['id']) for a in {record['id'], *record.get('aliases', [])}))
        ids = [i for i in [record['id'], *record.get('aliases', [])] if re.fullmatch(r'CVE-\d{4}-\d+', i)]
        severity = record.get('database_specific', {}).get('severity', 'UNKNOWN')
        found = False
        for target in record.get('affected', []):
            package = target.get('package', {})
            if package.get('ecosystem') == ecosystem:
                found = True
                stats['links'] += 1
                spec = {k: target[k] for k in ('ranges', 'versions') if k in target}
                name = canonicalize_name(package['name']) if ecosystem == 'PyPI' else package['name']
                yield (ecosystem, name, record['id'], json.dumps(ids), severity,
                       json.dumps(spec, separators=(',', ':')), record['modified'])
        if not found:
            stats['without_package'] += 1


def populate(conn, base, delta, released, osv, kev, hashes):
    conn.executescript("""
        PRAGMA user_version=3;
        PRAGMA cache_size=-65536;
        CREATE TABLE advisories(ecosystem TEXT, id TEXT, payload BLOB, PRIMARY KEY(ecosystem,id));
        CREATE TABLE aliases(alias TEXT, ecosystem TEXT, id TEXT, PRIMARY KEY(alias,ecosystem,id)) WITHOUT ROWID;
        CREATE TABLE archives(seq INTEGER PRIMARY KEY, name TEXT, sha TEXT);
        CREATE TABLE products(key TEXT, id TEXT, PRIMARY KEY (key,id)) WITHOUT ROWID;
        CREATE INDEX product_id ON products(id);
        CREATE TABLE cve(id TEXT PRIMARY KEY, state TEXT, modified TEXT, source INTEGER, payload BLOB);
        CREATE TABLE packages(ecosystem TEXT, name TEXT, id TEXT, aliases TEXT, severity TEXT, spec TEXT, modified TEXT);
        CREATE VIEW npm AS SELECT * FROM packages WHERE ecosystem='npm';
        CREATE TABLE kev(id TEXT PRIMARY KEY, details TEXT) WITHOUT ROWID;
        CREATE TABLE metadata(info TEXT);
    """)
    imports = {}
    for seq, path in enumerate((base, delta)):
        conn.execute('INSERT INTO archives VALUES (?,?,?)', (seq, path.name, hashes[seq]))
        imports[path.name] = dict(records=load_cves(conn, path, seq), bytes=path.stat().st_size)
    sources = osv if isinstance(osv, dict) else {'npm': osv}
    dates = dict(CVE=released)
    totals = {}
    for ecosystem, path in sources.items():
        stats = dict(records=0, active=0, withdrawn=0, links=0, without_package=0, bytes=path.stat().st_size)
        imports[ecosystem] = stats
        with zipfile.ZipFile(path) as archive:
            rows = conn.executemany('INSERT INTO packages VALUES (?,?,?,?,?,?,?)',
                                    advisories(archive, ecosystem, conn, stats))
        if not rows.rowcount or rows.rowcount != stats['links']:
            raise ValueError('Нет связей с пакетами')
        totals[ecosystem] = rows.rowcount
        dates[ecosystem] = dt.datetime.fromtimestamp(path.stat().st_mtime, dt.UTC).isoformat()
    conn.execute('CREATE INDEX package_names ON packages(ecosystem,name)')
    catalog = json.loads(kev.read_bytes())
    imports['KEV'] = dict(records=catalog['count'], bytes=kev.stat().st_size)
    conn.executemany('INSERT INTO kev VALUES (?,?)',
                     ((v['cveID'], json.dumps(v)) for v in catalog['vulnerabilities']))
    counts = conn.execute("""SELECT (SELECT count(*) FROM cve WHERE state='PUBLISHED'),
                           (SELECT count(*) FROM npm), (SELECT count(*) FROM kev)""").fetchone()
    if not counts[0] or not totals or not counts[2] or counts[2] != catalog['count']:
        raise ValueError('Неполные источники')
    dates['KEV'] = catalog['dateReleased']
    for value in dates.values():
        if not dt.datetime.fromisoformat(value).tzinfo:
            raise ValueError('Дата без часового пояса')
    rejected = conn.execute("SELECT count(*) FROM cve WHERE state='REJECTED'").fetchone()[0]
    unindexed = conn.execute("SELECT count(*) FROM products WHERE key='unindexed/no-usable-identifier'").fetchone()[0]
    info = dict(schema=3, active=counts[0], rejected=rejected, imports=imports, unindexed=unindexed,
                npm=counts[1], kev=counts[2], dates=dates,
                ecosystems=sorted(sources), packages=totals,
                digests={k:digest(v) for k,v in dict(sources, KEV=kev).items()},
                archives=dict(zip((base.name, delta.name), hashes)))
    conn.execute('INSERT INTO metadata VALUES (?)', (json.dumps(info),))
    return info


def verify_continuity(db, updated):
    """Published IDs must remain present, including later rejections."""
    if not db.is_file():
        return
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as previous:
        try:
            if previous.execute('PRAGMA user_version').fetchone()[0] not in (2, 3):
                return
            previous.execute('ATTACH DATABASE ? AS candidate', (updated.resolve().as_uri()+'?mode=ro',))
            missing = previous.execute('''SELECT 1 FROM main.cve AS old
                WHERE NOT EXISTS (SELECT 1 FROM candidate.cve AS new WHERE old.id=new.id)
                LIMIT 1''').fetchone()
        except sqlite3.DatabaseError:
            if previous.execute('PRAGMA quick_check').fetchone() == ('ok',):
                raise
            return
        if missing:
            raise ValueError('Из выпуска исчезли идентификаторы CVE')


def rebuild(db, base, delta, hashes, osv, kev):
    start = time.monotonic()
    released = verified_time(base, delta, hashes)
    with tempfile.TemporaryDirectory(dir=db.parent) as folder:
        temp = Path(folder) / 'new.db'
        with contextlib.closing(sqlite3.connect(temp)) as conn, conn:
            info = populate(conn, base, delta, released, osv, kev, hashes)
            if conn.execute('PRAGMA quick_check').fetchone() != ('ok',):
                raise ValueError('Ошибка проверки SQLite')
        verify_continuity(db, temp)
        temp.replace(db)
    return dict(info, bytes=db.stat().st_size, seconds=round(time.monotonic()-start, 2))
