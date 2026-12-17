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
    for item in archive.infolist():
        name = Path(item.filename).name
        if not name.startswith('CVE-') or not name.endswith('.json'):
            continue
        record = json.loads(archive.read(item))
        meta = record['cveMetadata']
        state = meta['state']
        if name != meta['cveId']+'.json' or state not in ('PUBLISHED', 'REJECTED'):
            raise ValueError('CVE ID/state')
        containers = record.get('containers', {})
        if source:
            conn.execute('DELETE FROM products WHERE id=?', (meta['cveId'],))
        if state == 'PUBLISHED':
            conn.executemany('INSERT OR IGNORE INTO products VALUES (?,?)',
                             ((key, meta['cveId']) for key in index_keys(containers)))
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


def read_record(conn, identifier):
    if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', identifier):
        raise ValueError('CVE ID')
    row = conn.execute("""SELECT state, modified, sha, payload FROM cve
                          JOIN archives ON source=archives.seq WHERE id=?""", (identifier,)).fetchone()
    if not row:
        return dict(id=identifier, state='UNKNOWN')
    return dict(id=identifier, state=row[0], modified=row[1], sha256=row[2],
                containers=json.loads(zlib.decompress(row[3])),
                kev=bool(conn.execute('SELECT 1 FROM kev WHERE id=?', (identifier,)).fetchone()))


def lookup(db, identifier):
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        return read_record(conn, identifier)


def advisories(archive):
    for item in archive.infolist():
        if not item.filename.endswith('.json'):
            continue
        record = json.loads(archive.read(item))
        if record.get('withdrawn'):
            continue
        ids = [i for i in [record['id'], *record.get('aliases', [])] if re.fullmatch(r'CVE-\d{4}-\d+', i)]
        severity = record.get('database_specific', {}).get('severity', 'UNKNOWN')
        for target in record.get('affected', []):
            package = target.get('package', {})
            if package.get('ecosystem') == 'npm':
                spec = {k: target[k] for k in ('ranges', 'versions') if k in target}
                yield (package['name'], record['id'], json.dumps(ids), severity,
                       json.dumps(spec, separators=(',', ':')), record['modified'])


def populate(conn, base, delta, released, osv, kev, hashes):
    conn.executescript("""
        PRAGMA user_version=2;
        CREATE TABLE archives(seq INTEGER PRIMARY KEY, name TEXT, sha TEXT);
        CREATE TABLE products(key TEXT, id TEXT, PRIMARY KEY (key,id)) WITHOUT ROWID;
        CREATE INDEX product_id ON products(id);
        CREATE TABLE cve(id TEXT PRIMARY KEY, state TEXT, modified TEXT, source INTEGER, payload BLOB);
        CREATE TABLE npm(name TEXT, id TEXT, aliases TEXT, severity TEXT, spec TEXT, modified TEXT);
        CREATE TABLE kev(id TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE TABLE metadata(info TEXT);
    """)
    for seq, path in enumerate((base, delta)):
        conn.execute('INSERT INTO archives VALUES (?,?,?)', (seq, path.name, hashes[seq]))
        load_cves(conn, path, seq)
    with zipfile.ZipFile(osv) as archive:
        conn.executemany('INSERT INTO npm VALUES (?,?,?,?,?,?)', advisories(archive))
    conn.execute('CREATE INDEX packages ON npm(name)')
    catalog = json.loads(kev.read_bytes())
    conn.executemany('INSERT INTO kev VALUES (?)', ((v['cveID'],) for v in catalog['vulnerabilities']))
    counts = conn.execute("""SELECT (SELECT count(*) FROM cve WHERE state='PUBLISHED'),
                           (SELECT count(*) FROM npm), (SELECT count(*) FROM kev)""").fetchone()
    if not all(counts) or counts[2] != catalog['count']:
        raise ValueError('Неполные источники')
    dates = dict(CVE=released, OSV=dt.datetime.fromtimestamp(osv.stat().st_mtime, dt.UTC).isoformat(),
                 KEV=catalog['dateReleased'])
    for value in dates.values():
        if not dt.datetime.fromisoformat(value).tzinfo:
            raise ValueError('Дата без часового пояса')
    info = dict(schema=2, active=counts[0], npm=counts[1], kev=counts[2], dates=dates,
                archives=dict(zip((base.name, delta.name), hashes)))
    conn.execute('INSERT INTO metadata VALUES (?)', (json.dumps(info),))
    return info


def rebuild(db, base, delta, hashes, osv, kev):
    start = time.monotonic()
    released = verified_time(base, delta, hashes)
    with tempfile.TemporaryDirectory(dir=db.parent) as folder:
        temp = Path(folder) / 'new.db'
        with contextlib.closing(sqlite3.connect(temp)) as conn, conn:
            info = populate(conn, base, delta, released, osv, kev, hashes)
        temp.replace(db)
    return dict(info, bytes=db.stat().st_size, seconds=round(time.monotonic()-start, 2))
