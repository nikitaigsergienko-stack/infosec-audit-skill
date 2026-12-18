"""The update command is the only network client."""
import contextlib
import datetime as dt
import email.utils
import json
import os
import re
import shutil
import sys
import http.client
import errno
import time
import sqlite3
import tempfile
import urllib.request
from pathlib import Path

from catalog import digest, rebuild

RELEASES = 'https://github.com/CVEProject/cvelistV5/releases'
OSV = 'https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip'
FEEDS = {'npm': OSV, 'PyPI': OSV.replace('/npm/', '/PyPI/')}
KEV = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json'


def download(url, destination):
    tag = None
    for attempt in range(3):
        offset = destination.stat().st_size if tag and destination.exists() else 0
        headers = {'Range': f'bytes={offset}-', 'If-Range': tag} if offset else {}
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=90) as response:
                previous = tag
                tag = response.headers.get('ETag')
                if tag and tag.startswith('W/'):
                    tag = None
                total = int(response.headers.get('Content-Length', 0))
                append = response.status == 206
                if append:
                    match = re.fullmatch(r'bytes (\d+)-(\d+)/(\d+)', response.headers.get('Content-Range',''))
                    if not offset or not match or int(match[1]) != offset or previous != tag:
                        tag = None
                        raise OSError('Недостоверное продолжение загрузки')
                    total = int(match[3])
                if shutil.disk_usage(destination.parent).free < max(0, total - (offset if append else 0)):
                    raise OSError(errno.ENOSPC, 'Не хватает места')
                with destination.open('ab' if append else 'wb') as out:
                    shutil.copyfileobj(response, out, 1024 * 1024)
                if total and destination.stat().st_size != total:
                    raise OSError('Неполная загрузка')
                if response.headers.get('Last-Modified'):
                    ts = email.utils.parsedate_to_datetime(response.headers['Last-Modified']).timestamp()
                    os.utime(destination, (ts, ts))
                return
        except (OSError, http.client.IncompleteRead) as exc:
            if attempt == 2 or getattr(exc, 'errno', None) == errno.ENOSPC:
                raise
            time.sleep(0.5 * (attempt + 1))


def release_files(tmp, fetch):
    page = tmp / 'release.html'
    fetch(RELEASES, page)
    tags = re.findall(r'expanded_assets/cve_(\d{4}-\d\d-\d\d_\d{4}Z)', page.read_text('utf8'))
    if not tags:
        raise ValueError('Нет часового выпуска CVE')
    tag = max(tags)
    day, hour = tag.split('_')
    fetch(f'{RELEASES}/expanded_assets/cve_{tag}', page)
    html = page.read_text('utf8')
    names = [day+'_all_CVEs_at_midnight.zip.zip', day+'_delta_CVEs_at_'+hour+'.zip']
    hashes = []
    for name in names:
        match = re.search('/'+re.escape(name)+r'"(?:(?!/releases/download/).)*?sha256:([0-9a-f]{64})', html, re.S)
        if not match:
            raise ValueError('Не найдена контрольная сумма CVE')
        hashes.append(match[1])
    return tag, names, hashes


def update(home, fetch=download, ecosystems=None):
    home.mkdir(parents=True, exist_ok=True)
    if ecosystems is None:
        ecosystems = status(home/'index.db').get('ecosystems', ['npm'])
    if not ecosystems or not set(ecosystems) <= FEEDS.keys():
        raise ValueError('Неизвестная экосистема')
    if fetch is download and shutil.disk_usage(home).free < 2_500_000_000:
        raise OSError(errno.ENOSPC, 'Не хватает места для сборки')
    with tempfile.TemporaryDirectory(dir=home) as stage:
        tmp = Path(stage)
        tag, names, hashes = release_files(tmp, fetch)
        target = home / 'cve' / (tag+'-'+hashes[0][:12])
        target.mkdir(parents=True, exist_ok=True)
        files = []
        for name, sha in zip(names, hashes):
            cached = next((f for f in (home / 'cve').glob('*/'+name) if digest(f) == sha), None)
            file = cached or tmp / name
            if not cached:
                print('CVE', name, file=sys.stderr)
                fetch(f'{RELEASES}/download/cve_{tag}/{name}', file)
                if digest(file) != sha:
                    raise ValueError('SHA-256 CVE')
                file = file.replace(target / name)
            files.append(file)
        sources = {}
        for key in sorted(ecosystems) + ['KEV']:
            print('Downloading', key, file=sys.stderr)
            path = tmp / (key.lower() + ('.json' if key == 'KEV' else '.zip'))
            fetch(KEV if key == 'KEV' else FEEDS[key], path)
            sources[key] = path.replace(home / (digest(path) + path.suffix))
        print('Building SQLite index', file=sys.stderr)
        kev = sources.pop('KEV')
        return rebuild(home/'index.db', *files, hashes, sources, kev)


def status(db, now=None):
    now = now or dt.datetime.now(dt.UTC)
    try:
        with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
            info = json.loads(conn.execute('SELECT info FROM metadata').fetchone()[0])
            schema = conn.execute('PRAGMA user_version').fetchone()[0]
            if schema not in (2, 3) or schema != info['schema']:
                raise ValueError('Неизвестная схема базы')
            expected = set(info['ecosystems']) if schema == 3 else {'OSV'}
            if not expected or set(info['dates']) != expected | {'CVE', 'KEV'}:
                raise ValueError('Нет метаданных источника')
            if schema == 3:
                for name in expected:
                    if name not in FEEDS or not conn.execute(
                            'SELECT 1 FROM packages WHERE ecosystem=? LIMIT 1',(name,)).fetchone():
                        raise ValueError('Нет данных реестра')
            for table in ('cve','kev'):
                if not conn.execute('SELECT 1 FROM '+table+' LIMIT 1').fetchone():
                    raise ValueError('Пустой источник')
        stale = []
        for key in info['dates']:
            hours = 168 if key == 'KEV' else 48
            age = (now - dt.datetime.fromisoformat(info['dates'][key])).total_seconds()
            if not -300 <= age <= hours * 3600:
                stale.append(key)
        return dict(info, available=True, stale=stale, bytes=db.stat().st_size)
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, IndexError):
        return dict(available=False, stale=['CVE', 'OSV', 'KEV'])


def reindex(home):
    """Reuse the last verified release without contacting external sources."""
    db = home/'index.db'
    archives = status(db).get('archives', {})
    if len(archives) != 2:
        raise ValueError('Нет метаданных проверенного выпуска')
    paths = []
    for name, sha in sorted(archives.items()):
        if not re.fullmatch(r'[0-9A-Za-z_.-]+', name):
            raise ValueError('Имя архива')
        path = next((p for p in (home/'cve').glob('*/'+name) if digest(p) == sha), None)
        if not path:
            raise ValueError('Архив отсутствует или изменён')
        paths.append(path)
    sources = {}
    for key, sha in status(db).get('digests', {}).items():
        if not re.fullmatch('[a-f0-9]{64}', sha):
            raise ValueError('SHA-256')
        path = home / (sha + ('.json' if key == 'KEV' else '.zip'))
        if not path.exists():
            path = home / ('kev.json' if key == 'KEV' else key.lower()+'.zip')
        if digest(path) != sha:
            raise ValueError('Архив изменён')
        sources[key] = path
    kev = sources.pop('KEV', home/'kev.json')
    return rebuild(db, *paths, [archives[p.name] for p in paths], sources or home/'npm.zip', kev)
