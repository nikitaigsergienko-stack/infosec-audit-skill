"""The update command is the only network client."""
import contextlib
import datetime as dt
import email.utils
import json
import os
import re
import shutil
import sqlite3
import tempfile
import urllib.request
from pathlib import Path

from catalog import digest, rebuild

RELEASES = 'https://github.com/CVEProject/cvelistV5/releases'
OSV = 'https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip'
KEV = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json'


def download(url, destination):
    with urllib.request.urlopen(url, timeout=120) as response:
        with destination.open('wb') as out:
            shutil.copyfileobj(response, out, 1024 * 1024)
        if response.headers.get('Content-Length') and destination.stat().st_size != int(response.headers['Content-Length']):
            raise ValueError('Неполная загрузка')
        if response.headers.get('Last-Modified'):
            ts = email.utils.parsedate_to_datetime(response.headers['Last-Modified']).timestamp()
            os.utime(destination, (ts, ts))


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


def update(home, fetch=download):
    home.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=home) as stage:
        tmp = Path(stage)
        tag, names, hashes = release_files(tmp, fetch)
        target = home / 'cve' / tag
        target.mkdir(parents=True, exist_ok=True)
        files = []
        for name, sha in zip(names, hashes):
            cached = next((f for f in (home / 'cve').glob('*/'+name) if digest(f) == sha), None)
            file = cached or tmp / name
            if not cached:
                fetch(f'{RELEASES}/download/cve_{tag}/{name}', file)
            files.append(file)
        fetch(OSV, tmp/'npm.zip')
        fetch(KEV, tmp/'kev.json')
        result = rebuild(home/'index.db', *files, hashes, tmp/'npm.zip', tmp/'kev.json')
        for path in files:
            if path.parent == tmp:
                path.replace(target / path.name)
        for name in ('kev.json', 'npm.zip'):
            (tmp/name).replace(home/name)
        return result


def status(db, now=None):
    now = now or dt.datetime.now(dt.UTC)
    try:
        with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True)) as conn:
            info = json.loads(conn.execute('SELECT info FROM metadata').fetchone()[0])
        stale = []
        for key, hours in [('CVE', 48), ('OSV', 48), ('KEV', 168)]:
            age = (now - dt.datetime.fromisoformat(info['dates'][key])).total_seconds()
            if not -300 <= age <= hours * 3600:
                stale.append(key)
        return dict(info, available=True, stale=stale, bytes=db.stat().st_size)
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError):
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
    return rebuild(db, *paths, [archives[p.name] for p in paths], home/'npm.zip', home/'kev.json')
