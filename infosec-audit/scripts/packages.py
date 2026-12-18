"""Static lock readers. Never resolve or install project dependencies."""
import re
import tomllib

import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

FORMATS = {'package-lock.json': 'npm', 'pnpm-lock.yaml': 'npm',
           'uv.lock': 'PyPI', 'poetry.lock': 'PyPI', 'requirements.txt': 'PyPI'}


def python_item(name, version, location):
    return dict(name=canonicalize_name(name, validate=True), version=str(Version(version)),
                location=location, direct=None)


def requirements(text):
    for line in re.sub(r'\\\r?\n', ' ', text).splitlines():
        line = re.split(r'\s+--hash=|\s*#', line, maxsplit=1)[0].strip()
        if not line:
            continue
        try:
            req = Requirement(line)
            spec, = req.specifier
            if req.marker or spec.operator != '==' or '*' in spec.version:
                raise ValueError
            yield python_item(req.name, spec.version, canonicalize_name(req.name))
        except ValueError:
            yield None


def python_lock(text):
    for index, item in enumerate(tomllib.loads(text)['package']):
        source = item.get('source', {})
        if source.get('editable') == '.' or source.get('virtual') == '.':
            continue
        if source and source.get('registry', '').rstrip('/') != 'https://pypi.org/simple':
            yield None
            continue
        yield python_item(item['name'], item['version'], f"{item['name']}:{index}")


def pnpm(text, loader):
    data = yaml.load(text, Loader=loader)
    if data['lockfileVersion'] != '9.0':
        raise ValueError
    for key, props in data['packages'].items():
        name, _, version = key.rpartition('@')
        resolution = props.get('resolution', {})
        if (not re.fullmatch(r'(?:@[\w.-]+/)?[\w.-]+', name)
                or not re.fullmatch(r'[0-9][\w.+-]*', version)
                or any(k in resolution for k in ('tarball', 'repo', 'directory'))):
            yield None
            continue
        yield dict(name=name, version=version, location=key, direct=None)


def collect(inv, path, filename, text, npm_reader, loader):
    ecosystem = FORMATS[filename]
    if filename == 'package-lock.json':
        rows = npm_reader(text, path)
    elif filename == 'requirements.txt':
        rows = requirements(text)
    elif filename == 'pnpm-lock.yaml':
        rows = pnpm(text, loader)
    else:
        rows = python_lock(text)
    before = len(inv['packages'])
    for row in rows:
        if row is None:
            if path not in inv['dependency_gaps']:
                inv['dependency_gaps'].append(path)
        else:
            inv['packages'].append(dict(row, source=path, ecosystem=ecosystem))
    if before == len(inv['packages']) and filename != 'package-lock.json':
        inv['dependency_gaps'].append(path)
    inv['locks'].append(path)
