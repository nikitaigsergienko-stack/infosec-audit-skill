"""Read project data without importing or executing project code."""
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from packages import FORMATS, collect

PROFILE = 'web-3'


class StrictLoader(yaml.BaseLoader):
    """Only strings, mappings and sequences. Ambiguity is a coverage gap."""
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError('alias')
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        values = super().construct_mapping(node, deep)
        if len(values) != len(node.value):
            raise yaml.YAMLError('duplicate key')
        return values


RULES = {
    'build': 'Проверены настройки сборки образа',
    'nginx': 'Проверены настройки каталогов и HTTPS-бэкендов Nginx',
    'scope': 'Подтверждены среда, ОС, платформа и список сервисов',
    'npm': 'Проверены зависимости проекта по актуальным данным',
    'software': 'Проверены заявленные серверные пакеты и бюллетени',
    'ports': 'Кроме 80 и 443 нет публикаций на всех интерфейсах',
    'containers': 'Нет privileged и доступа к Docker socket',
    'network': 'Подтверждены маршруты и ограничения доступа к данным и управлению',
    'tls': 'В ssl_protocols Nginx указаны только TLSv1.2 и TLSv1.3',
    'secrets': 'В проверенных файлах нет признаков открытых ключей и паролей',
    'debug': 'Нет явного включения отладки',
    'actions': 'Права GitHub Actions ограничены чтением',
    'auth': 'Проверены вход и защита административных аккаунтов',
    'roles': 'Отрицательные тесты доступа между ролями и владельцами пройдены',
    'sessions': 'Проверены истечение и отзыв сеансов',
    'logs': 'События доступа журналируются без чувствительных полей',
    'backup': 'Есть подтверждение успешного резервного копирования',
    'restore': 'Есть протокол успешного пробного восстановления',
}
SKIP = {'.git', '.venv', 'node_modules', '__pycache__', 'vendor'}
OTHER = {'yarn.lock', 'go.mod', 'Cargo.lock', 'pom.xml', 'composer.lock', 'Gemfile.lock',
         'bun.lock', 'Pipfile.lock', 'packages.lock.json', 'build.gradle', 'build.gradle.kts'}
TOKEN = re.compile(r'[a-zA-Z0-9_@./:+-]{1,200}')


@dataclass
class Project:
    public: dict
    files: dict
    compose: dict
    evidence: dict


def read_packages(text, path):
    lock = json.loads(text)
    if lock['lockfileVersion'] not in (2, 3):
        raise ValueError
    items = lock['packages']
    root = items['']
    direct = set().union(*(root.get(k, {}) for k in
                           ('dependencies', 'optionalDependencies', 'devDependencies', 'peerDependencies')))
    if any('node_modules/'+name not in items for name in direct):
        raise ValueError('В lock-файле отсутствуют объявленные пакеты')
    for location, data in items.items():
        if not location:
            continue
        name = location.split('node_modules/')[-1]
        actual = data.get('name', name)
        version = data['version']
        if not all(TOKEN.fullmatch(x) for x in (actual, location, version)) or data.get('link'):
            raise ValueError
        yield dict(name=actual, version=version, source=path, location=location,
                   direct=name in direct and location == 'node_modules/' + name)


def inspect_project(root, evidence=None):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError
    inv = dict(packages=[], services=[], nginx=[], workflows=[], gaps=[], server=None,
               locks=[], unsupported=[], compose=[], manifests=[], dependency_gaps=[], ecosystems=[])
    project = Project(inv, {}, {}, evidence or {})
    gaps = inv['gaps']
    for directory, folders, names in os.walk(root, onerror=lambda _: gaps.append('unreadable')):
        folders[:] = sorted(d for d in folders if d not in SKIP and not linked(Path(directory, d)))
        for name in sorted(names):
            file = Path(directory, name)
            path = file.relative_to(root).as_posix()
            if name in OTHER:
                inv['unsupported'].append(path)
            if name in FORMATS and FORMATS[name] not in inv['ecosystems']:
                inv['ecosystems'].append(FORMATS[name])
            if name in ('package.json','pyproject.toml'):
                inv['manifests'].append(path)
            try:
                if linked(file) or not file.is_file() or file.stat().st_size > 16_777_216:
                    gaps.append(path)
                    continue
                data = file.read_bytes()
                if b'\0' in data[:1024]:
                    gaps.append(path)
                    continue
                text = data.decode('utf-8-sig')
                project.files[path] = text
                classify(project, path, name, text)
            except (OSError, ValueError, TypeError, AttributeError, KeyError, yaml.YAMLError, RecursionError):
                gaps.append(path)
    required = {'scope', 'npm', 'network', 'secrets', 'auth', 'roles', 'restore'}
    inv['profile'] = {k: dict(title=v, required=k in required) for k, v in RULES.items()}
    server = project.evidence
    inv['drift'] = []
    if isinstance(server.get('services'), list) and all(
            isinstance(x, str) and TOKEN.fullmatch(x) for x in server['services']):
        inv['server'] = {k: server.get(k) for k in ('os', 'platform', 'services')}
        inv['server']['source'] = 'owner-evidence'
        declared = {s['name'] for s in inv['services']}
        inv['drift'] = sorted(declared.symmetric_difference(server['services']))
    return project


def linked(path):
    return path.is_symlink() or (hasattr(path, 'is_junction') and path.is_junction())


def classify(project, path, name, text):
    inv = project.public
    if name in FORMATS:
        collect(inv, path, name, text, read_packages, StrictLoader)
    if re.fullmatch(r'(docker-)?compose([.-].*)?\.ya?ml', name):
        inv['compose'].append(path)
        document = yaml.load(text, Loader=StrictLoader)
        if 'include' in document:
            inv['gaps'].append(path)
        services = document['services']
        for service, config in services.items():
            if not TOKEN.fullmatch(service) or not isinstance(config, dict):
                raise ValueError
            key = path + '#' + service
            project.compose[key] = config
            image = config.get('image', '')
            inv['services'].append(dict(name=service, source=path,
                                        image=image if TOKEN.fullmatch(image) else None))
    if name.endswith('.conf') and ('nginx' in path.lower() or re.search(r'\bserver\s*\{', text)):
        inv['nginx'].append(path)
    if path.startswith('.github/workflows/') and name.endswith(('.yaml', '.yml')):
        inv['workflows'].append(path)
