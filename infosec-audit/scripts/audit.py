"""First run builds the local catalog. Use audit.py audit . to stay offline."""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from checks import evaluate
from evidence import load_evidence, label
from feeds import status, update, reindex
from inventory import inspect_project, PROFILE
from report import save
from cards import describe
from catalog import lookup, advisory, find_products


def prepare_catalog(home, ensure_db, ecosystems):
    db = home / 'index.db'
    catalog = status(db)
    present = set(catalog.get('ecosystems', ['npm']))
    required = set(ecosystems) or present
    if not ensure_db or (catalog['available'] and not catalog['stale']
                         and required <= present and catalog.get('schema', 0) >= 3):
        return catalog
    print('Building local CVE/OSV/KEV database. This may take several minutes.', file=sys.stderr)
    try:
        if 'PyPI' in required | present:
            update(home, ecosystems=required | (present if catalog['available'] else set()))
        else:
            update(home)
    except Exception as exc:
        # A failed download or import must not prevent the other local checks.
        print(f'Database setup failed ({type(exc).__name__}). Continuing offline.', file=sys.stderr)
    return status(db)


def audit(root, home, environment, proof=None, *, ensure_db=False, server=None, port=22, consent=None):
    root = root.resolve(strict=True)
    if home.is_relative_to(root):
        raise ValueError('Хранилище должно быть вне проверяемого проекта')
    now = dt.datetime.now(dt.UTC)
    evidence = {}
    limits = ['Проверены локальные файлы. Аудит не подключался к серверу.',
              'Серверные пакеты проверяются только по заявленному составу и предоставленным бюллетеням. Образы не сканировались.',
              'Проверка прав, сеансов, журналов и восстановления опирается на сведения владельца.']
    if proof:
        try:
            evidence = load_evidence(proof, root.name, environment, now.date())
        except (OSError, KeyError, TypeError, ValueError, AttributeError):
            limits.append('Файл доказательств не принят. Сверить проект, среду, дату и поля.')
    project = inspect_project(root, evidence)
    catalog = prepare_catalog(home, ensure_db, project.public['ecosystems'])
    project.public['software'] = evidence.get('software', [])
    checks = evaluate(project, home / 'index.db', catalog)
    if server:
        from host import review
        checks['host'] = review(server, port, consent)
        project.public['profile']['host'] = dict(title='Проверены обновления и защита сервера', required=True)
        limits[0] = 'Запрошена проверка сервера. Результаты ограничены доступными сведениями.'
    report = dict(project=root.name, time=now.isoformat(timespec='microseconds'),
                  environment=environment, profile=PROFILE, inventory=project.public,
                  evidence_date=evidence.get('checked'), sources=sorted(project.files), limits=limits,
                  catalog=catalog, checks=checks)
    key = hashlib.sha256(os.fsencode(os.path.normcase(root))).hexdigest()[:24]
    if server:
        key += '-' + hashlib.sha256(f'{server}:{port}'.encode()).hexdigest()[:24]
    return save(report, home/'history'/key)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('update')
    commands.add_parser('status')
    commands.add_parser('reindex')
    commands.add_parser('cve').add_argument('id', type=str.upper)
    commands.add_parser('osv').add_argument('id')
    commands.add_parser('find').add_argument('key')
    scan = commands.add_parser('audit')
    scan.add_argument('root', type=Path)
    scan.add_argument('--environment', default='production', type=label)
    scan.add_argument('--evidence', type=Path)
    scan.add_argument('--server', help='Только после согласия владельца, user@host')
    scan.add_argument('--port', type=int, default=22)
    scan.add_argument('--approve-server', help='Подтверждённая цель user@host:port для этого запуска')
    scan.add_argument('--ensure-db', action='store_true',
                      help='Загрузить справочники, если локальная база недоступна')
    args = parser.parse_args(sys.argv[1:] or ['audit', '.', '--ensure-db'])
    base = Path(os.getenv('LOCALAPPDATA') or Path.home()/'.local'/'share')
    home = Path(os.getenv('INFOSEC_AUDIT_HOME') or base/'infosec-audit').resolve()
    if args.action == 'update':
        output = update(home)
    elif args.action == 'cve':
        output = describe(lookup(home/'index.db', args.id))
    elif args.action == 'osv':
        output = advisory(home/'index.db', args.id)
    elif args.action == 'find':
        output = find_products(home/'index.db', args.key)
    elif args.action == 'reindex':
        output = reindex(home)
    elif args.action == 'status':
        output = status(home/'index.db')
    else:
        output = audit(args.root, home, args.environment, args.evidence, ensure_db=args.ensure_db,
                       server=args.server, port=args.port, consent=args.approve_server)
    print(json.dumps(output))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        sys.exit(f'Операция не завершена ({type(exc).__name__}). Проверьте входные данные, пути и доступ к источникам.')
