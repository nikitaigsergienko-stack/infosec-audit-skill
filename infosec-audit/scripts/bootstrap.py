"""Run from an installed skill with a trusted Python 3.12+ and -I -B."""
import hashlib
import os
import subprocess
import sys
import venv
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
LOCK = SCRIPTS.parent / 'requirements.txt'


def interpreter(folder):
    return folder / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')


def ensure_external(home, root):
    if home.resolve().is_relative_to(root.resolve()):
        raise ValueError('Хранилище должно находиться вне проверяемого проекта')


def install(folder):
    venv.EnvBuilder(with_pip=True).create(folder)
    command = [str(interpreter(folder)), '-I', '-B']
    subprocess.run(command + ['-m', 'pip', '--isolated', '--disable-pip-version-check', 'install',
                   '--only-binary=:all:', '--require-hashes', '--no-deps', '-r', str(LOCK)],
                   check=True, cwd=SCRIPTS, stdout=sys.stderr)
    subprocess.run(command + ['-c', 'import sqlite3, yaml, packaging.version'], check=True, cwd=SCRIPTS)


def prepare(home, offline):
    if sys.version_info < (3, 12):
        raise RuntimeError('Нужен Python 3.12 или новее')
    requirement_bytes = LOCK.read_text(encoding='ascii').encode('ascii')
    key = hashlib.sha256(requirement_bytes + os.fsencode(sys.executable)).hexdigest()[:16]
    folder = home / 'runtime' / (sys.implementation.cache_tag + '-' + key)
    ready = folder / '.ready'
    if not (ready.is_file() and interpreter(folder).is_file()):
        if offline:
            raise RuntimeError('Первую подготовку окружения нужно выполнить с доступом к сети')
        install(folder)
        ready.touch()
    return interpreter(folder)


def main(args):
    base = Path(os.getenv('LOCALAPPDATA') or Path.home()/'.local'/'share')
    home = Path(os.getenv('INFOSEC_AUDIT_HOME') or base/'infosec-audit').resolve()
    ensure_external(home, Path.cwd())
    if args[:1] == ['audit'] and len(args) >= 2:
        ensure_external(home, Path(args[1]))
    offline = bool(args) and args[0] not in ('update', 'setup') and '--ensure-db' not in args
    exe = prepare(home, offline)
    if args == ['setup']:
        return 0
    return subprocess.call([str(exe), '-I', '-B', str(SCRIPTS/'audit.py'), *args])


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f'Ошибка подготовки окружения. {exc}')
