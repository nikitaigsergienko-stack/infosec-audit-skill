import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import test_audit


class Web3(unittest.TestCase):
    setUp = test_audit.Project.setUp
    feeds = test_audit.Project.feeds
    write = test_audit.Project.write

    def test_isolated_runtime(self):
        import bootstrap
        folder = self.home / 'cache'
        with patch('bootstrap.install') as install:
            def create(path):
                path.mkdir(parents=True)
                bootstrap.interpreter(path).parent.mkdir(exist_ok=True)
                bootstrap.interpreter(path).touch()
            install.side_effect = create
            with self.assertRaises(RuntimeError):
                bootstrap.prepare(folder, offline=True)
            exe = bootstrap.prepare(folder, offline=False)
            self.assertTrue(exe.is_relative_to(folder))
            self.assertEqual(exe, bootstrap.prepare(folder, offline=True))
            install.assert_called_once()
        with self.assertRaises(ValueError):
            bootstrap.ensure_external(self.root/'cache', self.root)

    def test_multi_project(self):
        from inventory import inspect_project
        self.write('a/uv.lock', '[[package]]\nname="Foo_Bar"\nversion="2.0rc1"\nsource={registry="https://pypi.org/simple"}')
        self.write('b/poetry.lock', '[[package]]\nname="Demo"\nversion="0.1"')
        self.write('c/requirements.txt', 'demo==2.0\nOther>=3\n-r private.txt\n')
        self.write('d/pnpm-lock.yaml', 'lockfileVersion: "9.0"\npackages: {"@pkg/core@1.0.0": {}, lib@2.0.0: {}}')
        inv = inspect_project(self.root).public
        self.assertEqual([(p['ecosystem'],p['name'],p['version']) for p in inv['packages']], [
            ('PyPI','foo-bar','2.0rc1'),('PyPI','demo','0.1'),('PyPI','demo','2.0'),
            ('npm','@pkg/core','1.0.0'),('npm','lib','2.0.0')])
        self.assertIn('c/requirements.txt',inv['dependency_gaps'])
        self.assertFalse(inv['unsupported'])

    def test_refresh_policy(self):
        from audit import prepare_catalog
        stale = dict(available=True, stale=['CVE'], schema=3, ecosystems=['npm'])
        with patch('audit.status', return_value=stale), patch('audit.update') as update:
            prepare_catalog(self.home, False, ['npm'])
            update.assert_not_called()
            prepare_catalog(self.home, True, ['npm'])
            update.assert_called_once()
            stale['stale'] = []
            prepare_catalog(self.home, True, ['PyPI'])
            self.assertEqual(update.call_count, 2)
            prepare_catalog(self.home, True, ['npm'])
            self.assertEqual(update.call_count, 2)

    def test_interrupted_download(self):
        from io import BytesIO
        from feeds import download
        class Reply(BytesIO):
            def __init__(self, data, status, **headers):
                super().__init__(data)
                self.status = status
                self.headers = headers
        responses = [Reply(b'abc', 200, **{'Content-Length':'6','ETag':'"v1"'}),
                     Reply(b'def', 206, **{'Content-Length':'3','ETag':'"v1"','Content-Range':'bytes 3-5/6'})]
        with patch('urllib.request.urlopen', side_effect=responses) as network:
            dest = self.home/'file.zip'
            download('https://example.org/a', dest)
            self.assertEqual(dest.read_bytes(), b'abcdef')
            self.assertEqual(network.call_args.args[0].get_header('Range'), 'bytes=3-')

    def python_feed(self):
        import zipfile
        path = self.home/'pypi.zip'
        with zipfile.ZipFile(path,'w') as z:
            z.writestr('PY-1.json',json.dumps(dict(id='PY-1', aliases=['GHSA-demo'], modified='2026-10-01',
                details='test details', affected=[dict(package=dict(ecosystem='PyPI',name='Demo'),
                ranges=[dict(type='ECOSYSTEM', events=[dict(introduced='0'),dict(fixed='2.0')])])])))
        from catalog import rebuild
        return rebuild(self.db,self.base,self.delta,self.hashes,{'npm': self.osv,'PyPI':path},self.kev)

    def test_import_content_and_counts(self):
        import catalog
        self.feeds()
        raw = json.loads(self.kev.read_bytes())
        raw['vulnerabilities'][0]['requiredAction'] = 'Upgrade'
        self.kev.write_text(json.dumps(raw))
        info = self.python_feed()
        self.assertEqual(info['schema'],3)
        self.assertEqual(info['imports']['PyPI']['active'],1)
        self.assertEqual(info['rejected'],1)
        self.assertEqual(catalog.lookup(self.db,self.id)['kev_details']['requiredAction'],'Upgrade')
        self.assertEqual(catalog.advisory(self.db,'GHSA-demo')[0]['details'],'test details')
        raw['count'] = 7
        self.kev.write_text(json.dumps(raw))
        with self.assertRaises(ValueError):
            self.python_feed()
        self.assertEqual(catalog.lookup(self.db,self.id)['kev_details']['requiredAction'],'Upgrade')

    def test_python_boundaries(self):
        from matching import check_packages
        self.feeds()
        self.python_feed()
        def check(version, ecosystem='PyPI'):
            return check_packages(self.db, [dict(ecosystem=ecosystem, version=version,
                                               name='demo',source='test',location='demo')])[0]
        self.assertEqual(check('2.0rc1')[0]['id'],'PY-1')
        self.assertEqual(check('1.0.0')[0]['fixed'],['2.0'])
        self.assertFalse(check('2.0'))
        self.assertEqual(check('1.0.0','npm')[0]['id'],self.id)

    def test_identifier_index(self):
        from products import keys
        self.assertIn('PyPI/foo-bar',list(keys({'packageURL':'pkg:pypi/Foo_Bar'})))
        self.assertIn('npm/@team/lib', list(keys({'packageURL':'pkg:npm/%40team/lib'})))
        self.assertIn('registry/https://wordpress.org/plugins/blog', list(keys(
            {'collectionURL':'https://wordpress.org/plugins/','packageName':'blog'})))
        self.assertNotIn('npm/foo',list(keys({'packageURL':'pkg:npm/foo@1.0.0?repository_url=private'})))

    def test_non_cve_checks(self):
        from checks import evaluate
        from inventory import inspect_project
        def scan():
            return evaluate(inspect_project(self.root), self.home/'empty', dict(available=False))
        self.write('Dockerfile', 'FROM example\nARG API_TOKEN\nUSER root')
        self.write('compose.yaml', 'services: {api: {cap_add: [SYS_ADMIN], security_opt: [seccomp:unconfined]}}')
        self.write('nginx.conf', 'autoindex on;\nssl_protocols TLSv1.3;')
        self.write('.env', 'SESSION_COOKIE_SECURE=false\nSESSION_COOKIE_HTTPONLY=0')
        self.write('.github/workflows/main.yaml', 'permissions: read-all\njobs: {ci: {steps: [{uses: "third/action@main"}]}}')
        data = scan()
        for key in ('build','actions','sessions','containers','nginx'):
            self.assertEqual(data[key]['state'],'fail',key)
        self.assertEqual(len(data['build']['issues']),2)
        self.assertEqual(len(data['sessions']['issues']),2)
        self.assertEqual(len(data['containers']['issues']),2)
        self.write('Dockerfile','FROM image\nUSER 1001')
        self.write('nginx.conf','# autoindex on;\nautoindex off;')
        self.write('.env','SESSION_COOKIE_SECURE=True\nSESSION_COOKIE_HTTPONLY=1')
        self.write('compose.yaml','services: {app: {cap_drop: [ALL]}}')
        self.write('.github/workflows/main.yaml','permissions: read-all\njobs: {ci: {steps: [{uses: "third/action@'+'a'*40+'"}]}}')
        data = scan()
        for key in ('build','actions','sessions','containers','nginx'):
            self.assertFalse(data[key]['issues'],key)
        self.assertEqual(data['sessions']['state'],'unknown')

    def test_consent_is_per_target(self):
        import host
        target = 'audit@host.example'
        with patch('host.fetch') as fetch:
            for value in [None, '', 'yes', 'audit@other.example:22', 'audit@host.example:23']:
                with self.assertRaises(ValueError):
                    host.review(target, 22, value)
            fetch.assert_not_called()
            fetch.side_effect = OSError('secret text')
            data = host.review(target,22,target+':22')
            self.assertEqual(data['state'],'unknown')
            self.assertNotIn('secret text',str(data))
            fetch.assert_called_once()
            with self.assertRaises(ValueError):
                host.review(target,22,None)
            self.assertEqual(fetch.call_count,1)
        for invalid in ('-oProxyCommand=test','root@example.com','a@host;echo','a@host/path'):
            with self.assertRaises(ValueError):
                host.review(invalid,22,invalid+':22')

    def test_security_status(self):
        import host
        report = {'summary':{'num_standard_security_updates':1, 'num_esm_apps_updates':0,
                             'num_esm_infra_updates':0}, 'packages':[{'package':'example','version':'2.0'}]}
        with patch('host.fetch',return_value='ubuntu 24.04\npermitrootlogin yes\nsecret text\n---\n'+json.dumps(report)):
            check = host.review('audit@example.com',22,'audit@example.com:22')
        self.assertEqual(check['state'],'fail')
        self.assertEqual(len(check['issues']),2)
        self.assertNotIn('secret text',str(check))
        self.assertNotIn('example.com',str(check))

    def test_server_opt_in_history(self):
        from audit import audit
        from subprocess import TimeoutExpired
        def run(target=None, approval=None):
            paths = audit(self.root,self.home,'prod',server=target,consent=approval)
            return json.loads(Path(paths['json']).read_bytes())
        with patch('host.fetch',side_effect=TimeoutExpired('ssh',1)) as fetch:
            first = run()
            self.assertNotIn('host',first['checks'])
            self.assertRaises(ValueError,run,'audit@host.example')
            fetch.assert_not_called()
            second = run('audit@host.example','audit@host.example:22')
            self.assertFalse(second['changes']['comparable'])
            self.assertEqual(second['checks']['host']['state'],'unknown')
            fetch.assert_called_once()
            self.assertNotIn('host.example', str(second))
        with patch('host.subprocess.run',side_effect=OSError) as launch:
            run('audit@host.example','audit@host.example:22')
            self.assertIn('-oStrictHostKeyChecking=yes',launch.call_args.args[0])
            self.assertIn('-oBatchMode=yes',launch.call_args.args[0])

    def test_mixed_audit_and_missing_source(self):
        from audit import audit
        from catalog import rebuild
        self.feeds()
        self.write('pyproject.toml','[project]\nname="app"')
        self.write('requirements.txt','Demo==1.0.0')
        def scan():
            paths = audit(self.root,self.home,'staging')
            return json.loads(Path(paths['json']).read_bytes()), Path(paths['markdown']).read_text('utf8')
        self.python_feed()
        first, _ = scan()
        self.assertEqual(first['checks']['npm']['state'],'fail')
        self.assertNotIn('package-lock.json',str(first['checks']['npm']['missing']))
        self.assertEqual(first['checks']['npm']['observations'][0]['id'],'PY-1')
        rebuild(self.db,self.base,self.delta,self.hashes,self.osv,self.kev)
        second, brief = scan()
        self.assertEqual(second['checks']['npm']['state'],'unknown')
        self.assertTrue(second['changes']['unverified'])
        self.assertIn('Нет данных для PyPI',brief)
        self.assertNotIn('проблем не выявлено',brief)

    def test_damaged_metadata_and_insufficient_space(self):
        import sqlite3
        from feeds import status, update
        db = self.home / 'index.db'
        with sqlite3.connect(db) as cn:
            cn.execute('create table metadata(info text)')
            cn.execute('insert into metadata values (?)', ('{"schema":3,"dates":{}}',))
        cn.close()
        self.assertFalse(status(db)['available'])
        with patch('feeds.shutil.disk_usage') as usage, patch('feeds.release_files') as release:
            usage.return_value.free = 1
            with self.assertRaises(OSError):
                update(self.home)
            release.assert_not_called()

    def test_python_exact_versions(self):
        from matching import affected
        from packaging.version import Version
        self.assertIs(affected(dict(versions=['1.0.0']), '1.0', Version)[0], True)
        self.assertIsNone(affected(dict(versions=['invalid']), '1.0', Version)[0])

    def test_valid_but_truncated_snapshot_is_rejected(self):
        import zipfile
        from hashlib import sha256
        from catalog import lookup
        self.feeds()
        test_audit.Project.build(self)
        with zipfile.ZipFile(self.base,'w') as z:
            z.writestr('CVE-2026-1000.json',json.dumps(dict(cveMetadata=dict(
                cveId='CVE-2026-1000',state='PUBLISHED'))))
        self.hashes[0] = sha256(self.base.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            test_audit.Project.build(self)
        self.assertEqual(lookup(self.db,self.id)['state'],'PUBLISHED')

    def test_pinned_environment_survives_line_endings(self):
        import bootstrap
        lock = self.home/'requirements.txt'
        with patch.object(bootstrap, 'LOCK', lock), patch('bootstrap.install') as install:
            def create(path):
                exe = bootstrap.interpreter(path)
                exe.parent.mkdir(parents=True)
                exe.touch()
            install.side_effect = create
            lock.write_bytes(b'package==1\r\n')
            exe = bootstrap.prepare(self.home, False)
            lock.write_bytes(b'package==1\n')
            self.assertEqual(bootstrap.prepare(self.home, True),exe)
