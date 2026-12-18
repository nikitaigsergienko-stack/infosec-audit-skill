import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'infosec-audit' / 'scripts'
sys.path.insert(0, str(SCRIPTS))


class Project(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.root = self.home / 'app'
        self.root.mkdir()

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding='utf8')
        return path

    def test_inventory(self):
        from inventory import inspect_project
        self.write('package-lock.json', {'lockfileVersion': 3, 'packages': {
            '': {'dependencies': {'one': '^1'}},
            'node_modules/one': {'version': '1.0.0'},
            'node_modules/two': {'version': '2.1.0'}}})
        self.write('compose.yaml', 'services:\n  db:\n    image: postgres:16\n    environment: [PASSWORD=sensitive]')
        self.write('nginx.conf', 'server { listen 80; }')
        inv = inspect_project(self.root).public
        self.assertEqual([True, False], [p['direct'] for p in inv['packages']])
        self.assertEqual(inv['services'][0]['name'], 'db')
        self.assertIn('nginx.conf', inv['nginx'])
        self.assertNotIn('sensitive', str(inv))
        self.assertIsNone(inv['server'])
        self.assertTrue(inv['profile']['restore']['required'])

    def test_drift(self):
        from inventory import inspect_project
        self.write('compose.yml', 'services: {api: {image: app:1}}')
        evidence = dict(os='Linux', platform='VPS', services=['web'])
        inv = inspect_project(self.root, evidence).public
        self.assertEqual(inv['server']['os'], 'Linux')
        self.assertEqual(inv['drift'], ['api', 'web'])

    def feeds(self):
        import zipfile
        from hashlib import sha256
        self.base = self.home / '2026-12-17_all_CVEs_at_midnight.zip.zip'
        self.delta = self.home / '2026-12-17_delta_CVEs_at_0900Z.zip'
        self.osv = self.home / 'npm.zip'
        self.kev = self.home / 'kev.json'
        self.db = self.home / 'index.db'
        self.id = 'CVE-2026-1234'
        self.kev.write_text(json.dumps(dict(dateReleased='2026-12-17T09:00:00Z',
                                           count=1, vulnerabilities=[dict(cveID=self.id)])))
        for file, state in [(self.base, 'PUBLISHED'), (self.delta, 'REJECTED')]:
            with zipfile.ZipFile(file, 'w') as z:
                identifier = 'CVE-2026-2222'
                z.writestr(identifier+'.json', json.dumps(dict(cveMetadata=dict(
                    state=state, cveId=identifier, dateUpdated='2026-12-17T00:00:00Z'))))
                if file == self.base:
                    z.writestr(self.id+'.json', json.dumps(dict(cveMetadata=dict(
                        state='PUBLISHED', cveId=self.id, dateUpdated='2026-12-16T00:00:00Z'))))
        self.hashes = [sha256(f.read_bytes()).hexdigest() for f in (self.base, self.delta)]
        with zipfile.ZipFile(self.osv, 'w') as z:
            z.writestr('a.json', json.dumps(dict(id='a', aliases=[self.id], modified='2026-12-01',
                affected=[dict(package=dict(ecosystem='npm', name='demo'), versions=['1.0.0'])])))

    def build(self):
        from catalog import rebuild
        return rebuild(self.db, self.base, self.delta, self.hashes, self.osv, self.kev)

    def test_atomic_catalog(self):
        self.feeds()
        self.build()
        self.assertEqual(self.build()['active'], 1)
        saved = self.db.read_bytes()
        self.delta.write_bytes(b'corrupt')
        with self.assertRaises(ValueError):
            self.build()

        self.assertEqual(self.db.read_bytes(), saved)

    def test_package_boundaries(self):
        from matching import check_packages
        import zipfile
        self.feeds()
        with zipfile.ZipFile(self.osv, 'a') as z:
            for id_, aliases, kind in [('alias',[self.id],'SEMVER'), ('b',[],'SEMVER'), ('c',[],'GIT')]:
                z.writestr(id_+'.json', json.dumps(dict(id=id_, aliases=aliases, modified='2026-12-12',
                    affected=[dict(package=dict(name='demo', ecosystem='npm'), ranges=[
                        dict(type=kind, events=[{'introduced':'0'}, {'fixed':'1.0.1'}])])])))
        self.build()
        def check(v):
            return check_packages(self.db,[dict(name='demo', version=v, source='lock', location='demo')])
        matches, gaps = check('1.0.0')
        self.assertEqual(len(matches), 2)
        self.assertEqual(len(gaps), 1)
        self.assertTrue(any(m['kev'] for m in matches))
        self.assertEqual(len(check('1.0.1-rc.1')[0]), 2)
        self.assertFalse(check('1.0.1')[0])

    def test_refresh_and_freshness(self):
        import datetime as dt
        from feeds import update, status
        self.feeds()
        def fetch(url, destination):
            if url.endswith('/releases'):
                data = b'expanded_assets/cve_2026-12-17_0900Z'
            elif 'expanded_assets/' in url:
                data = ''.join(f'/{f.name}" sha256:{h}' for f, h in
                               zip((self.base, self.delta), self.hashes)).encode()
            elif url.endswith('all.zip'):
                data = self.osv.read_bytes()
            elif url.endswith('.json'):
                data = self.kev.read_bytes()
            else:
                data = (self.home / url.split('/')[-1]).read_bytes()
            destination.write_bytes(data)
        dest = self.home / 'state'
        update(dest, fetch)
        db = dest / 'index.db'
        self.assertEqual(status(db, dt.datetime(2027, 1, 1, tzinfo=dt.UTC))['stale'], ['CVE','npm','KEV'])
        self.assertEqual(status(self.home / 'missing')['available'], False)
        self.delta = self.delta.rename(self.home / '2026-12-18_delta_CVEs_at_0900Z.zip')
        with self.assertRaises(ValueError):
            self.build()

    def test_perimeter(self):
        from inventory import inspect_project
        from checks import perimeter
        self.write('compose.yaml', """
services:
  db:
    ports: ["5432:5432"]
    privileged: true
  cache:
    ports: [{host_ip: 127.0.0.1, published: 6379, target: 6379}]
  worker:
    volumes: ["/var/run/docker.sock:/sock"]
""")
        self.write('nginx.conf','server { location / { proxy_pass http://db:5432; } }')
        result = perimeter(inspect_project(self.root))
        self.assertEqual([p['binding'] for p in result['ports']['observations']],
                         ['wildcard','local','internal'])
        self.assertEqual(result['network']['state'],'unknown')
        self.assertEqual(len(result['containers']['issues']),2)
        self.assertIn('db',str(result['network']['observations']))
        self.assertEqual(result['ports']['state'],'fail')

    def test_server_access(self):
        from inventory import inspect_project
        from checks import perimeter
        self.write('compose.yaml','services: {db: {image: postgres}}')
        data = dict(services=['db'], access={'db':'public'}, internal=['db'], network_ref='FW-42')
        result = perimeter(inspect_project(self.root, data))
        self.assertEqual(result['network']['issues'][0]['risk'], 'high')

    def test_application_checks(self):
        from inventory import inspect_project
        from checks import application
        self.write('.env', 'PASSWORD=supersecret123\nDEBUG=true')
        self.write('.github/workflows/test.yml', 'permissions: write-all\njobs: {}')
        self.write('nginx.conf', 'ssl_protocols TLSv1 TLSv1.2;')
        checks = application(inspect_project(self.root))
        for key in ('actions','secrets','debug','tls'):
            self.assertEqual(checks[key]['state'], 'fail', key)
        self.assertNotIn('supersecret123', str(checks))

    def test_evidence_and_empty_database(self):
        from inventory import inspect_project
        from checks import evaluate
        self.write('compose.yaml', 'services: {api: {image: demo}}')
        data = dict(services=['api'], os='Linux', platform='VPS',
                    controls=dict(restore={'schedule':'nightly'},
                                  roles={'state':'pass','ref':'TEST-1'}))
        checks = evaluate(inspect_project(self.root, data), self.home/'missing', {'available':False})
        self.assertEqual(checks['roles']['state'],'pass')
        for name in ('restore','npm','auth'):
            self.assertEqual(checks[name]['state'],'unknown')
            self.assertTrue(checks[name]['missing'])
        self.assertEqual(checks['scope']['state'],'pass')

    def test_bound_evidence(self):
        import datetime as dt
        from evidence import load_evidence
        path = self.home/'proof.json'
        proof = dict(environment='prod',project='app',checked='2026-12-15',os='Linux',secret='sensitive')
        path.write_text(json.dumps(proof))
        today = dt.date(2026,12,17)
        self.assertEqual(load_evidence(path,'app','prod',today)['os'],'Linux')
        self.assertNotIn('secret',load_evidence(path,'app','prod',today))
        for env, date in [('dev', today), ('prod',dt.date(2027,1,31))]:
            with self.assertRaises(ValueError):
                load_evidence(path,'app',env,date)

    def test_release(self):
        from assessment import score
        from checks import result, issue
        fail = result([issue('db','critical','risk','fix')])
        unknown = result(missing=['data'])
        def assess(rows, required=False):
            return score({i:dict(required=required) for i in range(len(rows))}, dict(enumerate(rows)))
        scored = assess([result()]*83+[fail]*7+[unknown]*10)
        self.assertEqual((scored['coverage'],scored['score']), (90,83))
        self.assertEqual(assess([result()]*99+[fail])['verdict'],'hold')
        self.assertEqual(assess([result()]*4+[unknown])['verdict'],'ready')
        self.assertEqual(assess([result()]*4+[unknown],True)['verdict'],'incomplete')
        self.assertEqual(assess([result()]*79+[unknown]*20)['verdict'],'hold')
        self.assertIsNone(assess([])['score'])

    def test_plan(self):
        from assessment import plan
        from checks import issue,result
        profile = {k:dict(title=k,required=False) for k in ['actions','network']}
        rows = plan(profile, {'actions':result([issue('ci','medium','rights','review')]),
                              'network':result([issue('db','high','public','restrict')])})
        self.assertEqual([r['stage'] for r in rows], [1,2,3,4])
        self.assertTrue(all(r['rollback'] and r['verify'] for r in rows))

    def launch_skill(self, *args):
        import io
        import os
        from contextlib import chdir, redirect_stderr, redirect_stdout
        import audit

        output = io.StringIO()
        with (
            chdir(self.root),
            patch.dict(os.environ, INFOSEC_AUDIT_HOME=str(self.home)),
            patch.object(sys, 'argv', ['audit.py', *args]),
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
        ):
            audit.main()
        paths = json.loads(output.getvalue())
        return json.loads(Path(paths['json']).read_bytes()), Path(paths['markdown']).read_text('utf8')

    def test_first_launch_builds_catalog_before_checking_packages_once(self):
        self.feeds()
        self.write('package-lock.json', {'lockfileVersion': 3, 'packages': {
            '': {}, 'node_modules/demo': {'version': '1.0.0'}}})
        with patch('audit.update', side_effect=lambda home: self.build()) as refresh:
            first, _ = self.launch_skill()
            refresh.assert_called_once_with(self.home.resolve())
            self.assertEqual(first['checks']['npm']['observations'][0]['id'], self.id)
            from feeds import status
            current = dict(status(self.db), stale=[], schema=3, ecosystems=['npm'])
            with patch('audit.status', return_value=current):
                second, _ = self.launch_skill()
            self.assertTrue(second['catalog']['available'])
            refresh.assert_called_once()

    def test_first_launch_failure_reports_gap_and_retries(self):
        self.feeds()
        with patch('audit.update', side_effect=OSError('offline')):
            report, brief = self.launch_skill('audit', '.', '--ensure-db')
        self.assertFalse(report['catalog']['available'])
        self.assertNotEqual(report['summary']['verdict'], 'ready')
        self.assertIn('База уязвимостей недоступна', brief)
        self.assertIn('Обнови базу', brief)
        self.assertNotIn('проблем не выявлено', brief)
        self.assertNotIn('Часть проверок не завершена', brief)
        with patch('audit.update', side_effect=lambda home: self.build()):
            retry, _ = self.launch_skill()
        self.assertTrue(retry['catalog']['available'])

    def test_explicit_offline_audit_never_attempts_setup(self):
        self.write('compose.yml', 'services: {api: {privileged: true}}')
        with patch('audit.update') as refresh:
            report, brief = self.launch_skill('audit', '.')
        refresh.assert_not_called()
        self.assertEqual(report['checks']['containers']['state'], 'fail')
        self.assertIn('База уязвимостей недоступна', brief)
        self.assertIn('Что выявлено', brief)

    def test_offline_cli(self):
        import subprocess
        import os
        state = self.home/'state'
        self.write('compose.yml','services: {api: {privileged: true}}')
        self.write('.env','API_KEY=privateVALUE')
        def audit(env='production'):
            cmd = [sys.executable, '-I', '-B', str(SCRIPTS/'audit.py'), 'audit',
                   str(self.root), '--environment', env]
            output = subprocess.check_output(cmd, env=dict(os.environ, INFOSEC_AUDIT_HOME=str(state)))
            files = json.loads(output)
            md = Path(files['markdown']).read_text('utf8')
            data = Path(files['json']).read_text('utf8')
            self.assertNotIn('privateVALUE', md+data)
            return json.loads(data)
        first = audit()
        self.assertFalse(first['catalog']['available'])
        self.assertEqual(first['summary']['verdict'],'hold')
        self.write('compose.yml','services: {api: {privileged: false}}')
        self.write('other.env','DEBUG=true')
        diff = audit()['changes']
        self.assertTrue(diff['fixed'] and diff['open'] and diff['new'])
        (self.root/'other.env').unlink()
        (self.root/'.env').unlink()
        self.assertTrue(audit()['changes']['unverified'])
        self.assertFalse(audit('staging')['changes']['comparable'])

    def test_incomplete_lock(self):
        from inventory import inspect_project
        from checks import evaluate
        self.feeds()
        self.build()
        self.write('package-lock.json', {'lockfileVersion':2, 'packages':{
            '': {'dependencies':{'demo':'*'}}}})
        data = evaluate(inspect_project(self.root),self.db,dict(available=True, stale=[]))
        self.assertEqual(data['npm']['state'],'unknown')

    def test_full_release(self):
        from audit import audit
        import datetime as dt
        self.feeds()
        today = dt.datetime.now(dt.UTC)
        self.kev.write_text(self.kev.read_text().replace('2026-12-17T09:00:00Z',today.isoformat()))
        self.base = self.base.rename(self.home / self.base.name.replace('2026-12-17',today.date().isoformat()))
        self.delta = self.delta.rename(self.home / self.delta.name.replace('2026-12-17',today.date().isoformat()).replace('0900Z','0000Z'))
        self.build()
        self.write('compose.yaml','services: {api: {image: app:1}}')
        self.write('nginx.conf','ssl_protocols TLSv1.2 TLSv1.3;')
        proof = self.home/'proof.json'
        proof.write_text(json.dumps(dict(project='app', environment='production',checked=today.date().isoformat(),
            services=['api'],os='Linux',platform='VM',network_ref='F-1',internal=[],access={'api':'public'},
            no_actions_ref='CI-1', controls={k:dict(state='pass',ref='T-1') for k in
                     ('auth','roles','sessions','logs','restore','backup')})))
        def run(version):
            self.write('package-lock.json', {'lockfileVersion':3, 'packages':{
                '':{'dependencies':{'demo':'*'}}, 'node_modules/demo':{'version':version}}})
            return json.loads(Path(audit(self.root,self.home,'production',proof)['json']).read_bytes())
        self.assertEqual(run('1.0.0')['summary']['verdict'],'hold')
        after = run('1.0.1')
        self.assertEqual(after['summary']['verdict'],'ready')
        self.assertTrue(after['changes']['fixed'])
        self.write('compose.yaml','services: {api: {image: app:1, network_mode: host}}')
        self.assertNotEqual(run('1.0.1')['summary']['verdict'],'ready')

    def test_untrusted_compose(self):
        from inventory import inspect_project
        from checks import perimeter
        self.write('compose.yaml','services:\n  api:\n    privileged: true\n    privileged: false\n')
        data = perimeter(inspect_project(self.root))
        self.assertEqual(data['containers']['state'],'unknown')

    def test_missed_critical_evidence(self):
        from audit import audit
        self.write('compose.yaml', 'services: {api: {image: app}}')
        old = self.write('.env','PASSWORD=demoValue123!')
        audit(self.root,self.home,'production')
        old.unlink()
        current = json.loads(Path(audit(self.root,self.home,'production')['json']).read_bytes())
        self.assertEqual(current['checks']['secrets']['state'],'unknown')
