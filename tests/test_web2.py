import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import test_audit


class Web2(unittest.TestCase):
    setUp = test_audit.Project.setUp
    feeds = test_audit.Project.feeds
    build = test_audit.Project.build
    write = test_audit.Project.write

    def record(self, cna, adp=None, identifier=None):
        cid = identifier or self.id
        with zipfile.ZipFile(self.delta, 'a') as z:
            data = dict(cveMetadata=dict(cveId=cid, state='PUBLISHED', dateUpdated='2026-12-17'),
                        containers=dict(cna=cna, adp=adp or []))
            z.writestr(cid+'.json', json.dumps(data))
        self.hashes[1] = hashlib.sha256(self.delta.read_bytes()).hexdigest()

    def test_offline_launch_with_catalog(self):
        import os
        import subprocess
        import sys

        self.feeds()
        self.build()
        self.write('compose.yaml', 'services: {web: {privileged: true}}')
        self.write('package-lock.json', {'lockfileVersion': 3, 'packages': {
            '': {}, 'node_modules/demo': {'version': '1.0.0'}}})
        # The fixture has fixed release dates. Exercise the offline CLI without live refresh.
        command = [sys.executable, '-I', '-B', str(test_audit.SCRIPTS / 'audit.py'), 'audit', '.']
        env = dict(os.environ, INFOSEC_AUDIT_HOME=str(self.home))
        paths = json.loads(subprocess.check_output(command, cwd=self.root, env=env))
        report = json.loads(Path(paths['json']).read_bytes())
        self.assertEqual(report['project'], self.root.name)
        self.assertEqual(report['environment'], 'production')
        self.assertEqual(set(report['checks']), set(report['inventory']['profile']))
        self.assertEqual(report['checks']['containers']['state'], 'fail')
        self.assertEqual(report['checks']['npm']['observations'][0]['id'], self.id)
        self.assertTrue(report['plan'])
        self.assertTrue(Path(paths['markdown']).is_file())

    def test_offline_lookup(self):
        from catalog import lookup
        self.feeds()
        self.record(dict(title='Revised'))
        info = self.build()
        self.assertEqual(info['schema'], 3)
        self.assertEqual(lookup(self.db, self.id)['containers']['cna']['title'], 'Revised')
        self.assertEqual(lookup(self.db, self.id)['sha256'], self.hashes[1])
        self.assertEqual(lookup(self.db, 'CVE-2026-2222')['state'], 'REJECTED')
        self.assertEqual(lookup(self.db, 'CVE-2026-5555')['state'], 'UNKNOWN')

    def test_reindex(self):
        from feeds import reindex
        from catalog import lookup
        self.feeds()
        self.record(dict(title='Cached'))
        contents = self.base.read_bytes()
        with zipfile.ZipFile(self.base, 'w') as outer:
            outer.writestr('cves.zip', contents)
        self.hashes[0] = hashlib.sha256(self.base.read_bytes()).hexdigest()
        self.build()
        cache = self.home/'cve'/'local'
        cache.mkdir(parents=True)
        for f in (self.base,self.delta):
            f.rename(cache/f.name)
        self.assertEqual(reindex(self.home)['active'],1)
        (cache/self.base.name).write_bytes(b'bad')
        with self.assertRaises(ValueError):
            reindex(self.home)
        self.assertEqual(lookup(self.db,self.id)['containers']['cna']['title'],'Cached')

    def test_incomplete_snapshot(self):
        from catalog import lookup
        self.feeds()
        self.record(dict(title='Healthy'))
        self.build()
        with zipfile.ZipFile(self.base,'w') as z:
            z.writestr('notice.txt', 'no CVEs')
        self.hashes[0] = hashlib.sha256(self.base.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(lookup(self.db,self.id)['containers']['cna']['title'],'Healthy')

    def test_card(self):
        from cards import describe
        from catalog import lookup
        self.feeds()
        self.record(dict(providerMetadata=dict(shortName='A'),
                         descriptions=[dict(lang='en',value='Problem')],
                         metrics=[dict(cvssV3_1=dict(version='3.1',baseScore=7.5,vectorString='V'))],
                         solutions=[dict(lang='en',value='Upgrade')],
                         problemTypes=[dict(descriptions=[dict(cweId='CWE-20')])]),
                    [dict(providerMetadata=dict(shortName='B'),
                          metrics=[dict(cvssV4_0=dict(version='4.0',baseScore=8.1,vectorString='W'))])])
        self.record({},identifier='CVE-2026-8888')
        self.build()
        card = describe(lookup(self.db,self.id))
        self.assertEqual([(m['provider'],m['score']) for m in card['cvss']], [('A',7.5),('B',8.1)])
        self.assertEqual(card['solutions'][0]['source'],'CNA')
        self.assertEqual(card['cwe'][0]['id'],'CWE-20')
        self.assertEqual(describe(lookup(self.db,'CVE-2026-8888'))['cvss'],[])
        self.assertEqual(describe(lookup(self.db,'CVE-2026-2222'))['state'],'REJECTED')
        self.assertEqual(describe(lookup(self.db,'CVE-2026-4444'))['state'],'UNKNOWN')

    def npm_check(self, version, name='sample'):
        from matching import check_packages
        return check_packages(self.db, [dict(name=name,version=version,source='lock',location=name)])

    def test_package_url(self):
        self.feeds()
        self.record(dict(affected=[dict(packageURL='pkg:npm/sample',defaultStatus='unaffected',
                    versions=[dict(version='1.0.0',lessThan='2.0.0',versionType='semver',status='affected',
                    changes=[dict(at='1.7.0',status='affected'), dict(at='1.5.0',status='unaffected')])])]))
        self.build()
        self.assertEqual(self.npm_check('1.0.0')[0][0]['id'],self.id)
        self.assertEqual(self.npm_check('1.6.0'),([],[]))
        self.assertTrue(self.npm_check('1.7.0')[0])
        self.assertEqual(self.npm_check('2.0.0'),([],[]))

    def test_ambiguous(self):
        self.feeds()
        self.record(dict(affected=[dict(collectionURL='https://registry.npmjs.org',packageName='demo',
                                        versions=[dict(version='1.0.0',status='unaffected')])]))
        self.record(dict(affected=[dict(product='demo',defaultStatus='affected')]),identifier='CVE-2026-7777')
        self.record(dict(affected=[dict(packageURL='pkg:npm/demo',versions=[
            dict(version='1',versionType='custom',lessThan='later', status='affected')])]),
            identifier='CVE-2026-8888')
        self.build()
        matches,gaps=self.npm_check('1.0.0','demo')
        self.assertFalse(matches)
        self.assertEqual({x['id'] for x in gaps},{self.id,'CVE-2026-7777','CVE-2026-8888'})

    def test_software(self):
        from server import assess_software
        from evidence import load_evidence
        from datetime import date
        self.feeds()
        self.record(dict(affected=[dict(vendor='Example',product='nginx',versions=[
            dict(version='1.2.3',status='affected')])]))
        self.build()
        def check(**software):
            item = dict(name='nginx',version='1.2.3',**software)
            path=self.write('evidence.json', dict(project='app', environment='prod',checked='2026-12-17',
                                                  software=[item]))
            data=load_evidence(path,'app','prod',date(2026,12,17))
            return assess_software(self.db, data)
        self.assertEqual(check(vendor='Example')['state'],'fail')
        self.assertEqual(check()['state'],'unknown')
        self.assertEqual(check(distro='Debian',vendor='Example')['state'],'unknown')
        proof=dict(id=self.id,version='1.2.3',ref='DSA-1',state='fixed')
        self.assertEqual(check(distro='Debian',vendor='Example',bulletins=[proof])['state'],'pass')
        proof['version']='1.2.4'
        self.assertEqual(check(distro='Debian',vendor='Example',bulletins=[proof])['state'],'unknown')

    def test_linux_package(self):
        from audit import audit
        from datetime import date
        self.feeds()
        self.build()
        proof=self.write('proof.json',dict(project='app',environment='prod',checked=date.today().isoformat(),
            software=[dict(name='libdemo',version='1.2-4',distro='ExampleOS',
                bulletins=[dict(id=self.id,version='1.2-4',state='affected',ref='OS-42',fixed='1.2-5')])]))
        saved = audit(self.root,self.home,'prod',proof)
        data=json.loads(Path(saved['json']).read_bytes())
        self.assertIn('OS-42',data['checks']['software']['issues'][0]['action'])

    def test_priority_context(self):
        from checks import evaluate
        from inventory import inspect_project
        self.feeds()
        self.record(dict(metrics=[dict(cvssV3_1=dict(version='3.1',baseScore=7.2,
                    vectorString='CVSS:3.1/C:H/I:H/A:H'))]))
        self.build()
        self.write('package-lock.json',dict(lockfileVersion=3,packages={'':{},'node_modules/demo':dict(version='1.0.0')}))
        def run(conditions, access):
            evidence=dict(services=['api'],access={'api':access},network_ref='NET-1',
                          contexts=[dict(id=self.id,name='demo',version='1.0.0',conditions=conditions,
                                         usage='runtime',service='api',ref='CHECK-2')])
            data=evaluate(inspect_project(self.root,evidence),self.db,dict(available=True,schema=2,stale=[]))
            return data['npm']
        a,b=run('met','public'),run('unknown','restricted')
        self.assertEqual(a['issues'][0]['risk'],'critical')
        self.assertNotEqual(a['issues'][0]['action'],b['issues'][0]['action'])
        self.assertTrue(b['missing'])
        self.assertEqual(a['observations'][0]['context']['network_ref'],'NET-1')
        self.assertEqual(a['observations'][0]['card']['cvss'][0]['score'],7.2)

    def test_unconfirmed_status(self):
        from checks import evaluate
        from inventory import inspect_project
        from assessment import score
        self.feeds()
        self.record(dict(affected=[dict(product='demo',defaultStatus='affected')]),identifier='CVE-2026-7777')
        self.build()
        self.write('package-lock.json',dict(lockfileVersion=3,packages={'':{},'node_modules/demo':dict(version='1.0.0')}))
        inv=inspect_project(self.root)
        data=evaluate(inv,self.db,dict(available=True,schema=2,stale=[]))
        self.assertEqual(len(data['npm']['issues']),1)
        self.assertEqual(score({'npm':dict(required=True)},dict(npm=data['npm']))['failed'],1)
        self.assertEqual(data['npm']['reviews'][0]['id'],'CVE-2026-7777')

    def test_partial_remediation(self):
        from audit import audit
        from datetime import datetime, UTC
        now=datetime.now(UTC)
        self.feeds()
        self.base=self.base.rename(self.home/self.base.name.replace('2026-12-17',str(now.date())))
        self.delta=self.delta.rename(self.home/self.delta.name.replace('2026-12-17',str(now.date())).replace('0900Z','0000Z'))
        self.kev.write_text(self.kev.read_text().replace('2026-12-17T09:00:00Z',now.isoformat()))
        self.record(dict(affected=[dict(packageURL='pkg:npm/demo',defaultStatus='affected')]),
                    identifier='CVE-2026-9999')
        self.build()
        def scan(version):
            self.write('package-lock.json',dict(lockfileVersion=3,packages={'':{},'node_modules/demo':dict(version=version)}))
            return json.loads(Path(audit(self.root,self.home,'prod')['json']).read_bytes())
        scan('1.0.0')
        changes=scan('1.0.1')['changes']
        self.assertEqual(len(changes['fixed']),1)
        self.assertEqual(len(changes['open']),1)
        scan('1.0.0')
        with zipfile.ZipFile(self.osv,'w') as z:
            z.writestr('b.json',json.dumps(dict(id='b',modified='2026-12-16',affected=[
                dict(package=dict(name='other',ecosystem='npm'),versions=['1.0.0'])])))
        self.build()
        lost=scan('1.0.1')['changes']
        self.assertFalse(lost['fixed'])
        self.assertTrue(lost['unverified'])

    def test_brief_report_keeps_card_in_history(self):
        from audit import audit
        self.feeds()
        self.record(dict(descriptions=[dict(lang='ru',value='Описание для проверки <tag>')],
                         metrics=[dict(cvssV3_1=dict(version='3.1',baseScore=8.2,vectorString='CVSS:3.1/A:H'))],
                         solutions=[dict(lang='ru',value='Проверить бюллетень')],
                         problemTypes=[dict(descriptions=[dict(cweId='CWE-20')])]))
        self.build()
        self.write('package-lock.json',dict(lockfileVersion=3,packages={'':{},'node_modules/demo':dict(version='1.0.0')}))
        paths=audit(self.root,self.home,'prod')
        md=Path(paths['markdown']).read_text('utf8')
        history=json.loads(Path(paths['json']).read_bytes())
        card=history['checks']['npm']['observations'][0]['card']
        self.assertEqual(card['cwe'][0]['id'],'CWE-20')
        self.assertEqual(card['cvss'][0]['vector'],'CVSS:3.1/A:H')
        self.assertEqual(card['solutions'][0]['value'],'Проверить бюллетень')
        self.assertIn('demo 1.0.0',md)
        self.assertIn('обнов',md.lower())
        self.assertLess(len(md.splitlines()),10)
        for text in ['CWE-', 'CVSS', 'CVE-', 'OSV', 'http', 'Описание для проверки', 'Проверить бюллетень']:
            self.assertFalse(text in md,text)

    def test_short_report_groups_versions_and_orders_urgent_fixes(self):
        from report import markdown
        from checks import result, issue
        package = dict(name='example',version='2.0.0',source='lock',location='example')
        hits = [dict(package,id='a',fixed=['2.1.0']),dict(package,id='b',fixed=[])]
        check = result([issue('lock#example#a','critical','internal','details'),
                        issue('lock#example#b','medium','internal','details')],observations=hits)
        debug = result([issue('app.env','medium','Debug','Disable')])
        text = markdown(dict(project='project',checks={'debug':debug,'npm':check}))
        self.assertEqual(text.count('example 2.0.0'),1)
        self.assertLess(text.index('example 2.0.0'), text.index('Debug'))
        self.assertNotIn('2.1.0',text)

    def test_disputed_fix(self):
        self.feeds()
        self.record(dict(affected=[dict(packageURL='pkg:npm/demo',defaultStatus='unaffected',
                     versions=[dict(version='1.0.0',versionType='semver',lessThan='1.0.3',status='affected')])]))
        with zipfile.ZipFile(self.osv,'w') as z:
            z.writestr('a.json',json.dumps(dict(id='a',modified='2026-12-16',aliases=[self.id],affected=[
                dict(package=dict(name='demo',ecosystem='npm'),
                     ranges=[dict(type='SEMVER',events=[{'introduced':'1.0.0'},{'fixed':'1.0.2'}])])])))
        self.build()
        hits,gaps=self.npm_check('1.0.0','demo')
        self.assertFalse(hits[0]['fixed'])
        self.assertEqual(gaps[0]['disputed'],'1.0.2')
        self.assertTrue(self.npm_check('1.0.2','demo')[1])
        self.assertEqual(self.npm_check('1.0.3','demo'), ([],[]))
