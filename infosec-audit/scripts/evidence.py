"""Only accept scoped attestations selected explicitly by the owner."""
import datetime as dt
import json
import re


def label(value):
    if not isinstance(value, str) or not re.fullmatch(r'[\w .:+/@-]{1,100}', value) or not value.strip():
        raise ValueError('Ожидается краткая метка')
    return value


def load_evidence(path, project, environment, today):
    raw = json.loads(path.read_bytes())
    if raw['project'] != project or raw['environment'] != environment:
        raise ValueError('Другая среда или проект')
    if not 0 <= (today - dt.date.fromisoformat(raw['checked'])).days <= 30:
        raise ValueError('Недействительная дата')
    clean = {key: label(raw[key]) for key in ('os', 'platform', 'network_ref', 'no_actions_ref',
                                               'stateless_ref', 'checked') if key in raw}
    for key in ('services', 'internal'):
        if key in raw:
            if not isinstance(raw[key], list):
                raise ValueError
            clean[key] = [label(name) for name in raw[key]]
    if raw.get('persistent') is False:
        clean['persistent'] = False
    clean['access'] = {label(k): v for k, v in raw.get('access', {}).items() if v in ('public','restricted')}
    clean['controls'] = {label(k): dict(state=v['state'], ref=label(v['ref']))
                         for k, v in raw.get('controls', {}).items()
                         if v.get('state') in ('pass', 'fail') and v.get('ref')}
    clean['software'] = [software_item(item) for item in raw.get('software', [])]
    clean['contexts'] = []
    for row in raw.get('contexts', []):
        entry = {k: label(row[k]) for k in ('id','name','version','conditions','service','usage','ref')}
        if entry['usage'] not in ('runtime','build','test') or entry['conditions'] not in ('met','absent','unknown'):
            raise ValueError('Контекст')
        clean['contexts'].append(entry)
    return clean


def software_item(item):
    clean = {k: label(item[k]) for k in ('name','vendor','version','distro','service','ref') if k in item}
    if not clean.get('name'):
        raise ValueError('Не указан пакет')
    clean['bulletins'] = []
    for row in item.get('bulletins', []):
        if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', row['id']):
            raise ValueError('CVE ID')
        entry = {key: label(row[key]) for key in ('id','version','ref','state')}
        if row.get('fixed'):
            entry['fixed'] = label(row['fixed'])
        clean['bulletins'].append(entry)
    return clean
