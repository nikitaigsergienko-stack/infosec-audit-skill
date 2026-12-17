"""Read CVE 5.x evidence with per-field attribution. All text is untrusted data."""
import re


def blocks(containers):
    yield 'CNA', containers.get('cna', {})
    for block in containers.get('adp', []):
        yield 'ADP', block


def texts(values, origin):
    return [dict(origin, lang=row.get('lang'), value=row['value']) for row in values if row.get('value')]


def consequences(vector):
    labels = {'C': 'раскрытие данных', 'I': 'изменение данных', 'A': 'нарушение доступности'}
    impacts = []
    for field in vector.split('/'):
        key, _, value = field.partition(':')
        if key in ('C','I','A','VC','VI','VA','SC','SI','SA') and value in ('H','L','P','C'):
            prefix = 'связанные системы — ' if key.startswith('S') else ''
            impacts.append(prefix + labels[key[-1]])
    return impacts


def describe(record):
    card = {key: value for key, value in record.items() if key != 'containers'}
    card['url'] = 'https://www.cve.org/CVERecord?id=' + record['id']
    if card['state'] != 'PUBLISHED':
        return card
    for name in ('descriptions', 'cvss', 'cwe', 'affected', 'solutions', 'workarounds',
                 'impacts', 'references', 'titles'):
        card[name] = []
    for source, block in blocks(record['containers']):
        provider = block.get('providerMetadata', {})
        origin = dict(source=source, provider=provider.get('shortName') or provider.get('orgId'))
        if block.get('title'):
            card['titles'].append(dict(origin, value=block['title']))
        for key in ('descriptions', 'solutions', 'workarounds'):
            card[key].extend(texts(block.get(key, []), origin))
        for impact in block.get('impacts', []):
            card['impacts'].extend(texts(impact.get('descriptions', []), origin))
        for product in block.get('affected', []):
            card['affected'].append(dict(origin, product=product))
        for ref in block.get('references', []):
            if ref.get('url','').startswith(('https://','http://')):
                card['references'].append(dict(origin, url=ref['url'], tags=ref.get('tags', [])))
        for group in block.get('problemTypes', []):
            for kind in group.get('descriptions', []):
                for cwe in re.findall(r'\bCWE-\d+\b', kind.get('cweId') or kind.get('description','')):
                    entry = dict(origin, id=cwe)
                    if entry not in card['cwe']:
                        card['cwe'].append(entry)
        for metric in block.get('metrics', []):
            for field, value in metric.items():
                if field.startswith('cvss') and isinstance(value, dict):
                    vector = value.get('vectorString') or ''
                    card['cvss'].append(dict(origin, version=value.get('version'), score=value.get('baseScore'),
                                             vector=vector, impacts=consequences(vector),
                                             scenarios=metric.get('scenarios', [])))
    return card
