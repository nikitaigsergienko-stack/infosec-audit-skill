"""Identify candidates by explicit package identifiers, never by description search."""
from urllib.parse import unquote
import re
from packaging.utils import canonicalize_name

from cards import blocks


def npm_name(product):
    purl = product.get('packageURL', '')
    if purl.startswith('pkg:npm/'):
        raw = purl[8:]
        if not any(mark in raw for mark in ('?', '#')) and '@' not in raw[1:]:
            return unquote(raw)
    if purl:
        return None
    registry = product.get('collectionURL', '').rstrip('/').lower()
    if registry in ('https://registry.npmjs.org', 'https://www.npmjs.com', 'https://npmjs.com'):
        return product.get('packageName')


def keys(product):
    purl = product.get('packageURL','')
    registry = product.get('collectionURL','').rstrip('/').lower()
    package = product.get('packageName','')
    if purl:
        yield 'purl/'+purl
        coordinate = purl.split('?',1)[0].split('#',1)[0]
        bare = re.sub(r'(?<=\w)@[^/]+$', '', coordinate)
        yield 'coordinate/'+unquote(bare)
        if re.fullmatch(r'pkg:pypi/[\w.-]+', purl):
            yield 'PyPI/'+canonicalize_name(purl[9:])
    if registry and package:
        yield 'registry/'+registry+'/'+package
        if not purl and registry in ('https://pypi.org', 'https://pypi.org/simple', 'https://pypi.org/project'):
            yield 'PyPI/'+canonicalize_name(package)
    name = npm_name(product)
    if name:
        yield 'npm/'+name
    product_name = product.get('product','').strip().lower()
    vendor = product.get('vendor','').strip().lower()
    if vendor and product_name and vendor not in ('n/a','unknown','unspecified','none','na'):
        yield 'vendor/'+vendor+'/'+product_name
    if product_name in ('postgresql','nginx'):
        yield 'server/'+product_name
    if not name and not product.get('collectionURL') and not product.get('packageURL'):
        if product_name and product_name not in ('n/a','unknown','unspecified','none','na'):
            yield 'name/'+product_name


def index_keys(containers):
    return {key for _, block in blocks(containers)
            for product in block.get('affected', []) for key in keys(product)}


def candidates(conn, key):
    return [row[0] for row in conn.execute('SELECT id FROM products WHERE key=? ORDER BY id', (key,))]


def version_status(product, version, parse):
    """Use the CVE range algorithm, preserving uncertainty for unsupported formats."""
    try:
        for item in product.get('versions', []):
            start = item['version']
            limit = item.get('lessThan', item.get('lessThanOrEqual'))
            if limit is None:
                if start == version:
                    return item['status']
                parse(start)
                continue
            allowed = ('pep440','python') if product.get('packageURL','').startswith('pkg:pypi/') or \
                'pypi.org' in product.get('collectionURL','') else ('semver',)
            if item.get('versionType') not in allowed:
                return 'unknown'
            current = parse(version)
            if start != '0' and current < parse(start):
                continue
            if limit != '*' and (current > parse(limit) or
                                 ('lessThan' in item and current == parse(limit))):
                continue
            state = item['status']
            for change in sorted(item.get('changes', []), key=lambda x: parse(x['at'])):
                if current >= parse(change['at']):
                    state = change['status']
            return state
        return product.get('defaultStatus', 'unknown')
    except (KeyError, ValueError, TypeError):
        return 'unknown'


def consensus(record, key, version, parse):
    states = {version_status(product, version, parse)
              for _, block in blocks(record['containers'])
              for product in block.get('affected', []) if key in keys(product)}
    return states.pop() if len(states) == 1 else 'unknown'
