"""Check the evidence index and portable links from the repository root."""
import json
import re
from pathlib import Path

base = Path('specs/work')
claims = [json.loads(row) for row in (base/'claims.jsonl').read_text().splitlines()]
vectors = json.loads((base/'vectors/lxmf.json').read_text())
ids = {r['id'] for r in claims}
vids = {v['id'] for v in vectors}


def check(condition, info):
    if not condition:
        raise ValueError(info)


check(len(ids) == len(claims) and len(vids) == len(vectors), 'duplicate ID')
for v in vectors:
    check(set(v['claim_ids']) <= ids, v['id'])
for c in claims:
    path, section = c['spec_ref'].split('#')
    check('## '+section in Path(path).read_text().splitlines(), c['id'])
    for s in c['sources']:
        a, b = map(int, s['lines'].split('-'))
        source = Path(s['path']).read_text().splitlines()
        check(0 < a <= b <= len(source) and s['symbol'] in '\n'.join(source[a-1:b]), s)
    for item in c['evidence']:
        path, _, name = item.partition('#')
        check(Path(path).is_file() and (not name or name in vids), item)
    check({v['id'] for v in vectors if c['id'] in v['claim_ids']} ==
          {x.split('#')[1] for x in c['evidence'] if '#' in x}, c['id'])
for file in base.parent.rglob('*'):
    if not file.is_file():
        continue
    text = file.read_text()
    check(not re.search(r'/(?:home|Users|root|tmp|var|usr|opt|mnt)/|[A-Za-z]:[\\/](?!/)', text), file)
    if file.suffix == '.md':
        for link in re.findall(r'\]\(([^)]+)\)', text):
            check(not Path(link).is_absolute() and (file.parent/link).is_file(), link)
print('OK', len(ids), 'claims,', len(vids), 'vectors, sources, links, paths')
