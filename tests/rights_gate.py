"""Offline source inventory. A matching snapshot does not grant any rights."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE = 'tests/rights-baseline.json'
SKIP = {BASE, 'tests/rights-review.json', 'SOURCE-SHA256SUMS', 'tests/rights_gate.py', 'tests/rights_gate_test.py', 'tests/RIGHTS.md'}
SIGNAL = re.compile(r'SPDX-License-Identifier:|copyright|\b(?:AGPL|LGPL|GPL)(?:v?\d|\b)|GNU (?:Affero |Lesser )?General Public License', re.I)


def files(root):
    raw = subprocess.check_output(['git', 'ls-files', '-z', '--cached'], cwd=root)
    paths = set(raw.decode().split('\0')) - {''} - SKIP
    tracked = {line.split('  ', 1)[1] for line in (root/'SOURCE-SHA256SUMS').read_text().splitlines()}
    if not tracked - SKIP <= paths:
        raise ValueError('missing manifest paths')
    return sorted(paths)


def inventory(root):
    records = {}
    modules, pins, actions, signals = set(), set(), set(), []
    for name in files(root):
        path = root/name
        if path.is_symlink() or not path.is_file() or root not in path.resolve().parents:
            raise ValueError('Unsupported path: ' + repr(name))
        data = path.read_bytes()
        scope = 'app' if name.startswith(('CaptureTest/', 'TamamiruCaptureTest.xcodeproj/')) else 'repository'
        records[name] = [scope, hashlib.sha256(data).hexdigest()]
        if b'\0' in data:
            continue
        s = data.decode('utf-8', errors='replace')
        if scope == 'app':
            modules.update(re.findall(r'^\s*import\s+(\w+)', s, re.M))
        if path.name.startswith('requirements'):
            pins.update(re.findall(r'^([\w.-]+==[^\s]+)', s, re.M))
        if name.startswith('.github/workflows/'):
            actions.update(re.findall(r'uses:\s*([^\s#]+)', s))
        for i, line in enumerate(s.splitlines(), 1):
            if SIGNAL.search(line):
                signals.append([name, i])
    return dict(files=records, apple_imports_or_review=sorted(modules),
                build_pins=sorted(pins), actions=sorted(actions), notice_locations=signals)


def changes(old, new):
    return sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))


def main():
    if sys.argv[1:] not in ([], ["--inventory"], ["--commercial"]):
        sys.exit("Expected --inventory or --commercial")
    current = inventory(ROOT)
    if sys.argv[1:] == ["--inventory"]:
        print(json.dumps(current, indent=2, sort_keys=True))
        return
    old = json.loads((ROOT/BASE).read_text())
    changed = changes(old['files'], current['files'])
    print(json.dumps({k:v for k,v in current.items() if k != 'files'}, sort_keys=True))
    print("RIGHTS_REVIEW_PATHS", json.dumps(changed))
    if changed or current != old:
        sys.exit('Rights review required. See tests/RIGHTS.md')
    print('RIGHTS_BASELINE_MATCH; not legal clearance')
    if '--commercial' in sys.argv:
        pending = json.loads((ROOT/'tests/rights-review.json').read_text())
        for key in ('icon','source','notices','name_and_patents','distributed_binary'):
            item = pending.get(key, {})
            if not all(isinstance(item.get(k), str) and item[k].strip() for k in ('reviewer','date','evidence')):
                sys.exit('Commercial review incomplete: '+key)
        if pending.get('baseline_sha256') != hashlib.sha256((ROOT/BASE).read_bytes()).hexdigest():
            sys.exit('Commercial review targets another baseline')


if __name__ == '__main__':
    main()
