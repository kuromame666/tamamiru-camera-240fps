"""Isolated SDK-only staging tree proof. No actual action/Apple/secret."""
from pathlib import Path
import plistlib
R=Path(__file__).resolve().parents[1];n=0
def ck(v):
 global n
 assert v;n+=1
p=plistlib.loads((R/'CaptureTest/Info.plist').read_bytes())
ck(p['CFBundleVersion']=='3' and p['CFBundleShortVersionString']=='0.1.0')
paths=list((R/'.github/workflows').glob('*.yml'))
ck(len(paths)==1 and paths[0].name=='unsigned.yml')
w=paths[0].read_text()
for x in ['secrets.','environment:','contents: write','pull_request:','push:','signing_only','-exportArchive','owner_signing.py','ASC_','reservation','artifact','GITHUB_TOKEN']:ck(x not in w)
for x in ['workflow_dispatch:','contents: read','github.ref == \'refs/heads/sdk-build3-check\'','github.run_attempt == 1','github.actor == github.repository_owner','github.actor_id == github.repository_owner_id','github.triggering_actor == github.actor','github.sha == github.workflow_sha','github.sha == inputs.reviewed_sha','persist-credentials: false','runs-on: macos-26-intel','timeout-minutes: 12','tests/native_gallery_probe.swift','tests/test_native_release.py','tools/build_unsigned.py','tools/verify_unsigned.py']:ck(x in w)
ck(w.count('python3 tools/build_unsigned.py')==1)
print(f'SDK_BUILD3_UNSIGNED_LANE_PC_PASS {n} checks')
