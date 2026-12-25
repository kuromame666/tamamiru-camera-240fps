"""Run original build2 release tests using exact current code and explicit synthetic Info build2 fixture."""
import hashlib,pathlib,sys,tempfile,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
TESTS=("test_owner_signing.py","test_internal_release.py","test_upload_diagnostic.py","test_persistent_release.py","test_build2_release.py","test_reservation_probe.py","test_xcode_help_probe.py","test_manual_help_diagnostic.py")
def main():
    with tempfile.TemporaryDirectory(prefix="camera-legacy-build2-fixture-") as td:
        dst=pathlib.Path(td)
        for row in (ROOT/"SOURCE-SHA256SUMS").read_text().splitlines():
            expected,name=row.split("  ",1);p=ROOT/name
            assert not p.is_symlink() and p.is_file() and p.resolve().is_relative_to(ROOT)
            data=p.read_bytes();assert hashlib.sha256(data).hexdigest()==expected
            if name=="CaptureTest/Info.plist":
                old=b"<key>CFBundleVersion</key><string>3</string>"
                assert data.count(old)==1
                data=data.replace(old,b"<key>CFBundleVersion</key><string>2</string>")
            output=dst/name;output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(data)
        # No tests call the genuine source gate against this synthetic fixture.
        # This is not deployable; no signed/Apple network action is authorized.
        for test in TESTS:
            print("LEGACY_BUILD2_FIXTURE "+test,flush=True)
            subprocess.run([sys.executable,"-B",str(dst/"tests"/test)],check=True,cwd=dst)
    print("LEGACY_BUILD2_TESTS_PASS")
if __name__=="__main__":main()
