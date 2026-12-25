"""Verify unsigned simulator product metadata; no device/runtime claim."""
from pathlib import Path
import plistlib
ROOT=Path(__file__).resolve().parents[1]
APP=ROOT/".ci-derived/Build/Products/Debug-iphonesimulator/TamamiruCaptureTest.app"
def read(p):return plistlib.loads(p.read_bytes())
def verify(info,privacy,expected):
    assert info.get("CFBundleDisplayName")=="たまみるカメラ"
    assert info.get("CFBundleIdentifier")=="org.example.tamamiru.camera"
    assert info.get("CFBundleShortVersionString")=="0.1.0" and info.get("CFBundleVersion")=="3"
    assert info.get("DTPlatformName")=="iphonesimulator"
    assert info.get("CFBundleSupportedPlatforms")==["iPhoneSimulator"]
    assert info.get("MinimumOSVersion")=="17.0"
    assert {k for k in info if k.endswith("UsageDescription")}=={"NSCameraUsageDescription"}
    assert privacy==expected
if __name__=="__main__":
    verify(read(APP/"Info.plist"),read(APP/"PrivacyInfo.xcprivacy"),read(ROOT/"CaptureTest/PrivacyInfo.xcprivacy"))
    assert not (APP/"embedded.mobileprovision").exists()
    assert not (APP/"_CodeSignature").exists()
    print("UNSIGNED_SDK_BUILD_PASS")
