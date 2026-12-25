"""Owner-only signature proof with separate explicit internal release mode."""
import base64,datetime as dt,hashlib,json,os,pathlib,plistlib,re,secrets,shlex,signal,subprocess,sys,tempfile,time,uuid,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Gate(Exception):pass
# Exact Apple SecurityTool error text; classifications are hints, not OSStatus
# extraction. Unknown/localized or mixed output is rejected without disclosure.
IMPORT_CLASSES={
    b"MAC verification failed during PKCS12 import (wrong password?)":"MAC_FAILURE",
    b"MAC verification failed during PKCS12 Import.":"MAC_FAILURE",
    b"Unable to decode the provided data.":"DECODE_FAILURE",
    b"Unknown format in import.":"FORMAT_UNKNOWN",
    b"Import/Export format unsupported.":"FORMAT_UNSUPPORTED",
    b"Authorization and/or authentication failed.":"AUTH_FAILURE",
    b"User interaction is not allowed.":"INTERACTION_FAILURE",
    b"Passphrase is required for import/export.":"PASSPHRASE_REQUIRED",
    b"An attempt was made to import multiple private keys.":"MULTIPLE_KEYS",
    b"The specified item already exists in the keychain.":"DUPLICATE_ITEM",
}
def import_class(stderr):
    prefix=b"security: SecKeychainItemImport: "
    if type(stderr) is not bytes or not stderr.startswith(prefix) or not stderr.endswith(b"\n"):
        return "UNKNOWN"
    return IMPORT_CLASSES.get(stderr[len(prefix):-1],"UNKNOWN")
class ImportGate(Gate):
    def __init__(self,category):
        self.category=category if category in IMPORT_CLASSES.values() else "UNKNOWN"
        super().__init__()
class Diagnostic:
    STAGES=frozenset(("ENTRY","SOURCE_GUARD","SECRET_POLICY","PROFILE_B64","P12_B64","SDK_CHECK","PROFILE_CMS","PROFILE_VERIFY","KEYCHAIN_PREPARE","KEYCHAIN_CREATE","KEYCHAIN_UNLOCK","KEYCHAIN_SWITCH","P12_IMPORT","KEY_PARTITION","IDENTITY","PROFILE_INSTALL","ARCHIVE","EXPORT","IPA_CONTAINER","IPA_SIGNATURE","IPA_PROFILE","IPA_ENTITLEMENTS","IPA_LEAF","IPA_INFO","IPA_STRUCTURE","IPA_PRIVACY","IPA_NESTED","UPLOAD_ARCHIVE_FINGERPRINT","UPLOAD_CONTRACT","UPLOAD_OPTIONS","UPLOAD_TOKEN","UPLOAD_OPERATOR_PIN","UPLOAD_LEDGER","UPLOAD_BOUND_TOKEN","UPLOAD_CONTEXT","UPLOAD_KEY","UPLOAD_ARCHIVE_RECHECK","ASC_APP","ASC_BUILDS","ASC_UPLOADS","ASC_DUPLICATE","ASC_GROUPS","ASC_GROUP_ATTRS","ASC_APP_TESTERS","ASC_GROUP_TESTERS","ASC_PREFLIGHT_FRESHNESS","UPLOAD_TEMP","UPLOAD_PRE_SEND","UPLOAD_RESERVE","UPLOAD_CALL","UPLOAD_LEDGER_COMPLETE","UPLOAD_READBACK","UPLOAD_TEMP_CLEANUP","VERIFIED","CLEANUP","TEMP_PREPARE","TEMP_CLEANUP","COMPLETE"))
    CLEAN=frozenset(("NOT_STARTED","NOT_REQUIRED","PENDING","COMPLETE","FAILED_OR_UNKNOWN"))
    def __init__(self):
        self.stage="ENTRY";self.start=time.monotonic()
        self.keychain="NOT_STARTED";self.temp="NOT_STARTED"
        self.import_category="UNKNOWN";self.import_parser="NOT_RUN"
        self.upload_boundary="NOT_ENTERED";self.asc_category="NOT_RUN"
    def mark(self,stage):
        need(stage in self.STAGES)
        self.stage=stage;self.start=time.monotonic()
    def set_upload_boundary(self,state):
        allowed={"NOT_ENTERED","RESERVED","CALL_BOUNDARY_ENTERED","CALL_RETURNED"}
        need(state in allowed)
        self.upload_boundary=state
        # Immediate fixed progress marker, useful even if terminated before cleanup.
        print("OWNER_UPLOAD_BOUNDARY "+state,flush=True)
    def set_asc_category(self,category):
        allowed={"NOT_RUN","HTTP_BAD_REQUEST","HTTP_UNAUTHORIZED","HTTP_FORBIDDEN","HTTP_NOT_FOUND","HTTP_RATE_LIMIT","HTTP_SERVER_ERROR","HTTP_OTHER","HTTPS_TRANSPORT_ERROR","RESPONSE_OR_POLICY_REJECTED","PASS"}
        need(category in allowed);self.asc_category=category
    def emit(self):
        # Fixed labels only. No exception, subprocess, path, identifiers or values.
        elapsed=time.monotonic()-self.start
        bucket="LT_5S" if elapsed<5 else "5_TO_29S" if elapsed<30 else "30S_PLUS"
        stage=self.stage if self.stage in self.STAGES else "ENTRY"
        keychain=self.keychain if self.keychain in self.CLEAN and self.keychain!="PENDING" else "FAILED_OR_UNKNOWN"
        temp=self.temp if self.temp in self.CLEAN and self.temp!="PENDING" else "FAILED_OR_UNKNOWN"
        print("OWNER_RELEASE_DIAGNOSTIC stage="+stage+" elapsed="+bucket+" keychain_cleanup="+keychain+" temp_cleanup="+temp,file=sys.stderr)
        boundary=self.upload_boundary if self.upload_boundary in {"NOT_ENTERED","RESERVED","CALL_BOUNDARY_ENTERED","CALL_RETURNED"} else "UNKNOWN"
        category=self.asc_category if self.asc_category in {"NOT_RUN","HTTP_BAD_REQUEST","HTTP_UNAUTHORIZED","HTTP_FORBIDDEN","HTTP_NOT_FOUND","HTTP_RATE_LIMIT","HTTP_SERVER_ERROR","HTTP_OTHER","HTTPS_TRANSPORT_ERROR","RESPONSE_OR_POLICY_REJECTED","PASS"} else "UNKNOWN"
        print("OWNER_UPLOAD_DIAGNOSTIC boundary="+boundary+" asc="+category,file=sys.stderr)
        if stage=="P12_IMPORT":
            category=self.import_category if self.import_category in set(IMPORT_CLASSES.values())|{"UNKNOWN"} else "UNKNOWN"
            parser=self.import_parser if self.import_parser in {"PARSER_READ_PASS","PARSER_READ_REJECT","UNAVAILABLE","NOT_RUN"} else "UNAVAILABLE"
            # Separate digit-free fixed labels: do not circumvent GitHub masking.
            print("OWNER_IMPORT_DIAGNOSTIC category="+category+" local_parser="+parser,file=sys.stderr)
def mark(diag,stage):
    if diag is not None:diag.mark(stage)
def need(condition):
    if not condition:raise Gate()
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):return plistlib.loads(p.read_bytes())
def canonical_created_temp(path):
    # Called only on the freshly allocated TemporaryDirectory root. macOS may
    # report /var/... even though /private/var/... is its canonical location.
    # Never normalize a supplied archive or child path after it was created.
    import stat
    p=pathlib.Path(path)
    need(p.is_absolute() and not p.is_symlink())
    before=p.lstat();need(stat.S_ISDIR(before.st_mode) and before.st_uid==os.getuid() and before.st_mode&0o077==0)
    resolved=p.resolve(strict=True)
    after=resolved.lstat()
    need(not resolved.is_symlink() and stat.S_ISDIR(after.st_mode) and (before.st_dev,before.st_ino)==(after.st_dev,after.st_ino) and resolved.resolve(strict=True)==resolved)
    return resolved

def has(s,pattern):return isinstance(s,str) and re.fullmatch(pattern,s) is not None
def guard(env,head=None):
    owner=env.get("GITHUB_REPOSITORY_OWNER")
    owner_id=env.get("GITHUB_REPOSITORY_OWNER_ID")
    approved=env.get("APPROVED_SHA")
    wf=env.get("APPROVED_WORKFLOW_SHA")
    need(env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_REF")=="refs/heads/main" and env.get("GITHUB_REF_PROTECTED")=="true" and env.get("GITHUB_RUN_ATTEMPT")=="1")
    need(bool(owner) and env.get("GITHUB_ACTOR")==owner and env.get("GITHUB_TRIGGERING_ACTOR")==owner)
    need(has(owner_id,r"[0-9]+") and env.get("GITHUB_ACTOR_ID")==owner_id)
    # Pins are independently approved in owner-controlled settings. Hashes avoid
    # placing the raw owner values into the automatically rendered step env.
    login_pin=env.get("APPROVED_OWNER_LOGIN_SHA256")
    id_pin=env.get("APPROVED_OWNER_ID_SHA256")
    need(has(login_pin,r"[0-9a-f]{64}") and has(id_pin,r"[0-9a-f]{64}") and sha(owner.encode())==login_pin and sha(owner_id.encode())==id_pin)
    need(has(env.get("APPROVED_REPOSITORY_ID"),r"[0-9]+") and env.get("GITHUB_REPOSITORY_ID")==env.get("APPROVED_REPOSITORY_ID"))
    need(has(approved,r"[0-9a-f]{40}") and has(wf,r"[0-9a-f]{40}") and env.get("GITHUB_SHA")==approved==env.get("QA_APPROVED_SHA") and env.get("GITHUB_WORKFLOW_SHA")==wf==approved)
    need(env.get("SETTINGS_REVIEWED")=="true" and env.get("RUNNER_DEBUG")!="1" and env.get("ACTIONS_STEP_DEBUG","").lower()!="true" and env.get("ACTIONS_RUNNER_DEBUG","").lower()!="true")
    if head is not None:need(head==approved)
def source_gate():
    guard(os.environ)
    head=subprocess.check_output(["git","rev-parse","HEAD"],stderr=subprocess.DEVNULL,text=True).strip()
    guard(os.environ,head)
    need(not subprocess.check_output(["git","status","--porcelain","--untracked-files=all"],stderr=subprocess.DEVNULL))
    m=ROOT/"SOURCE-SHA256SUMS";entries=[line.split("  ",1) for line in m.read_text().splitlines()]
    tracked=subprocess.check_output(["git","ls-files","-z"],stderr=subprocess.DEVNULL).decode().split("\0")
    paths={p for _,p in entries};need(len(paths)==len(entries) and paths==set(tracked)-{"","SOURCE-SHA256SUMS"})
    for digest,path in entries:
        q=ROOT/path
        need(has(digest,r"[0-9a-f]{64}") and not q.is_symlink() and q.is_file() and q.resolve().is_relative_to(ROOT) and sha(q.read_bytes())==digest)
def policy(p):
    need(type(p) is dict and set(p)=={"bundle","team","profile_name","profile_uuid","profile_sha256","leaf_sha256","platforms","version","build"})
    need(has(p["bundle"],r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+") and p["bundle"]!="org.example.tamamiru.camera")
    need(has(p["team"],r"[A-Z0-9]{10}") and isinstance(p["profile_name"],str) and bool(p["profile_name"].strip()))
    need(has(p["profile_uuid"],r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}") and str(uuid.UUID(p["profile_uuid"]))==p["profile_uuid"])
    need(has(p["profile_sha256"],r"[0-9a-f]{64}") and has(p["leaf_sha256"],r"[0-9a-f]{64}"))
    need(p["platforms"] in (["iOS"],["iOS","xrOS","visionOS"]))
    info=read(ROOT/"CaptureTest/Info.plist")
    need(p["version"]==info["CFBundleShortVersionString"] and p["build"]==info["CFBundleVersion"])
    return p
POLICY_FIELDS=("BUNDLE","TEAM","PROFILE_NAME","PROFILE_UUID","PROFILE_SHA256","LEAF_SHA256","PLATFORMS","VERSION","BUILD")
SECRET_KEYS=tuple("RELEASE_"+name for name in POLICY_FIELDS)+("RELEASE_PROFILE_B64","RELEASE_P12_B64","RELEASE_P12_PASSWORD")
def parse_secrets(inputs,diag=None):
    mark(diag,"SECRET_POLICY")
    need(set(inputs)==set(SECRET_KEYS))
    need(all(isinstance(x,str) and bool(x) and "\n" not in x and "\r" not in x and "\x00" not in x for x in inputs.values()))
    p={name.lower():inputs["RELEASE_"+name] for name in POLICY_FIELDS}
    platforms={"ios":["iOS"],"ios-xros-visionos":["iOS","xrOS","visionOS"]}
    need(p["platforms"] in platforms);p["platforms"]=platforms[p["platforms"]]
    q=policy(p)
    mark(diag,"PROFILE_B64")
    raw=base64.b64decode(inputs["RELEASE_PROFILE_B64"],validate=True)
    need(raw and base64.b64encode(raw).decode()==inputs["RELEASE_PROFILE_B64"])
    mark(diag,"P12_B64")
    p12=base64.b64decode(inputs["RELEASE_P12_B64"],validate=True)
    need(p12 and base64.b64encode(p12).decode()==inputs["RELEASE_P12_B64"])
    return q,raw,p12,inputs["RELEASE_P12_PASSWORD"]
def profile(raw,p,q,now=None):
    need(isinstance(raw,bytes) and sha(raw)==q["profile_sha256"])
    need(str(p.get("UUID","")).lower()==q["profile_uuid"] and p.get("Name")==q["profile_name"] and p.get("Platform")==q["platforms"])
    need(p.get("TeamIdentifier")==[q["team"]] and "ProvisionedDevices" not in p and p.get("ProvisionsAllDevices",False) is False)
    e=p.get("Entitlements",{});app=q["team"]+"."+q["bundle"]
    need(e.get("application-identifier")==app and e.get("com.apple.developer.team-identifier")==q["team"] and e.get("get-task-allow",False) is False and e.get("beta-reports-active") is True)
    expiry=p.get("ExpirationDate");need(isinstance(expiry,dt.datetime))
    if expiry.tzinfo is None:expiry=expiry.replace(tzinfo=dt.timezone.utc)
    need(expiry>(now or dt.datetime.now(dt.timezone.utc)))
    cert=p.get("DeveloperCertificates")
    need(isinstance(cert,list) and len(cert)==1 and isinstance(cert[0],bytes) and sha(cert[0])==q["leaf_sha256"])
    return hashlib.sha1(cert[0]).hexdigest().upper()
def signed_entitlements(e,q):
    app=q["team"]+"."+q["bundle"]
    need(set(e)<={"application-identifier","com.apple.developer.team-identifier","get-task-allow","beta-reports-active","keychain-access-groups"})
    need(e.get("application-identifier")==app and e.get("com.apple.developer.team-identifier")==q["team"] and e.get("get-task-allow",False) is False and e.get("beta-reports-active") is True)
    if "keychain-access-groups" in e:need(e["keychain-access-groups"]==[app])
def signed_info(i,q):
    need(i.get("CFBundleDisplayName")=="たまみるカメラ" and i.get("CFBundleIdentifier")==q["bundle"] and i.get("CFBundleShortVersionString")==q["version"] and i.get("CFBundleVersion")==q["build"])
    need(i.get("DTPlatformName")=="iphoneos" and i.get("CFBundleSupportedPlatforms")==["iPhoneOS"] and i.get("MinimumOSVersion")=="17.0" and i.get("UIDeviceFamily")==[1])
    need({k for k in i if k.endswith("UsageDescription")}=={"NSCameraUsageDescription"})
def export_options(q,leaf):
    return {"method":"app-store-connect","destination":"export","testFlightInternalTestingOnly":True,"signingStyle":"manual","teamID":q["team"],"manageAppVersionAndBuildNumber":False,"provisioningProfiles":{q["bundle"]:q["profile_uuid"]},"signingCertificate":leaf}
def identity(text,leaf):
    # security find-identity -v -p codesigning: exactly one valid identity
    # and its final count. Never skip malformed or unrelated records.
    need(has(leaf,r"[0-9A-F]{40}") and isinstance(text,str))
    need(all(ch=="\n" or ch.isprintable() for ch in text))
    match=re.fullmatch(r' *1\) ([0-9A-F]{40}) "((?:Apple Distribution|iPhone Distribution): [^"\n]+)"\n *1 valid identities found\n',text)
    need(match is not None and match[1]==leaf and bool(match[2].split(": ",1)[1].strip()))
class Runner:
    def __init__(self,seconds=540):self.end=time.monotonic()+seconds
    def call(self,cmd,cleanup=False,strict_stderr=False):
        budget=15 if cleanup else self.end-time.monotonic()
        need(budget>0)
        proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try:
            output,error=proc.communicate(timeout=budget)
        except BaseException:
            try:os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            proc.communicate();raise Gate() from None
        if cmd==["xcodebuild","-help"]:return output+error
        if cmd[:2]==["security","import"] and proc.returncode!=0:
            raise ImportGate(import_class(error))
        need(proc.returncode==0 and (not strict_stderr or not error))
        return output
    def probe_p12(self,path,password):
        # Diagnostic only after failed import. Never writes/exports private keys,
        # never retries keychain import. Password via stdin, all outputs discarded.
        proc=None
        try:
            budget=min(10,self.end-time.monotonic())
            if budget<=0:return "UNAVAILABLE"
            proc=subprocess.Popen(["/usr/bin/openssl","pkcs12","-in",str(path),"-noout","-passin","stdin"],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            proc.communicate(input=password.encode("utf-8")+b"\n",timeout=budget)
            return "PARSER_READ_PASS" if proc.returncode==0 else "PARSER_READ_REJECT"
        except Exception:
            if proc is not None:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                try:proc.communicate(timeout=2)
                except Exception:pass
            return "UNAVAILABLE"
def decode(r,raw,w,name):
    f=w/name;f.write_bytes(raw)
    out=r.call(["security","cms","-D","-i",str(f)])
    need(f.read_bytes()==raw)
    return plistlib.loads(out)
def verify_zip(ipa):
    with zipfile.ZipFile(ipa) as z:
        names=[i.filename for i in z.infolist()]
        need(len(names)==len(set(names)) and z.testzip() is None)
        for i in z.infolist():
            p=pathlib.PurePosixPath(i.filename)
            need(not p.is_absolute() and ".." not in p.parts and "\\" not in i.filename and ((i.external_attr>>16)&0o170000)!=0o120000)
def verify_archive_app(r,archive,w,q,leaf):
    # Additional local read-only archive proof; existing exported IPA checks
    # remain independent and unchanged.
    apps=list((archive/"Products/Applications").glob("*.app"))
    need(len(apps)==1 and apps[0].name=="TamamiruCaptureTest.app" and not apps[0].is_symlink())
    app=apps[0]
    r.call(["codesign","--verify","--deep","--strict",str(app)])
    embedded=(app/"embedded.mobileprovision").read_bytes()
    need(profile(embedded,decode(r,embedded,w,"archive-embedded.mobileprovision"),q)==leaf)
    signed_entitlements(plistlib.loads(r.call(["codesign","-d","--entitlements","-","--xml",str(app)])),q)
    r.call(["codesign","-d","--extract-certificates="+str(w/"archive-leaf-"),str(app)])
    need(sha((w/"archive-leaf-0").read_bytes())==q["leaf_sha256"])
    info=read(app/"Info.plist");signed_info(info,q)
    need(read(app/"PrivacyInfo.xcprivacy")==read(ROOT/"CaptureTest/PrivacyInfo.xcprivacy") and not (app/"Watch").exists() and not any(app.rglob("*.appex")) and not any(app.rglob("*.app")))
    return {"bundle":info["CFBundleIdentifier"],"team":q["team"],"profile_uuid":q["profile_uuid"],"leaf_sha1":leaf,"version":info["CFBundleShortVersionString"],"build":info["CFBundleVersion"]}
def sign(r,q,raw,p12,password,w,home,diag=None,archive_gate=None):
    mark(diag,"SDK_CHECK")
    version=r.call(["xcodebuild","-version"]).decode()
    sdk=r.call(["xcrun","--sdk","iphoneos","--show-sdk-version"]).decode().strip()
    need(re.search(r"^Xcode (\d+)\.",version,re.M) and int(re.search(r"^Xcode (\d+)\.",version,re.M)[1])>=26 and re.fullmatch(r"\d+(\.\d+)*",sdk) and int(sdk.split(".")[0])>=26)
    need(b"testFlightInternalTestingOnly" in r.call(["xcodebuild","-help"]))
    mark(diag,"PROFILE_CMS")
    decoded_profile=decode(r,raw,w,"installed-snapshot.mobileprovision")
    mark(diag,"PROFILE_VERIFY")
    leaf=profile(raw,decoded_profile,q)
    mark(diag,"KEYCHAIN_PREPARE")
    original=shlex.split(r.call(["security","list-keychains","-d","user"]).decode())
    key=w/"temporary.keychain-db";key_password=secrets.token_urlsafe(32)
    pk=w/"distribution.p12";pk.write_bytes(p12)
    target=home/"Library/Developer/Xcode/UserData/Provisioning Profiles"/(q["profile_uuid"]+".mobileprovision")
    target.parent.mkdir(parents=True,exist_ok=True)
    installed=False;created=False;switched=False;cleanup_failed=False
    try:
        need(not target.exists() and not target.is_symlink())
        mark(diag,"KEYCHAIN_CREATE")
        created=True;r.call(["security","create-keychain","-p",key_password,str(key)])
        r.call(["security","set-keychain-settings","-lut","3600",str(key)])
        mark(diag,"KEYCHAIN_UNLOCK")
        r.call(["security","unlock-keychain","-p",key_password,str(key)])
        mark(diag,"KEYCHAIN_SWITCH")
        switched=True;r.call(["security","list-keychains","-d","user","-s",str(key)])
        mark(diag,"P12_IMPORT")
        try:
            r.call(["security","import",str(pk),"-f","pkcs12","-k",str(key),"-P",password,"-T","/usr/bin/codesign","-T","/usr/bin/security"])
        except ImportGate as e:
            if diag is not None:
                diag.import_category=e.category
                diag.import_parser=r.probe_p12(pk,password)
            raise Gate() from None
        mark(diag,"KEY_PARTITION")
        r.call(["security","set-key-partition-list","-S","apple-tool:,apple:,codesign:","-s","-k",key_password,str(key)])
        mark(diag,"IDENTITY")
        identity(r.call(["security","find-identity","-v","-p","codesigning",str(key)]).decode(),leaf)
        mark(diag,"PROFILE_INSTALL")
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);installed=True
        with os.fdopen(fd,"wb") as out:out.write(raw)
        mark(diag,"ARCHIVE")
        archive=w/"Capture.xcarchive";export=w/"export";options=w/"ExportOptions.plist";options.write_bytes(plistlib.dumps(export_options(q,leaf)))
        r.call(["xcodebuild","archive","-project","TamamiruCaptureTest.xcodeproj","-scheme","TamamiruCaptureTest","-configuration","Release","-sdk","iphoneos","-destination","generic/platform=iOS","-archivePath",str(archive),"-derivedDataPath",str(w/"Derived"),"CODE_SIGNING_ALLOWED=YES","CODE_SIGNING_REQUIRED=YES","CODE_SIGN_STYLE=Manual","DEVELOPMENT_TEAM="+q["team"],"PRODUCT_BUNDLE_IDENTIFIER="+q["bundle"],"CODE_SIGN_IDENTITY="+leaf,"PROVISIONING_PROFILE_SPECIFIER="+q["profile_uuid"]])
        if archive_gate is not None:
            archive_gate.before_archive_validation(archive)
            archive_gate.after_archive(archive,verify_archive_app(r,archive,w,q,leaf))
        mark(diag,"EXPORT")
        r.call(["xcodebuild","-exportArchive","-archivePath",str(archive),"-exportPath",str(export),"-exportOptionsPlist",str(options)])
        if archive_gate is not None:archive_gate.after_export(archive)
        mark(diag,"IPA_CONTAINER")
        ipas=list(export.glob("*.ipa"));need(len(ipas)==1 and ipas[0].stat().st_size>0);ipa=ipas[0]
        verify_zip(ipa);r.call(["ditto","-x","-k",str(ipa),str(w/"extracted")])
        apps=list((w/"extracted/Payload").glob("*.app"));need(len(apps)==1 and apps[0].name=="TamamiruCaptureTest.app");app=apps[0]
        mark(diag,"IPA_SIGNATURE")
        r.call(["codesign","--verify","--deep","--strict",str(app)])
        mark(diag,"IPA_PROFILE")
        embedded=(app/"embedded.mobileprovision").read_bytes();need(profile(embedded,decode(r,embedded,w,"embedded-snapshot.mobileprovision"),q)==leaf)
        mark(diag,"IPA_ENTITLEMENTS")
        signed_entitlements(plistlib.loads(r.call(["codesign","-d","--entitlements","-","--xml",str(app)])),q)
        mark(diag,"IPA_LEAF")
        r.call(["codesign","-d","--extract-certificates="+str(w/"leaf-"),str(app)])
        need(sha((w/"leaf-0").read_bytes())==q["leaf_sha256"])
        mark(diag,"IPA_INFO")
        verified_info=read(app/"Info.plist");signed_info(verified_info,q)
        mark(diag,"IPA_STRUCTURE")
        mark(diag,"IPA_PRIVACY");need(read(app/"PrivacyInfo.xcprivacy")==read(ROOT/"CaptureTest/PrivacyInfo.xcprivacy"))
        mark(diag,"IPA_NESTED");need(not (app/"Watch").exists() and not any(app.rglob("*.appex")) and not any(app.rglob("*.app")))
        if archive_gate is not None:
            mark(diag,"UPLOAD_ARCHIVE_FINGERPRINT")
            archive_gate.verified(archive,options,ipa,{"bundle":verified_info["CFBundleIdentifier"],"team":q["team"],"profile_uuid":q["profile_uuid"],"leaf_sha1":leaf,"version":verified_info["CFBundleShortVersionString"],"build":verified_info["CFBundleVersion"]})
        mark(diag,"VERIFIED")
        # No upload, artifact, public receipt, or private output copying. Temporary directory owns the IPA.
    except BaseException:
        if archive_gate is not None:archive_gate.abort()
        raise
    finally:
        if diag is not None:diag.keychain="PENDING" if installed or switched or created else "NOT_REQUIRED"
        if installed:
            try:target.unlink()
            except OSError:cleanup_failed=True
        for condition,cmd in [(switched,["security","list-keychains","-d","user","-s",*original]),(created,["security","delete-keychain",str(key)])]:
            if condition:
                try:r.call(cmd,cleanup=True)
                except Exception:cleanup_failed=True
        if diag is not None and diag.keychain=="PENDING":
            diag.keychain="FAILED_OR_UNKNOWN" if cleanup_failed else "COMPLETE"
        if cleanup_failed and diag is not None and diag.stage=="VERIFIED":diag.mark("CLEANUP")
        if cleanup_failed and archive_gate is not None:archive_gate.abort()
        need(not cleanup_failed)
    if archive_gate is not None:archive_gate.after_cleanup()
def main():
    os.umask(0o077);sys.dont_write_bytecode=True
    diag=Diagnostic()
    try:
        permanent_secret=os.environ.pop("ASC_RELEASE_CREDENTIAL_B64",None)
        github_token=os.environ.pop("GITHUB_TOKEN",None)
        upload_inputs={k:os.environ.pop(k,None) for k in ("UPLOAD_CONTRACT_B64","UPLOAD_API_KEY_B64")}
        inputs={k:os.environ.pop(k,None) for k in SECRET_KEYS}
        need(os.environ.pop("RELEASE_POLICY_JSON",None) is None)
        # No production upload entrance exists pending durable cross-run ledger.
        need(len(sys.argv)==2 and sys.argv[1] in {"guard","sign","persistent_guard","asc_diagnostic_only","build2_upload_guard","build2_upload"})
        need(permanent_secret is None or sys.argv[1] in {"asc_diagnostic_only","build2_upload"})
        need(github_token is None or sys.argv[1]=="build2_upload")
        need(all(v is None for v in upload_inputs.values()))
        build2=sys.argv[1]=="build2_upload";signing=sys.argv[1]=="sign" or build2
        persistent=sys.argv[1] in {"persistent_guard","asc_diagnostic_only"}
        diag.mark("SOURCE_GUARD");source_gate()
        if persistent:
            sys.path.insert(0,str(ROOT/"tools/internal_release"))
            from persistent import run_guard,diagnostic_only,MODE_DIAG
            run_guard(os.environ,MODE_DIAG,int(time.time()))
            need(all(v is None for v in inputs.values()))
            if sys.argv[1]=="asc_diagnostic_only":
                result=diagnostic_only(os.environ,permanent_secret,diag=diag);diag.emit();return result
            need(permanent_secret is None)
        if sys.argv[1] in {"build2_upload_guard","build2_upload"}:
            sys.path.insert(0,str(ROOT/"tools/internal_release"))
            from build2_live import guard as build2_guard
            build2_guard(os.environ,int(time.time()))
            if not build2:need(all(v is None for v in inputs.values()) and permanent_secret is None)
        if not signing:print("OWNER_SOURCE_GATE_PASS");return 0
        guard(os.environ)
        q,raw,p12,password=parse_secrets(inputs,diag)
        gate=None
        if build2:
            from build2_live import make_gate
            from github_reservation import GitHub
            gate=make_gate(os.environ,permanent_secret,q,GitHub(os.environ["GITHUB_REPOSITORY"],github_token,purpose="read"),diag=diag)
        def interrupt(*_):raise Gate()
        signal.signal(signal.SIGTERM,interrupt);signal.signal(signal.SIGINT,interrupt)
        failed=False
        diag.temp="PENDING";diag.mark("TEMP_PREPARE")
        entered=False
        try:
            with tempfile.TemporaryDirectory(prefix="camera-release-") as tmp:
                entered=True
                try:sign(Runner(),q,raw,p12,password,canonical_created_temp(tmp),pathlib.Path.home(),diag,archive_gate=gate)
                except BaseException:failed=True
            diag.temp="COMPLETE"
        except BaseException:
            diag.temp="FAILED_OR_UNKNOWN"
            if entered and not failed:diag.mark("TEMP_CLEANUP")
            raise Gate() from None
        need(not failed)
        diag.mark("COMPLETE");diag.emit()
        if build2:return gate.emit()
        print("SIGNED_LOCAL_CHECK_PASS_NO_UPLOAD_NO_ARTIFACT");return 0
    except BaseException:
        # No exception details or subprocess output: logs are public.
        diag.emit()
        print("OWNER_RELEASE_GATE_REJECTED",file=sys.stderr)
        if len(sys.argv)==2 and sys.argv[1]=="upload":print("UPLOAD_UNCONFIRMED_REVOKE_KEY_NO_RETRY")
        if len(sys.argv)==2 and sys.argv[1]=="persistent_upload":print("UPLOAD_UNCONFIRMED_CLEAR_RUN_PIN_NO_RETRY")
        if len(sys.argv)==2 and sys.argv[1]=="asc_diagnostic_only":print("ASC_READ_ONLY_REJECTED_NO_UPLOAD_CLEAR_RUN_PIN")
        if len(sys.argv)==2 and sys.argv[1]=="build2_upload":print("BUILD2_CONSUMED_NO_RETRY_RECEIPT_UI_REQUIRED")
        return 2
if __name__=="__main__":sys.exit(main())
