"""Synthetic signing policy/command tests, no real credentials or Apple tools."""
import base64,datetime as dt,pathlib,sys,hashlib,plistlib,importlib.util,json,tempfile,zipfile,unittest.mock as mock,os,time
sys.dont_write_bytecode=True
ROOT=pathlib.Path(__file__).resolve().parents[1];t=time.perf_counter();checks=[]
s=importlib.util.spec_from_file_location("gate",ROOT/"tools/owner_signing.py");g=importlib.util.module_from_spec(s);s.loader.exec_module(g)
def ck(n,v):assert v,n;checks.append(n)
def deny(n,fn):
    try:fn()
    except g.Gate:checks.append(n);return
    raise AssertionError(n)
pin="a"*40
env={"GITHUB_REPOSITORY_OWNER":"synthetic-owner","GITHUB_REPOSITORY_OWNER_ID":"11","GITHUB_ACTOR":"synthetic-owner","GITHUB_TRIGGERING_ACTOR":"synthetic-owner","GITHUB_ACTOR_ID":"11","APPROVED_REPOSITORY_ID":"22","GITHUB_REPOSITORY_ID":"22","APPROVED_SHA":pin,"APPROVED_WORKFLOW_SHA":pin,"QA_APPROVED_SHA":pin,"GITHUB_SHA":pin,"GITHUB_WORKFLOW_SHA":pin,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main","SETTINGS_REVIEWED":"true"}
env.update(GITHUB_REF_PROTECTED="true",GITHUB_RUN_ATTEMPT="1",APPROVED_OWNER_LOGIN_SHA256=g.sha(b"synthetic-owner"),APPROVED_OWNER_ID_SHA256=g.sha(b"11"))
g.guard(env,pin);ck("exact owner/source guard",True)
deny("protection removed regression",lambda:g.guard(dict(env,GITHUB_REF_PROTECTED="false"),pin))
deny("rerun attempt regression",lambda:g.guard(dict(env,GITHUB_RUN_ATTEMPT="2"),pin))
deny("repository transfer owner all live fields coherent regression",lambda:g.guard(dict(env,GITHUB_REPOSITORY_OWNER="transferred-owner",GITHUB_REPOSITORY_OWNER_ID="99",GITHUB_ACTOR="transferred-owner",GITHUB_TRIGGERING_ACTOR="transferred-owner",GITHUB_ACTOR_ID="99"),pin))
for key in ["GITHUB_REF_PROTECTED","GITHUB_RUN_ATTEMPT","APPROVED_OWNER_LOGIN_SHA256","APPROVED_OWNER_ID_SHA256"]:
    deny("missing protected approval "+key,lambda key=key:g.guard({k:v for k,v in env.items() if k!=key},pin))
for key,value in [("GITHUB_EVENT_NAME","pull_request"),("GITHUB_EVENT_NAME","pull_request_target"),("GITHUB_EVENT_NAME","workflow_run"),("GITHUB_REF","refs/heads/fork"),("GITHUB_ACTOR","someone"),("GITHUB_TRIGGERING_ACTOR","someone"),("GITHUB_ACTOR_ID","99"),("GITHUB_REPOSITORY_ID","99"),("GITHUB_SHA","b"*40),("GITHUB_WORKFLOW_SHA","b"*40),("QA_APPROVED_SHA","b"*40),("SETTINGS_REVIEWED","false"),("RUNNER_DEBUG","1"),("ACTIONS_STEP_DEBUG","true")]:
    deny("owner reject "+key+" "+value,lambda key=key,value=value:g.guard(dict(env,**{key:value}),pin))
deny("checkout mismatch",lambda:g.guard(env,"b"*40))
der=b"synthetic public leaf";raw=b"synthetic CMS";q={"bundle":"org.example.synthetic.camera","team":"ABCDEFGHIJ","profile_name":"Synthetic profile","profile_uuid":"11111111-2222-3333-4444-555555555555","profile_sha256":g.sha(raw),"leaf_sha256":g.sha(der),"platforms":["iOS","xrOS","visionOS"],"version":"0.1.0","build":"1"}
q=g.policy(q);app_id=q["team"]+"."+q["bundle"]
ent={"application-identifier":app_id,"com.apple.developer.team-identifier":q["team"],"get-task-allow":False,"beta-reports-active":True,"keychain-access-groups":[app_id]}
inputs={"RELEASE_"+k.upper():v for k,v in q.items() if k!="platforms"}
inputs.update(RELEASE_PLATFORMS="ios-xros-visionos",RELEASE_PROFILE_B64=base64.b64encode(raw).decode(),RELEASE_P12_B64=base64.b64encode(b"synthetic p12").decode(),RELEASE_P12_PASSWORD="synthetic password")
ck("individual secret policy decoded",g.parse_secrets(inputs)==(q,raw,b"synthetic p12","synthetic password"))
for key,value in [("RELEASE_TEAM",""),("RELEASE_PROFILE_NAME","multiline\nsecret"),("RELEASE_PLATFORMS","iOS,xrOS,visionOS"),("RELEASE_PROFILE_B64","not@base64"),("RELEASE_P12_B64",""),("RELEASE_P12_PASSWORD","\x00")]:
    deny("individual secret invalid "+key,lambda key=key,value=value:g.parse_secrets(dict(inputs,**{key:value}))) if key!="RELEASE_PROFILE_B64" else None
# Invalid base64 raises a decoder error, caught by fixed CLI failure handling; never emit value.
try:g.parse_secrets(dict(inputs,RELEASE_PROFILE_B64="not@base64"))
except ValueError:ck("malformed base64 rejected",True)
else:raise AssertionError("base64")
profile_ent=dict(ent,**{"keychain-access-groups":[q["team"]+".*","com.apple.token"]})
p={"UUID":q["profile_uuid"],"Name":q["profile_name"],"TeamIdentifier":[q["team"]],"Platform":q["platforms"],"Entitlements":profile_ent,"ExpirationDate":dt.datetime.now()+dt.timedelta(days=30),"DeveloperCertificates":[der]}
leaf=g.profile(raw,p,q);ck("exact CMS and profile metadata",leaf==hashlib.sha1(der).hexdigest().upper())
for k,val in [("UUID","other"),("Name","other"),("TeamIdentifier",["other"]),("Platform",["iOS"]),("Platform",["iOS","visionOS","xrOS"]),("Platform",["iOS","xrOS","visionOS","watchOS"]),("ExpirationDate",dt.datetime.now()-dt.timedelta(days=1)),("ProvisionedDevices",["mock"]),("ProvisionsAllDevices",True),("DeveloperCertificates",[b"other"]),("Entitlements",dict(profile_ent,**{"get-task-allow":True})),("Entitlements",dict(profile_ent,**{"beta-reports-active":False}))]:
    deny("profile mismatch "+k,lambda k=k,val=val:g.profile(raw,dict(p,**{k:val}),q))
deny("raw corrupt",lambda:g.profile(raw+b"x",p,q))
legacy=dict(q,platforms=["iOS"]);ck("legacy exact iOS profile accepted",g.profile(raw,dict(p,Platform=["iOS"]),legacy)==leaf)
g.signed_entitlements(ent,q);ck("signed exact entitlements",True)
for e in [profile_ent,dict(ent,**{"keychain-access-groups":[app_id,"com.apple.token"]}),dict(ent,**{"get-task-allow":True}),dict(ent,**{"aps-environment":"production"})]:
    deny("signed entitlement rejection",lambda e=e:g.signed_entitlements(e,q))
opts=g.export_options(q,leaf);ck("strict local internal export",opts["destination"]=="export" and opts["testFlightInternalTestingOnly"] is True and opts["manageAppVersionAndBuildNumber"] is False and opts["signingCertificate"]==leaf)
info={"CFBundleDisplayName":"たまみるカメラ","CFBundleIdentifier":q["bundle"],"CFBundleShortVersionString":q["version"],"CFBundleVersion":q["build"],"DTPlatformName":"iphoneos","CFBundleSupportedPlatforms":["iPhoneOS"],"MinimumOSVersion":"17.0","UIDeviceFamily":[1],"NSCameraUsageDescription":"synthetic"}
for k,val in [("CFBundleDisplayName","other"),("CFBundleIdentifier","other"),("CFBundleVersion","2"),("DTPlatformName","iphonesimulator")]:deny("signed app info mismatch",lambda k=k,val=val:g.signed_info(dict(info,**{k:val}),q))
# Fake command runner creates opaque synthetic files, exercises product orchestration and cleanup.
def scenario(fault,archive_gate=None):
    with tempfile.TemporaryDirectory() as td:
        root=g.canonical_created_temp(td);w=root/"work";w.mkdir();home=root/"home";home.mkdir()
        target=home/"Library/Developer/Xcode/UserData/Provisioning Profiles"/(q["profile_uuid"]+".mobileprovision")
        calls=[]
        class Fake:
            def call(self,cmd,cleanup=False):
                calls.append((cmd,cleanup))
                if cmd==["xcodebuild","-version"]:return b"Xcode 26.6\n"
                if cmd[:3]==["xcrun","--sdk","iphoneos"]:return b"26.6"
                if cmd==["xcodebuild","-help"]:return b"testFlightInternalTestingOnly"
                if cmd[:3]==["security","cms","-D"]:return plistlib.dumps(p)
                if cmd==["security","list-keychains","-d","user"]:return b'"/original.keychain"\n'
                if cmd[:2]==["security","find-identity"]:return ('  1) '+leaf+' "iPhone Distribution: Synthetic"\n     1 valid identities found\n').encode()
                if cmd[:2]==["security","import"]:
                    ck("single explicit pkcs12 import format",cmd[cmd.index("-f")+1]=="pkcs12")
                    if fault=="import":raise g.Gate()
                if cmd[:2]==["xcodebuild","archive"]:
                    ck("archive only manual production settings",all(x in cmd for x in ["CODE_SIGNING_ALLOWED=YES","CODE_SIGN_STYLE=Manual","PRODUCT_BUNDLE_IDENTIFIER="+q["bundle"],"PROVISIONING_PROFILE_SPECIFIER="+q["profile_uuid"]]))
                    if fault=="archive":raise g.Gate()
                    a=pathlib.Path(cmd[cmd.index("-archivePath")+1])
                    a.mkdir()
                    (a/"Info.plist").write_bytes(b"synthetic archive only")
                    aa=a/"Products/Applications/TamamiruCaptureTest.app";aa.mkdir(parents=True)
                    (aa/"Info.plist").write_bytes(plistlib.dumps(dict(info,CFBundleVersion="99") if fault=="archive-info" else info))
                    (aa/"PrivacyInfo.xcprivacy").write_bytes((ROOT/"CaptureTest/PrivacyInfo.xcprivacy").read_bytes())
                    (aa/"embedded.mobileprovision").write_bytes(raw)
                if cmd[:2]==["xcodebuild","-exportArchive"]:
                    if fault=="archive-mutation":
                        a=pathlib.Path(cmd[cmd.index("-archivePath")+1]);(a/"Info.plist").write_bytes(b"changed")
                    d=pathlib.Path(cmd[cmd.index("-exportPath")+1]);d.mkdir()
                    with zipfile.ZipFile(d/"app.ipa","w") as z:z.writestr("Payload/mock","opaque")
                if cmd[:3]==["ditto","-x","-k"]:
                    a=pathlib.Path(cmd[-1])/"Payload/TamamiruCaptureTest.app";a.mkdir(parents=True)
                    (a/"Info.plist").write_bytes(plistlib.dumps(info))
                    (a/"PrivacyInfo.xcprivacy").write_bytes((ROOT/"CaptureTest/PrivacyInfo.xcprivacy").read_bytes())
                    (a/"embedded.mobileprovision").write_bytes(raw+b"x" if fault=="embedded" else raw)
                if cmd[:3]==["codesign","-d","--entitlements"]:return plistlib.dumps(profile_ent if fault=="entitlement" and "extracted" in cmd[-1] else ent)
                if cmd[:2]==["codesign","-d"] and cmd[2].startswith("--extract-certificates="):pathlib.Path(cmd[2].split("=",1)[1]+"0").write_bytes(b"other" if fault=="leaf" and "extracted" in cmd[-1] else der)
                if cmd[:2]==["security","delete-keychain"] and fault=="cleanup":raise g.Gate()
                return b""
        if archive_gate is not None:
            from archive_gate import Reject
            if fault:
                try:g.sign(Fake(),q,raw,b"synthetic p12","synthetic pw",w,home,archive_gate=archive_gate)
                except (g.Gate,Reject):ck("integrated refusal "+fault,True)
                else:raise AssertionError("unexpected integrated pass")
            else:
                g.sign(Fake(),q,raw,b"synthetic p12","synthetic pw",w,home,archive_gate=archive_gate)
                ck("integrated local verification then proposal",archive_gate.local_proposal["state"]=="DIRECT_UPLOAD_TEMPLATE_NO_EXECUTOR")
            ck("single archive "+str(fault),sum(c[0][:2]==["xcodebuild","archive"] for c in calls)==1)
            ck("local export no more than once "+str(fault),sum(c[0][:2]==["xcodebuild","-exportArchive"] for c in calls)<=1 and (fault is not None or sum(c[0][:2]==["xcodebuild","-exportArchive"] for c in calls)==1))
        elif fault:deny("orchestration fail "+fault,lambda:g.sign(Fake(),q,raw,b"synthetic p12","synthetic pw",w,home))
        else:g.sign(Fake(),q,raw,b"synthetic p12","synthetic pw",w,home);ck("local signed validation model",True)
        ck("profile cleaned "+str(fault),not target.exists())
        ck("keychain restore/delete attempted "+str(fault),any(c[0][:5]==["security","list-keychains","-d","user","-s"] and c[1] for c in calls) and any(c[0][:2]==["security","delete-keychain"] and c[1] for c in calls))
        ck("no upload invocation",not any(any(x in cmd for x in ["altool","iTMSTransporter","-upload-app","destination=upload"]) for cmd,_ in calls))
for fault in [None,"import","archive","embedded","entitlement","leaf","cleanup"]:scenario(fault)
# Modern Apple Distribution identity must be accepted only with exact pinned leaf.
for label in ("Apple Distribution: Synthetic (ABCDEFGHIJ)", "iPhone Distribution: Synthetic"):
    g.identity(f'  1) {leaf} "{label}"\n     1 valid identities found\n',leaf)
    ck("distribution identity "+label,True)
for line in (
    f'  1) {leaf} "Apple Development: Synthetic"',
    f'  1) {"0"*40} "Apple Distribution: Synthetic"',
    f'  1) {leaf} "Apple Distribution: "',
    f'  1) {leaf} "Apple Distribution: Synthetic" (CSSMERR_TP_CERT_REVOKED)',
    f'  1) {leaf} "Apple Distribution: Synthetic"\n  2) {leaf} "iPhone Distribution: Synthetic"',
    f'  1) {leaf} "Developer ID Application: Synthetic"',
    f'  1) {leaf} "apple distribution: Synthetic"',
):
    deny("identity negative",lambda line=line:g.identity(line+"\n     1 valid identities found\n",leaf))
row=f'  1) {leaf} "Apple Distribution: Synthetic (ABCDEFGHIJ)"'
summary="     1 valid identities found"
for body in (
    row+"\n"+f'  2) {leaf} "malformed'+ "\n"+summary,
    row+"\n     0 valid identities found",
    row+"\n"+f'  2) {"0"*40} "Apple Distribution: Synthetic"'+"\n     2 valid identities found",
    row+"\n"+f'  2) {"0"*40} "Apple Distribution: Synthetic"'+"\n"+summary,
    row+"\n"+summary+"\nunknown",
    "unknown\n"+row+"\n"+summary,
    row+"\n\n"+summary,
    row.replace("Synthetic","Syn\x00thetic")+"\n"+summary,
    row.replace("Synthetic","Syn\x1bthetic")+"\n"+summary,
    row.replace("Synthetic","Syn\u2028thetic")+"\n"+summary,
    row.replace("Synthetic","Syn\u200bthetic")+"\n"+summary,
    row.replace("1)","2)")+"\n"+summary,
    row+"\n"+summary+"\n"+summary,
    row,
):
    deny("full identity output negative",lambda body=body:g.identity(body+"\n",leaf))
deny("truncated final newline",lambda:g.identity(row+"\n"+summary,leaf))
g.identity(row.replace("Synthetic","日本語")+ "\n"+summary+"\n",leaf)
ck("printable Unicode display name",True)
print(f"OWNER_SIGNING_SYNTHETIC_PASS {len(checks)} checks {time.perf_counter()-t:.6f}s; no real signature or upload")
