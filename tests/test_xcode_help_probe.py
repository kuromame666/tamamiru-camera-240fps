"""Synthetic help structure with the exact nonsecret paragraph from run 51627342659."""
import contextlib
import importlib.util
import io
import pathlib
import subprocess
import time
import unittest.mock as mock

ROOT=pathlib.Path(__file__).resolve().parents[1]
start=time.perf_counter()
spec=importlib.util.spec_from_file_location("probe",ROOT/"tools/xcode_help_probe.py")
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
checks=[]
def check(name,condition):
    assert condition,name
    checks.append(name)

# Actual Xcode 26.6 paragraph, as reported by the bounded diagnostic workflow.
# Remaining help keys and flags below are synthetic, not a raw live-help capture.
ACTUAL="When enabled, this build cannot be distributed via external TestFlight or the App Store. This is recommended for pull requests, development branches, and other builds that are not suitable for external distribution."
CORE=ACTUAL.split(". ",1)[0]+"."
def fixture(paragraph=ACTUAL,heading="testFlightInternalTestingOnly : Bool",target_extra="",indent="        ",other=None):
    flags="".join("    -"+x+"  help\n" for x in g.FLAGS if x!="allowProvisioningUpdates")+"    -allowProvisioningUpdates  create or update provisioning resources\n"
    blocks={"method":("String","app-store-connect"),"destination":("String","export or upload"),"manageAppVersionAndBuildNumber":("Bool","manage"),"signingStyle":("String","manual"),"teamID":("String","team"),"provisioningProfiles":("Dictionary","profiles"),"signingCertificate":("String","certificate")}
    if other:
        blocks.update(other)
    text=flags+"\nAvailable keys:\n"
    for name,(typ,description) in blocks.items():
        text+="    "+name+" : "+typ+"\n\n        "+description+"\n\n"
    text+="    "+heading+"\n\n"+"\n".join(indent+line for line in paragraph.split("\n"))+"\n\n"+target_extra
    return text+"    thinning : String\n\n        other unrelated text\n\n"

def verdict(text,version="Xcode 26.6\nBuild version fixture",sdk="26.6"):
    return g.inspect(version,sdk,text)
def expect(name,text,value):
    result=verdict(text)
    check(name,result["semantics"]["internal_only_description"] is value and result["capability_syntax_confirmed"] is value)

expect("exact observed paragraph: both prohibitions",fixture(),True)
expect("core evidence alone; no exact full paragraph dependency",fixture(CORE),True)
expect("wrapped core and recommendation within one paragraph",fixture(ACTUAL.replace("distributed via","distributed\nvia").replace("Store. This","Store.\nThis")),True)
expect("case and reversed explicit destinations",fixture("When this option is enabled, the build must not be distributed through the App Store or external TestFlight."),True)
expect("CRLF line endings",fixture().replace("\n","\r\n"),True)
for name,text in [
    ("old internal word false positive","This is internal only."),
    ("enabled but permitted","When enabled, this build can be distributed via external TestFlight or the App Store."),
    ("disabled prohibition",CORE.replace("enabled","disabled")),
    ("only external forbidden","When enabled, this build cannot be distributed via external TestFlight."),
    ("only App Store forbidden","When enabled, this build cannot be distributed via the App Store."),
    ("positive App Store after external negation","When enabled, this build cannot be distributed via external TestFlight but may be distributed via the App Store."),
    ("positive external after Store negation","When enabled, this build cannot be distributed via the App Store but may be distributed via external TestFlight."),
    ("double negation",CORE.replace("cannot","cannot not")),
    ("not prohibited",CORE.replace("cannot","is not prohibited from")),
    ("and ambiguous simultaneous destinations",CORE.replace(" or "," and ")),
    ("exception unless",CORE[:-1]+" unless approved."),
    ("conditional exception",CORE[:-1]+" if not otherwise authorized."),
    ("recommendation without restriction",ACTUAL.split(". ",1)[1]),
    ("quoted claim not a restriction","Example: "+CORE),
    ("opposite statement in same paragraph",CORE+" However, distribution via the App Store is allowed."),
    ("opposite statement second paragraph",CORE+"\n\nHowever, external TestFlight is allowed."),
    ("trailing banner",CORE+"\nEXPORT HELP"),
    ("unknown interpretation",CORE+" Other distribution routes may be possible."),
    ("near-key in text","testFlightInternalTestingOnly internal external TestFlight App Store."),
    ("lookalike destination",CORE.replace("external TestFlight","internal TestFlight")),
    ("unicode/control corruption",CORE.replace("cannot","can\x1bnot")),
    ("control newline",CORE.replace("cannot","can\vnot")),
]:
    expect(name,fixture(text),False)

expect("wrong type",fixture(heading="testFlightInternalTestingOnly : String"),False)
expect("heading wrong case",fixture(heading="testflightinternaltestingonly : Bool"),False)
expect("duplicate same heading",fixture(target_extra="    testFlightInternalTestingOnly : Bool\n\n        "+CORE+"\n\n"),False)
expect("duplicate case variant",fixture(target_extra="    TESTFLIGHTINTERNALTESTINGONLY : Bool\n\n        "+CORE+"\n\n"),False)
expect("duplicate malformed heading",fixture(target_extra="    testFlightInternalTestingOnly : Bool (duplicate)\n\n"),False)
expect("body indentation same as key",fixture(indent="    "),False)
expect("body indentation mismatch",fixture(CORE.replace("distributed via","distributed\n  via")),False)
expect("missing exact heading",fixture(heading="someOtherKey : Bool"),False)
expect("restriction from neighboring key cannot qualify",fixture("Internal testing.",target_extra="    other : Bool\n\n        "+CORE+"\n\n"),False)
# Last heading with no proven paragraph boundary.
tail=fixture().split("    thinning : String")[0].rstrip()
expect("unbounded end fails",tail,False)
# Independent QA: a heading-looking line inside the description must never
# serve as an early cutoff. Only the exact sibling key indentation is a boundary.
expect("deep fake Exception boundary",fixture(target_extra="        Exception : String\n\n            App Store publishing is allowed.\n\n"),False)
expect("unindented fake Exception boundary",fixture(target_extra="Exception : String\n\n    App Store publishing is allowed.\n\n"),False)
expect("shallower fake Exception boundary",fixture(target_extra="  Exception : String\n\n      App Store publishing is allowed.\n\n"),False)
expect("different tab indentation boundary",fixture(target_extra="\tException : String\n\n\t\tApp Store publishing is allowed.\n\n"),False)
expect("valid sibling key boundary",fixture(target_extra="    nextKey : String\n\n        unrelated description\n\n"),True)
expect("valid sibling directly follows paragraph",fixture().replace(ACTUAL+"\n\n    thinning",ACTUAL+"\n    thinning"),True)
expect("whitespace-only blank boundary",fixture().replace(ACTUAL+"\n\n    thinning",ACTUAL+"\n  \t \n    thinning"),True)
tabs=fixture(indent="\t\t").replace("    testFlightInternalTestingOnly","\ttestFlightInternalTestingOnly").replace("    thinning","\tthinning")
expect("consistent tab key and body indentation",tabs,True)
expect("zero-indent key cannot prove key boundary",fixture().replace("    testFlightInternalTestingOnly","testFlightInternalTestingOnly").replace("    thinning","thinning"),False)


r=verdict(fixture())
check("all legacy flags and keys pass",all(r["flags"].values()) and all(r["keys"].values()))
check("provisioning mutation warning kept informational",r["provisioning_mutation_warning_seen"])
for key, typ, wrong in [("method","String","other"),("destination","String","only export"),("signingStyle","String","automatic")]:
    q=verdict(fixture(other={key:(typ,wrong)}))
    check("legacy semantics unchanged "+key,not q["capability_syntax_confirmed"] and q["semantics"]["internal_only_description"])
check("old major Xcode rejected",not verdict(fixture(),version="Xcode 25.6")["capability_syntax_confirmed"])
check("old major SDK rejected",not verdict(fixture(),sdk="25.6")["capability_syntax_confirmed"])
check("required flag missing",not verdict(fixture().replace("-authenticationKeyPath","-differentFlag"))["capability_syntax_confirmed"])
check("required key wrong type",not verdict(fixture(other={"teamID":("Bool","team")}))["capability_syntax_confirmed"])
check("other key duplicate still fails",not verdict(fixture(other={"another":("String","irrelevant")}).replace("    thinning : String","    method : String"))["capability_syntax_confirmed"])
def cli(help_bytes,returncode=0):
    commands=[]
    def fake(args,**kwargs):
        commands.append(args)
        output={"xcodebuild -version":b"Xcode 26.6\n","xcrun --sdk iphoneos --show-sdk-version":b"26.6\n","xcodebuild -help":help_bytes}[" ".join(args)]
        return subprocess.CompletedProcess(args,returncode if args==["xcodebuild","-help"] else 0,output,b"")
    out=io.StringIO()
    with mock.patch.object(g.subprocess,"run",side_effect=fake),contextlib.redirect_stdout(out):
        status=g.run()
    return status,out.getvalue(),commands
status,output,commands=cli(fixture().encode())
check("CLI success marker and only three nonsecret queries",status==0 and "HELP_SYNTAX_PASS_NOT_UPLOAD_AUTHORIZATION" in output and commands==[["xcodebuild","-version"],["xcrun","--sdk","iphoneos","--show-sdk-version"],["xcodebuild","-help"]])
check("CLI never prints public paragraph or arbitrary help text",ACTUAL not in output and all(line in ["HELP_SYNTAX_PASS_NOT_UPLOAD_AUTHORIZATION"] or line.endswith(("=true","=false")) for line in output.splitlines()))
for label,payload,rc in [("nonzero status",fixture().encode(),1),("decode error",fixture().encode()+b"\xff",0),("semantic rejection",fixture("internal only").encode(),0)]:
    status,out,_=cli(payload,rc)
    check("CLI fail closed "+label,status==2 and "HELP_SYNTAX_UNCONFIRMED" in out and "HELP_SYNTAX_PASS_NOT_UPLOAD_AUTHORIZATION" not in out and "internal only" not in out)
owner=(ROOT/".github/workflows/owner-signing.yml").read_text()
unsigned=(ROOT/".github/workflows/unsigned.yml").read_text()
check("same probe invoked in both workflows",owner.count("python3 tools/xcode_help_probe.py")==1 and unsigned.count("python3 tools/xcode_help_probe.py")==1)
check("owner probe before first secret reference",owner.index("python3 tools/xcode_help_probe.py")<owner.index("secrets.RELEASE_"))
check("owner and unsigned verify new tests",all("python3 tests/test_xcode_help_probe.py" in y for y in [owner,unsigned]))
print("XCODE_HELP_PROBE_PASS",len(checks),"checks",f"{time.perf_counter()-start:.6f}s; exact paragraph fixture, synthetic full help, no real Xcode/Apple tools")
