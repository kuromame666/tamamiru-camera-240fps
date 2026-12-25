"""Nonsecret Xcode help inspection. No archive, export or authentication."""
import re
import subprocess
import sys

FLAGS = ("exportArchive", "exportOptionsPlist", "archivePath", "exportPath", "authenticationKeyPath", "authenticationKeyID", "authenticationKeyIssuerID", "allowProvisioningUpdates")
KEYS = {"method": "String", "destination": "String", "testFlightInternalTestingOnly": "Bool", "manageAppVersionAndBuildNumber": "Bool", "signingStyle": "String", "teamID": "String", "provisioningProfiles": "Dictionary", "signingCertificate": "String"}
KEY = "testFlightInternalTestingOnly"
HEAD = re.compile(r"(?m)^[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*:[ \t]*([A-Za-z]+)[ \t]*$")
# Two explicit prohibitions under the enabled condition. In particular, don't
# infer the restriction from "internal", a recommendation, a key-name mention,
# "and" (possibly simultaneous destinations only), or separate unrelated prose.
DESTINATIONS = r"(?:external TestFlight or (?:the )?App Store|(?:the )?App Store or external TestFlight)"
PROHIBITION = re.compile(r"when (?:this option is )?enabled, (?:this|the) build (?:cannot|must not) be distributed (?:via|through) " + DESTINATIONS + r"\.", re.I)
# The observed recommendation is allowed but not needed for authorization of
# the syntax. Unknown extra prose can introduce exceptions or contradictions.
RECOMMENDATION = re.compile(r"This is recommended for pull requests, development branches, and other builds that are not suitable for external distribution\.", re.I)

def internal_only_description(helptext, heads):
    # Malformed or case-variant duplicate headings are ambiguous, even if one
    # exact heading has the right type. An arbitrary key mention doesn't count.
    candidates = list(re.finditer(r"(?im)^[ \t]*"+re.escape(KEY)+r"[ \t]*:", helptext))
    matches = [(i,h) for i,h in enumerate(heads) if h[1].casefold()==KEY.casefold()]
    if len(candidates)!=1 or len(matches)!=1:
        return False
    i,heading = matches[0]
    if heading[1]!=KEY or heading[2]!="Bool":
        return False
    prefix = heading[0][:len(heading[0])-len(heading[0].lstrip(" \t"))]
    if not prefix:
        return False
    if i+1<len(heads):
        next_heading=heads[i+1]
        next_prefix=next_heading[0][:len(next_heading[0])-len(next_heading[0].lstrip(" \t"))]
        # A paragraph-level pseudo-heading (or shallower section) must not
        # truncate the restriction and hide a contradictory exception.
        if next_prefix!=prefix:
            return False
        end=next_heading.start()
    else:
        end=len(helptext)
    segment=helptext[heading.end():end]
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]",segment):
        return False
    raw_lines = segment.splitlines()
    lines=[]
    indent=None
    closed=False
    for line in raw_lines:
        if not line.strip():
            if lines:
                closed=True
            continue
        if closed:
            return False  # extra paragraph/tail: do not silently ignore it
        lead=line[:len(line)-len(line.lstrip(" \t"))]
        if not lead.startswith(prefix) or len(lead)<=len(prefix):
            return False
        if indent is None:
            indent=lead
        if lead!=indent:
            return False
        lines.append(line.strip())
    if not lines or (not closed and i+1==len(heads)):
        return False
    paragraph=" ".join(" ".join(lines).split())
    if len(paragraph)>500 or not re.fullmatch(r"[A-Za-z0-9 .,;:()'\-]+",paragraph):
        return False
    m=PROHIBITION.match(paragraph)
    if not m:
        return False
    tail=paragraph[m.end():]
    return not tail or (tail.startswith(" ") and bool(RECOMMENDATION.fullmatch(tail[1:])))

def inspect(version,sdk,helptext):
    # Normalize ordinary line endings, not arbitrary terminal/decoder garbage.
    helptext=helptext.replace("\r\n","\n")
    v=re.search(r"(?m)^Xcode (\d+)\.(\d+)(?:\.\d+)?\s*$",version)
    sdk=sdk.strip()
    supported=bool(v and int(v[1])>=26 and re.fullmatch(r"\d+(?:\.\d+)*",sdk) and int(sdk.split('.')[0])>=26)
    heads=list(HEAD.finditer(helptext))
    blocks={}
    for i,h in enumerate(heads):
        name=h[1]
        if name in blocks:
            blocks[name]=None
            continue
        blocks[name]=(h[2], helptext[h.end():heads[i+1].start() if i+1<len(heads) else len(helptext)])
    flags={f:bool(re.search(r"(?m)^[ \t]*-"+re.escape(f)+r"(?:\s|$)",helptext)) for f in FLAGS}
    keys={k:bool(blocks.get(k) and blocks[k][0]==typ) for k,typ in KEYS.items()}
    def described(k,*words):
        x=blocks.get(k)
        return bool(x and all(re.search(r"(?i)(?<![\w-])"+re.escape(w)+r"(?![\w-])",x[1]) for w in words))
    semantic={"destination_export_upload":described("destination","export","upload"),
              "app_store_connect_method":described("method","app-store-connect"),
              "manual_signing":described("signingStyle","manual"),
              "internal_only_description":internal_only_description(helptext,heads)}
    flag_match=re.search(r"(?m)^[ \t]*-allowProvisioningUpdates(?:\s|$)(.*?)(?=^[ \t]*-[A-Za-z]|\Z)",helptext,re.S)
    warns=bool(flag_match and re.search(r"(?i)\b(?:create|update|download)\b",flag_match[1]))
    return {"xcode_sdk_26_plus":supported,"flags":flags,"keys":keys,"semantics":semantic,"provisioning_mutation_warning_seen":warns,
            "capability_syntax_confirmed":supported and all(flags.values()) and all(keys.values()) and all(semantic.values())}

def manual_help_verified(helptext):
    # Only known observed prose is accepted. Exact headings for all three
    # credential options are required; path option explicitly ties all three.
    # This is syntax/semantics evidence, NOT proof no-allow authentication works.
    text=helptext.replace("\r\n","\n").replace("’","'").replace("‘","'")
    if "\r" in text:return False
    heads=list(re.finditer(r"(?m)^[ \t]*-([A-Za-z][A-Za-z0-9]*)(?=[ \t\n]|$)",text))
    def block(flag):
        found=[(i,h) for i,h in enumerate(heads) if h[1]==flag]
        if len(found)!=1:return None
        i,h=found[0]
        if i+1==len(heads):return None
        return " ".join(text[h.end():heads[i+1].start()].split())
    for name in ("authenticationKeyPath","authenticationKeyID","authenticationKeyIssuerID"):
        if sum(h[1]==name for h in heads)!=1:return False
    allow=("Allow xcodebuild to communicate with the Apple Developer website. "
        "For automatically signed targets, xcodebuild will create and update profiles, app IDs, and certificates. "
        "For manually signed targets, xcodebuild will download missing or updated provisioning profiles. "
        "Requires a developer account to have been added in Xcode's Accounts settings or an App Store Connect authentication key to be specified via the -authenticationKeyPath, -authenticationKeyID, and -authenticationKeyIssuerID parameters.")
    auth=("specifies the path to an authentication key issued by App Store Connect. "
        "If specified, xcodebuild will authenticate with the Apple Developer website using this credential. "
        "The -authenticationKeyID and -authenticationKeyIssuerID parameters are required.")
    return block("allowProvisioningUpdates")==allow and block("authenticationKeyPath")==auth

def run(require_manual=False):
    try:
        def cap(args):
            p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
            if p.returncode != 0:
                raise RuntimeError("nonzero command status")
            return (p.stdout+p.stderr).decode("utf-8","strict")
        version=cap(["xcodebuild","-version"])
        sdk=cap(["xcrun","--sdk","iphoneos","--show-sdk-version"]).strip()
        helptext=cap(["xcodebuild","-help"])
        r=inspect(version,sdk,helptext)
        if require_manual:
            manual=manual_help_verified(helptext)
            print("MANUAL_PROVISIONING_HELP_CONFIRMED" if manual else "MANUAL_PROVISIONING_HELP_UNCONFIRMED")
            if not manual:return 2
        # Static allowlisted names and booleans only, never help text or values.
        for k in ("xcode_sdk_26_plus","provisioning_mutation_warning_seen"):
            print(k+"="+str(r[k]).lower())
        for k in ("flags","keys","semantics"):
            for field,value in r[k].items():
                print(k+"."+field+"="+str(value).lower())
        print("HELP_SYNTAX_PASS_NOT_UPLOAD_AUTHORIZATION" if r["capability_syntax_confirmed"] else "HELP_SYNTAX_UNCONFIRMED")
        return 0 if r["capability_syntax_confirmed"] else 2
    except BaseException:
        print("HELP_SYNTAX_UNCONFIRMED")
        return 2

if __name__=="__main__":
    sys.exit(run(require_manual=sys.argv[1:]==["--manual"]))
