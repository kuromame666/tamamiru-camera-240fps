"""Nonsecret targeted Xcode help excerpt; no archive, credentials or upload."""
import re,subprocess,sys
FLAGS=("allowProvisioningUpdates","authenticationKeyPath","authenticationKeyID","authenticationKeyIssuerID")
HEAD=re.compile(r"(?m)^[ \t]*-([A-Za-z][A-Za-z0-9]*)(?=[ \t\n]|$)")
def excerpts(text):
    # Exact flag headings only; no generic help tail, no paths or control chars.
    if type(text) is not str or len(text)>1000000:return None
    text=text.replace("\r\n","\n").replace("’","'").replace("‘","'").replace("“",'"').replace("”",'"').replace("–","-").replace("—","-")
    if "\r" in text:return None
    heads=list(HEAD.finditer(text));out={}
    for flag in FLAGS:
        found=[(i,h) for i,h in enumerate(heads) if h[1]==flag]
        if len(found)!=1:continue
        i,h=found[0]
        if i+1==len(heads):continue
        raw=text[h.end():heads[i+1].start()]
        lines=raw.splitlines()
        # Heading may carry placeholders and description on same line.
        # Collect only first contiguous nonempty paragraph; no section tail.
        paragraph=[];started=False
        for line in lines:
            if not line.strip():
                if started:break
                continue
            # Subsequent lines must remain indented relative to heading.
            if started and line==line.lstrip(" \t"):
                paragraph=[];break
            paragraph.append(line.strip());started=True
        value=" ".join(" ".join(paragraph).split())
        limit=1400 if flag=="allowProvisioningUpdates" else 700
        # Restrict to ordinary help prose; reject paths/URLs/email, control
        # sequences, high entropy accidental tokens and unexpected characters.
        if not 0<len(value)<=limit:continue
        if not re.fullmatch(r"[A-Za-z0-9 \t.,;:()'\"<>_+=?\-]+",value):continue
        if re.search(r"[A-Za-z0-9]{40,}",value):continue
        out[flag]=value
    return out or None
def run():
    try:
        p=subprocess.run(["xcodebuild","-help"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
        if p.returncode!=0:raise ValueError()
        result=excerpts((p.stdout+p.stderr).decode("utf-8","strict"))
        if result is None:raise ValueError()
        for flag in FLAGS:
            if flag in result:print("HELP_OPTION_"+flag+": "+result[flag])
            else:print("HELP_OPTION_"+flag+"_UNCONFIRMED")
        if set(result)!=set(FLAGS):
            print("HELP_EXCERPTS_PARTIAL_NOT_AUTHORIZATION");return 2
        print("HELP_EXCERPTS_OBSERVED_NOT_AUTHORIZATION")
        return 0
    except BaseException:
        print("HELP_EXCERPTS_UNCONFIRMED");return 2
if __name__=="__main__":sys.exit(run())
