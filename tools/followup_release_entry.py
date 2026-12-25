"""Explicit reviewed build3 only. No action without separate owner release approval."""
import os,pathlib,sys,signal,tempfile,time
sys.dont_write_bytecode=True
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tools/internal_release")]
import owner_signing as sign
from upload_policy_model import need
from followup_reservation import FollowupGitHub,preguard,check,reserve,BUILD
def main():
    os.umask(0o077);diag=sign.Diagnostic()
    try:
        need(len(sys.argv)==2 and sys.argv[1] in {"diagnose","reserve","asc-guard","asc-preflight","guard","send"})
        action=sys.argv[1]
        token=os.environ.pop("GITHUB_TOKEN",None)
        key=os.environ.pop("ASC_RELEASE_CREDENTIAL_B64",None)
        inputs={k:os.environ.pop(k,None) for k in sign.SECRET_KEYS}
        need(all(os.environ.pop(k,None) is None for k in ("RELEASE_POLICY_JSON","UPLOAD_CONTRACT_B64","UPLOAD_API_KEY_B64")))
        diag.mark("SOURCE_GUARD");sign.source_gate()
        preguard(os.environ)
        if action in {"diagnose","reserve"}:
            need(key is None and all(v is None for v in inputs.values()))
            backend=FollowupGitHub(os.environ["GITHUB_REPOSITORY"],token,write=action=="reserve")
            if action=="diagnose":
                check(os.environ,backend,unreserved=True);print("FOLLOWUP_PREFLIGHT_PASS_NO_WRITE");return 0
            r=reserve(os.environ,backend)
            with open(os.environ["GITHUB_OUTPUT"],"a",encoding="ascii") as out:
                for k,v in r.items():out.write(k+"="+str(v)+"\n")
            print("FOLLOWUP_RESERVATION_NEW_REF_CONFIRMED_NO_UPLOAD");return 0
        from followup_release import guard,make_gate,read_only_preflight
        guard(os.environ,int(time.time()),reserved=action not in {'asc-guard','asc-preflight'})
        if action in {'asc-guard','asc-preflight'}:
            need(all(v is None for v in inputs.values()))
            if action=='asc-guard':
                need(key is None and token is None);print('FOLLOWUP_ASC_GUARD_PASS');return 0
            proof=read_only_preflight(os.environ,key,FollowupGitHub(os.environ['GITHUB_REPOSITORY'],token,write=False),diag=diag)
            with open(os.environ['GITHUB_OUTPUT'],'a',encoding='ascii') as out:
                for k,v in proof.items():out.write(k+'='+str(v)+'\n')
            print('FOLLOWUP_ASC_GET_ONLY_PASS_NO_RESERVATION');return 0
        if action=="guard":
            need(key is None and token is None and all(v is None for v in inputs.values()))
            print("FOLLOWUP_OWNER_RUN_GATE_PASS");return 0
        # Do NOT read or update old RELEASE_BUILD secret. Its existence in env
        # is rejected. The nonsecret, exact approved build3 pin and plist were
        # checked by preguard; native signing validates the resulting IPA.
        need(inputs["RELEASE_BUILD"] is None)
        inputs["RELEASE_BUILD"]=BUILD
        q,raw,p12,password=sign.parse_secrets(inputs,diag)
        gate=make_gate(os.environ,key,q,FollowupGitHub(os.environ["GITHUB_REPOSITORY"],token,write=False),diag=diag)
        def interrupt(*_):raise sign.Gate()
        signal.signal(signal.SIGTERM,interrupt);signal.signal(signal.SIGINT,interrupt)
        failed=False;diag.temp="PENDING";diag.mark("TEMP_PREPARE");entered=False
        try:
            with tempfile.TemporaryDirectory(prefix="camera-followup-release-") as tmp:
                entered=True
                try:sign.sign(sign.Runner(),q,raw,p12,password,sign.canonical_created_temp(tmp),pathlib.Path.home(),diag,archive_gate=gate)
                except BaseException:failed=True
            diag.temp="COMPLETE"
        except BaseException:
            diag.temp="FAILED_OR_UNKNOWN"
            if entered and not failed:diag.mark("TEMP_CLEANUP")
            raise sign.Gate() from None
        need(not failed);diag.mark("COMPLETE");diag.emit();return gate.emit()
    except BaseException:
        diag.emit();print("FOLLOWUP_GATE_REJECTED_NO_RETRY",file=sys.stderr)
        if len(sys.argv)==2 and sys.argv[1] in {"reserve","send"}:print("FOLLOWUP_NUMBER_STATE_CHECK_UI_NO_RETRY")
        return 2
if __name__=="__main__":sys.exit(main())
