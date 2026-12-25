"""Fixture-only direct Xcode archive upload contract; no executor or API adapter."""
import re,copy,hashlib,json
from dataclasses import dataclass
from upload_policy_model import need,exact,postcondition

TARGET_FIELDS=("app_id","bundle","group_id","owner_tester_id","version","build","commit","run_id")
CONTRACT_FIELDS=TARGET_FIELDS+("archive_sha256","team","profile_uuid","leaf_sha1")
_ISSUER=object()
_ISSUED={}

@dataclass(frozen=True,slots=True)
class ReleaseToken:
    # Fixture evidence only: immutable local handoff, not an authenticated
    # Apple receipt or an authorization credential.
    fields:tuple
    digest:str
    _issuer:object

def target(expected):
    need(type(expected) is dict)
    out={k:expected[k] for k in TARGET_FIELDS}
    need(all(type(v) is str and bool(v) for v in out.values()))
    need(re.fullmatch("[1-9][0-9]*",out["run_id"]) is not None)
    need(re.fullmatch("[0-9a-f]{40}",out["commit"]) is not None)
    return out

def approval(e,expected):
    approved=target(expected)
    need(type(e["actual_run_id"]) is str and type(e["approved_run_id"]) is str
         and approved["run_id"]==e["actual_run_id"]==e["approved_run_id"])
    for label in ("approval_target","receipt_target"):
        need(type(e[label]) is dict and set(e[label])==set(TARGET_FIELDS)
             and all(type(e[label][k]) is str and e[label][k]==v for k,v in approved.items()))
    return approved

def _issue(expected):
    fields=tuple((k,expected[k]) for k in CONTRACT_FIELDS)
    need(all(type(v) is str and bool(v) for _,v in fields))
    need(re.fullmatch("[0-9a-f]{64}",expected["archive_sha256"]) is not None)
    digest=hashlib.sha256(json.dumps(fields,ensure_ascii=True,separators=(",",":")).encode("ascii")).hexdigest()
    return ReleaseToken(fields,digest,_ISSUER)

def decode_token(token):
    need(type(token) is ReleaseToken and token._issuer is _ISSUER)
    record=_ISSUED.get(id(token))
    need(record is not None and record[0] is token)
    # Frozen dataclasses do not prevent object.__setattr__. The independent
    # issuance snapshot is authoritative, and token must still equal it.
    _,issued_fields,issued_digest=record
    need(type(token.fields) is tuple and all(type(pair) is tuple and len(pair)==2 for pair in token.fields))
    need(token.fields==issued_fields and token.digest==issued_digest)
    need(tuple(k for k,v in issued_fields)==CONTRACT_FIELDS and all(type(v) is str and v for k,v in issued_fields))
    e=dict(issued_fields)
    target(e)
    need(_issue(e).digest==issued_digest)
    return e,issued_digest

def revoke(token):
    record=_ISSUED.get(id(token))
    if record is not None and record[0] is token:_ISSUED.pop(id(token))

def observed(snapshot,token,receipt,now):
    # Caller cannot replace the expected run or contract with a new dictionary.
    expected,issued_digest=decode_token(token)
    for field in CONTRACT_FIELDS:
        need(type(receipt[field]) is str and receipt[field]==expected[field])
    need(receipt["release_contract_sha256"]==issued_digest)
    need(snapshot["owner_group_membership_reverified"] is True and snapshot["no_auto_distribution"] is True)
    postcondition(snapshot,expected,receipt,now)
    return "OWNER_INTERNAL_GROUP_READBACK_PASS"

def issue_operational(expected,local_options,fields,proof):
    """Live hook issues only after independently checked native archive + IPA."""
    from upload_policy_model import exact
    from team_adapter import bind_team
    need(type(proof) is dict and set(proof)=={"native_archive_metadata_verified","native_archive_signature_verified","local_ipa_verified","same_archive_verified","source_run_verified","manual_help_verified","owner_grant_verified"})
    need(all(v is True for v in proof.values()))
    need(all(dict(fields)[k]==expected[k] for k in TARGET_FIELDS))
    target(expected);exact(local_options,expected)
    token=_issue(expected);_ISSUED[id(token)]=(token,tuple(token.fields),str(token.digest))
    bind_team(token,fields)
    options=dict(local_options,destination="upload")
    return {"release_token":token,"team_grant":fields,"options":options}
