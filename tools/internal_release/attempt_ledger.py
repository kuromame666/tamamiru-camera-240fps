"""Durable SQLite attempt/receipt ledger. Local fixture != cross-run storage."""
import hashlib,json,os,pathlib,re,secrets,sqlite3,threading,contextlib
from upload_policy_model import need,Reject

_LOCK=threading.Lock()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def digest(x):return hashlib.sha256(canonical(x).encode("ascii")).hexdigest()
class AttemptLedger:
    def __init__(self,path,*,storage_verified=False,operator_pin=None):
        # Caller must establish a private, durable, cross-run storage path.
        # A hosted runner temp database alone does not meet that condition.
        need(storage_verified is True or type(operator_pin) is dict)
        # Explicit operator-pinned local mode: not cross-run durable storage.
        self.operator_pin=canonical(operator_pin) if operator_pin is not None else None
        self.path=pathlib.Path(path)
        need(self.path.is_absolute() and self.path.parent.is_dir() and not self.path.is_symlink())
        if not self.path.exists():
            try:fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
            except FileExistsError:pass
        need(self.path.is_file() and not self.path.is_symlink() and self.path.stat().st_mode&0o077==0)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS attempts(
                attempt_id TEXT PRIMARY KEY, release_hash TEXT UNIQUE NOT NULL,
                key_hash TEXT UNIQUE NOT NULL, contract_digest TEXT NOT NULL,
                run_id TEXT NOT NULL, run_attempt INTEGER NOT NULL CHECK(run_attempt=1),
                state TEXT NOT NULL CHECK(state IN ('RESERVED','UNATTRIBUTED','RECEIPT_REGISTERED')),
                receipt TEXT, CHECK((state='RECEIPT_REGISTERED')=(receipt IS NOT NULL)))""")
            db.execute("""CREATE TABLE IF NOT EXISTS observations(
                attempt_id TEXT PRIMARY KEY, preflight TEXT NOT NULL,
                started_ns INTEGER NOT NULL, xcode_result TEXT NOT NULL CHECK(xcode_result IN ('PENDING','XCODE_RETURNED_SUCCESS','XCODE_EXIT_FAILURE','XCODE_REJECTED_OR_UNKNOWN')))""")
    @contextlib.contextmanager
    def _connect(self):
        db=sqlite3.connect(str(self.path),timeout=5,isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:db.close()
    def reserve(self,expected,key_id,issuer,contract_digest,run_attempt,*,preflight=None,started_ns=None):
        need(type(run_attempt) is int and run_attempt==1)
        need(type(contract_digest) is str and re.fullmatch("[0-9a-f]{64}",contract_digest))
        release=digest([expected["app_id"],expected["version"],expected["build"]])
        key=digest([issuer,key_id]);attempt=secrets.token_hex(16)
        try:
            with _LOCK,self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT INTO attempts VALUES(?,?,?,?,?,1,'RESERVED',NULL)",(attempt,release,key,contract_digest,expected["run_id"]))
                if preflight is not None:
                    need(type(started_ns) is int and started_ns>0)
                    db.execute("INSERT INTO observations VALUES(?,?,?,'PENDING')",(attempt,canonical(preflight),started_ns))
                db.execute("COMMIT")
        except sqlite3.Error:raise Reject() from None
        return attempt
    def _complete(self,attempt,contract_digest,receipt,xcode_result=None):
        payload=canonical(receipt) if receipt is not None else None
        state="RECEIPT_REGISTERED" if payload is not None else "UNATTRIBUTED"
        try:
            with _LOCK,self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                cur=db.execute("UPDATE attempts SET state=?,receipt=? WHERE attempt_id=? AND contract_digest=? AND state='RESERVED'",(state,payload,attempt,contract_digest))
                need(cur.rowcount==1)
                if xcode_result is not None:
                    need(xcode_result in {"XCODE_RETURNED_SUCCESS","XCODE_EXIT_FAILURE","XCODE_REJECTED_OR_UNKNOWN"})
                    cur=db.execute("UPDATE observations SET xcode_result=? WHERE attempt_id=? AND xcode_result='PENDING'",(xcode_result,attempt))
                    need(cur.rowcount==1)
                db.execute("COMMIT")
        except sqlite3.Error:raise Reject() from None
    def get_receipt(self,attempt,contract_digest,run_id):
        need(type(attempt) is str and re.fullmatch("[0-9a-f]{32}",attempt))
        with self._connect() as db:
            row=db.execute("SELECT contract_digest,run_id,state,receipt FROM attempts WHERE attempt_id=?",(attempt,)).fetchone()
        if row is None:return None
        need(row[0]==contract_digest and row[1]==run_id)
        if row[2]!="RECEIPT_REGISTERED":return None
        return json.loads(row[3])
    def observation(self,attempt,contract_digest,run_id):
        need(type(attempt) is str and re.fullmatch("[0-9a-f]{32}",attempt))
        with self._connect() as db:
            row=db.execute("SELECT a.contract_digest,a.run_id,o.preflight,o.started_ns,o.xcode_result FROM attempts a JOIN observations o ON a.attempt_id=o.attempt_id WHERE a.attempt_id=?",(attempt,)).fetchone()
        if row is None:return None
        need(row[0]==contract_digest and row[1]==run_id)
        return {"preflight":json.loads(row[2]),"started_ns":row[3],"xcode_result":row[4]}
