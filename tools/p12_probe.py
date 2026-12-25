"""Nonsecret ephemeral container compatibility check. No signing assets."""
import datetime as dt,os,pathlib,secrets,shlex,sys,tempfile,subprocess,shutil,re
import owner_signing as g

def make_dummy():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic Container Probe")])
    now=dt.datetime.now(dt.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(days=1)).sign(key,hashes.SHA256()))
    return key,cert

def generate(rounds,password,identity=None):
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    key,cert=identity or make_dummy()
    enc=(serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(rounds).key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256()).build(password.encode("ascii")))
    data=pkcs12.serialize_key_and_certificates(b"dummy",key,cert,None,enc)
    got=pkcs12.load_key_and_certificates(data,password.encode("ascii"))
    g.need(got[1].fingerprint(hashes.SHA256())==cert.fingerprint(hashes.SHA256()))
    return data

def openssl_three():
    # Intel standard runners may have OpenSSL3 separately from Apple's binary.
    candidates=("/usr/local/opt/openssl@3/bin/openssl",shutil.which("openssl"),"/usr/bin/openssl")
    for binary in candidates:
        if binary and pathlib.Path(binary).is_file():
            proc=subprocess.run([binary,"version"],capture_output=True,timeout=10)
            if proc.returncode==0 and re.match(rb"^OpenSSL 3\.",proc.stdout):return binary
    raise g.Gate()

def openssl_generate(binary,w,password,identity,rounds=2048):
    from cryptography.hazmat.primitives import serialization
    key,cert=identity
    kp=w/"dummy-key.pem";cp=w/"dummy-cert.pem";p=w/"cli.p12"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    try:
        proc=subprocess.run([binary,"pkcs12","-export","-inkey",str(kp),"-in",str(cp),"-name","dummy","-out",str(p),"-keypbe","AES-256-CBC","-certpbe","AES-256-CBC","-macalg","SHA256","-iter",str(rounds),"-passout","stdin"],input=password.encode("ascii")+b"\n",stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        g.need(proc.returncode==0)
        return p.read_bytes()
    finally:
        for f in (kp,cp,p):f.unlink(missing_ok=True)

def parser_read(binary,w,data,password,identity):
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    key,cert=identity
    loaded=pkcs12.load_key_and_certificates(data,password.encode("ascii"))
    g.need(loaded[1].fingerprint(hashes.SHA256())==cert.fingerprint(hashes.SHA256()))
    spki=lambda k:k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    g.need(spki(loaded[0])==spki(key))
    wrong="0"*48 if password!="0"*48 else "1"*48
    try:pkcs12.load_key_and_certificates(data,wrong.encode("ascii"))
    except ValueError:pass
    else:raise g.Gate()
    path=w/"read.p12";path.write_bytes(data)
    try:
        cmd=[binary,"pkcs12","-in",str(path),"-noout","-passin","stdin"]
        for pw,ok in ((password,True),(wrong,False)):
            proc=subprocess.run(cmd,input=pw.encode("ascii")+b"\n",stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
            g.need((proc.returncode==0)==ok)
    finally:path.unlink(missing_ok=True)

def check(r,w,rounds,wrong=False,*,data=None,password=None,explicit=False,inspector=None):
    password=password or secrets.token_hex(24);key_password=secrets.token_urlsafe(32)
    p=w/"dummy.p12";p.write_bytes(generate(rounds,password) if data is None else data)
    key=w/"temporary.keychain-db"
    original=shlex.split(r.call(["security","list-keychains","-d","user"]).decode())
    created=switched=False;result="UNAVAILABLE";clean=True
    try:
        created=True;r.call(["security","create-keychain","-p",key_password,str(key)])
        r.call(["security","set-keychain-settings","-lut","3600",str(key)])
        r.call(["security","unlock-keychain","-p",key_password,str(key)])
        switched=True;r.call(["security","list-keychains","-d","user","-s",str(key)])
        if inspector is not None:
            g.need(r.call([str(inspector),str(key)],strict_stderr=True)==b"KEYCHAIN_EMPTY\n")
        try:
            r.call(["security","import",str(p),*(["-f","pkcs12"] if explicit else []),"-k",str(key),"-P",("0"*48 if password!="0"*48 else "1"*48) if wrong else password,"-T","/usr/bin/codesign","-T","/usr/bin/security"])
            result="IMPORT_PASS"
        except g.ImportGate as e:result=e.category
        if inspector is not None:
            # Nonzero security import has already been captured by ImportGate.
            # Prove a failed import left no key/cert/identity; positive controls
            # must prove the same inspector can actually detect all four classes.
            expected=b"KEYCHAIN_DUMMY_PRESENT\n" if result=="IMPORT_PASS" else b"KEYCHAIN_EMPTY\n"
            g.need(r.call([str(inspector),str(key)],strict_stderr=True)==expected)
    finally:
        for condition,cmd in [(switched,["security","list-keychains","-d","user","-s",*original]),(created,["security","delete-keychain",str(key)])]:
            if condition:
                try:r.call(cmd,cleanup=True)
                except BaseException:clean=False
        g.need(clean)
    return result

def main():
    os.umask(0o077);sys.dont_write_bytecode=True
    try:
        g.need(sys.platform=="darwin")
        r=g.Runner(90)
        with tempfile.TemporaryDirectory(prefix="container-probe-") as td:
            root=pathlib.Path(td)
            inspector=root/"probe-keychain"
            r.call(["xcrun","--sdk","macosx","clang",str(pathlib.Path(__file__).with_name("probe_keychain.c")),"-framework","Security","-framework","CoreFoundation","-o",str(inspector)])
            identity=make_dummy();password=secrets.token_hex(24)
            binary=openssl_three()
            version=subprocess.run([binary,"version"],capture_output=True,timeout=10)
            g.need(version.returncode==0)
            print("CONTAINER_OPENSSL_REFERENCE_VERSION_"+("MATCH" if re.match(rb"^OpenSSL 3\.6\.2(?: |$)",version.stdout) else "DIFFERENT"))
            py_low=generate(2048,password,identity)
            py_high=generate(200000,password,identity)
            cli=openssl_generate(binary,root,password,identity)
            for data in (py_low,py_high,cli):parser_read(binary,root,data,password,identity)
            print("CONTAINER_PARSER_CONTROLS_PASS")
            results=[]
            for label,data,explicit,wrong in (
                ("PY_LOW_EXPLICIT",py_low,True,False),
                ("PY_HIGH_AUTO",py_high,False,False),
                ("PY_HIGH_EXPLICIT",py_high,True,False),
                ("CLI_AUTO",cli,False,False),
                ("CLI_EXPLICIT",cli,True,False),
                ("PY_HIGH_WRONG_EXPLICIT",py_high,True,True),
            ):
                w=root/label;w.mkdir()
                v=check(r,w,2048,wrong,data=data,password=password,explicit=explicit,inspector=inspector)
                g.need(v in set(g.IMPORT_CLASSES.values())|{"IMPORT_PASS","UNKNOWN","UNAVAILABLE"})
                results.append((label,v))
        for label,v in results:print("CONTAINER_PROBE_"+label+"="+v)
        status=dict(results)
        g.need(all(status[k]=="IMPORT_PASS" for k in ("PY_LOW_EXPLICIT","PY_HIGH_EXPLICIT","CLI_EXPLICIT"))
            and all(status[k] not in {"UNKNOWN","UNAVAILABLE"} for k in ("PY_HIGH_AUTO","CLI_AUTO"))
            and status["PY_HIGH_WRONG_EXPLICIT"] in set(g.IMPORT_CLASSES.values())|{"UNKNOWN"})
        # The wrong case only reaches this point if security import failed and
        # the native inspector found all four classes absent; parser wrong also
        # rejected above. A wrong-password success cannot pass.
        print("CONTAINER_WRONG_IMPORT_REJECTED_EMPTY")
        print("CONTAINER_PROBE_PASS")
        return 0
    except BaseException:
        print("CONTAINER_PROBE_UNCONFIRMED");return 2
if __name__=="__main__":sys.exit(main())
