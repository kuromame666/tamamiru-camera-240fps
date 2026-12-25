"""Nonsecret ephemeral container compatibility check. No signing assets."""
import datetime as dt,os,pathlib,secrets,shlex,sys,tempfile
import owner_signing as g

def generate(rounds,password):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic Container Probe")])
    now=dt.datetime.now(dt.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(days=1)).sign(key,hashes.SHA256()))
    enc=(serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(rounds).key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256()).build(password.encode("ascii")))
    data=pkcs12.serialize_key_and_certificates(b"dummy",key,cert,None,enc)
    got=pkcs12.load_key_and_certificates(data,password.encode("ascii"))
    g.need(got[1].fingerprint(hashes.SHA256())==cert.fingerprint(hashes.SHA256()))
    return data

def check(r,w,rounds,wrong=False):
    password=secrets.token_hex(24);key_password=secrets.token_urlsafe(32)
    p=w/"dummy.p12";p.write_bytes(generate(rounds,password))
    key=w/"temporary.keychain-db"
    original=shlex.split(r.call(["security","list-keychains","-d","user"]).decode())
    created=switched=False;result="UNAVAILABLE";clean=True
    try:
        created=True;r.call(["security","create-keychain","-p",key_password,str(key)])
        r.call(["security","set-keychain-settings","-lut","3600",str(key)])
        r.call(["security","unlock-keychain","-p",key_password,str(key)])
        switched=True;r.call(["security","list-keychains","-d","user","-s",str(key)])
        try:
            r.call(["security","import",str(p),"-k",str(key),"-P",("0"*48 if password!="0"*48 else "1"*48) if wrong else password,"-T","/usr/bin/codesign","-T","/usr/bin/security"])
            result="IMPORT_PASS"
        except g.ImportGate as e:result=e.category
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
        r=g.Runner(60)
        with tempfile.TemporaryDirectory(prefix="container-probe-") as td:
            root=pathlib.Path(td)
            results=[]
            for label,rounds,wrong in (("CONTROL",2048,False),("HIGH_KDF",200000,False),("WRONG_PASS",2048,True)):
                w=root/label;w.mkdir()
                v=check(r,w,rounds,wrong)
                g.need(v in set(g.IMPORT_CLASSES.values())|{"IMPORT_PASS","UNKNOWN","UNAVAILABLE"})
                results.append((label,v))
        for label,v in results:print("CONTAINER_PROBE_"+label+"="+v)
        g.need(results[0][1]=="IMPORT_PASS" and results[1][1]=="IMPORT_PASS" and results[2][1] in {"MAC_FAILURE","AUTH_FAILURE"})
        print("CONTAINER_PROBE_PASS");return 0
    except BaseException:
        print("CONTAINER_PROBE_UNCONFIRMED");return 2
if __name__=="__main__":sys.exit(main())
