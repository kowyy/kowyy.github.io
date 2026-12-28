"""Attacks on cripto_practica_25_26 (commit 4185b9a) and the fixes from the article.

Threat model: the attacker can read and write the JSON and log files, and may own a
student account. Run it from a clean copy of the repository: it creates its own data.

    pip install cryptography
    python audit_probe.py /path/to/cripto_practica_25_26
"""
import contextlib, copy, getpass, hashlib, hmac, io, json, os, shutil, sys, tempfile, time

repo = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
work = tempfile.mkdtemp()
for name in os.listdir(repo):
    if name.endswith(".py"):
        shutil.copy(os.path.join(repo, name), work)
os.chdir(work)
sys.path.insert(0, work)
getpass.getpass = lambda *_: "ca-password"
quiet = lambda: contextlib.redirect_stdout(io.StringIO())

with quiet():
    import audit_log, crypto_manager as cm, grade_system as gs, pki_manager as pki, user_manager as um
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID


def report(session):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        gs.view_my_grades(session)
    return " / ".join(l.strip() for l in out.getvalue().splitlines() if "Asignatura" in l or "Estado" in l or "Error" in l)


with quiet():
    for user, role in [("prof", "profesor"), ("ana", "alumno"), ("bruno", "alumno")]:
        um.register_user(user, "secret-" + user, role)
    prof, ana, bruno = (um.login_user(u, "secret-" + u) for u in ("prof", "ana", "bruno"))
    gs.add_grade(prof, "ana", "Criptografia", "9.5")
    gs.add_grade(prof, "bruno", "Criptografia", "3.0")
clean = copy.deepcopy(gs.db_grades)

print("== attacks ==")
e = list(gs.db_grades["bruno"][0])
e[0] = bytes([e[0][0] ^ 1]) + e[0][1:]
gs.db_grades["bruno"][0] = tuple(e)
print("1 flip one ciphertext bit  ->", report(bruno))

# 2. Ana's signed grade, encrypted again for Bruno. The signature never names the student.
gs.db_grades = copy.deepcopy(clean)
a = gs.db_grades["ana"][0]
with quiet():
    text = cm.decrypt_grade_hybrid(a[0], a[1], a[3], ana.private_key)
    c, ks, kp, n = cm.encrypt_grade_entry(text, bruno.certificate_pem, prof.certificate_pem)
gs.db_grades["bruno"][0] = (c, ks, kp, n, a[4], "prof", a[6])
print("2 move Ana's grade to Bruno->", report(bruno))

# 3. Bruno signs his own grade and writes himself as the signer.
with quiet():
    text = "Asignatura: Criptografia | Calificación: 10"
    sig, ts = cm.sign_data_with_timestamp(text.encode(), bruno.private_key)
    c, ks, kp, n = cm.encrypt_grade_entry(text, bruno.certificate_pem, prof.certificate_pem)
gs.db_grades["bruno"][0] = (c, ks, kp, n, sig, "bruno", ts)
print("3 Bruno signs for himself  ->", report(bruno))

# 4. The professor corrects a grade; the attacker puts the old entry back.
gs.db_grades = copy.deepcopy(clean)
with quiet():
    gs.modify_grade(prof, "ana", 0, "Asignatura: Criptografia | Calificación: 4.0")
gs.db_grades["ana"][0] = clean["ana"][0]
print("4 roll back a correction   ->", report(ana))

# 5. The role comes from the JSON file, not from the certificate.
db = json.load(open(um.DB_FILE))
db["bruno"]["role"] = "profesor"
json.dump(db, open(um.DB_FILE, "w"))
with quiet():
    um.db_users.clear(); um.load_users_db()
    s = um.login_user("bruno", "secret-bruno")
ou = x509.load_pem_x509_certificate(s.certificate_pem).subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)[0].value
print(f"5 edit the role in JSON     -> session.role={s.role!r}, certificate says {ou!r}")

# 6. The log detects the edit once, then hashes the edited file as if it were fine.
log = open(audit_log.AUDIT_FILE, encoding="utf-8").read()
print("6 grades in clear in the log->", next(l.split("Target: ")[1] for l in log.splitlines() if "ADD_GRADE" in l))
open(audit_log.AUDIT_FILE, "w", encoding="utf-8").write(log.replace("9.5", "1.0"))
with quiet():
    first = audit_log.verify_audit_integrity()
    audit_log.log_event("anyone", "LOGIN", "System")
    second = audit_log.verify_audit_integrity()
print(f"7 edit the log             -> verify={first}, one more event, verify={second}")

print("\n== password guesses per second, one core ==")
u = um.db_users["ana"]
t, k = time.perf_counter(), 0
while time.perf_counter() - t < 1:
    for _ in range(1000):
        hashlib.sha256(u["salt"] + b"guess%d" % k).digest(); k += 1
fast = k / (time.perf_counter() - t)
def rate(f, budget=2.0):
    t, k = time.perf_counter(), 0
    while time.perf_counter() - t < budget:
        f(b"guess%d" % k); k += 1
    return k / (time.perf_counter() - t)
def open_key(g):
    try: serialization.load_pem_private_key(u["private_key_pem"], g)
    except ValueError: pass
salt = os.urandom(16)
print(f"stored SHA-256(salt+pw)      {fast:12.0f}")
print(f"encrypted PKCS#8 key         {rate(open_key):12.0f}")
print(f"PBKDF2, 600 000 iterations   {rate(lambda g: hashlib.pbkdf2_hmac('sha256', g, salt, 600_000)):12.1f}")
print(f"scrypt, n=2^17 r=8 p=1       {rate(lambda g: hashlib.scrypt(g, salt=salt, n=2**17, r=8, p=1, maxmem=2**28)):12.1f}")
print("CA key header:", [l.strip() for l in open(pki.SUB_KEY_FILE) if "DEK-Info" in l][0][:22])

print("\n== sizes in bytes ==")
c, ks, kp, n, sig, _, _ = clean["ana"][0]
print(f"plaintext {len(c) - 16}, ciphertext+tag {len(c)}, nonce {len(n)}, wrapped keys {len(ks)}+{len(kp)}, signature {len(sig)}")

print("\n== GCM with a repeated nonce ==")
key, nonce = AESGCM.generate_key(256), os.urandom(12)
p1, p2 = b"Calificacion: 9.5", b"Calificacion: 3.0"
c1, c2 = (AESGCM(key).encrypt(nonce, p, None)[: len(p)] for p in (p1, p2))
print("c1^c2 == p1^p2:", bytes(a ^ b for a, b in zip(c1, c2)) == bytes(a ^ b for a, b in zip(p1, p2)))

print("\n== fixes ==")
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

def statement(student, subject, grade, version, signer):
    """Everything that gives the grade its meaning, in one unambiguous encoding."""
    return json.dumps({"type": "grade/v1", "student": student, "subject": subject, "grade": grade,
                       "version": version, "signer": signer}, sort_keys=True, separators=(",", ":")).encode()

def certified_role(cert_pem):
    if not pki.verify_certificate(cert_pem):
        return None
    ou = x509.load_pem_x509_certificate(cert_pem).subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    return ou[0].value.removeprefix("Rol: ")

def accept(message, signature, signer_cert, *, student, latest):
    if certified_role(signer_cert) != "profesor": return "signer is not a professor"
    try: cm.get_public_key_from_cert(signer_cert).verify(signature, message, PSS, hashes.SHA256())
    except InvalidSignature: return "bad signature"
    body = json.loads(message)  # only parsed once it is authentic
    subject = x509.load_pem_x509_certificate(signer_cert).subject
    if body["signer"] != subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value: return "wrong signer"
    if body["student"] != student: return "issued to another student"
    if body["version"] != latest: return "not the latest version"
    return "accepted"

sign = lambda who, m: who.private_key.sign(m, PSS, hashes.SHA256())
good = statement("ana", "Criptografia", "9.5", 2, "prof")
old = statement("ana", "Criptografia", "8.0", 1, "prof")
self_made = statement("bruno", "Criptografia", "10", 1, "bruno")
with quiet():
    results = {
        "legitimate": accept(good, sign(prof, good), prof.certificate_pem, student="ana", latest=2),
        "2 moved": accept(good, sign(prof, good), prof.certificate_pem, student="bruno", latest=2),
        "3 self-signed": accept(self_made, sign(bruno, self_made), bruno.certificate_pem, student="bruno", latest=1),
        "4 rolled back": accept(old, sign(prof, old), prof.certificate_pem, student="ana", latest=2),
        "tampered": accept(good.replace(b"9.5", b"9.9"), sign(prof, good), prof.certificate_pem, student="ana", latest=2),
    }
for k, v in results.items(): print(f"{k:14} -> {v}")

def chain(key, events):
    tag, out = b"\0" * 32, []
    for i, ev in enumerate(events):
        tag = hmac.new(key, i.to_bytes(8, "big") + tag + ev.encode(), hashlib.sha256).digest()
        out.append((ev, tag))
    return out

def first_bad(key, entries, count, head):
    tag = b"\0" * 32
    for i, (ev, stored) in enumerate(entries):
        tag = hmac.new(key, i.to_bytes(8, "big") + tag + ev.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(tag, stored): return f"entry {i} does not match"
    return "intact" if len(entries) == count and hmac.compare_digest(tag, head) else "entries missing at the end"

key = os.urandom(32)
log = chain(key, ["login prof", "add grade #1", "modify grade #1", "logout prof"])
head = (len(log), log[-1][1])  # kept outside the machine that writes the log
edited = list(log); edited[1] = ("add grade #2", log[1][1])
print("log untouched  ->", first_bad(key, log, *head))
print("log edited     ->", first_bad(key, edited, *head))
print("log reordered  ->", first_bad(key, [log[0], log[2], log[1], log[3]], *head))
print("log truncated  ->", first_bad(key, log[:3], *head))
os.chdir("/"); shutil.rmtree(work)
