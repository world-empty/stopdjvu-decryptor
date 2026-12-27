"""Synthetic round-trip check. Run: uv run --with pycryptodome python test_decrypt.py"""
import base64, os, subprocess, sys, tempfile, uuid
from Crypto.Cipher import PKCS1_OAEP, Salsa20
from Crypto.PublicKey import RSA
import decrypt_stopdjvu as d

SCRIPT = os.path.abspath(d.__file__)
PID = b"A" * 38 + b"t1"

def encrypt(data, key):
    u = str(uuid.uuid4()).encode()
    body = data[5:5 + d.ENC_LEN]
    enc = Salsa20.new(key=u[:32], nonce=u[:8]).encrypt(body)
    return (data[:5] + enc + data[5 + d.ENC_LEN:]
            + PKCS1_OAEP.new(key).encrypt(u) + PID + d.FILEMARKER)

def xml(k):
    b = lambda n: base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).decode()
    return f"<RSAKeyValue><Modulus>{b(k.n)}</Modulus><Exponent>{b(k.e)}</Exponent><D>{b(k.d)}</D></RSAKeyValue>"

def run(*a):
    return subprocess.run([sys.executable, SCRIPT, *a], capture_output=True, text=True)

key, wrong = RSA.generate(2048), RSA.generate(2048)
with tempfile.TemporaryDirectory() as t:
    src = os.path.join(t, "in"); os.mkdir(src)
    files = {"small.txt": os.urandom(900), "big.bin": os.urandom(400_000), "c.jpg": os.urandom(153_605)}
    for n, data in files.items():
        open(os.path.join(src, n + ".iisa"), "wb").write(encrypt(data, key))
    keys = {"k.xml": xml(key), "k.json": '[{"key": "%s"}]' % xml(key),
            "k.pem": key.export_key().decode(), "wrong.xml": xml(wrong),
            "pub.pem": key.public_key().export_key().decode()}
    for n, v in keys.items():
        open(os.path.join(t, n), "w").write(v)
    for k in ("k.xml", "k.json", "k.pem"):
        out = os.path.join(t, "out_" + k)
        r = run(src, out, "--key", os.path.join(t, k)); assert r.returncode == 0, r.stdout + r.stderr
        for n, data in files.items():
            assert open(os.path.join(out, n), "rb").read() == data, (k, n)
    one, dst = os.path.join(src, "small.txt.iisa"), os.path.join(t, "one.txt")
    for extra in ([], ["--key", os.path.join(t, "wrong.xml")], ["--key", os.path.join(t, "pub.pem")]):
        r = run(one, dst, *extra); assert r.returncode and not os.path.exists(dst), r.stdout
    assert PID.decode() in run(one, dst).stdout
    assert run(one, dst, "--key", os.path.join(t, "k.xml")).returncode == 0
    assert open(dst, "rb").read() == files["small.txt"]
print("OK")
