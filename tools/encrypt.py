"""Lock today's news for the private site. Needs NO password: uses only the public key.
Usage: python3 encrypt.py <dir with news.json and posters/> <keys.json> <out data.enc.json>
"""
import os, sys, json, base64
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
b64=lambda b: base64.b64encode(b).decode()
src, keys, out = sys.argv[1], sys.argv[2], sys.argv[3]
news=json.load(open(os.path.join(src,"news.json")))
imgs={}
for g in news.get("groups",[]):
    for c in g["categories"]:
        for it in c.get("stories",[])+c.get("upcoming",[])+c.get("later",[]):
            p=it.get("image")
            if p and p not in imgs and os.path.exists(os.path.join(src,p)):
                imgs[p]="data:image/jpeg;base64,"+b64(open(os.path.join(src,p),"rb").read())
plain=json.dumps({"news":news,"images":imgs},ensure_ascii=False).encode()
pub=serialization.load_der_public_key(base64.b64decode(json.load(open(keys))["pub"]))
eph=ec.generate_private_key(ec.SECP256R1())
shared=eph.exchange(ec.ECDH(), pub)  # same bits WebCrypto ECDH deriveKey uses for AES-256
iv=os.urandom(12)
ct=AESGCM(shared[:32]).encrypt(iv, plain, None)
epk=eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
json.dump({"v":1,"epk":b64(epk),"iv":b64(iv),"ct":b64(ct)}, open(out,"w"))
print("locked", len(plain), "bytes,", len(imgs), "images")
