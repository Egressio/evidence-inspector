#!/usr/bin/env python3
"""Independent, test-only fixture verifier. Never use on customer evidence.

Requires a system OpenSSL 3.5+ with HPKE C API and Python cryptography.
No custom crypto, no runtime dependency of the Rust application.
"""
import base64
import ctypes as C
import ctypes.util
import hashlib
import json
from pathlib import Path
import struct

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
def load_hpke_library():
    name = ctypes.util.find_library("crypto")
    if not name:
        raise SystemExit("OpenSSL 3.5+ with the HPKE C API is required; libcrypto was not found.")
    try:
        library = C.CDLL(name)
        version = library.OpenSSL_version_num
        version.restype = C.c_ulong
        version.argtypes = []
        actual = library.OpenSSL_version
        actual.restype = C.c_char_p
        actual.argtypes = [C.c_int]
        label = actual(0).decode("ascii", errors="replace")
        if not label.startswith("OpenSSL ") or version() < 0x30500000:
            raise SystemExit(f"OpenSSL 3.5+ with the HPKE C API is required; found {label}.")
        return library
    except (OSError, AttributeError):
        raise SystemExit("OpenSSL 3.5+ with the HPKE C API is required; could not load a compatible libcrypto.") from None

lib = load_hpke_library()
P, Z = C.c_void_p, C.c_size_t
ZP = C.POINTER(Z)

class Suite(C.Structure):
    _fields_ = [("kem_id", C.c_uint16), ("kdf_id", C.c_uint16), ("aead_id", C.c_uint16)]

SUITE = Suite(0x20, 1, 3)

def api(name, restype, *args):
    try:
        f = getattr(lib, name)
    except AttributeError:
        raise SystemExit(f"OpenSSL 3.5+ with the HPKE C API is required; missing symbol {name}.") from None
    f.restype, f.argtypes = restype, args
    return f

new = api("OSSL_HPKE_CTX_new", P, C.c_int, Suite, C.c_int, P, P)
free = api("OSSL_HPKE_CTX_free", None, P)
ikme = api("OSSL_HPKE_CTX_set1_ikme", C.c_int, P, P, Z)
encap = api("OSSL_HPKE_encap", C.c_int, P, P, ZP, P, Z, P, Z)
seal = api("OSSL_HPKE_seal", C.c_int, P, P, ZP, P, Z, P, Z)
key = api("EVP_PKEY_new_raw_private_key_ex", P, P, C.c_char_p, C.c_char_p, P, Z)
key_free = api("EVP_PKEY_free", None, P)
decap = api("OSSL_HPKE_decap", C.c_int, P, P, Z, P, P, Z)
open_ = api("OSSL_HPKE_open", C.c_int, P, P, ZP, P, Z, P, Z)

def encrypt(pub, info, aad, pt, seed):
    ctx = new(0, SUITE, 0, None, None)
    assert ctx
    try:
        # Deterministic IKM is ONLY for public known-answer fixtures.
        assert ikme(ctx, seed, len(seed)) == 1
        enc, el = C.create_string_buffer(32), Z(32)
        assert encap(ctx, enc, C.byref(el), pub, len(pub), info, len(info)) == 1
        ct, cl = C.create_string_buffer(len(pt)+16), Z(len(pt)+16)
        assert seal(ctx, ct, C.byref(cl), aad, len(aad), pt, len(pt)) == 1
        assert el.value == 32 and cl.value == len(pt)+16
        return enc.raw[:el.value], ct.raw[:cl.value]
    finally:
        free(ctx)

def decrypt(secret, enc, ct, info, aad):
    ctx = new(0, SUITE, 1, None, None)
    assert ctx
    k = key(None, b"X25519", None, secret, len(secret))
    try:
        assert k
        if decap(ctx, enc, len(enc), k, info, len(info)) != 1:
            return None
        pt, pl = C.create_string_buffer(len(ct)), Z(len(ct))
        if open_(ctx, pt, C.byref(pl), aad, len(aad), ct, len(ct)) != 1:
            return None
        return pt.raw[:pl.value]
    finally:
        if k:
            key_free(k)
        free(ctx)

def canon(x):
    # All fixture object names are ASCII; this is not a general JCS engine.
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()

def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def un64(s):
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    assert b64(b) == s
    return b

def jwk(k, crv):
    return {"crv": crv, "kty": "OKP", "x": b64(k.public_key().public_bytes_raw())}

def kid(j):
    return b64(hashlib.sha256(canon(j)).digest())

def verify(jws, private, expected_typ):
    h, p, s = jws.split(".")
    hb, pb, sb = un64(h), un64(p), un64(s)
    header = json.loads(hb)
    assert hb == canon(header)
    assert pb == canon(json.loads(pb))
    assert header == {"alg": "Ed25519", "kid": kid(jwk(private, "Ed25519")), "typ": expected_typ}
    signing_input = (h + "." + p).encode()
    private.public_key().verify(sb, signing_input)
    assert private.sign(signing_input) == sb
    return json.loads(pb)

def main():
    kat = json.loads((HERE / "hpke-rfc9180-a2-seq0.json").read_text())
    hx = lambda name: bytes.fromhex(kat[name])
    enc, ct = encrypt(hx("recipient_public_hex"), hx("info_hex"), hx("aad_hex"),
                      hx("plaintext_hex"), hx("sender_ikm_hex"))
    assert enc == hx("enc_hex") and ct == hx("ciphertext_hex")
    assert decrypt(hx("recipient_secret_hex"), enc, ct, hx("info_hex"), hx("aad_hex")) == hx("plaintext_hex")

    f = json.loads((HERE / "synthetic-envelope-v1.json").read_text())
    assert f["test_only"] is True
    root = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f["root_seed_hex"]))
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f["signer_seed_hex"]))
    secret = bytes.fromhex(f["recipient_secret_hex"])
    recipient = X25519PrivateKey.from_private_bytes(secret)
    assert jwk(root, "Ed25519") == f["root_jwk"]
    assert jwk(signer, "Ed25519") == f["signer_jwk"]
    assert jwk(recipient, "X25519") == f["recipient_jwk"]
    c = verify(f["certificate_jws"], root, "egressio-evidence-signer-v1")
    m = verify(f["manifest_jws"], signer, "egressio-evidence-manifest-v1")
    assert c["public_jwk"] == f["signer_jwk"] and c["subject_kid"] == kid(c["public_jwk"])
    assert c["purpose"] == "incident-evidence"
    assert c["issuer"] == m["issuer"]
    assert c["scope"] == {"tenant": m["tenant"], "site": m["site"]}
    assert int(c["not_before_ms"]) <= int(m["issued_ms"]) < int(c["not_after_ms"])
    assert m["recipient_kid"] == kid(f["recipient_jwk"])
    d = m["chunks"][0]
    assert d["binding"] == f["binding"] == f["payload"]["binding"]
    assert f["binding"]["payload_schema"] == "records-v2"
    for value_key in f["payload"]["keys"]:
        assert set(value_key) == {"key_ref", "authority", "generation", "epoch", "site", "kind", "hash_version", "value_key"}
        assert value_key["site"] == f["binding"]["site"]
        assert len(un64(value_key["value_key"])) == 32
        assert value_key["kind"] in {"email", "phone", "iban", "card"}
        assert value_key["hash_version"] == "test-only"
        referenced = [r for r in f["payload"]["records"] if r["key_ref"] == value_key["key_ref"]]
        assert referenced
        for record in referenced:
            for field in ("authority", "generation", "epoch", "kind", "hash_version"):
                assert value_key[field] == record[field]
    aad, pt = canon(f["binding"]), canon(f["payload"])
    info = b"egressio-evidence-v1/chunk"
    body = un64(f["chunk_body_b64"])
    assert int(d["bytes"]) == len(body)
    assert d["sha256"] == b64(hashlib.sha256(body).digest())
    enc, ct = encrypt(recipient.public_key().public_bytes_raw(), info, aad, pt,
                      bytes.fromhex(f["sender_ikm_hex"]))
    assert body == enc + ct
    assert decrypt(secret, enc, ct, info, aad) == pt
    assert decrypt(secret, enc, ct, info, aad+b" ") is None
    assert decrypt(secret, enc, ct, b"egressio-evidence-v1/recipient-challenge", aad) is None
    assert decrypt(bytes([0x47])*32, enc, ct, info, aad) is None
    assert decrypt(secret, enc, ct[:-1]+bytes([ct[-1]^1]), info, aad) is None
    assert decrypt(secret, bytes(32), ct, info, aad) is None
    mj, cj = f["manifest_jws"].encode(), f["certificate_jws"].encode()
    frame = b"EGRESS01"+struct.pack(">I",len(mj))+mj+struct.pack(">I",len(cj))+cj+struct.pack(">IQI",1,1,len(body))+body
    assert len(frame) == f["frame_bytes"]
    assert hashlib.sha256(frame).hexdigest() == f["frame_sha256_hex"]
    print("RFC 9180 sequence-zero KAT and synthetic HPKE/JWS envelope: PASS")

if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python -O; this is an assertion-based fixture check")
    main()
