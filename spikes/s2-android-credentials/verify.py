import base64
import hashlib
import json
import sys

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2.cose import CoseKey
from fido2.webauthn import AttestationObject, AuthenticatorData

RP_ID = "s2.example.test"


def b64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def flags(data):
    names = [("UP", 0x01), ("UV", 0x04), ("BE", 0x08), ("BS", 0x10), ("AT", 0x40), ("ED", 0x80)]
    return "0x%02x %s" % (data.flags, "|".join(n for n, bit in names if data.flags & bit))


lines = open(sys.argv[1]).read().splitlines()
registration = json.loads(next(l for l in lines if l.startswith("REGISTRATION ")).split(" ", 1)[1])
assertion = json.loads(next(l for l in lines if l.startswith("ASSERTION ")).split(" ", 1)[1])

attestation = AttestationObject(b64(registration["response"]["attestationObject"]))
auth = attestation.auth_data
credential = auth.credential_data
key = CoseKey.parse(credential.public_key)
assert attestation.fmt == "none" and attestation.att_stmt == {}, "attestation format"
assert auth.rp_id_hash == hashlib.sha256(RP_ID.encode()).digest(), "registration rpIdHash"
assert bytes(auth) == b64(registration["response"]["authenticatorData"]), "authenticatorData mismatch"
assert credential.credential_id == b64(registration["rawId"]), "credential id"
assert key.ALGORITHM == -7, "algorithm"
x, y = key[-2], key[-3]
point = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
assert point.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) == b64(registration["response"]["publicKey"]), "SPKI matches COSE key"
client = json.loads(b64(registration["response"]["clientDataJSON"]))
assert client["type"] == "webauthn.create"
print("registration ok: fmt=none aaguid=%s flags=%s signCount=%d origin=%s" % (credential.aaguid, flags(auth), auth.counter, client["origin"]))

data = AuthenticatorData(b64(assertion["response"]["authenticatorData"]))
client_bytes = b64(assertion["response"]["clientDataJSON"])
assert data.rp_id_hash == hashlib.sha256(RP_ID.encode()).digest(), "assertion rpIdHash"
assert assertion["rawId"] == registration["rawId"], "same credential"
key.verify(bytes(data) + hashlib.sha256(client_bytes).digest(), b64(assertion["response"]["signature"]))
assert json.loads(client_bytes)["type"] == "webauthn.get"
print("assertion ok: signature verified, flags=%s signCount=%d userHandle=%s" % (flags(data), data.counter, assertion["response"]["userHandle"]))
