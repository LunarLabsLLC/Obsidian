import base64
import hashlib
import hmac
import importlib.util
import json
import re
import sys
import unicodedata
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from fido2.cose import ES256
from fido2.rpid import verify_rp_id
from fido2.server import Fido2Server
from fido2.webauthn import AuthenticatorData, PublicKeyCredentialRpEntity

TOOLS = Path(__file__).resolve().parent
VECTORS = TOOLS.parent / "vectors" / "vault"
CRYPTO_VECTORS = TOOLS.parent / "vectors" / "crypto"
spec = importlib.util.spec_from_file_location("check_vectors", TOOLS / "check_vectors.py")
check_vectors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_vectors)
decode = check_vectors.decode

failures = []


def expect(name, ok):
    if not ok:
        failures.append(name)


def raw(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def subkey(root, label):
    prk = hmac.new(bytes(32), root, hashlib.sha256).digest()
    return hmac.new(prk, label + b"\x01", hashlib.sha256).digest()


def verifies(public, signature, message):
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except Exception:
        return False


def check_registry():
    vectors = json.loads((VECTORS / "registry.json").read_text())
    keys = vectors["keys"]
    devices = {}
    for name, byte in (("first", 0x11), ("second", 0x22), ("third", 0x33), ("fourth", 0x44)):
        signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys[name]["seed_hex"]))
        expect(f"registry: {name} public key", raw(signing.public_key()).hex() == keys[name]["public_hex"])
        dek = XWing(bytes.fromhex(keys[name]["dek_seed_hex"]))
        expect(f"registry: {name} dek", dek.public.hex() == keys[name]["dek_public_hex"])
        devices[bytes([byte] * 16)] = raw(signing.public_key())
    recoveries = {}
    for name in ("recovery", "next_recovery"):
        recovery_key = bytes.fromhex(keys[name]["recovery_key_hex"])
        public = raw(Ed25519PrivateKey.from_private_bytes(subkey(recovery_key, b"obsidian/v1/recovery-sign")).public_key())
        expect(f"registry: {name} public key", public.hex() == keys[name]["public_hex"])
        recoveries[bytes.fromhex(keys[name]["recovery_id_hex"])] = public
    uek = XWing(bytes.fromhex(keys["uek"]["seed_hex"]))
    expect("registry: uek public key", uek.public.hex() == keys["uek"]["public_hex"])
    ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask"]["seed_hex"]))
    expect("registry: ask public key", raw(ask.public_key()).hex() == keys["ask"]["public_hex"])
    receipt = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["receipt"]["seed_hex"]))
    expect("registry: receipt public key", raw(receipt.public_key()).hex() == keys["receipt"]["public_hex"])
    floor = vectors["suite_floor"]
    floor_entries = [*floor["entries"], *floor["refused"]["entries"],
                     *(entry for chain in floor["stale"]["chains"] for entry in chain["entries"])]
    expect("registry: suite floor entries", len(floor_entries) == 5)
    for entry in [*vectors["entries"], *vectors["account_keys_genesis"], *floor_entries]:
        body = bytes.fromhex(entry["body_hex"])
        expect(f"registry: {entry['name']}: hash", hashlib.sha256(body).hexdigest() == entry["hash_hex"])
        fields = decode(body)
        signer = fields["signer"]
        signers = [devices[signer["device"]] if "device" in signer else recoveries[signer["recovery"]]]
        if fields["type"] == "replace-device":
            signers.append(devices[fields["body"]["old"]])
        elif fields["type"] in ("genesis", "set-recovery") and "recovery" in fields["body"]:
            signers.append(fields["body"]["recovery"]["sign_pub"])
        signatures = [bytes.fromhex(signature) for signature in entry["signatures_hex"]]
        expect(f"registry: {entry['name']}: signature count", len(signatures) == len(signers))
        for public, signature in zip(signers, signatures):
            expect(f"registry: {entry['name']}: signature", verifies(public, signature, b"obsidian/v1/registry-entry" + body))


def check_receipts():
    vectors = json.loads((VECTORS / "receipt.json").read_text())
    signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["receipt_seed_hex"]))
    public = raw(signing.public_key())
    expect("receipt public key", public.hex() == vectors["receipt_public_hex"])
    body = bytes.fromhex(vectors["body_hex"])
    expect(
        "receipt signature",
        verifies(public, bytes.fromhex(vectors["signature_hex"]), b"obsidian/v1/server-receipt" + body),
    )
    other = next(failure for failure in vectors["failures"] if failure["name"] == "signed by another key")
    opened = decode(bytes.fromhex(other["receipt_hex"]))
    expect(
        "receipt signed by another key",
        not verifies(public, opened["sig"], b"obsidian/v1/server-receipt" + opened["body"]),
    )


def check_commits():
    vectors = json.loads((VECTORS / "commit.json").read_text())
    signers = {}
    for signer in vectors["signers"]:
        signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signer["seed_hex"]))
        expect(f"commit: {signer['device_id_hex']} public key", raw(signing.public_key()).hex() == signer["public_hex"])
        signers[bytes.fromhex(signer["device_id_hex"])] = raw(signing.public_key())
    for commit in vectors["commits"]:
        body = bytes.fromhex(commit["body_hex"])
        expect(f"commit: {commit['name']}: hash", hashlib.sha256(body).hexdigest() == commit["hash_hex"])
        public = signers[decode(body)["device"]]
        expect(f"commit: {commit['name']}: signature",
               verifies(public, bytes.fromhex(commit["signature_hex"]), b"obsidian/v1/vault-commit" + body))
    vault = bytes.fromhex(vectors["vault_id_hex"])
    account = bytes.fromhex(vectors["account_id_hex"])
    keys = {}
    for at, epoch, user_key, expected in ((0, 0, "user_key_hex", "vault_key_hex"),
                                          (2, 1, "rekey_user_key_hex", "rekey_vault_key_hex")):
        wrapped = decode(decode(bytes.fromhex(vectors["commits"][at]["body_hex"]))["vault_key"])
        wrapping = subkey(bytes.fromhex(vectors[user_key]), b"obsidian/v1/key-wrap")
        aad = check_vectors.vault_key_aad(vault, account, epoch)
        opened = xchacha_open(wrapping, wrapped["nonce"], wrapped["ct"], aad)
        expect(f"commit: epoch {epoch} vault key opens", opened is not None and opened.hex() == vectors[expected])
        expect(f"commit: epoch {epoch} vault key refuses another account",
               xchacha_open(wrapping, wrapped["nonce"], wrapped["ct"],
                            check_vectors.vault_key_aad(vault, bytes(16), epoch)) is None)
        keys[epoch] = bytes.fromhex(vectors[expected])
    for commit in vectors["commits"]:
        body = decode(bytes.fromhex(commit["body_hex"]))
        manifest = subkey(keys[body["epoch"]], b"obsidian/v1/vault-manifest")
        meta = xchacha_open(manifest, body["meta"]["nonce"], body["meta"]["ct"],
                            check_vectors.meta_aad(vault, body["kind"]))
        expect(f"commit: {commit['name']}: meta opens with the epoch's vault key", meta is not None)


def labeled_extract(salt, label, ikm, suite):
    return hmac.new(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()


def labeled_expand(prk, label, info, length, suite):
    labeled = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac.new(prk, block + labeled + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def check_recovery_blob():
    vectors = json.loads((VECTORS / "recovery-blob.json").read_text())
    recovery_key = bytes.fromhex(vectors["recovery_key_hex"])
    seal = XWing(subkey(recovery_key, b"obsidian/v1/recovery-seal"))
    expect("recovery blob: opens to the user key", hpke_open(seal, vectors) == vectors["user_key_hex"])


def check_backup_recovery_slot():
    vectors = json.loads((VECTORS / "backup.json").read_text())
    recovery_key = check_vectors.decode_recovery_key(vectors["recovery_key"])
    seal = XWing(subkey(recovery_key, b"obsidian/v1/recovery-seal"))
    aad = check_vectors.encode(["obsidian/v1/backup", 1, 2, vectors["created"]])
    for name in ("backup_hex", "recovery_only_backup_hex"):
        slot = decode(bytes.fromhex(vectors[name]))["recovery"]
        opened = hpke_open_sealed(seal, slot["enc"], slot["ct"], b"obsidian/v1/backup-recovery-seal", aad)
        expect(f"backup: {name}: recovery slot opens to the backup key", opened == vectors["backup_key_hex"])


def check_account_recovery_slot():
    vectors = json.loads((VECTORS.parent / "account" / "root-key-slots.json").read_text())
    recovery = vectors["recovery"]
    seal = XWing(subkey(bytes.fromhex(recovery["recovery_key_hex"]), b"obsidian/v1/recovery-seal"))
    slot = decode(bytes.fromhex(recovery["slot_hex"]))
    aad = bytes.fromhex(recovery["aad_hex"])
    info = vectors["label"].encode()
    expect("account slots: recovery slot opens to the root key",
           hpke_open_sealed(seal, slot["enc"], slot["ct"], info, aad) == vectors["root_key_hex"])
    tampered = bytearray(slot["ct"])
    tampered[0] ^= 1
    expect("account slots: tampered recovery ciphertext refused",
           hpke_open_sealed(seal, slot["enc"], bytes(tampered), info, aad) == "")
    expect("account slots: recovery slot refuses another aad",
           hpke_open_sealed(seal, slot["enc"], slot["ct"], info, aad + b"\x00") == "")


def check_rotation_blob():
    vectors = json.loads((VECTORS / "rotation-blob.json").read_text())
    dek = XWing(bytes.fromhex(vectors["dek_seed_hex"]))
    expect("rotation blob: opens to the user key", hpke_open(dek, vectors) == vectors["user_key_hex"])


XWING_LABEL = b"\\.//^\\"
XWING_KEM = b"KEM" + (0x647A).to_bytes(2, "big")
XWING_SUITE = b"HPKE" + (0x647A).to_bytes(2, "big") + (0x0001).to_bytes(2, "big") + (0x0003).to_bytes(2, "big")
XWING_ENC_LEN = 1120
MLKEM_CT_LEN = 1088


class XWing:
    def __init__(self, seed):
        expanded = hashlib.shake_256(seed).digest(96)
        self.mlkem = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
        self.x25519 = X25519PrivateKey.from_private_bytes(expanded[64:])
        self.pk_x = raw(self.x25519.public_key())
        self.public = self.mlkem.public_key().public_bytes_raw() + self.pk_x

    def decapsulate(self, enc):
        if len(enc) != XWING_ENC_LEN:
            return None
        ct_x = enc[MLKEM_CT_LEN:]
        try:
            ss_x = self.x25519.exchange(X25519PublicKey.from_public_bytes(ct_x))
        except ValueError:
            return None
        ss_m = self.mlkem.decapsulate(enc[:MLKEM_CT_LEN])
        return hashlib.sha3_256(ss_m + ss_x + ct_x + self.pk_x + XWING_LABEL).digest()


def xwing_derive_seed(ikm):
    label = b"DeriveKeyPair"
    return hashlib.shake_256(ikm + b"HPKE-v1" + XWING_KEM + len(label).to_bytes(2, "big") + label
                             + (32).to_bytes(2, "big")).digest(32)


def hpke_schedule(secret, info):
    context = (bytes([0]) + labeled_extract(b"", b"psk_id_hash", b"", XWING_SUITE)
               + labeled_extract(b"", b"info_hash", info, XWING_SUITE))
    schedule = labeled_extract(secret, b"secret", b"", XWING_SUITE)
    return (labeled_expand(schedule, b"key", context, 32, XWING_SUITE),
            labeled_expand(schedule, b"base_nonce", context, 12, XWING_SUITE))


def hpke_open_sealed(seal, enc, ct, info, aad):
    secret = seal.decapsulate(enc)
    if secret is None:
        return ""
    key, nonce = hpke_schedule(secret, info)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ct, aad).hex()
    except Exception:
        return ""


def hpke_open_raw(seal, blob_hex, info, aad_hex):
    blob = decode(bytes.fromhex(blob_hex))
    return hpke_open_sealed(seal, blob["enc"], blob["ct"], info.encode(), bytes.fromhex(aad_hex))


def check_post_quantum():
    case = json.loads((CRYPTO_VECTORS / "hpke-xwing.json").read_text())["case"]
    expect("hpke x-wing: suite", (case["kem_id"], case["kdf_id"], case["aead_id"], case["mode"]) == (0x647A, 1, 3, 0))
    seed = xwing_derive_seed(bytes.fromhex(case["ikmR"]))
    expect("hpke x-wing: derived private key", seed.hex() == case["skRm"])
    recipient = XWing(seed)
    expect("hpke x-wing: derived public key", recipient.public.hex() == case["pkRm"])
    secret = recipient.decapsulate(bytes.fromhex(case["enc"]))
    expect("hpke x-wing: shared secret", secret is not None and secret.hex() == case["shared_secret"])
    key, nonce = hpke_schedule(secret or b"", bytes.fromhex(case["info"]))
    expect("hpke x-wing: key schedule", (key.hex(), nonce.hex()) == (case["key"], case["base_nonce"]))
    for seq, encryption in enumerate(case["encryptions"]):
        seq_nonce = bytes(a ^ b for a, b in zip(nonce, seq.to_bytes(12, "big")))
        try:
            opened = ChaCha20Poly1305(key).decrypt(seq_nonce, bytes.fromhex(encryption["ct"]), bytes.fromhex(encryption["aad"]))
        except Exception:
            opened = b""
        expect(f"hpke x-wing: encryption {seq}", opened.hex() == encryption["pt"])
    for index, case in enumerate(json.loads((CRYPTO_VECTORS / "xwing.json").read_text())["cases"]):
        recipient = XWing(bytes.fromhex(case["sk"]))
        expect(f"x-wing {index}: public key", recipient.public.hex() == case["pk"])
        secret = recipient.decapsulate(bytes.fromhex(case["ct"]))
        expect(f"x-wing {index}: shared secret", secret is not None and secret.hex() == case["ss"])
    sealing = json.loads((CRYPTO_VECTORS / "sealing.json").read_text())
    for case in sealing["keys"]:
        expect(f"sealing: public key of {case['seed_hex'][:8]}",
               XWing(bytes.fromhex(case["seed_hex"])).public.hex() == case["public_hex"])
    seal = sealing["seal"]
    recipient = XWing(bytes.fromhex(seal["seed_hex"]))
    enc, ct, aad = bytes.fromhex(seal["enc_hex"]), bytes.fromhex(seal["ct_hex"]), bytes.fromhex(seal["aad_hex"])
    expect("sealing: seal opens", hpke_open_sealed(recipient, enc, ct, seal["info"].encode(), aad) == seal["plaintext_hex"])
    for index in (0, MLKEM_CT_LEN - 1, MLKEM_CT_LEN, XWING_ENC_LEN - 1):
        tampered = bytearray(enc)
        tampered[index] ^= 1
        expect(f"sealing: tampered encapsulated key byte {index} refused",
               hpke_open_sealed(recipient, bytes(tampered), ct, seal["info"].encode(), aad) == "")
    expect("sealing: all-zero x25519 share refused",
           recipient.decapsulate(enc[:MLKEM_CT_LEN] + bytes(32)) is None)
    recovery = json.loads((CRYPTO_VECTORS / "recovery-key.json").read_text())
    expect("recovery key: sealing public key",
           XWing(subkey(bytes.fromhex(recovery["key_hex"]), b"obsidian/v1/recovery-seal")).public.hex()
           == recovery["recovery_sealing_public_key_hex"])
    mlkem = json.loads((CRYPTO_VECTORS / "ml-kem-768.json").read_text())
    expect("ml-kem-768: keygen cases", len(mlkem["keygen"]) == 25)
    for index, case in enumerate(mlkem["keygen"]):
        key = MLKEM768PrivateKey.from_seed_bytes(bytes.fromhex(case["d"] + case["z"]))
        expect(f"ml-kem-768: keygen {index}", key.public_key().public_bytes_raw() == bytes.fromhex(case["ek"]))
    expect("ml-kem-768: encapsulation key check cases", len(mlkem["encapsulationKeyCheck"]) == 10)
    for case in mlkem["encapsulationKeyCheck"]:
        expect(f"ml-kem-768: encapsulation key check {case['tcId']}",
               mlkem_public_key_accepted(case["ek"]) == case["testPassed"])
    for case in mlkem["encapsulation"]:
        expect(f"ml-kem-768: encapsulation key {case['tcId']} accepted", mlkem_public_key_accepted(case["ek"]))


def mlkem_public_key_accepted(ek_hex):
    try:
        MLKEM768PublicKey.from_public_bytes(bytes.fromhex(ek_hex))
    except ValueError:
        return False
    return True


def hpke_open(seal, vectors):
    return hpke_open_raw(seal, vectors["blob_hex"], vectors["info"], vectors["aad_hex"])


SYNC_VECTORS = TOOLS.parent / "vectors" / "sync"


def b64url_decode(part):
    padded = part + "=" * ((4 - len(part) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def check_sync_request_proof():
    vectors = json.loads((SYNC_VECTORS / "request-proof.json").read_text())
    label = vectors["label"].encode()
    device_pub = raw(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["keys"]["device"]["seed_hex"])).public_key())
    expect("sync request-proof: device public key", device_pub.hex() == vectors["keys"]["device"]["public_hex"])
    other_pub = raw(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["keys"]["other"]["seed_hex"])).public_key())
    expect("sync request-proof: other public key", other_pub.hex() == vectors["keys"]["other"]["public_hex"])
    for case in vectors["cases"]:
        body = bytes.fromhex(case["body_cbor_hex"])
        sig = bytes.fromhex(case["signature_hex"])
        expect(f"sync request-proof: {case['name']}: signature", verifies(device_pub, sig, label + body))
    for failure in vectors["failures"]:
        if failure["error"] == "tampered":
            body_part, sig_part = failure["header"].split(".")
            body = b64url_decode(body_part)
            sig = b64url_decode(sig_part)
            expect(f"sync request-proof failure: {failure['name']}", not verifies(device_pub, sig, label + body))


def check_sync_recovery_proof():
    vectors = json.loads((SYNC_VECTORS / "recovery-proof.json").read_text())
    label = vectors["label"].encode()
    rk = bytes.fromhex(vectors["recovery_key_hex"])
    pub = raw(Ed25519PrivateKey.from_private_bytes(subkey(rk, b"obsidian/v1/recovery-sign")).public_key())
    expect("sync recovery-proof: recovery public key", pub.hex() == vectors["recovery_sign_public_hex"])
    expect("sync recovery-proof: recovery id", subkey(rk, b"obsidian/v1/recovery-id").hex() == vectors["recovery_id_hex"])
    other_pub = raw(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["other_key"]["seed_hex"])).public_key())
    expect("sync recovery-proof: other public key", other_pub.hex() == vectors["other_key"]["public_hex"])
    for case in vectors["cases"]:
        body = bytes.fromhex(case["body_cbor_hex"])
        sig = bytes.fromhex(case["signature_hex"])
        expect(f"sync recovery-proof: {case['name']}: signature", verifies(pub, sig, label + body))
    for failure in vectors["failures"]:
        if failure["error"] == "tampered":
            body_part, sig_part = failure["header"].split(".")
            body = b64url_decode(body_part)
            sig = b64url_decode(sig_part)
            expect(f"sync recovery-proof failure: {failure['name']}", not verifies(pub, sig, label + body))


def check_sync_pairing():
    vectors = json.loads((SYNC_VECTORS / "pairing.json").read_text())
    keys = vectors["keys"]
    dek = XWing(bytes.fromhex(keys["dek"]["seed_hex"]))
    other_dek = XWing(bytes.fromhex(keys["other_dek"]["seed_hex"]))
    dsk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["dsk"]["seed_hex"]))
    receipt = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["receipt"]["seed_hex"]))
    expect("sync pairing: dek public key", dek.public.hex() == keys["dek"]["public_hex"])
    expect("sync pairing: other_dek public key", other_dek.public.hex() == keys["other_dek"]["public_hex"])
    expect("sync pairing: dsk public key", raw(dsk.public_key()).hex() == keys["dsk"]["public_hex"])
    expect("sync pairing: receipt public key", raw(receipt.public_key()).hex() == keys["receipt"]["public_hex"])

    opened = hpke_open_raw(dek, vectors["sealed_hex"], vectors["info"], vectors["qr"]["aad_hex"])
    expect("sync pairing: hpke open matches payload", opened == vectors["payload"]["cbor_hex"])
    expect("sync pairing: wrong dek fails", hpke_open_raw(other_dek, vectors["sealed_hex"], vectors["info"], vectors["qr"]["aad_hex"]) == "")
    expect("sync pairing: offline aad fails", hpke_open_raw(dek, vectors["sealed_hex"], vectors["info"], vectors["offline_qr"]["aad_hex"]) == "")

    receipt_raw = decode(bytes.fromhex(vectors["payload"]["receipts_hex"][0]))
    expect(
        "sync pairing: embedded receipt verifies",
        verifies(raw(receipt.public_key()), receipt_raw["sig"], b"obsidian/v1/server-receipt" + receipt_raw["body"]),
    )


def check_ed25519_edge_cases():
    vectors = json.loads((SYNC_VECTORS / "ed25519-edge-cases.json").read_text())
    message = bytes.fromhex(vectors["message_hex"])
    control = vectors["control"]
    control_pub = raw(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(control["seed_hex"])).public_key())
    expect("ed25519 edge cases: control public key", control_pub.hex() == control["public_hex"])
    expect("ed25519 edge cases: control signature", verifies(control_pub, bytes.fromhex(control["signature_hex"]), message))

    p = (1 << 255) - 19
    l_order = (1 << 252) + 27742317777372353535851937790883648493
    d = (-121665 * pow(121666, p - 2, p)) % p
    i_const = pow(2, (p - 1) // 4, p)

    def ed_add(pt1, pt2):
        x1, y1 = pt1
        x2, y2 = pt2
        x1x2 = (x1 * x2) % p
        y1y2 = (y1 * y2) % p
        dxxyy = (d * x1x2 * y1y2) % p
        x3 = ((x1 * y2 + y1 * x2) * pow((1 + dxxyy) % p, p - 2, p)) % p
        y3 = ((y1y2 + x1x2) * pow((1 - dxxyy) % p, p - 2, p)) % p
        return (x3, y3)

    def ed_mul(pt, scalar):
        res = (0, 1)
        cur = pt
        while scalar > 0:
            if scalar & 1:
                res = ed_add(res, cur)
            cur = ed_add(cur, cur)
            scalar >>= 1
        return res

    def decode_point(raw_bytes):
        y = int.from_bytes(raw_bytes, "little") & ((1 << 255) - 1)
        sign = raw_bytes[31] >> 7
        if y >= p:
            return None
        y2 = (y * y) % p
        u = (y2 - 1) % p
        v = (d * y2 + 1) % p
        x2 = (u * pow(v, p - 2, p)) % p
        x = pow(x2, (p + 3) // 8, p)
        if (x * x - x2) % p != 0:
            x = (x * i_const) % p
        if (x * x - x2) % p != 0:
            return None
        if x == 0 and sign == 1:
            return None
        if (x & 1) != sign:
            x = (p - x) % p
        return (x, y)

    by = (4 * pow(5, p - 2, p)) % p
    bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202
    base_pt = (bx, by)
    identity = (0, 1)

    small_order_keys = set()
    for failure in vectors["failures"]:
        cat = failure["category"]
        name = f"ed25519 edge case: {failure['name']}"
        pub_bytes = bytes.fromhex(failure["public_hex"])
        sig_bytes = bytes.fromhex(failure["signature_hex"])
        r_bytes, s_bytes = sig_bytes[:32], sig_bytes[32:]
        s_int = int.from_bytes(s_bytes, "little")
        if cat == "small_order_public_key":
            pt = decode_point(pub_bytes)
            expect(name, pt is not None and ed_mul(pt, 8) == identity)
            small_order_keys.add(pub_bytes)
        elif cat == "small_order_r":
            r_pt = decode_point(r_bytes)
            expect(name, r_pt is not None and ed_mul(r_pt, 8) == identity and s_int < l_order)
        elif cat == "non_canonical_s":
            expect(name, s_int >= l_order)
        elif cat == "non_canonical_r":
            r_y = int.from_bytes(r_bytes, "little") & ((1 << 255) - 1)
            expect(name, r_y >= p)
        elif cat == "non_canonical_public_key":
            a_y = int.from_bytes(pub_bytes, "little") & ((1 << 255) - 1)
            expect(name, a_y >= p)
        elif cat == "torsion_public_key":
            a_pt = decode_point(pub_bytes)
            r_pt = decode_point(r_bytes)
            k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % l_order
            lhs = ed_mul(base_pt, s_int)
            rhs = ed_add(r_pt, ed_mul(a_pt, k))
            expect(name, a_pt is not None and r_pt is not None and s_int < l_order
                   and ed_mul(lhs, 8) == ed_mul(rhs, 8) and lhs != rhs)
        else:
            expect(name, False)
    expect("ed25519 edge cases: all 8 small-order public keys covered", len(small_order_keys) == 8)


def check_sync_api():
    vectors = json.loads((SYNC_VECTORS / "api.json").read_text())
    receipt_key = vectors["receipt_key"]
    pub = raw(
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(receipt_key["seed_hex"])).public_key()
    )
    expect("sync api: receipt public key", pub.hex() == receipt_key["public_hex"])
    receipt_raw = decode(bytes.fromhex(vectors["sample_receipt_hex"]))
    expect(
        "sync api: sample receipt verifies",
        verifies(pub, receipt_raw["sig"], b"obsidian/v1/server-receipt" + receipt_raw["body"]),
    )
    for message in vectors["messages"]:
        if message["type"] == "server_info":
            expect(
                f"sync api: {message['name']}: receipt_key matches",
                message["fields"]["receipt_key_hex"] == pub.hex(),
            )


HOSTED_TOKEN_FIELDS = {"v", "act", "aud", "exp", "iat", "jti", "kid", "mfa", "sub", "kind", "auth_time"}


def open_hosted_token(token, label, keys, audience, now):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
        return None
    body, signature = (check_vectors.decode_b64url_nopad(part) for part in token.split("."))
    if not check_vectors.is_canonical(body):
        return None
    claims = decode(body)
    if set(claims) != HOSTED_TOKEN_FIELDS or not isinstance(claims["mfa"], bool):
        return None
    if [type(claims[name]) for name in ("sub", "jti", "kid")] != [bytes] * 3:
        return None
    if [len(claims[name]) for name in ("sub", "jti", "kid")] != [16, 16, 8]:
        return None
    if claims["kid"] not in keys or not verifies(keys[claims["kid"]], signature, label + body):
        return None
    start, end, signed_in = claims["iat"], claims["exp"], claims["auth_time"]
    accepted = (
        claims["v"] == 1
        and claims["kind"] == "obsidian-identity"
        and claims["act"] in ("enter", "confirm")
        and claims["aud"] == audience
        and signed_in <= start < end <= start + 300
        and start <= now + 60
        and now <= end + 60
        and (claims["act"] == "enter" or now - signed_in <= 600)
    )
    return claims if accepted else None


def check_hosted_tokens():
    vectors = json.loads((TOOLS.parent / "vectors" / "identity" / "hosted-token.json").read_text())
    label = vectors["label"].encode()
    expect("hosted token: label", label == b"obsidian/v1/hosted-identity")
    signing = {}
    for name, key in vectors["keys"].items():
        signing[name] = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key["seed_hex"]))
        public = raw(signing[name].public_key())
        expect(f"hosted token: {name} public key", public.hex() == key["public_hex"])
        expect(f"hosted token: {name} kid", hashlib.sha256(public).digest()[:8].hex() == key["kid_hex"])
    trusted = {
        bytes.fromhex(vectors["keys"][name]["kid_hex"]): bytes.fromhex(vectors["keys"][name]["public_hex"])
        for name in vectors["trusted"]
    }
    expect("hosted token: has cases", vectors["valid"] and len(vectors["refused"]) > 20)
    for case in vectors["valid"]:
        name = f"hosted token: {case['name']}"
        claims = {
            field.removesuffix("_hex"): bytes.fromhex(value) if field.endswith("_hex") else value
            for field, value in case["claims"].items()
        }
        body = check_vectors.encode(claims)
        signature = signing[case["key"]].sign(label + body)
        expect(f"{name}: body", body.hex() == case["body_hex"])
        expect(f"{name}: signature", signature.hex() == case["signature_hex"])
        token = f"{check_vectors.b64url_nopad(body)}.{check_vectors.b64url_nopad(signature)}"
        expect(f"{name}: token", token == case["token"])
        opened = open_hosted_token(token, label, trusted, vectors["audience"], case["now"])
        expect(f"{name}: accepted", opened == claims)
    for case in vectors["refused"]:
        try:
            opened = open_hosted_token(case["token"], label, trusted, vectors["audience"], case["now"])
        except (ValueError, KeyError, TypeError, IndexError):
            opened = None
        expect(f"hosted token: {case['name']} refused", opened is None)


KEYS = TOOLS.parent / "vectors" / "keys"


def load_keys(name):
    return json.loads((KEYS / name).read_text())


def hchacha20(key, nonce16):
    block = Cipher(algorithms.ChaCha20(key, nonce16), mode=None).encryptor().update(bytes(64))
    words = [int.from_bytes(block[at:at + 4], "little") for at in range(0, 64, 4)]
    initial = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    initial += [int.from_bytes(key[at:at + 4], "little") for at in range(0, 32, 4)]
    initial += [int.from_bytes(nonce16[at:at + 4], "little") for at in range(0, 16, 4)]
    rounds = [(word - start) % (1 << 32) for word, start in zip(words, initial)]
    return b"".join(word.to_bytes(4, "little") for word in rounds[0:4] + rounds[12:16])


def xchacha_open(key, nonce, ciphertext, aad):
    try:
        return ChaCha20Poly1305(hchacha20(key, nonce[:16])).decrypt(bytes(4) + nonce[16:], ciphertext, aad)
    except Exception:
        return None


def check_import_export():
    vectors = json.loads((TOOLS.parent / "vectors" / "import" / "obsidian-export.json").read_text())
    password = unicodedata.normalize("NFKC", vectors["password"]).encode()
    key = Argon2id(salt=bytes.fromhex(vectors["salt_hex"]), length=32,
                   iterations=vectors["argon2_iterations"], lanes=vectors["argon2_parallelism"],
                   memory_cost=vectors["argon2_memory_kib"]).derive(password)
    expect("export: argon2id password key", key == bytes.fromhex(vectors["password_key_hex"]))
    export_key = subkey(key, vectors["label"].encode())
    expect("export: export key", export_key == bytes.fromhex(vectors["export_key_hex"]))
    nonce = bytes.fromhex(vectors["nonce_hex"])
    ct = bytes.fromhex(vectors["ct_hex"])
    aad = bytes.fromhex(vectors["aad_hex"])
    payload = bytes.fromhex(vectors["payload_hex"])
    expect("export: payload opens", xchacha_open(export_key, nonce, ct, aad) == payload)
    expect("export: wrong aad refused", xchacha_open(export_key, nonce, ct, aad + b"\x00") is None)
    wrong = Argon2id(salt=bytes.fromhex(vectors["salt_hex"]), length=32,
                     iterations=vectors["argon2_iterations"], lanes=vectors["argon2_parallelism"],
                     memory_cost=vectors["argon2_memory_kib"]).derive(password + b"!")
    expect("export: wrong password refused", xchacha_open(subkey(wrong, vectors["label"].encode()), nonce, ct, aad) is None)


def check_keys():
    identities = load_keys("identity.json")
    for name in ("alice", "bob"):
        keys = identities[name]
        uek = XWing(bytes.fromhex(keys["uek_seed_hex"]))
        ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"]))
        expect(f"keys identity: {name}: uek", uek.public.hex() == keys["uek_pub_hex"])
        expect(f"keys identity: {name}: ask", raw(ask.public_key()).hex() == keys["ask_pub_hex"])
    directory = load_keys("directory.json")
    first, rotated = directory["first"], directory["rotated"]
    pins = directory["suite_pin"]
    for name, case in (("first", first), ("rotated", rotated),
                       *((name, pins[name]) for name in ("raised", "kept", "lowered"))):
        entry = decode(bytes.fromhex(case["entry_hex"]))
        body = bytes.fromhex(case["body_hex"])
        expect(f"keys directory: {name}: signature",
               verifies(bytes.fromhex(case["keys"]["ask_pub_hex"]), entry["sig"],
                        directory["label"].encode() + body))
    expect("keys directory: continuity signed by the previous key",
           verifies(bytes.fromhex(first["keys"]["ask_pub_hex"]),
                    decode(bytes.fromhex(rotated["entry_hex"]))["cont"],
                    directory["continuity_label"].encode() + bytes.fromhex(rotated["body_hex"])))
    for name, signer in (("raised", first), ("kept", pins["raised"]), ("lowered", pins["raised"])):
        expect(f"keys directory: {name}: continuity signed by the previous key",
               verifies(bytes.fromhex(signer["keys"]["ask_pub_hex"]),
                        decode(bytes.fromhex(pins[name]["entry_hex"]))["cont"],
                        directory["continuity_label"].encode() + bytes.fromhex(pins[name]["body_hex"])))
    share = load_keys("share.json")
    grant = decode(bytes.fromhex(share["grant_hex"]))
    expect("keys share: signature by the sender",
           verifies(bytes.fromhex(identities["alice"]["ask_pub_hex"]), grant["sig"],
                    share["label"].encode() + bytes.fromhex(share["body_hex"])))
    bob = XWing(bytes.fromhex(identities["bob"]["uek_seed_hex"]))
    expect("keys share: HPKE opens to the vault key",
           hpke_open_raw(bob, share["grant_hex"], share["label"], share["aad_hex"]) == share["vault_key_hex"])
    alice = XWing(bytes.fromhex(identities["alice"]["uek_seed_hex"]))
    expect("keys share: HPKE refuses another recipient",
           hpke_open_raw(alice, share["grant_hex"], share["label"], share["aad_hex"]) == "")
    membership = load_keys("membership.json")
    members = membership["members"]
    for name in ("alice", "bob", "carol"):
        ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(members[name]["ask_seed_hex"]))
        expect(f"keys membership: {name}: ask", raw(ask.public_key()).hex() == members[name]["ask_pub_hex"])
    for case in membership["chain"] + [refused["entry"] for refused in membership["refused"]]:
        entry = decode(bytes.fromhex(case["entry_hex"]))
        expect(f"keys membership: {case['name']}: signature by the issuer",
               verifies(bytes.fromhex(members[case["issuer"]]["ask_pub_hex"]), entry["sig"],
                        membership["label"].encode() + bytes.fromhex(case["body_hex"])))
    history = membership["history"]
    history_members = {**members, **history["members"]}
    for name, keys in history["members"].items():
        ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"]))
        expect(f"keys membership history: {name}: ask", raw(ask.public_key()).hex() == keys["ask_pub_hex"])
    for case in history["chain"] + [refused["entry"] for refused in history["refused"]]:
        entry = decode(bytes.fromhex(case["entry_hex"]))
        signer = case.get("signer", case["issuer"])
        expect(f"keys membership history: {case['name']}: signature by the signing key",
               verifies(bytes.fromhex(history_members[signer]["ask_pub_hex"]), entry["sig"],
                        membership["label"].encode() + bytes.fromhex(case["body_hex"])))
    service_account = load_keys("service-account.json")
    sa_ids = service_account["identities"]
    for name in ("issuer", "service", "other"):
        keys = sa_ids[name]
        uek = XWing(bytes.fromhex(keys["uek_seed_hex"]))
        ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"]))
        expect(f"keys service account: {name}: uek", uek.public.hex() == keys["uek_pub_hex"])
        expect(f"keys service account: {name}: ask", raw(ask.public_key()).hex() == keys["ask_pub_hex"])
    sa_label = service_account["label"].encode()
    sa_issuer_pub = bytes.fromhex(sa_ids["issuer"]["ask_pub_hex"])
    sa_other_pub = bytes.fromhex(sa_ids["other"]["ask_pub_hex"])
    sa_grant = decode(bytes.fromhex(service_account["grant"]["grant_hex"]))
    sa_body = bytes.fromhex(service_account["grant"]["body_hex"])
    expect("keys service account: signature by the issuer",
           verifies(sa_issuer_pub, sa_grant["sig"], sa_label + sa_body))
    expect("keys service account: signature refuses another issuer",
           not verifies(sa_other_pub, sa_grant["sig"], sa_label + sa_body))
    for case in service_account["refused"]:
        if "signed" in case:
            entry = decode(bytes.fromhex(case["grant_hex"]))
            expect(f"keys service account refused: {case['name']}: signature",
                   verifies(sa_issuer_pub, entry["sig"], sa_label + bytes.fromhex(case["body_hex"])) == case["signed"])
    service_write = load_keys("service-write.json")
    sw_write = decode(bytes.fromhex(service_write["write"]["write_hex"]))
    sw_message = service_write["label"].encode() + bytes.fromhex(service_write["write"]["body_hex"])
    for name, valid in (("service", True), ("issuer", False)):
        expect(f"keys service write: signature by the {name}",
               verifies(bytes.fromhex(service_write["identities"][name]["ask_pub_hex"]),
                        sw_write["sig"], sw_message) == valid)
    emergency = load_keys("emergency.json")
    em_ids = emergency["identities"]
    for name in ("owner", "contact", "other"):
        keys = em_ids[name]
        uek = XWing(bytes.fromhex(keys["uek_seed_hex"]))
        ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"]))
        expect(f"keys emergency: {name}: uek", uek.public.hex() == keys["uek_pub_hex"])
        expect(f"keys emergency: {name}: ask", raw(ask.public_key()).hex() == keys["ask_pub_hex"])
    em_label = emergency["label"].encode()
    em_owner_pub = bytes.fromhex(em_ids["owner"]["ask_pub_hex"])
    em_other_pub = bytes.fromhex(em_ids["other"]["ask_pub_hex"])
    em_grant = decode(bytes.fromhex(emergency["grant"]["grant_hex"]))
    em_body = bytes.fromhex(emergency["grant"]["body_hex"])
    expect("keys emergency: signature by the owner",
           verifies(em_owner_pub, em_grant["sig"], em_label + em_body))
    expect("keys emergency: signature refuses another owner",
           not verifies(em_other_pub, em_grant["sig"], em_label + em_body))
    em_contact = XWing(bytes.fromhex(em_ids["contact"]["uek_seed_hex"]))
    em_owner_uek = XWing(bytes.fromhex(em_ids["owner"]["uek_seed_hex"]))
    em_other_uek = XWing(bytes.fromhex(em_ids["other"]["uek_seed_hex"]))
    for index, (wire_vault, expected) in enumerate(zip(em_grant["vaults"], emergency["grant"]["vaults"])):
        aad = bytes.fromhex(expected["aad_hex"])
        expect(f"keys emergency: vault {index}: HPKE opens to the vault key",
               hpke_open_sealed(em_contact, wire_vault["enc"], wire_vault["ct"], em_label, aad) == expected["vault_key_hex"])
        expect(f"keys emergency: vault {index}: HPKE refuses owner",
               hpke_open_sealed(em_owner_uek, wire_vault["enc"], wire_vault["ct"], em_label, aad) == "")
        expect(f"keys emergency: vault {index}: HPKE refuses another contact",
               hpke_open_sealed(em_other_uek, wire_vault["enc"], wire_vault["ct"], em_label, aad) == "")
    for case in emergency["refused"]:
        if "signed" in case:
            entry = decode(bytes.fromhex(case["grant_hex"]))
            expect(f"keys emergency refused: {case['name']}: signature",
                   verifies(em_owner_pub, entry["sig"], em_label + bytes.fromhex(case["body_hex"])) == case["signed"])
            if case["error"] == "decrypt":
                first = entry["vaults"][0]
                aad = check_vectors.emergency_aad(entry, first["vault"], first["epoch"], emergency["label"])
                expect(f"keys emergency refused: {case['name']}: HPKE decrypt fails",
                       hpke_open_sealed(em_contact, first["enc"], first["ct"], em_label, aad) == "")
    vault = load_keys("vault-keys.json")
    chain = [
        ("vault_key", vault["user_key_hex"], "obsidian/v1/key-wrap", vault["vault_key_hex"]),
        ("item_key", vault["vault_key_hex"], "obsidian/v1/key-wrap", vault["item_key_hex"]),
    ]
    for name, wrapping, label, expected in chain:
        case = vault[name]
        wrapped = decode(bytes.fromhex(case["wrapped_hex"]))
        opened = xchacha_open(subkey(bytes.fromhex(wrapping), label.encode()), wrapped["nonce"], wrapped["ct"],
                              bytes.fromhex(case["aad_hex"]))
        expect(f"keys vault: {name}: XChaCha20-Poly1305 opens", opened is not None and opened.hex() == expected)
    record = vault["record"]
    sealed = decode(bytes.fromhex(record["record_hex"]))
    padded = xchacha_open(subkey(bytes.fromhex(vault["item_key_hex"]), b"obsidian/v1/item"), sealed["nonce"],
                          sealed["ct"], bytes.fromhex(record["aad_hex"]))
    plaintext = bytes.fromhex(record["plaintext_hex"])
    expect("keys vault: record opens and unpads",
           padded is not None and padded.rstrip(b"\x00") == plaintext + b"\x80" and len(padded) % 256 == 0)
    expect("keys vault: record refuses another version",
           xchacha_open(subkey(bytes.fromhex(vault["item_key_hex"]), b"obsidian/v1/item"), sealed["nonce"],
                        sealed["ct"], bytes.fromhex(record["aad_hex"])[:-1] + b"\x03") is None)


def org_recovery_aad(entry, label):
    aad = {key: value for key, value in entry.items() if key not in ("ct", "enc", "sig", "sig_alg")}
    return check_vectors.encode({**aad, "label": label})


def check_keys_org_recovery():
    vectors = load_keys("org-recovery.json")
    ids = vectors["identities"]
    for name in ("member", "other"):
        keys = ids[name]
        uek = XWing(bytes.fromhex(keys["uek_seed_hex"]))
        ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"]))
        expect(f"keys org recovery: {name}: uek", uek.public.hex() == keys["uek_pub_hex"])
        expect(f"keys org recovery: {name}: ask", raw(ask.public_key()).hex() == keys["ask_pub_hex"])
    orks = {name: XWing(bytes.fromhex(ork["seed_hex"])) for name, ork in vectors["orks"].items()}
    for name, ork in vectors["orks"].items():
        expect(f"keys org recovery: {name}: ork public", orks[name].public.hex() == ork["public_hex"])
    member_pub = bytes.fromhex(ids["member"]["ask_pub_hex"])
    other_pub = bytes.fromhex(ids["other"]["ask_pub_hex"])
    member_uek = XWing(bytes.fromhex(ids["member"]["uek_seed_hex"]))
    stored = vectors["enrolment"]
    enrolment_label = vectors["enrolment_label"].encode()
    revocation_label = vectors["revocation_label"].encode()
    entry = decode(bytes.fromhex(stored["raw_hex"]))
    body = bytes.fromhex(stored["body_hex"])
    expect("keys org recovery: enrolment signed by the member",
           verifies(member_pub, entry["sig"], enrolment_label + body))
    expect("keys org recovery: enrolment refuses another member",
           not verifies(other_pub, entry["sig"], enrolment_label + body))
    expect("keys org recovery: enrolment signature is bound to its label",
           not verifies(member_pub, entry["sig"], revocation_label + body))
    aad = bytes.fromhex(stored["aad_hex"])
    expect("keys org recovery: aad rebuilds from the enrolment",
           org_recovery_aad(entry, vectors["enrolment_label"]) == aad)
    expect("keys org recovery: HPKE opens to the user key",
           hpke_open_sealed(orks["ork"], entry["enc"], entry["ct"], enrolment_label, aad) == stored["user_key_hex"])
    expect("keys org recovery: HPKE refuses another recovery key",
           hpke_open_sealed(orks["other"], entry["enc"], entry["ct"], enrolment_label, aad) == "")
    expect("keys org recovery: HPKE refuses the member's own key",
           hpke_open_sealed(member_uek, entry["enc"], entry["ct"], enrolment_label, aad) == "")
    revocation = decode(bytes.fromhex(vectors["revocation"]["raw_hex"]))
    revocation_body = bytes.fromhex(vectors["revocation"]["body_hex"])
    expect("keys org recovery: revocation signed by the member",
           verifies(member_pub, revocation["sig"], revocation_label + revocation_body))
    expect("keys org recovery: revocation refuses another member",
           not verifies(other_pub, revocation["sig"], revocation_label + revocation_body))
    for cases, label in ((vectors["refused_enrolments"], enrolment_label),
                         (vectors["refused_revocations"], revocation_label)):
        for case in cases:
            if "signed" not in case:
                continue
            entry = decode(bytes.fromhex(case["raw_hex"]))
            expect(f"keys org recovery refused: {case['name']}: signature",
                   verifies(member_pub, entry["sig"], label + bytes.fromhex(case["body_hex"])) == case["signed"])
            if case["error"] == "decrypt":
                expect(f"keys org recovery refused: {case['name']}: HPKE decrypt fails",
                       hpke_open_sealed(orks["ork"], entry["enc"], entry["ct"], enrolment_label,
                                        org_recovery_aad(entry, vectors["enrolment_label"])) == "")


def check_keys_org_recovery_key():
    vectors = load_keys("org-recovery-key.json")
    label = vectors["label"].encode()
    publics = {}
    for name, keys in vectors["identities"].items():
        ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"]))
        publics[name] = raw(ask.public_key())
        expect(f"keys org recovery key: {name}: ask", publics[name].hex() == keys["ask_pub_hex"])
    for name, stored in vectors["statements"].items():
        sig, body = decode(bytes.fromhex(stored["raw_hex"]))["sig"], bytes.fromhex(stored["body_hex"])
        expect(f"keys org recovery key: {name}: signed by the owner", verifies(publics["owner"], sig, label + body))
        expect(f"keys org recovery key: {name}: refuses another account",
               not verifies(publics["other"], sig, label + body))
        expect(f"keys org recovery key: {name}: bound to its label", not verifies(publics["owner"], sig, body))
    for case in vectors["refused"]:
        sig = decode(bytes.fromhex(case["raw_hex"])).get("sig") if "signed" in case else None
        if sig is not None:
            expect(f"keys org recovery key refused: {case['name']}: signature",
                   verifies(publics["owner"], sig, label + bytes.fromhex(case["body_hex"])) == case["signed"])


def check_keys_org_owner():
    vectors = load_keys("org-owner.json")
    labels = {name: vectors[f"{name}_label"].encode()
              for name in ("continuity", "directory", "genesis", "policy", "statement")}
    publics = {}
    for name, keys in vectors["identities"].items():
        publics[name] = raw(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"])).public_key())
        expect(f"keys org owner: {name}: ask", publics[name].hex() == keys["ask_pub_hex"])

    def signed(encoded, label, public, field="sig"):
        fields = decode(encoded)
        body = check_vectors.encode({key: value for key, value in fields.items() if key not in ("sig", "cont")})
        return verifies(public, fields[field], labels[label] + body)

    def linked(roster):
        fields = decode(roster)
        chain = [fields["owner"], *fields.get("handovers", [])]
        asks = [decode(entry)["ask"] for entry in chain]
        own = all(signed(entry, "directory", ask) for entry, ask in zip(chain, asks))
        links = [("cont" in decode(entry)) and signed(entry, "continuity", ask, "cont")
                 for entry, ask in zip(chain[1:], asks)]
        return own, all(links)

    for at, state in enumerate(vectors["published"]):
        owner, roster = publics[state["owner"]], bytes.fromhex(state["roster_hex"])
        expect(f"keys org owner: published {at}: chain", linked(roster) == (True, True))
        expect(f"keys org owner: published {at}: genesis",
               signed(decode(roster)["genesis"], "genesis", publics["first"]))
        for kind, label in (("policy_hex", "policy"), ("statement_hex", "statement")):
            encoded = bytes.fromhex(state[kind])
            expect(f"keys org owner: published {at}: {label}", signed(encoded, label, owner))
            for name, public in publics.items():
                expect(f"keys org owner: published {at}: {label} not by {name}",
                       name == state["owner"] or not signed(encoded, label, public))
    for case in vectors["refused_rosters"]:
        own, links = linked(bytes.fromhex(case["raw_hex"]))
        expect(f"keys org owner refused: {case['name']}: own signatures", own)
        broken = case["name"] in ("a key left out", "another account", "first entry listed again") \
            or case["name"].startswith("link signed")
        expect(f"keys org owner refused: {case['name']}: links", links != broken)
    for case in vectors["accepted_handovers"] + vectors["refused_handovers"]:
        handover = decode(bytes.fromhex(case["raw_hex"]))
        for field, label in (("policy", "policy"), ("recovery_key", "statement")):
            if field in handover:
                by_old = case["name"] == f"{field.replace('_', ' ')} signed by the replaced key"
                public = publics["first"] if by_old else decode(handover["entry"])["ask"]
                expect(f"keys org owner: {case['name']}: {label} signature",
                       signed(handover[field], label, public))
    for label, case in vectors["refused_after"].items():
        expect(f"keys org owner: late {label} is really signed by the replaced key",
               signed(bytes.fromhex(case["raw_hex"]), label, publics["first"]))


def check_keys_org_owner_restart():
    vectors = load_keys("org-owner-restart.json")
    label = vectors["label"].encode()
    publics = {name: raw(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask_seed_hex"])).public_key())
               for name, keys in vectors["identities"].items()}
    prefix = "keys org owner restart"

    def signed(statement, public, with_label=label):
        fields = decode(statement)
        body = check_vectors.encode({key: value for key, value in fields.items() if key != "sig"})
        return verifies(public, fields["sig"], with_label + body)

    genuine = decode(bytes.fromhex(vectors["restart"]["raw_hex"]))["restart"]
    for name, public in publics.items():
        expect(f"{prefix}: signed by the new key only ({name})", signed(genuine, public) == (name == "second"))
    expect(f"{prefix}: bound to its label", not signed(genuine, publics["second"], b""))
    others = {"signed by another key": "other", "signed by the replaced key": "first",
              "restart signed by the replaced key": "first"}
    for case in vectors["refused_restarts"]:
        statement = decode(bytes.fromhex(case["raw_hex"]))["restart"]
        expect(f"{prefix} refused: {case['name']}: signature",
               signed(statement, publics["second"]) == (case["error"] != "signature"))
        if case["name"] in others:
            expect(f"{prefix} refused: {case['name']}: really by that key",
                   signed(statement, publics[others[case["name"]]]))
    for case in vectors["refused_rosters"]:
        for section in decode(bytes.fromhex(case["raw_hex"]))["restarts"]:
            expect(f"{prefix} refused: {case['name']}: statement signature",
                   signed(section["restart"], publics[others.get(case["name"], "second")]))


def xchacha_seal(key, nonce, plaintext, aad):
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])).encrypt(bytes(4) + nonce[16:], plaintext, aad)


def check_share_links():
    vectors = json.loads((VECTORS / "share-link.json").read_text())
    ident, aad = bytes.fromhex(vectors["id_hex"]), bytes.fromhex(vectors["aad_hex"])
    passcode = vectors["passcode"]
    stretched = Argon2id(salt=ident, length=32, iterations=passcode["argon2_iterations"],
                         lanes=passcode["argon2_parallelism"],
                         memory_cost=passcode["argon2_memory_kib"]).derive(bytes.fromhex(passcode["normalized_hex"]))
    expect("share link: stretched passcode", stretched.hex() == passcode["stretched_hex"])
    plain, protected = (bytes.fromhex(keys["sealing_key_hex"]) for keys in (vectors, passcode))
    for case in vectors["cases"]:
        key, other = (protected, plain) if case["passcode"] else (plain, protected)
        sealed = decode(bytes.fromhex(case["sealed_hex"]))
        opened = xchacha_open(key, sealed["nonce"], sealed["ct"], aad)
        expect(f"share link {case['name']}: opens",
               opened is not None and opened.rstrip(b"\x00") == bytes.fromhex(case["content_hex"]) + b"\x80")
        expect(f"share link {case['name']}: other key refused",
               xchacha_open(other, sealed["nonce"], sealed["ct"], aad) is None)
        moved = check_vectors.encode({**decode(aad), "id": bytes(16)})
        expect(f"share link {case['name']}: other id refused",
               xchacha_open(key, sealed["nonce"], sealed["ct"], moved) is None)


def check_attachment_stream():
    vectors = json.loads((VECTORS / "attachment.json").read_text())
    chunk = vectors["chunk_len"]
    key = subkey(bytes.fromhex(vectors["key_hex"]), vectors["label"].encode())
    prefix = bytes.fromhex(vectors["nonce_prefix_hex"])
    for case in vectors["cases"]:
        name, size, chunks = case["name"], case["size"], case["chunks"]
        aad = bytes.fromhex(case["aad_hex"])
        padded = bytes(index % 251 for index in range(size)) + b"\x80"
        padded += bytes(chunks * chunk - len(padded))
        nonce = lambda index, last: prefix + index.to_bytes(4, "big") + bytes([last])
        whole = hashlib.sha256()
        sealed = []
        for index in range(chunks):
            ct = xchacha_seal(key, nonce(index, index == chunks - 1), padded[index * chunk:(index + 1) * chunk], aad)
            sealed.append(ct)
            whole.update(ct)
            expect(f"attachment {name}: chunk {index} ciphertext",
                   hashlib.sha256(ct).hexdigest() == case["chunk_sha256_hex"][index]
                   and ct[-16:].hex() == case["tags_hex"][index])
        expect(f"attachment {name}: whole stream", whole.hexdigest() == case["sealed_sha256_hex"])
        last = chunks - 1
        expect(f"attachment {name}: the last chunk refuses the middle flag",
               xchacha_open(key, nonce(last, False), sealed[last], aad) is None)
        expect(f"attachment {name}: a chunk refuses another position",
               xchacha_open(key, nonce(last + 1, True), sealed[last], aad) is None)
        expect(f"attachment {name}: a chunk refuses another chunk count",
               xchacha_open(key, nonce(last, True), sealed[last], check_vectors.encode(
                   {**decode(aad), "chunks": chunks + 1})) is None)


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def refuses(call, *arguments):
    try:
        call(*arguments)
        return False
    except ValueError:
        return True


def check_passkeys():
    vectors = json.loads((VECTORS.parent / "passkey" / "webauthn.json").read_text())
    unhex = lambda name: bytes.fromhex(vectors[name])
    credential_id, handle = unhex("credential_id_hex"), unhex("user_handle_hex")
    challenges = {"webauthn.create": unhex("create_challenge_hex"), "webauthn.get": unhex("get_challenge_hex")}
    android = "android:apk-key-hash:" + b64url_encode(unhex("android_certificate_sha256_hex"))
    private = ec.derive_private_key(int.from_bytes(unhex("private_key_scalar_hex"), "big"), ec.SECP256R1())
    public_der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    for case in vectors["ceremonies"]:
        name, verified = f"passkey {case['name']}", case["user_verified"]
        registration, assertion = case["registration"], case["assertion"]
        origin = android if "android" in name else "https://login.example.com:8443"
        for kind, text in (("webauthn.create", registration["client_data_json"]),
                           ("webauthn.get", assertion["client_data_json"])):
            expected = {"type": kind, "challenge": b64url_encode(challenges[kind]), "origin": origin,
                        "crossOrigin": "cross-origin" in name}
            if expected["crossOrigin"]:
                expected["topOrigin"] = "https://shop.example.net"
            expect(f"{name}: {kind} client data", text == json.dumps(expected, separators=(",", ":")))
        server = Fido2Server(PublicKeyCredentialRpEntity(id=vectors["rp_id"], name="Example"),
                             verify_origin=lambda seen, origin=origin: seen == origin)
        required = "required" if verified else "discouraged"
        _, create_state = server.register_begin({"id": handle, "name": "mara"}, user_verification=required,
                                                challenge=challenges["webauthn.create"])
        attestation = bytes.fromhex(registration["attestation_object_hex"])
        registered = server.register_complete(create_state, {
            "id": b64url_encode(credential_id), "rawId": b64url_encode(credential_id), "type": "public-key",
            "response": {"clientDataJSON": b64url_encode(registration["client_data_json"].encode()),
                         "attestationObject": b64url_encode(attestation)}})
        credential = registered.credential_data
        flags = AuthenticatorData.FLAG
        person = flags.UP | (flags.UV if verified else 0)
        expect(f"{name}: attestation is none", b"\x63fmt\x64none\x67attStmt\xa0" in attestation)
        expect(f"{name}: registration flags", registered.flags == person | flags.BE | flags.AT)
        expect(f"{name}: registration authenticator data",
               bytes(registered).hex() == registration["authenticator_data_hex"])
        expect(f"{name}: AAGUID", bytes(credential.aaguid).hex() == vectors["aaguid_hex"])
        expect(f"{name}: credential id", credential.credential_id == credential_id)
        expect(f"{name}: public key", credential.public_key == ES256.from_cryptography_key(private.public_key())
               and registration["public_key_der_hex"] == public_der.hex())
        stored = {field["name"]: field["value"] for field in decode(bytes.fromhex(case["item_hex"]))["fields"]}
        key = serialization.load_der_private_key(b64url_decode(stored.pop("private-key")), None)
        expect(f"{name}: stored private key", key.private_numbers() == private.private_numbers())
        expect(f"{name}: stored fields", stored == {
            "relying-party": vectors["rp_id"], "username": "mara@example.com",
            "user-handle": b64url_encode(handle), "credential-id": b64url_encode(credential_id)})
        _, get_state = server.authenticate_begin([credential], user_verification=required,
                                                 challenge=challenges["webauthn.get"])
        data, signature = (bytes.fromhex(assertion[part]) for part in ("authenticator_data_hex", "signature_hex"))

        def authenticate(state, signed):
            server.authenticate_complete(state, [credential], {
                "id": b64url_encode(credential_id), "rawId": b64url_encode(credential_id), "type": "public-key",
                "response": {"clientDataJSON": b64url_encode(assertion["client_data_json"].encode()),
                             "authenticatorData": b64url_encode(signed), "signature": b64url_encode(signature)}})

        authenticate(get_state, data)
        opened = AuthenticatorData(data)
        expect(f"{name}: assertion flags",
               opened.flags == person | flags.BE | (flags.BS if case["backed_up"] else 0))
        expect(f"{name}: no counter", registered.counter == 0 and opened.counter == 0)
        expect(f"{name}: changed flags refused",
               refuses(authenticate, get_state, data[:32] + bytes([data[32] ^ 0x10]) + data[33:]))
        expect(f"{name}: another challenge refused", refuses(authenticate, create_state, data))
    compared = 0
    for case in vectors["origins"]:
        origin, rp_id = case["origin"], case["rp_id"]
        if case["registrable_domain"] and rp_id.islower() and re.fullmatch(r"https://[a-z.-]+[a-z](:[1-9]\d*)?", origin):
            compared += 1
            expect(f"passkey origin {origin} for {rp_id}", verify_rp_id(rp_id, origin) == case["allowed"])
    expect("passkey origins compared", compared == 10)


def chunk_parts(manifest, index, count):
    fields = decode(manifest)
    key = subkey(fields["key"], b"obsidian/v1/attachment")
    nonce = fields["nonce"] + index.to_bytes(4, "big") + bytes([index == count - 1])
    return key, nonce, check_vectors.chunk_aad(fields, count)


def seal_chunks(manifest, contents):
    count = len(contents) // 65536 + 1
    padded = contents + b"\x80"
    padded += bytes(count * 65536 - len(padded))
    sealed = []
    for index in range(count):
        key, nonce, aad = chunk_parts(manifest, index, count)
        sealed.append(xchacha_seal(key, nonce, padded[index * 65536:(index + 1) * 65536], aad))
    return sealed


def open_chunks(manifest, body):
    size = decode(manifest)["size"]
    count = size // 65536 + 1
    if len(body) != count * 65552:
        return None
    padded = b""
    for index in range(count):
        key, nonce, aad = chunk_parts(manifest, index, count)
        opened = xchacha_open(key, nonce, body[index * 65552:(index + 1) * 65552], aad)
        if opened is None:
            return None
        padded += opened
    contents = padded[:size]
    if padded[size:] != b"\x80" + bytes(len(padded) - size - 1):
        return None
    return contents if hashlib.sha256(contents).digest() == decode(manifest)["sha256"] else None


def check_chunked(name, vectors, key, contents):
    header = bytes.fromhex(vectors["header_hex"])
    fields = decode(header)
    manifest = bytes.fromhex(vectors["manifest_hex"])
    aad = bytes.fromhex(vectors["aad_hex"])
    expect(f"{name}: header opens to the manifest", xchacha_open(key, fields["nonce"], fields["ct"], aad) == manifest)
    sealed = seal_chunks(manifest, contents)
    expect(f"{name}: chunks", [hashlib.sha256(chunk).hexdigest() for chunk in sealed] == vectors["chunk_sha256_hex"])
    body = b"".join(sealed)
    expect(f"{name}: file", hashlib.sha256(header + body).hexdigest() == vectors["file_sha256_hex"])
    expect(f"{name}: chunks open", open_chunks(manifest, body) == contents)
    foreign = seal_chunks(check_vectors.encode({**decode(manifest), "id": bytes(16)}), contents)
    refused = {
        "last chunk dropped": sealed[:-1],
        "last chunk repeated": sealed + sealed[-1:],
        "trailing byte": sealed + [b"\x00"],
        "cut inside a chunk": [body[:-1]],
        "chunk of another file": foreign[:1] + sealed[1:],
    }
    if len(sealed) > 1:
        refused["chunks swapped"] = [sealed[1], sealed[0], *sealed[2:]]
        refused["chunk in place of another"] = [sealed[0], sealed[0], *sealed[2:]]
    for case, chunks in refused.items():
        expect(f"{name}: {case} refused", open_chunks(manifest, b"".join(chunks)) is None)
    for size in (len(contents) - 1, max(len(contents) - 65536, 0), len(contents) + 65536):
        changed = check_vectors.encode({**decode(manifest), "size": size})
        for chunks in (body, body[:(size // 65536 + 1) * 65552]):
            expect(f"{name}: a manifest of {size} bytes refused", open_chunks(changed, chunks) is None)


def check_backup_chunked():
    vectors = json.loads((VECTORS / "backup-chunked.json").read_text())
    backup_key = bytes.fromhex(vectors["backup_key_hex"])
    slot = decode(bytes.fromhex(vectors["header_hex"]))["recovery"]
    seal = XWing(subkey(check_vectors.decode_recovery_key(vectors["recovery_key"]), b"obsidian/v1/recovery-seal"))
    expect("chunked backup: recovery slot opens to the backup key",
           hpke_open_sealed(seal, slot["enc"], slot["ct"], b"obsidian/v1/backup-recovery-seal",
                            bytes.fromhex(vectors["aad_hex"])) == vectors["backup_key_hex"])
    check_chunked("chunked backup", vectors, subkey(backup_key, b"obsidian/v1/backup"),
                  check_vectors.joined(vectors["contents_parts"]))


def check_export_chunked():
    vectors = json.loads((TOOLS.parent / "vectors" / "import" / "obsidian-export-chunked.json").read_text())
    check_chunked("chunked export", vectors, bytes.fromhex(vectors["export_key_hex"]),
                  bytes.fromhex(vectors["payload_hex"]))


check_post_quantum()
check_registry()
check_receipts()
check_commits()
check_recovery_blob()
check_backup_recovery_slot()
check_account_recovery_slot()
check_rotation_blob()
check_sync_request_proof()
check_sync_recovery_proof()
check_sync_pairing()
check_sync_api()
check_hosted_tokens()
check_ed25519_edge_cases()
check_keys()
check_keys_org_recovery()
check_keys_org_recovery_key()
check_keys_org_owner()
check_keys_org_owner_restart()
check_import_export()
check_attachment_stream()
check_backup_chunked()
check_export_chunked()
check_share_links()
check_passkeys()
for failure in failures:
    print(f"mismatch: {failure}", file=sys.stderr)
if failures:
    sys.exit(1)
print("X-Wing, HPKE and ML-KEM-768 seals and key generation, vault, sync, keys, hosted identity and export signatures, public keys, Argon2id keys, HPKE and XChaCha20-Poly1305 blobs, attachment streams, share links, chunked backups and exports, passkey registrations and assertions and Ed25519 edge cases verify independently")
