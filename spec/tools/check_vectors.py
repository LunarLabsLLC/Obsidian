import base64
import hashlib
import hmac
import json
import sys
import unicodedata
from pathlib import Path

SPEC = Path(__file__).resolve().parents[1] / "vectors"
VECTORS = SPEC / "vault"
SYNC_VECTORS = SPEC / "sync"
PAIRING_VERSION = 3
ACCOUNT_VECTORS = SPEC / "account"
XWING_ENC_LEN = 1120


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | extra]) + value.to_bytes(size, "big")
    raise ValueError("integer too large")


def encode(value):
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        pairs = sorted((encode(key), encode(item)) for key, item in value.items())
        if len({key for key, _ in pairs}) != len(pairs):
            raise ValueError("duplicate map key")
        return head(5, len(pairs)) + b"".join(key + item for key, item in pairs)
    raise TypeError(type(value))


def decode(data):
    value, end = decode_at(data, 0)
    if end != len(data):
        raise ValueError("trailing bytes")
    return value


def decode_at(data, at):
    major, info = data[at] >> 5, data[at] & 31
    at += 1
    if major == 7:
        simple = {20: False, 21: True}
        if info not in simple:
            raise ValueError("unsupported simple value")
        return simple[info], at
    if info < 24:
        length = info
    elif info <= 27:
        size = 1 << (info - 24)
        length = int.from_bytes(data[at : at + size], "big")
        at += size
    else:
        raise ValueError("indefinite length")
    if major == 0:
        return length, at
    if major == 1:
        return -1 - length, at
    if major in (2, 3):
        chunk = data[at : at + length]
        if len(chunk) != length:
            raise ValueError("short string")
        return (chunk if major == 2 else chunk.decode()), at + length
    if major == 4:
        items = []
        for _ in range(length):
            item, at = decode_at(data, at)
            items.append(item)
        return items, at
    if major == 5:
        entries = {}
        for _ in range(length):
            key, at = decode_at(data, at)
            entries[key], at = decode_at(data, at)
        return entries, at
    raise ValueError("unsupported major type")


def load(name):
    return json.loads((VECTORS / name).read_text())


def unhex(text):
    return bytes.fromhex(text)


def sha256(data):
    return hashlib.sha256(data).digest()


failures = []


def expect(name, built, stored):
    if built != stored:
        failures.append(name)


def canonical(name, data):
    try:
        expect(name, encode(decode(data)), data)
    except (ValueError, TypeError, UnicodeDecodeError, IndexError):
        failures.append(name)


def check_registry():
    vectors = load("registry.json")
    keys = vectors["keys"]
    account = bytes([0x0A] * 16)
    first, second, third, fourth = (bytes([byte] * 16) for byte in (0x11, 0x22, 0x33, 0x44))
    personal, work = bytes([0xA0] * 16), bytes([0xA1] * 16)
    recovery_id = unhex(keys["recovery"]["recovery_id_hex"])
    next_recovery_id = unhex(keys["next_recovery"]["recovery_id_hex"])

    def public(name):
        return unhex(keys[name]["public_hex"])

    def dek(name):
        return unhex(keys[name]["dek_public_hex"])

    def device(id):
        return {"device": id}

    keyring = {"keyring": {"ct": bytes([0xCC] * 48), "nonce": bytes([0x24] * 24)}}
    chain = [
        ("genesis with a recovery key", "genesis", device(first), {
            "device": first,
            "server": "local",
            "dek_pub": dek("first"),
            "dsk_pub": public("first"),
            "personal": personal,
            "recovery": {
                "id": recovery_id,
                "sign_pub": public("recovery"),
                "blob_hash": bytes([0xBB] * 32),
            },
        }),
        ("keyring", "keyring", device(first), keyring),
        ("vault-add", "vault-add", device(first), {"vault": work, "kind": "personal"}),
        ("add-device signed by the recovery key", "add-device", {"recovery": recovery_id}, {
            "device": second,
            "dek_pub": dek("second"),
            "dsk_pub": public("second"),
            "via": "recovery",
        }),
        ("replace-device", "replace-device", device(second), {
            "old": first,
            "new": second,
            "final": [{"vault": personal, "counter": 9}],
        }),
        ("add-device by pairing", "add-device", device(second), {
            "device": third,
            "dek_pub": dek("third"),
            "dsk_pub": public("third"),
            "via": "pairing",
        }),
        ("revoke-device with last counters", "revoke-device", {"recovery": recovery_id}, {
            "device": third,
            "final": [{"vault": personal, "counter": 3}, {"vault": work, "counter": 7}],
        }),
        ("vault-delete", "vault-delete", device(second), {"vault": work}),
        ("set-recovery to a new recovery key", "set-recovery", device(second), {
            "recovery": {
                "id": next_recovery_id,
                "sign_pub": public("next_recovery"),
                "blob_hash": bytes([0xBD] * 32),
            },
        }),
        ("add-device for a rotated identity", "add-device", device(second), {
            "device": fourth,
            "dek_pub": dek("fourth"),
            "dsk_pub": public("fourth"),
            "via": "password-credential",
        }),
        ("replace-device co-signed by the old device", "replace-device", device(fourth), {
            "old": second,
            "new": fourth,
            "final": [{"vault": personal, "counter": 2}],
        }),
        ("epoch", "epoch", device(fourth), {
            "uk_id": bytes([0x66] * 32),
            "sealed": [],
            "ask_pub": public("ask"),
            "keyring": {"ct": bytes([0xCD] * 48), "nonce": bytes([0x25] * 24)},
            "uek_pub": public("uek"),
            "recovery_blob_hash": bytes([0xBE] * 32),
        }),
        ("vault-add at epoch 1", "vault-add", device(fourth), {"vault": bytes([0xA3] * 16), "kind": "personal"}),
        ("server pin", "server", device(fourth), {
            "url": "https://sync.example.com/obsidian",
            "receipt_key": unhex(keys["receipt"]["public_hex"]),
        }),
    ]
    cosigned = {
        "genesis with a recovery key",
        "replace-device",
        "set-recovery to a new recovery key",
        "replace-device co-signed by the old device",
    }
    stored = vectors["entries"]
    expect("registry: entry count", len(stored), len(chain))
    prev = bytes(32)
    epoch = 0
    for seq, ((name, kind, signer, fields), entry) in enumerate(zip(chain, stored)):
        epoch += kind == "epoch"
        body = encode({
            "v": 3,
            "seq": seq,
            "body": fields,
            "prev": prev,
            "type": kind,
            "epoch": epoch,
            "suite": 2,
            "signer": signer,
            "account": account,
            "sig_alg": 1,
            "min_suite": 2,
        })
        sigs = [unhex(signature) for signature in entry["signatures_hex"]]
        expect(f"registry: {name}: signature count", len(sigs), 2 if name in cosigned else 1)
        expect(f"registry: {name}: name", entry["name"], name)
        expect(f"registry: {name}: version", entry["v"], 3)
        expect(f"registry: {name}: body", body, unhex(entry["body_hex"]))
        expect(f"registry: {name}: hash", sha256(body), unhex(entry["hash_hex"]))
        expect(f"registry: {name}: entry", encode({"body": body, "sigs": sigs}), unhex(entry["entry_hex"]))
        prev = sha256(body)
    for entry in stored:
        canonical(f"registry: {entry['name']}: canonical entry", unhex(entry["entry_hex"]))
        canonical(f"registry: {entry['name']}: canonical body", unhex(entry["body_hex"]))
    for failure in vectors["failures"]:
        if failure["error"] != "non_canonical":
            canonical(f"registry failure: {failure['name']}: entry", unhex(failure["entry_hex"]))
    keyed = vectors["account_keys_genesis"]
    expect("registry: account keys genesis count", len(keyed), 1)
    body = encode({
        "v": 3,
        "seq": 0,
        "body": {
            "device": first,
            "server": "local",
            "ask_pub": public("ask"),
            "dek_pub": dek("first"),
            "dsk_pub": public("first"),
            "uek_pub": public("uek"),
            "personal": personal,
        },
        "prev": bytes(32),
        "type": "genesis",
        "epoch": 0,
        "suite": 2,
        "signer": device(first),
        "account": account,
        "sig_alg": 1,
        "min_suite": 2,
    })
    entry = keyed[0]
    sigs = [unhex(signature) for signature in entry["signatures_hex"]]
    expect("registry: account keys genesis: signature count", len(sigs), 1)
    expect("registry: account keys genesis: body", body, unhex(entry["body_hex"]))
    expect("registry: account keys genesis: hash", sha256(body), unhex(entry["hash_hex"]))
    expect("registry: account keys genesis: entry", encode({"body": body, "sigs": sigs}), unhex(entry["entry_hex"]))
    canonical("registry: account keys genesis: canonical entry", unhex(entry["entry_hex"]))
    check_suite_floor(vectors["suite_floor"], stored, account, first)


def suite_floor(bodies):
    floor = 2
    for body in bodies:
        if body["suite"] < floor or body["min_suite"] < floor:
            return None
        floor = max(floor, body["min_suite"])
    return floor


def check_suite_floor(cases, stored, account, device):
    raised = cases["test_suite"]
    prefix = [unhex(entry["body_hex"]) for entry in stored[: cases["prefix"]]]

    def rebuilt(chain, entry, vault, suite, min_suite):
        body = encode({"v": 3, "seq": len(chain), "body": {"vault": bytes([vault] * 16), "kind": "personal"},
                       "prev": sha256(chain[-1]), "type": "vault-add", "epoch": 0, "suite": suite,
                       "signer": {"device": device}, "account": account, "sig_alg": 1, "min_suite": min_suite})
        name = f"suite floor: {entry['name']}"
        sigs = [unhex(signature) for signature in entry["signatures_hex"]]
        expect(f"{name}: signature count", len(sigs), 1)
        expect(f"{name}: body", body, unhex(entry["body_hex"]))
        expect(f"{name}: hash", sha256(body), unhex(entry["hash_hex"]))
        expect(f"{name}: entry", encode({"body": body, "sigs": sigs}), unhex(entry["entry_hex"]))
        return [*chain, body]

    def floor(chain):
        return suite_floor([decode(body) for body in chain])

    expect("suite floor: test suite is no real suite", raised > 2, True)
    expect("suite floor: before the raise", floor(prefix), 2)
    raise_entry, kept = cases["entries"]
    after_raise = rebuilt(prefix, raise_entry, 0xC1, raised, raised)
    expect("suite floor: after the raise", floor(after_raise), raised)
    expect("suite floor: kept", floor(rebuilt(after_raise, kept, 0xC2, raised, raised)), raised)
    refused = cases["refused"]
    expect("suite floor: refused after the raise", (refused["after"], refused["error"]), (1, "downgrade"))
    older, lowers = refused["entries"]
    for entry, suites in ((older, (2, 2)), (lowers, (raised, 2))):
        expect(f"suite floor: {entry['name']} refused", floor(rebuilt(after_raise, entry, 0xC2, *suites)), None)
    stale = cases["stale"]
    expect("stale registry: pinned floor", (stale["pinned_floor"], stale["error"]), (raised, "downgrade"))
    before, replaced = stale["chains"]
    expect("stale registry: the chain from before the raise adds nothing", before["entries"], [])
    for name, chain in ((before["name"], prefix),
                        (replaced["name"], rebuilt(prefix, replaced["entries"][0], 0xC1, 2, 2))):
        served = floor(chain)
        expect(f"stale registry: {name} is valid by itself", served, 2)
        expect(f"stale registry: {name} is below the pinned floor", served < stale["pinned_floor"], True)


def check_device_slots():
    vectors = load("device-slot.json")
    blob = unhex(vectors["blob_hex"])
    for name in ("identity", "combined"):
        version = vectors[name]
        context = unhex(version["context_hex"])
        for case in version["cases"]:
            label = f"device slot: {name}: {case['kind']}"
            aad = {"v": version["v"], "kind": case["kind"], "context": context}
            expect(f"{label}: aad", encode(aad), unhex(case["aad_hex"]))
            slot = {"v": version["v"], "blob": blob, "kind": case["kind"]}
            expect(f"{label}: slot", encode(slot), unhex(case["slot_hex"]))
    store, device = bytes(range(0x5A, 0x6A)), bytes(range(0xD0, 0xE0))
    context = {"v": 1, "kind": "device-slot", "label": "obsidian/v1/key-wrap", "store": store, "suite": 2, "device": device}
    expect("device slot: identity context", encode(context), unhex(vectors["identity"]["context_hex"]))


def check_password_normalization():
    vectors = load("password-normalization.json")
    for case in vectors["cases"]:
        raw = unhex(case["password_hex"])
        try:
            built = unicodedata.normalize("NFKC", raw.decode()).encode()
        except UnicodeDecodeError:
            built = raw
        expect(f"password normalization: {case['name']}", built, unhex(case["normalized_hex"]))


def check_password_identity():
    vectors = load("password-identity.json")
    aad = {
        "v": 1,
        "kind": "password-identity",
        "label": "obsidian/v1/password-identity",
        "store": unhex(vectors["store_id_hex"]),
        "suite": 2,
        "device": unhex(vectors["device_id_hex"]),
    }
    expect("password identity: aad", encode(aad), unhex(vectors["aad_hex"]))
    slot = unhex(vectors["slot_hex"])
    canonical("password identity: canonical slot", slot)
    fields = decode(slot)
    expect("password identity: fields", sorted(fields), ["ct", "nonce", "suite", "v"])
    expect("password identity: version", (fields["v"], fields["suite"]), (1, 2))
    expect("password identity: nonce", fields["nonce"], unhex(vectors["nonce_hex"]))
    expect("password identity: ciphertext length", len(fields["ct"]), 2 * 32 + 16)


def check_sign_in_identity():
    vectors = load("sign-in-identity.json")
    device, account = unhex(vectors["device_id_hex"]), unhex(vectors["account_id_hex"])
    aad = {
        "v": 1,
        "kind": "sign-in-identity",
        "epoch": vectors["epoch"],
        "label": "obsidian/v1/sign-in-identity",
        "suite": 2,
        "device": device,
        "account": account,
    }
    expect("sign-in identity: aad", encode(aad), unhex(vectors["aad_hex"]))
    sealed = unhex(vectors["sealed_hex"])
    canonical("sign-in identity: canonical", sealed)
    fields = decode(sealed)
    expect("sign-in identity: fields", sorted(fields), ["account", "ct", "device", "epoch", "nonce", "suite", "v"])
    expect("sign-in identity: version", (fields["v"], fields["suite"], fields["epoch"]), (1, 2, vectors["epoch"]))
    expect("sign-in identity: ids", (fields["device"], fields["account"]), (device, account))
    expect("sign-in identity: nonce", fields["nonce"], unhex(vectors["nonce_hex"]))
    expect("sign-in identity: ciphertext length", len(fields["ct"]), 2 * 32 + 16)


def check_pending_identity():
    vectors = load("pending-identity.json")
    device = unhex(vectors["device_id_hex"])
    aad = {
        "v": 1,
        "kind": "pending-identity",
        "label": "obsidian/v1/pending-identity",
        "store": unhex(vectors["store_id_hex"]),
        "suite": 2,
        "device": device,
        "account": unhex(vectors["account_id_hex"]),
    }
    expect("pending identity: aad", encode(aad), unhex(vectors["aad_hex"]))
    sealed = unhex(vectors["sealed_hex"])
    canonical("pending identity: canonical", sealed)
    fields = decode(sealed)
    expect("pending identity: fields", sorted(fields), ["ct", "device", "entries", "nonce", "suite", "v"])
    expect("pending identity: version", (fields["v"], fields["suite"]), (1, 2))
    expect("pending identity: device", fields["device"], device)
    expect("pending identity: nonce", fields["nonce"], unhex(vectors["nonce_hex"]))
    expect("pending identity: entries", fields["entries"], [unhex(item) for item in vectors["entries_hex"]])
    expect("pending identity: ciphertext length", len(fields["ct"]), 2 * 32 + 16)


def check_pending_rotation():
    vectors = load("pending-rotation.json")
    device = unhex(vectors["device_id_hex"])
    aad = {
        "v": 1,
        "kind": "pending-rotation",
        "epoch": vectors["epoch"],
        "label": "obsidian/v1/pending-rotation",
        "store": unhex(vectors["store_id_hex"]),
        "suite": 2,
        "device": device,
        "account": unhex(vectors["account_id_hex"]),
    }
    expect("pending rotation: aad", encode(aad), unhex(vectors["aad_hex"]))
    sealed = unhex(vectors["sealed_hex"])
    canonical("pending rotation: canonical", sealed)
    fields = decode(sealed)
    expect(
        "pending rotation: fields",
        sorted(fields),
        sorted(["v", "ct", "own", "blobs", "epoch", "nonce", "suite", "device", "vaults", "entries", "sign_in", "recovery"]),
    )
    expect("pending rotation: version", (fields["v"], fields["suite"], fields["epoch"]), (1, 2, vectors["epoch"]))
    expect("pending rotation: device", fields["device"], device)
    expect("pending rotation: nonce", fields["nonce"], unhex(vectors["nonce_hex"]))
    expect("pending rotation: own blob", fields["own"], unhex(vectors["own_hex"]))
    expect(
        "pending rotation: peer blobs",
        fields["blobs"],
        [{"blob": unhex(vectors["peer_blob_hex"]), "device": unhex(vectors["peer_id_hex"])}],
    )
    expect("pending rotation: vaults", fields["vaults"], [])
    expect("pending rotation: entries", fields["entries"], [unhex(item) for item in vectors["entries_hex"]])
    expect("pending rotation: sign-in", fields["sign_in"], unhex(vectors["sign_in_hex"]))
    expect("pending rotation: recovery", fields["recovery"], unhex(vectors["recovery_hex"]))
    expect("pending rotation: ciphertext length", len(fields["ct"]), 2 * 32 + 16)


def check_commits():
    vectors = load("commit.json")
    vault = unhex(vectors["vault_id_hex"])
    first, second = (unhex(signer["device_id_hex"]) for signer in vectors["signers"])
    leaves = [
        {"env": bytes([0xE1] * 32), "key": bytes([0xF1] * 32), "item": bytes([1] * 16), "live": True, "version": 1},
        {"env": bytes([0xE2] * 32), "key": bytes([0xF2] * 32), "item": bytes([2] * 16), "live": True, "version": 4},
        {"item": bytes([3] * 16), "live": False, "version": 2},
    ]
    preimage = encode(["obsidian/v1/record-set", vault, 0, leaves])
    expect("commit: record-set preimage", preimage, unhex(vectors["record_set"]["preimage_hex"]))
    expect("commit: record-set digest", sha256(preimage), unhex(vectors["record_set"]["digest_hex"]))
    stored = vectors["commits"]
    opaque = [decode(unhex(commit["body_hex"])) for commit in stored]

    def change(leaf, device, logical):
        built = {
            "op": "put" if leaf["live"] else "delete",
            "base": leaf["version"] - 1,
            "hlc": {"ms": 1_700_000_000_000, "device": device, "logical": logical},
        }
        built.update({name: leaf[name] for name in ("env", "key", "item", "version") if name in leaf})
        return built

    def body(seq, prev, device, counters, registry, changes, nonce, extra):
        built = {
            "v": 4,
            "hlc": {"ms": 1_700_000_000_000, "device": first, "logical": 3},
            "seq": seq,
            "kind": "personal",
            "meta": {"ct": opaque[seq]["meta"]["ct"], "nonce": bytes([nonce] * 24)},
            "prev": prev,
            "epoch": 0,
            "rekey": False,
            "vault": vault,
            "argon2": "standard",
            "device": device,
            "changes": changes,
            "counter": 1,
            "records": {"count": 3, "digest": sha256(preimage)},
            "counters": [{"device": id, "counter": count} for id, count in counters],
            "registry": {"seq": registry[0], "hash": bytes([registry[1]] * 32)},
            "min_suite": 2,
            "sig_alg": 1,
        }
        built.update(extra)
        return encode(built)

    genesis = body(0, bytes(32), first, [(first, 1)], (1, 0x77),
                   [change(leaf, first, logical) for logical, leaf in enumerate(leaves)], 0x24,
                   {"vault_key": opaque[0]["vault_key"]})
    following = body(1, sha256(genesis), second, [(first, 1), (second, 1)], (2, 0x78), [], 0x26, {})
    rekeyed_preimage = encode(["obsidian/v1/record-set", vault, 1, leaves])
    rekeyed = body(2, sha256(following), first, [(first, 2), (second, 1)], (3, 0x79), [], 0x28, {
        "epoch": 1,
        "rekey": True,
        "counter": 2,
        "records": {"count": 3, "digest": sha256(rekeyed_preimage)},
        "vault_key": opaque[2]["vault_key"],
    })
    expect("commit: count", len(stored), 3)
    for built, commit in zip((genesis, following, rekeyed), stored):
        name = commit["name"]
        expect(f"commit: {name}: body", built, unhex(commit["body_hex"]))
        expect(f"commit: {name}: hash", sha256(built), unhex(commit["hash_hex"]))
        expect(f"commit: {name}: commit", encode({"sig": unhex(commit["signature_hex"]), "body": built}),
               unhex(commit["commit_hex"]))
        canonical(f"commit: {name}: canonical commit", unhex(commit["commit_hex"]))
        canonical(f"commit: {name}: canonical body", unhex(commit["body_hex"]))
    account = unhex(vectors["account_id_hex"])
    for name, at, epoch in (("wrapped vault key", 0, 0), ("rekeyed vault key", 2, 1)):
        wrapped = opaque[at]["vault_key"]
        canonical(f"commit: {name}", wrapped)
        fields = decode(wrapped)
        expect(f"commit: {name}: fields", sorted(fields),
               ["account", "ct", "epoch", "nonce", "suite", "user_epoch", "v", "vault"])
        expect(f"commit: {name}: ct length", len(fields.get("ct", b"")), 32 + 16)
        rebuilt = {**vault_key_binding(vault, account, epoch), "ct": fields.get("ct", b""),
                   "nonce": fields.get("nonce", b"")}
        expect(f"commit: {name}: layout", encode(rebuilt), wrapped)
    for commit in vectors["chain_failures"]:
        canonical(f"commit: {commit['name']}: canonical", unhex(commit["commit_hex"]))


def vault_key_binding(vault, account, epoch):
    return {"v": 1, "epoch": epoch, "suite": 2, "vault": vault, "account": account, "user_epoch": epoch}


def vault_key_aad(vault, account, epoch):
    return encode({**vault_key_binding(vault, account, epoch), "kind": "vault-key",
                   "label": "obsidian/v1/vault-key"})


def meta_aad(vault, kind):
    return encode(["obsidian/v1/vault-manifest", 1, vault, kind])


def check_key_wrap():
    vectors = load("key-wrap.json")
    fields = {
        "device_id_hex": "device",
        "store_id_hex": "store",
        "salt_hex": "salt",
        "argon2": "argon2",
        "generation": "generation",
        "account_id_hex": "account",
        "epoch": "epoch",
    }
    for case in vectors["cases"]:
        aad = {"v": 1, "kind": case["context"], "label": "obsidian/v1/key-wrap", "suite": 2}
        for name, field in fields.items():
            if name in case:
                aad[field] = unhex(case[name]) if name.endswith("_hex") else case[name]
        expect(f"key-wrap: {case['context']}: aad", encode(aad), unhex(case["aad_hex"]))
        canonical(f"key-wrap: {case['context']}: wrapped", unhex(case["wrapped_hex"]))


def subkey(root, label):
    prk = hmac.new(bytes(32), root, hashlib.sha256).digest()
    return hmac.new(prk, label.encode() + b"\x01", hashlib.sha256).digest()


def check_subkeys():
    vectors = json.loads((SPEC / "crypto" / "hkdf-subkeys.json").read_text())
    root = unhex(vectors["ikm_hex"])
    for case in vectors["cases"]:
        expect(f"hkdf: {case['label']}", subkey(root, case["label"]), unhex(case["okm_hex"]))


def check_recovery_blob():
    vectors = load("recovery-blob.json")
    recovery_key = unhex(vectors["recovery_key_hex"])
    recovery_id = subkey(recovery_key, "obsidian/v1/recovery-id")
    expect("recovery blob: recovery id", recovery_id, unhex(vectors["recovery_id_hex"]))
    account = unhex(vectors["account_id_hex"])
    aad = {"v": 1, "epoch": vectors["epoch"], "suite": 2, "account": account, "recovery_id": recovery_id}
    expect("recovery blob: aad", encode(aad), unhex(vectors["aad_hex"]))
    expect("recovery blob: info", vectors["info"], "obsidian/v1/recovery-blob")
    blob = unhex(vectors["blob_hex"])
    canonical("recovery blob: canonical slot", blob)
    fields = decode(blob)
    expect("recovery blob: fields", sorted(fields), ["account", "ct", "enc", "epoch", "suite", "v"])
    expect("recovery blob: header", (fields["v"], fields["suite"], fields["epoch"], fields["account"]),
           (1, 2, vectors["epoch"], account))
    expect("recovery blob: lengths", (len(fields["enc"]), len(fields["ct"])), (XWING_ENC_LEN, 32 + 16))
    rebuilt = {"v": 1, "ct": fields["ct"], "enc": fields["enc"], "epoch": vectors["epoch"], "suite": 2, "account": account}
    expect("recovery blob: slot", encode(rebuilt), blob)


def check_rotation_blob():
    vectors = load("rotation-blob.json")
    account = unhex(vectors["account_id_hex"])
    device = unhex(vectors["device_id_hex"])
    aad = {"v": 1, "epoch": vectors["epoch"], "suite": 2, "device": device, "account": account}
    expect("rotation blob: aad", encode(aad), unhex(vectors["aad_hex"]))
    expect("rotation blob: info", vectors["info"], "obsidian/v1/rotation-blob")
    blob = unhex(vectors["blob_hex"])
    canonical("rotation blob: canonical blob", blob)
    fields = decode(blob)
    expect("rotation blob: fields", sorted(fields), ["account", "ct", "device", "enc", "epoch", "suite", "v"])
    expect("rotation blob: lengths", (len(fields["enc"]), len(fields["ct"])), (XWING_ENC_LEN, 32 + 16))
    rebuilt = {"v": 1, "ct": fields["ct"], "enc": fields["enc"], "epoch": vectors["epoch"], "suite": 2,
               "device": device, "account": account}
    expect("rotation blob: layout", encode(rebuilt), blob)


def decode_recovery_key(text):
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    bits = 0
    count = 0
    out = bytearray()
    for symbol in text.upper():
        if symbol in " -":
            continue
        bits = (bits << 5) | alphabet.index(symbol)
        count += 5
        if count >= 8:
            count -= 8
            out.append((bits >> count) & 0xFF)
            bits &= (1 << count) - 1
    if len(out) < 32:
        raise ValueError("short recovery key")
    return bytes(out[:32])


def check_backup():
    vectors = load("backup.json")
    auth = subkey(decode_recovery_key(vectors["recovery_key"]), "obsidian/v1/backup-auth")
    expect("backup: backup_auth", auth, unhex(vectors["backup_auth_hex"]))
    mac = hmac.new(auth, unhex(vectors["contents_hex"]), hashlib.sha256).digest()
    expect("backup: mac", mac, unhex(vectors["mac_hex"]))
    for name in ("backup_hex", "recovery_only_backup_hex"):
        raw = unhex(vectors[name])
        canonical(f"backup: {name}", raw)
        fields = decode(raw)
        expect(f"backup: {name}: mac", fields["mac"], mac)
        expect(f"backup: {name}: recovery", "recovery" in fields, True)
    dual = decode(unhex(vectors["backup_hex"]))
    expect("backup: password slot", "password" in dual, True)
    for failure in vectors["decode_failures"]:
        if failure["error"] != "non_canonical":
            canonical(f"backup failure: {failure['name']}", unhex(failure["backup_hex"]))
    for failure in vectors["open_failures"]:
        raw = unhex(failure["backup_hex"])
        canonical(f"backup open failure: {failure['name']}", raw)
        if failure["name"] == "bad mac":
            fields = decode(raw)
            expect("backup open failure: bad mac: length", len(fields["mac"]), 32)
            expect("backup open failure: bad mac: differs", fields["mac"] != mac, True)
            expect(
                "backup open failure: bad mac: rest unchanged",
                {k: v for k, v in fields.items() if k != "mac"},
                {k: v for k, v in dual.items() if k != "mac"},
            )


def chunk_aad(manifest, count):
    return encode({"v": 1, "kind": "attachment-chunk", "label": "obsidian/v1/attachment", "suite": 2,
                   "chunks": count, "attachment": manifest["id"]})


def check_chunked(name, vectors, contents, header):
    raw_manifest = unhex(vectors["manifest_hex"])
    canonical(f"{name}: canonical manifest", raw_manifest)
    manifest = decode(raw_manifest)
    expect(f"{name}: manifest fields", sorted(manifest), sorted(["id", "key", "name", "size", "added", "nonce", "sha256"]))
    expect(f"{name}: manifest name", manifest["name"], "contents")
    expect(f"{name}: manifest size", manifest["size"], len(contents))
    expect(f"{name}: manifest hash", manifest["sha256"], sha256(contents))
    expect(f"{name}: manifest time", manifest["added"], vectors["created"])
    expect(f"{name}: manifest key lengths", [len(manifest[key]) for key in ("id", "key", "nonce")], [16, 32, 19])
    count = len(contents) // 65536 + 1
    expect(f"{name}: chunks", len(vectors["chunk_sha256_hex"]), count)
    raw_header = unhex(vectors["header_hex"])
    expect(f"{name}: header", encode(header), raw_header)
    expect(f"{name}: header bound", len(raw_header) <= 4096, True)
    expect(f"{name}: sealed manifest length", len(header["ct"]), len(raw_manifest) + 16)
    expect(f"{name}: file length", vectors["file_len"], len(raw_header) + count * (65536 + 16))


def joined(parts):
    return b"".join(unhex(part["hex"]) * part["times"] for part in parts)


def check_backup_chunked():
    vectors = load("backup-chunked.json")
    contents = joined(vectors["contents_parts"])
    canonical("chunked backup: contents", contents)
    auth = subkey(decode_recovery_key(vectors["recovery_key"]), "obsidian/v1/backup-auth")
    mac = hmac.new(auth, contents, hashlib.sha256).digest()
    expect("chunked backup: mac", mac, unhex(vectors["mac_hex"]))
    expect("chunked backup: aad", encode(["obsidian/v1/backup", 2, 2, vectors["created"]]), unhex(vectors["aad_hex"]))
    fields = decode(unhex(vectors["header_hex"]))
    check_chunked("chunked backup", vectors, contents, {
        "v": 2, "ct": fields["ct"], "mac": mac, "nonce": fields["nonce"], "suite": 2,
        "created": vectors["created"], "password": fields["password"], "recovery": fields["recovery"]})


def check_export_chunked():
    vectors = json.loads((SPEC / "import" / "obsidian-export-chunked.json").read_text())
    single = json.loads((SPEC / "import" / "obsidian-export.json").read_text())
    for field in ("password", "salt_hex", "password_key_hex", "export_key_hex", "payload_hex"):
        expect(f"chunked export: {field} as in version 1", vectors[field], single[field])
    salt = unhex(vectors["salt_hex"])
    expect("chunked export: aad",
           encode({"v": 2, "salt": salt, "label": vectors["label"], "suite": 2,
                   "argon2": vectors["argon2"], "created": vectors["created"]}), unhex(vectors["aad_hex"]))
    check_chunked("chunked export", vectors, unhex(vectors["payload_hex"]), {
        "v": 2, "ct": unhex(vectors["ct_hex"]), "salt": salt, "nonce": unhex(vectors["nonce_hex"]), "suite": 2,
        "argon2": vectors["argon2"], "created": vectors["created"]})


def check_restored_ids():
    vectors = load("restored-vault.json")
    key = subkey(unhex(vectors["user_key_hex"]), "obsidian/v1/restored-vault")
    backup = unhex(vectors["backup_vault_id_hex"])
    for index, case in enumerate(vectors["cases"]):
        retired = {unhex(id) for id in case["retired_hex"]}
        attempt = 0
        while True:
            id = hmac.new(key, encode([backup, attempt]), hashlib.sha256).digest()[:16]
            if id not in retired:
                break
            attempt += 1
        expect(f"restored vault id: case {index}", id, unhex(case["id_hex"]))


def check_plans():
    vectors = load("pending-epoch.json")
    for case in vectors["cases"]:
        plan = {"v": 1, "epoch": case["epoch"], "reason": case["reason"], "new_password": case["new_password"]}
        expect(f"pending epoch: {case['reason']}", encode(plan), unhex(case["plan_hex"]))
        canonical(f"pending epoch: {case['reason']}: canonical", unhex(case["plan_hex"]))
    for failure in vectors["decode_failures"]:
        if failure["error"] != "non_canonical":
            canonical(f"pending epoch failure: {failure['name']}", unhex(failure["plan_hex"]))


def check_receipts():
    vectors = load("receipt.json")
    vaults = [
        {
            "seq": vault["seq"],
            "hash": unhex(vault["hash_hex"]),
            "vault": unhex(vault["vault_hex"]),
            "counter": vault["counter"],
        }
        for vault in vectors["vaults"]
    ]
    body = encode({
        "jti": unhex(vectors["jti_hex"]),
        "time": vectors["time"],
        "device": unhex(vectors["device_hex"]),
        "server": vectors["server"],
        "vaults": vaults,
        "account": unhex(vectors["account_hex"]),
        "sig_alg": 1,
        "registry": {
            "seq": vectors["registry"]["seq"],
            "hash": unhex(vectors["registry"]["hash_hex"]),
        },
    })
    expect("receipt: body", body, unhex(vectors["body_hex"]))
    signed = encode({"sig": unhex(vectors["signature_hex"]), "body": body})
    expect("receipt: envelope", signed, unhex(vectors["receipt_hex"]))
    canonical("receipt: canonical envelope", unhex(vectors["receipt_hex"]))
    canonical("receipt: canonical body", unhex(vectors["body_hex"]))
    for failure in vectors["failures"]:
        canonical(f"receipt failure: {failure['name']}", unhex(failure["receipt_hex"]))


def load_sync(name):
    return json.loads((SYNC_VECTORS / name).read_text())


def b64url_nopad(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_b64url_nopad(text):
    if not text or "=" in text:
        return None
    if not all(
        ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for ch in text
    ):
        return None
    padded = text + ("=" * ((4 - len(text) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except ValueError:
        return None
    if b64url_nopad(raw) != text:
        return None
    return raw


def parse_proof_header(header):
    parts = header.split(".")
    if len(parts) != 2:
        return None
    body = decode_b64url_nopad(parts[0])
    sig = decode_b64url_nopad(parts[1])
    if body is None or sig is None or len(sig) != 64:
        return None
    return body, sig


def is_canonical(data):
    try:
        return encode(decode(data)) == data
    except (ValueError, TypeError, UnicodeDecodeError, IndexError):
        return False


def check_sync_request_proof():
    vectors = load_sync("request-proof.json")
    expect("sync request-proof: label", vectors["label"], "obsidian/v1/request-proof")
    for case in vectors["cases"]:
        name = f"sync request-proof: {case['name']}"
        req_body = unhex(case["request_body_hex"])
        ath = sha256(req_body)
        expect(f"{name}: ath", ath, unhex(case["ath_hex"]))
        body = encode({
            "v": case["v"],
            "ath": ath,
            "htm": case["htm"],
            "htu": case["htu"],
            "iat": case["iat"],
            "jti": unhex(case["jti_hex"]),
            "device": unhex(case["device_hex"]),
            "account": unhex(case["account_hex"]),
            "sig_alg": 1,
        })
        expect(f"{name}: body", body, unhex(case["body_cbor_hex"]))
        canonical(f"{name}: canonical", body)
        header = f"{b64url_nopad(body)}.{b64url_nopad(unhex(case['signature_hex']))}"
        expect(f"{name}: header", header, case["header"])
    for failure in vectors["failures"]:
        name = f"sync request-proof failure: {failure['name']}"
        parsed = parse_proof_header(failure["header"])
        if failure["stage"] == "parse" and failure["error"] == "malformed":
            expect(f"{name}: malformed header", parsed is None, True)
            continue
        expect(f"{name}: valid header parts", parsed is not None, True)
        body, _ = parsed
        if failure["stage"] == "parse" and failure["error"] == "non_canonical":
            expect(f"{name}: non-canonical", is_canonical(body), False)
            continue
        canonical(f"{name}: canonical", body)
        if failure["stage"] == "verify":
            fields = decode(body)
            if failure["error"] == "expired":
                expect(
                    f"{name}: outside window",
                    abs(fields["iat"] - failure["now"]) > vectors["clock_window_secs"],
                    True,
                )
            elif failure["error"] == "invalid_field":
                mismatch = (
                    fields["htm"] != failure["expected_htm"]
                    or fields["htu"] != failure["expected_htu"]
                    or fields["ath"] != sha256(unhex(failure["expected_body_hex"]))
                    or fields["account"] != unhex(failure["expected_account_hex"])
                    or fields["device"] != unhex(failure["expected_device_hex"])
                )
                expect(f"{name}: bound field mismatch", mismatch, True)


def check_sync_recovery_proof():
    vectors = load_sync("recovery-proof.json")
    expect("sync recovery-proof: label", vectors["label"], "obsidian/v1/recovery-proof")
    recovery_id = subkey(unhex(vectors["recovery_key_hex"]), "obsidian/v1/recovery-id")
    expect("sync recovery-proof: recovery_id", recovery_id, unhex(vectors["recovery_id_hex"]))
    for case in vectors["cases"]:
        name = f"sync recovery-proof: {case['name']}"
        req_body = unhex(case["request_body_hex"])
        ath = sha256(req_body)
        expect(f"{name}: ath", ath, unhex(case["ath_hex"]))
        body = encode({
            "v": case["v"],
            "ath": ath,
            "htm": case["htm"],
            "htu": case["htu"],
            "iat": case["iat"],
            "jti": unhex(case["jti_hex"]),
            "sig_alg": 1,
            "recovery_id": unhex(case["recovery_id_hex"]),
        })
        expect(f"{name}: body", body, unhex(case["body_cbor_hex"]))
        canonical(f"{name}: canonical", body)
        header = f"{b64url_nopad(body)}.{b64url_nopad(unhex(case['signature_hex']))}"
        expect(f"{name}: header", header, case["header"])
    for failure in vectors["failures"]:
        name = f"sync recovery-proof failure: {failure['name']}"
        parsed = parse_proof_header(failure["header"])
        if failure["stage"] == "parse" and failure["error"] == "malformed":
            expect(f"{name}: malformed header", parsed is None, True)
            continue
        expect(f"{name}: valid header parts", parsed is not None, True)
        body, _ = parsed
        if failure["stage"] == "parse" and failure["error"] == "non_canonical":
            expect(f"{name}: non-canonical", is_canonical(body), False)
            continue
        canonical(f"{name}: canonical", body)
        if failure["stage"] == "verify":
            fields = decode(body)
            if failure["error"] == "expired":
                expect(
                    f"{name}: outside window",
                    abs(fields["iat"] - failure["now"]) > vectors["clock_window_secs"],
                    True,
                )
            elif failure["error"] == "invalid_field":
                mismatch = (
                    fields["htm"] != failure["expected_htm"]
                    or fields["htu"] != failure["expected_htu"]
                    or fields["ath"] != sha256(unhex(failure["expected_body_hex"]))
                    or fields["recovery_id"] != unhex(failure["expected_recovery_id_hex"])
                )
                expect(f"{name}: bound field mismatch", mismatch, True)


def check_sync_pairing():
    vectors = load_sync("pairing.json")
    expect("sync pairing: transcript_label", vectors["transcript_label"], "obsidian/v1/pairing-transcript")
    expect("sync pairing: info", vectors["info"], "obsidian/v1/pairing-blob")
    nonce_new = unhex(vectors["nonce_new_hex"])
    nonce_approver = unhex(vectors["nonce_approver_hex"])
    commit = sha256(b"obsidian/v1/pairing-commit" + nonce_new)
    for slot_name in ("qr", "offline_qr"):
        qr = vectors[slot_name]
        label = f"sync pairing: {slot_name}"
        read_secret = unhex(qr["read_secret_hex"])
        expect(f"{label}: read_secret_hash", sha256(read_secret), unhex(qr["read_secret_hash_hex"]))
        qr_cbor = encode({
            "v": PAIRING_VERSION,
            "commit": commit,
            "expiry": qr["expiry"],
            "server": qr["server"],
            "dek_pub": unhex(qr["dek_pub_hex"]),
            "dsk_pub": unhex(qr["dsk_pub_hex"]),
            "pairing_id": unhex(qr["pairing_id_hex"]),
            "read_secret": read_secret,
        })
        expect(f"{label}: cbor", qr_cbor, unhex(qr["cbor_hex"]))
        canonical(f"{label}: canonical", qr_cbor)
        transcript = sha256(b"obsidian/v1/pairing-transcript" + qr_cbor)
        expect(f"{label}: transcript", transcript, unhex(qr["transcript_hash_hex"]))
        code_hash = sha256(b"obsidian/v1/pairing-transcript" + qr_cbor + nonce_new + nonce_approver)
        code = int.from_bytes(code_hash[:4], "big") % 1_000_000
        expect(f"{label}: code u32", code, qr["verification_code_u32"])
        expect(f"{label}: code formatted", f"{code // 1000:03d} {code % 1000:03d}", qr["verification_code"])
        aad = encode({
            "v": PAIRING_VERSION,
            "suite": 2,
            "server": qr["server"],
            "dek_pub": unhex(qr["dek_pub_hex"]),
            "dsk_pub": unhex(qr["dsk_pub_hex"]),
            "pairing_id": unhex(qr["pairing_id_hex"]),
            "transcript": transcript,
        })
        expect(f"{label}: aad", aad, unhex(qr["aad_hex"]))
    payload = vectors["payload"]
    payload_cbor = encode({
        "v": PAIRING_VERSION,
        "epoch": payload["epoch"],
        "vaults": [
            {"seq": vault["seq"], "hash": unhex(vault["hash_hex"]), "vault": unhex(vault["vault_hex"])}
            for vault in payload["vaults"]
        ],
        "account": unhex(payload["account_hex"]),
        "receipts": [unhex(item) for item in payload["receipts_hex"]],
        "registry": {"seq": payload["registry"]["seq"], "hash": unhex(payload["registry"]["hash_hex"])},
        "user_key": unhex(payload["user_key_hex"]),
        "secret_key": unhex(payload["secret_key_hex"]),
    })
    expect("sync pairing: payload cbor", payload_cbor, unhex(payload["cbor_hex"]))
    canonical("sync pairing: payload canonical", payload_cbor)
    sealed = unhex(vectors["sealed_hex"])
    canonical("sync pairing: sealed canonical", sealed)
    fields = decode(sealed)
    expect("sync pairing: sealed fields", sorted(fields), ["ct", "enc", "pairing_id", "suite", "v"])
    expect("sync pairing: sealed header", (fields["v"], fields["suite"], fields["pairing_id"]),
           (PAIRING_VERSION, 2, unhex(vectors["qr"]["pairing_id_hex"])))
    expect("sync pairing: sealed lengths", (len(fields["enc"]), len(fields["ct"])), (XWING_ENC_LEN, len(payload_cbor) + 16))
    for failure in vectors["failures"]:
        name = f"sync pairing failure: {failure['name']}"
        if failure["stage"] == "open":
            canonical(f"{name}: qr canonical", unhex(failure["qr_cbor_hex"]))
            canonical(f"{name}: sealed canonical", unhex(failure["sealed_hex"]))
        else:
            raw = unhex(failure["cbor_hex"])
            if "non-canonical cbor" in failure["name"]:
                expect(f"{name}: non-canonical", is_canonical(raw), False)
            else:
                canonical(f"{name}: canonical", raw)
                if failure["name"] == "payload with receipt for another account":
                    decoded = decode(raw)
                    receipt_body = decode(decode(decoded["receipts"][0])["body"])
                    expect(f"{name}: account mismatch", receipt_body["account"] != decoded["account"], True)


def rebuild_wire_records(records):
    out = []
    for record in records:
        item = {"item": unhex(record["item_hex"]), "live": record["live"], "version": record["version"]}
        if "envelope_hex" in record:
            item["envelope"] = unhex(record["envelope_hex"])
        if "wrapped_key_hex" in record:
            item["wrapped_key"] = unhex(record["wrapped_key_hex"])
        out.append(item)
    return out


def rebuild_api_message(kind, fields):
    if kind == "server_info":
        obj = {
            "v": fields["v"],
            "limits": dict(fields["limits"]),
            "versions": list(fields["versions"]),
            "receipt_key": unhex(fields["receipt_key_hex"]),
            "signup_mode": fields["signup_mode"],
        }
        if fields.get("breach_source"):
            obj["breach_source"] = fields["breach_source"]
        if fields.get("pairing_commit_reveal"):
            obj["pairing_commit_reveal"] = True
        if fields.get("identity"):
            obj["identity"] = fields["identity"]
        return encode(obj)
    if kind == "account_create_request":
        obj = {"v": fields["v"], "entries": [unhex(item) for item in fields["entries_hex"]]}
        if "invite_hex" in fields:
            obj["invite"] = unhex(fields["invite_hex"])
        return encode(obj)
    if kind in ("account_create_response", "registry_append_response", "commit_write_response"):
        return encode({"v": fields["v"], "receipt": unhex(fields["receipt_hex"])})
    if kind == "registry_response":
        obj = {"v": fields["v"], "entries": [unhex(item) for item in fields["entries_hex"]]}
        if "receipt_hex" in fields:
            obj["receipt"] = unhex(fields["receipt_hex"])
        return encode(obj)
    if kind == "registry_append_request":
        obj = {"v": fields["v"], "entries": [unhex(item) for item in fields["entries_hex"]]}
        if "deleted" in fields:
            obj["deleted"] = [
                {"seq": pin["seq"], "hash": unhex(pin["hash_hex"]), "vault": unhex(pin["vault_hex"])}
                for pin in fields["deleted"]
            ]
        return encode(obj)
    if kind == "heads_response":
        return encode({
            "v": fields["v"],
            "vaults": [
                {
                    "seq": vault["seq"],
                    "hash": unhex(vault["hash_hex"]),
                    "vault": unhex(vault["vault_hex"]),
                    "counter": vault["counter"],
                }
                for vault in fields["vaults"]
            ],
            "receipt": unhex(fields["receipt_hex"]),
            "registry": {"seq": fields["registry"]["seq"], "hash": unhex(fields["registry"]["hash_hex"])},
        })
    if kind == "commits_read_response":
        obj = {
            "v": fields["v"],
            "commits": [unhex(item) for item in fields["commits_hex"]],
            "records": rebuild_wire_records(fields["records"]),
        }
        if "receipt_hex" in fields:
            obj["receipt"] = unhex(fields["receipt_hex"])
        return encode(obj)
    if kind == "commit_write_request":
        obj = {
            "v": fields["v"],
            "commit": unhex(fields["commit_hex"]),
            "records": rebuild_wire_records(fields["records"]),
        }
        if "upload_hex" in fields:
            obj["upload"] = unhex(fields["upload_hex"])
        if "registry_hex" in fields:
            obj["registry"] = [unhex(item) for item in fields["registry_hex"]]
        return encode(obj)
    if kind == "epoch_write_request":
        obj = {
            "v": fields["v"],
            "blobs": [{"blob": unhex(blob["blob_hex"]), "device": unhex(blob["device_hex"])} for blob in fields["blobs"]],
            "vaults": [
                {
                    "vault": unhex(vault["vault_hex"]),
                    "commit": unhex(vault["commit_hex"]),
                    "records": rebuild_wire_records(vault["records"]),
                }
                for vault in fields["vaults"]
            ],
            "entries": [unhex(item) for item in fields["entries_hex"]],
        }
        if "sign_in_hex" in fields:
            obj["sign_in"] = unhex(fields["sign_in_hex"])
        if "recovery_hex" in fields:
            obj["recovery"] = unhex(fields["recovery_hex"])
        if "account_recovery_hex" in fields:
            obj["account_recovery"] = unhex(fields["account_recovery_hex"])
        return encode(obj)
    if kind == "key_change_request":
        credential = fields["credential"]
        return encode({
            "epoch": unhex(fields["epoch_hex"]),
            "credential": {
                "mac": unhex(credential["mac_hex"]),
                "login": unhex(credential["login_hex"]),
                "upload": unhex(credential["upload_hex"]),
                "profile": credential["profile"],
                "server_slot": unhex(credential["server_slot_hex"]),
            },
        })
    if kind == "recovery_start_request":
        return encode({"v": fields["v"], "account": unhex(fields["account_hex"])})
    if kind == "recovery_claims":
        return encode({
            "v": fields["v"],
            "claims": [
                {"claim": unhex(claim["claim_hex"]), "ready_at": claim["ready_at"], "started_at": claim["started_at"]}
                for claim in fields["claims"]
            ],
        })
    if kind == "recovery_confirm_request":
        return encode({"v": fields["v"], "recovery": unhex(fields["recovery_hex"])})
    if kind == "recovery_confirmation_response":
        return encode({"v": fields["v"], "proof": fields["proof"]})
    if kind == "synced_devices_response":
        return encode({
            "v": fields["v"],
            "synced": [unhex(device) for device in fields["synced"]],
            "unsynced": [unhex(device) for device in fields["unsynced"]],
        })
    if kind == "recovery_release":
        obj = {
            "v": fields["v"],
            "login": unhex(fields["login_hex"]),
            "session": unhex(fields["session_hex"]),
            "identity": unhex(fields["identity_hex"]),
            "recovery_slot": unhex(fields["recovery_slot_hex"]),
        }
        if "recovery_blob_hex" in fields:
            obj["recovery_blob"] = unhex(fields["recovery_blob_hex"])
        return encode(obj)
    if kind == "epoch_blob_response":
        obj = {"v": fields["v"], "blob": unhex(fields["blob_hex"]), "epoch": fields["epoch"]}
        if "recovery_hex" in fields:
            obj["recovery"] = unhex(fields["recovery_hex"])
        return encode(obj)
    if kind == "snapshot_page_response":
        obj = {
            "v": fields["v"],
            "commit": unhex(fields["commit_hex"]),
            "receipt": unhex(fields["receipt_hex"]),
            "records": rebuild_wire_records(fields["records"]),
        }
        if "next_page" in fields:
            obj["next_page"] = fields["next_page"]
        return encode(obj)
    if kind == "mailbox_create_request":
        obj = {"v": fields["v"], "blob": unhex(fields["blob_hex"]), "kind": fields["kind"]}
        if "id_hex" in fields:
            obj["id"] = unhex(fields["id_hex"])
        if "device_hex" in fields:
            obj["device"] = unhex(fields["device_hex"])
        if "read_secret_hash_hex" in fields:
            obj["read_secret_hash"] = unhex(fields["read_secret_hash_hex"])
        return encode(obj)
    if kind == "upload_chunk_request":
        obj = {"v": fields["v"], "records": rebuild_wire_records(fields["records"])}
        if "history_hex" in fields:
            obj["history"] = [unhex(item) for item in fields["history_hex"]]
        return encode(obj)
    if kind in ("mailbox_create_response", "upload_create_response"):
        obj = {"v": fields["v"], "id": unhex(fields["id_hex"])}
        if "expires_at" in fields:
            obj["expires_at"] = fields["expires_at"]
        return encode(obj)
    if kind == "mailbox_read_response":
        return encode({"v": fields["v"], "blob": unhex(fields["blob_hex"])})
    if kind == "sync_error_body":
        obj = {"v": fields["v"], "error": fields["error"]}
        if "head" in fields:
            obj["head"] = {"seq": fields["head"]["seq"], "hash": unhex(fields["head"]["hash_hex"])}
        if "retry_after" in fields:
            obj["retry_after"] = fields["retry_after"]
        return encode(obj)
    raise ValueError(f"unknown api message type: {kind}")


def check_sync_api():
    vectors = load_sync("api.json")
    canonical("sync api: sample_receipt", unhex(vectors["sample_receipt_hex"]))
    for message in vectors["messages"]:
        name = f"sync api: {message['name']}"
        built = rebuild_api_message(message["type"], message["fields"])
        stored = unhex(message["cbor_hex"])
        expect(name, built, stored)
        canonical(f"{name}: canonical", stored)
    for failure in vectors["failures"]:
        raw = unhex(failure["cbor_hex"])
        if "unsorted map keys" in failure["name"]:
            expect(f"sync api failure: {failure['name']}: non-canonical", is_canonical(raw), False)
        else:
            canonical(f"sync api failure: {failure['name']}: canonical", raw)


def load_account(name):
    return json.loads((ACCOUNT_VECTORS / name).read_text())


def crockford(data):
    standard = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    return base64.b32encode(data).decode().rstrip("=").translate(str.maketrans(standard, alphabet))


def grouped(symbols):
    return "-".join(symbols[at : at + 4] for at in range(0, len(symbols), 4))


def secret_key_text(account, key):
    check = sha256(b"obsidian/v1/secret-key-check" + b"\x01" + account + key)[:4]
    return "S1-" + grouped(crockford(key + check))


def recovery_key_text(key):
    return grouped(crockford(key + sha256(b"obsidian/v1/rk-check" + key)[:3]))


def salted_subkey(salt, ikm, label):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, label.encode() + b"\x01", hashlib.sha256).digest()


def check_account_secret_key():
    vectors = load_account("secret-key.json")
    account = unhex(vectors["account_id_hex"])
    key = unhex(vectors["secret_key_hex"])
    expect("account secret key: label", vectors["check_label"], "obsidian/v1/secret-key-check")
    expect("account secret key: check", sha256(b"obsidian/v1/secret-key-check\x01" + account + key)[:4],
           unhex(vectors["check_hex"]))
    expect("account secret key: text", secret_key_text(account, key), vectors["encoded"])


def check_account_derivation():
    vectors = load_account("password-derivation.json")
    secret_key = unhex(vectors["secret_key_hex"])
    expect("account derivation: opaque label", vectors["opaque_password_label"], "obsidian/v1/opaque-password")
    for case in vectors["opaque_inputs"]:
        normalized = unicodedata.normalize("NFKC", case["password"]).encode()
        expect(f"account derivation: {case['name']}: nfkc", normalized, unhex(case["normalized_hex"]))
        built = hmac.new(secret_key, b"obsidian/v1/opaque-password" + normalized, hashlib.sha256).digest()
        expect(f"account derivation: {case['name']}: opaque input", built, unhex(case["opaque_input_hex"]))
    local = vectors["local"]
    expect("account derivation: local label", local["label"], "obsidian/v1/local-password-wrap")
    expect("account derivation: local password key",
           salted_subkey(secret_key, unhex(local["stretched_hex"]), "obsidian/v1/local-password-wrap"),
           unhex(local["local_password_key_hex"]))
    expect("account derivation: password wrap label", vectors["password_wrap_label"], "obsidian/v1/password-wrap")
    expect("account derivation: password wrapping key",
           subkey(unhex(vectors["export_key_hex"]), "obsidian/v1/password-wrap"),
           unhex(vectors["password_wrapping_key_hex"]))


def check_account_slots():
    vectors = load_account("root-key-slots.json")
    account = unhex(vectors["account_id_hex"])
    epoch = vectors["epoch"]
    expect("account slots: label", vectors["label"], "obsidian/v1/account-slot")
    header = {"v": 1, "epoch": epoch, "suite": 2, "account": account}
    aad_base = {**header, "label": "obsidian/v1/account-slot"}
    server = vectors["server_password"]
    local = vectors["local_password"]
    recovery = vectors["recovery"]
    recovery_id = subkey(unhex(recovery["recovery_key_hex"]), "obsidian/v1/recovery-id")
    expect("account slots: recovery id", recovery_id, unhex(recovery["recovery_id_hex"]))
    argon2 = {"salt": unhex(local["salt_hex"]), "argon2": local["argon2"]}
    cases = [
        ("server-password", server, {}, {"nonce": unhex(server["nonce_hex"])}),
        ("local-password", local, argon2, {"nonce": unhex(local["nonce_hex"]), **argon2}),
        ("recovery", recovery, {"recovery_id": recovery_id}, None),
    ]
    for kind, case, extra_aad, extra_slot in cases:
        expect(f"account slots: {kind}: aad", encode({**aad_base, "kind": kind, **extra_aad}), unhex(case["aad_hex"]))
        slot = unhex(case["slot_hex"])
        canonical(f"account slots: {kind}: canonical", slot)
        fields = decode(slot)
        expect(f"account slots: {kind}: ct length", len(fields.get("ct", b"")), 32 + 16)
        if extra_slot is None:
            expect(f"account slots: {kind}: enc length", len(fields.get("enc", b"")), XWING_ENC_LEN)
            extra_slot = {"enc": fields.get("enc")}
        rebuilt = {**header, "kind": kind, "ct": fields.get("ct"), **extra_slot}
        expect(f"account slots: {kind}: layout", encode(rebuilt), slot)


def check_account_kit():
    vectors = load_account("recovery-kit.json")
    account = unhex(vectors["account_id_hex"])
    payload = (
        "obsidian-kit:1?account=" + account.hex()
        + "&server=" + vectors["server"]
        + "&sk=" + secret_key_text(account, unhex(vectors["secret_key_hex"]))
        + "&rk=" + recovery_key_text(unhex(vectors["recovery_key_hex"]))
    )
    expect("account kit: payload", payload, vectors["payload"])


def from_description(value):
    if isinstance(value, dict) and list(value) == ["bytes_hex"]:
        return unhex(value["bytes_hex"])
    if isinstance(value, dict):
        return {key: from_description(item) for key, item in value.items()}
    if isinstance(value, list):
        return [from_description(item) for item in value]
    return value


def check_model_items():
    vectors = json.loads((SPEC / "model" / "item.json").read_text())
    for case in vectors["items"]:
        expect(f"model item: {case['name']}", encode(from_description(case["item"])), unhex(case["cbor_hex"]))
    structural = {"trailing_byte", "indefinite_length_text", "unsorted_keys", "non_minimal_integer"}
    for case in vectors["decode_failures"]:
        expect(f"model item failure: {case['name']}: canonical CBOR",
               is_canonical(unhex(case["cbor_hex"])), case["name"] not in structural)


def check_import_export():
    vectors = json.loads((SPEC / "import" / "obsidian-export.json").read_text())
    password_key = unhex(vectors["password_key_hex"])
    expect("export: export key", subkey(password_key, vectors["label"]), unhex(vectors["export_key_hex"]))
    salt = unhex(vectors["salt_hex"])
    aad = {"v": 1, "salt": salt, "label": vectors["label"], "suite": 2,
           "argon2": vectors["argon2"], "created": vectors["created"]}
    expect("export: aad", encode(aad), unhex(vectors["aad_hex"]))
    vaults = []
    for vault in vectors["vaults"]:
        items = []
        for entry in vault["items"]:
            item = unhex(entry["item_hex"])
            canonical(f"export: item in {vault['name']}", item)
            wire = {"item": item, "tags": entry["tags"]}
            if "folder" in entry:
                wire["folder"] = entry["folder"]
            items.append(wire)
        vaults.append({"name": vault["name"], "items": items})
    payload = encode({"v": 1, "vaults": vaults})
    expect("export: payload", payload, unhex(vectors["payload_hex"]))
    ct = unhex(vectors["ct_hex"])
    expect("export: ciphertext length", len(ct), len(payload) + 16)
    envelope = {"v": 1, "ct": ct, "salt": salt, "nonce": unhex(vectors["nonce_hex"]), "suite": 2,
                "argon2": vectors["argon2"], "created": vectors["created"]}
    file = unhex(vectors["file_hex"])
    expect("export: file", encode(envelope), file)
    canonical("export: canonical file", file)
    expect("export: nonce length", len(envelope["nonce"]), 24)
    expect("export: salt length", len(salt), 16)


def load_keys(name):
    return json.loads((SPEC / "keys" / name).read_text())


def safety_number(fingerprint):
    return " ".join(f"{int.from_bytes(fingerprint[at:at + 5], 'big') % 100000:05}" for at in range(0, 30, 5))


def identity_fingerprint(keys, suite=2):
    return sha256(encode({"v": 1, "ask": unhex(keys["ask_pub_hex"]), "uek": unhex(keys["uek_pub_hex"]),
                          "suite": suite, "sig_alg": 1}))


def check_keys_identity():
    vectors = load_keys("identity.json")
    for name in ("alice", "bob"):
        keys = vectors[name]
        fingerprint = identity_fingerprint(keys)
        expect(f"keys identity: {name}: fingerprint", fingerprint, unhex(keys["fingerprint_hex"]))
        expect(f"keys identity: {name}: safety number", safety_number(fingerprint), keys["safety_number"])


def check_keys_directory():
    vectors = load_keys("directory.json")
    expect("keys directory: labels", (vectors["label"], vectors["continuity_label"]),
           ("obsidian/v1/key-directory", "obsidian/v1/key-continuity"))
    previous = None
    for seq, name in ((1, "first"), (2, "rotated")):
        case = vectors[name]
        keys = case["keys"]
        body = {"v": 1, "ask": unhex(keys["ask_pub_hex"]), "seq": seq, "uek": unhex(keys["uek_pub_hex"]),
                "suite": 2, "account": unhex(keys["account_id_hex"]), "sig_alg": 1}
        if previous is not None:
            body["previous"] = previous
        expect(f"keys directory: {name}: body", encode(body), unhex(case["body_hex"]))
        entry = unhex(case["entry_hex"])
        canonical(f"keys directory: {name}: canonical", entry)
        fields = decode(entry)
        expect(f"keys directory: {name}: signature length", len(fields.get("sig", b"")), 64)
        signed = {**body, "sig": fields.get("sig")}
        if previous is not None:
            expect(f"keys directory: {name}: continuity length", len(fields.get("cont", b"")), 64)
            signed["cont"] = fields.get("cont")
        expect(f"keys directory: {name}: layout", encode(signed), entry)
        previous = identity_fingerprint(keys)
    rotated = vectors["rotated"]["keys"]
    pin = {"v": 1, "ask": unhex(rotated["ask_pub_hex"]), "seq": 2, "suite": 2, "account": unhex(rotated["account_id_hex"]),
           "fingerprint": previous, "out_of_band": False}
    expect("keys directory: pin after rotation", encode(pin), unhex(vectors["pin_after_rotation_hex"]))
    check_suite_pin(vectors["suite_pin"], vectors["first"]["keys"])


def check_suite_pin(cases, first):
    raised = cases["test_suite"]
    expect("suite pin: test suite is no real suite", raised > 2, True)

    def pin(keys, seq, suite):
        return {"v": 1, "ask": unhex(keys["ask_pub_hex"]), "seq": seq, "suite": suite,
                "account": unhex(keys["account_id_hex"]), "fingerprint": identity_fingerprint(keys, suite),
                "out_of_band": False}

    for name, seq, suite, previous in (("raised", 2, raised, identity_fingerprint(first)),
                                       ("kept", 3, raised, identity_fingerprint(cases["raised"]["keys"], raised)),
                                       ("lowered", 3, 2, identity_fingerprint(cases["raised"]["keys"], raised))):
        case = cases[name]
        keys = case["keys"]
        fingerprint = identity_fingerprint(keys, suite)
        expect(f"suite pin: {name}: suite", case["suite"], suite)
        expect(f"suite pin: {name}: fingerprint", fingerprint, unhex(keys["fingerprint_hex"]))
        expect(f"suite pin: {name}: safety number", safety_number(fingerprint), keys["safety_number"])
        body = {"v": 1, "ask": unhex(keys["ask_pub_hex"]), "seq": seq, "uek": unhex(keys["uek_pub_hex"]),
                "suite": suite, "account": unhex(keys["account_id_hex"]), "sig_alg": 1, "previous": previous}
        expect(f"suite pin: {name}: body", encode(body), unhex(case["body_hex"]))
        fields = decode(unhex(case["entry_hex"]))
        expect(f"suite pin: {name}: signature lengths", [len(fields[key]) for key in ("sig", "cont")], [64, 64])
        expect(f"suite pin: {name}: layout", encode({**body, "sig": fields["sig"], "cont": fields["cont"]}),
               unhex(case["entry_hex"]))
    expect("suite pin: first pin", encode(pin(first, 1, 2)), unhex(cases["first_pin_hex"]))
    expect("suite pin: raised pin", encode(pin(cases["raised"]["keys"], 2, raised)), unhex(cases["raised_pin_hex"]))

    def checked(case):
        suite = decode(unhex(cases[case["pin"]]))["suite"]
        for name in case["chain"]:
            served = decode(unhex(cases[name]["entry_hex"]))["suite"]
            if served < suite:
                return None
            suite = served
        return suite

    expect("suite pin: case counts", (len(cases["accepted"]), len(cases["refused"])), (3, 2))
    for case in cases["accepted"]:
        expect(f"suite pin: {case['chain']} accepted", checked(case), case["suite"])
    for case in cases["refused"]:
        expect(f"suite pin: {case['chain']} refused", (checked(case), case["error"]), (None, "downgrade"))


def check_keys_vault():
    vectors = load_keys("vault-keys.json")
    vault, item, account = (unhex(vectors[key]) for key in ("vault_id_hex", "item_id_hex", "account_id_hex"))
    epoch, user_epoch, version = vectors["epoch"], vectors["user_epoch"], vectors["item_version"]
    header = {"v": 1, "suite": 2}
    cases = [
        ("vault_key", "obsidian/v1/vault-key",
         {"kind": "vault-key", "epoch": epoch, "vault": vault, "account": account, "user_epoch": user_epoch},
         {"epoch": epoch, "vault": vault, "account": account, "user_epoch": user_epoch}),
        ("item_key", "obsidian/v1/item-key",
         {"item": item, "kind": "item-key", "epoch": epoch, "vault": vault},
         {"item": item, "epoch": epoch, "vault": vault}),
    ]
    for name, label, aad, layout in cases:
        case = vectors[name]
        expect(f"keys vault: {name}: label", case["label"], label)
        expect(f"keys vault: {name}: aad", encode({**header, **aad, "label": label}), unhex(case["aad_hex"]))
        wrapped = unhex(case["wrapped_hex"])
        canonical(f"keys vault: {name}: canonical", wrapped)
        ct = decode(wrapped).get("ct", b"")
        expect(f"keys vault: {name}: ct length", len(ct), 32 + 16)
        rebuilt = {**header, **layout, "ct": ct, "nonce": unhex(case["nonce_hex"])}
        expect(f"keys vault: {name}: layout", encode(rebuilt), wrapped)
    record = vectors["record"]
    expect("keys vault: record label", record["label"], "obsidian/v1/item-record")
    aad = {**header, "item": item, "kind": "item", "label": "obsidian/v1/item-record", "vault": vault,
           "version": version}
    expect("keys vault: record aad", encode(aad), unhex(record["aad_hex"]))
    sealed = unhex(record["record_hex"])
    canonical("keys vault: record canonical", sealed)
    ct = decode(sealed).get("ct", b"")
    padded = (len(unhex(record["plaintext_hex"])) // 256 + 1) * 256
    expect("keys vault: record ct length", len(ct), padded + 16)
    expect("keys vault: record layout", encode({**header, "ct": ct, "nonce": unhex(record["nonce_hex"])}), sealed)


def check_keys_share():
    vectors = load_keys("share.json")
    identities = load_keys("identity.json")
    alice, bob = identities["alice"], identities["bob"]
    expect("keys share: label", vectors["label"], "obsidian/v1/vault-share")
    common = {"v": 1, "role": vectors["role"], "epoch": vectors["epoch"], "suite": 2,
              "vault": unhex(vectors["vault_id_hex"]), "sender": unhex(alice["account_id_hex"]),
              "recipient": unhex(bob["account_id_hex"]), "sender_fp": unhex(alice["fingerprint_hex"]),
              "recipient_fp": unhex(bob["fingerprint_hex"])}
    expect("keys share: aad", encode({**common, "label": vectors["label"]}), unhex(vectors["aad_hex"]))
    grant = unhex(vectors["grant_hex"])
    canonical("keys share: canonical", grant)
    fields = decode(grant)
    expect("keys share: enc length", len(fields.get("enc", b"")), XWING_ENC_LEN)
    expect("keys share: ct length", len(fields.get("ct", b"")), 32 + 16)
    body = {**common, "ct": fields.get("ct"), "enc": fields.get("enc"), "sig_alg": 1}
    expect("keys share: body", encode(body), unhex(vectors["body_hex"]))
    expect("keys share: layout", encode({**body, "sig": fields.get("sig")}), grant)


def check_keys_rekey_job():
    vectors = load_keys("rekey-job.json")
    job = {"v": 1, "to": vectors["to"], "done": [unhex(item) for item in vectors["done_hex"]],
           "from": vectors["from"], "vault": unhex(vectors["vault_id_hex"]),
           "pending": [unhex(item) for item in vectors["pending_hex"]]}
    expect("keys rekey job: layout", encode(job), unhex(vectors["job_hex"]))


def check_keys_membership():
    vectors = load_keys("membership.json")
    members = vectors["members"]
    expect("keys membership: label", vectors["label"], "obsidian/v1/vault-membership")
    vault = unhex(vectors["vault_id_hex"])
    for name in ("alice", "bob", "carol"):
        keys = members[name]
        expect(f"keys membership: {name}: fingerprint", identity_fingerprint(keys), unhex(keys["fingerprint_hex"]))

    def check_entry(label, case, prev, roster):
        issuer = roster[case["issuer"]]
        signer = roster[case.get("signer", case["issuer"])]
        body = {"v": 1, "seq": case["seq"], "kind": case["kind"], "prev": prev, "suite": 2, "vault": vault,
                "issuer": unhex(issuer["account_id_hex"]), "sig_alg": 1,
                "issuer_fp": unhex(signer["fingerprint_hex"])}
        if "role" in case:
            body["role"] = case["role"]
        if "epoch" in case:
            body["epoch"] = case["epoch"]
        if "member" in case:
            body["member"] = unhex(roster[case["member"]]["account_id_hex"])
        if "reg_seq" in case:
            body["reg_seq"] = case["reg_seq"]
            body["reg_head"] = unhex(case["reg_head_hex"])
        expect(f"keys membership: {label}: body", encode(body), unhex(case["body_hex"]))
        expect(f"keys membership: {label}: hash", sha256(encode(body)), unhex(case["hash_hex"]))
        entry = unhex(case["entry_hex"])
        canonical(f"keys membership: {label}: canonical", entry)
        sig = decode(entry).get("sig", b"")
        expect(f"keys membership: {label}: signature length", len(sig), 64)
        expect(f"keys membership: {label}: layout", encode({**body, "sig": sig}), entry)

    chain = vectors["chain"]
    prev = bytes(32)
    for seq, case in enumerate(chain):
        expect(f"keys membership: {case['name']}: seq", case["seq"], seq)
        check_entry(case["name"], case, prev, members)
        prev = unhex(case["hash_hex"])
    expect("keys membership: kinds", [case["kind"] for case in chain],
           ["genesis", "add", "add", "change-role", "remove", "epoch"])
    for case in vectors["refused"]:
        entry = case["entry"]
        check_entry(f"refused {case['name']}", entry, unhex(chain[entry["seq"] - 1]["hash_hex"]), members)
    history = vectors["history"]
    history_members = {**members, **history["members"]}
    for name, keys in history["members"].items():
        expect(f"keys membership history: {name}: fingerprint", identity_fingerprint(keys), unhex(keys["fingerprint_hex"]))
    history_chain = history["chain"]
    prev = bytes(32)
    for seq, case in enumerate(history_chain):
        expect(f"keys membership history: {case['name']}: seq", case["seq"], seq)
        check_entry(f"history {case['name']}", case, prev, history_members)
        prev = unhex(case["hash_hex"])
    for case in history["refused"]:
        entry = case["entry"]
        earlier = bytes(32) if entry["seq"] == 0 else unhex(history_chain[entry["seq"] - 1]["hash_hex"])
        check_entry(f"history refused {case['name']}", entry, earlier, history_members)


def check_keys_service_account():
    vectors = load_keys("service-account.json")
    expect("keys service account: label", vectors["label"], "obsidian/v1/service-account")
    identities = vectors["identities"]
    for name in ("issuer", "service", "other"):
        keys = identities[name]
        fingerprint = identity_fingerprint(keys)
        expect(f"keys service account: {name}: fingerprint", fingerprint, unhex(keys["fingerprint_hex"]))
        expect(f"keys service account: {name}: safety number", safety_number(fingerprint), keys["safety_number"])
    issuer, service = identities["issuer"], identities["service"]
    grant = vectors["grant"]
    scope = [{"role": entry["role"], "vault": unhex(entry["vault_id_hex"])} for entry in grant["scope"]]
    expect("keys service account: scope non-empty", len(scope) > 0, True)
    expect("keys service account: scope sorted", all(a["vault"] < b["vault"] for a, b in zip(scope, scope[1:])), True)
    expect("keys service account: scope roles", {entry["role"] for entry in scope} <= {"view", "edit"}, True)
    expect("keys service account: valid window", grant["issued_at"] <= grant["valid_at"] < grant["expires_at"], True)
    body = {
        "v": 1,
        "kind": "service-account",
        "epoch": grant["epoch"],
        "scope": scope,
        "suite": 2,
        "issuer": unhex(issuer["account_id_hex"]),
        "account": unhex(service["account_id_hex"]),
        "sig_alg": 1,
        "token_id": unhex(grant["token_id_hex"]),
        "issued_at": grant["issued_at"],
        "issuer_fp": unhex(issuer["fingerprint_hex"]),
        "account_fp": unhex(service["fingerprint_hex"]),
        "expires_at": grant["expires_at"],
    }
    expect("keys service account: body", encode(body), unhex(grant["body_hex"]))
    raw = unhex(grant["grant_hex"])
    canonical("keys service account: canonical", raw)
    sig = decode(raw).get("sig", b"")
    expect("keys service account: signature length", len(sig), 64)
    expect("keys service account: layout", encode({**body, "sig": sig}), raw)
    for case in vectors["refused"]:
        label = f"keys service account refused: {case['name']}"
        raw = unhex(case["grant_hex"])
        if case["error"] == "non-canonical":
            expect(f"{label}: non-canonical", is_canonical(raw), False)
            continue
        canonical(f"{label}: canonical", raw)
        fields = decode(raw)
        sig = fields.get("sig", b"")
        expect(f"{label}: signature length", len(sig), 64)
        body_fields = {key: value for key, value in fields.items() if key != "sig"}
        expect(f"{label}: body", encode(body_fields), unhex(case["body_hex"]))
        error = case["error"]
        if error == "disallowed-role":
            expect(f"{label}: contains manage", any(entry["role"] == "manage" for entry in fields["scope"]), True)
        elif error == "empty-scope":
            expect(f"{label}: empty scope", fields["scope"], [])
        elif error == "invalid-scope":
            vaults = [entry["vault"] for entry in fields["scope"]]
            expect(f"{label}: not strictly ascending", any(a >= b for a, b in zip(vaults, vaults[1:])), True)
        elif error == "wrong-account-kind":
            expect(f"{label}: user kind", fields["kind"], "user")
        elif error == "malformed":
            expect(f"{label}: zero epoch", fields["epoch"], 0)
        elif error == "invalid-expiry":
            expect(f"{label}: expires_at <= issued_at", fields["expires_at"] <= fields["issued_at"], True)
        elif error == "expired":
            expect(f"{label}: now >= expires_at", case["now"] >= fields["expires_at"], True)
        elif error == "clock-rollback":
            expect(f"{label}: now < issued_at", case["now"] < fields["issued_at"], True)
        elif error == "wrong-sender":
            expect(f"{label}: issuer mismatch",
                   unhex(identities[case["issuer"]]["account_id_hex"]) != fields["issuer"], True)
        elif error == "wrong-recipient":
            expect(f"{label}: service mismatch",
                   unhex(identities[case["service"]]["account_id_hex"]) != fields["account"], True)


def check_keys_service_write():
    vectors = load_keys("service-write.json")
    expect("keys service write: label", vectors["label"], "obsidian/v1/service-write")
    write, service = vectors["write"], vectors["identities"]["service"]
    wrapped, record = unhex(write["wrapped_hex"]), unhex(write["record_hex"])
    body = {
        "v": 1,
        "id": unhex(write["id_hex"]),
        "item": unhex(write["item_id_hex"]),
        "suite": 2,
        "record": record,
        "account": unhex(service["account_id_hex"]),
        "created": write["created"],
        "sig_alg": 1,
        "wrapped": wrapped,
        "token_id": unhex(write["token_id_hex"]),
    }
    expect("keys service write: body", encode(body), unhex(write["body_hex"]))
    raw = unhex(write["write_hex"])
    canonical("keys service write: canonical", raw)
    sig = decode(raw).get("sig", b"")
    expect("keys service write: signature length", len(sig), 64)
    expect("keys service write: layout", encode({**body, "sig": sig}), raw)
    fields = decode(wrapped)
    expect("keys service write: wrapped vault", fields["vault"], unhex(write["vault_id_hex"]))
    expect("keys service write: wrapped item", fields["item"], body["item"])
    expect("keys service write: wrapped epoch", fields["epoch"], vectors["epoch"])
    grant = decode(unhex(vectors["grant_hex"]))
    expect("keys service write: grant", grant["token_id"], body["token_id"])
    expect("keys service write: one field", len(decode(unhex(write["plaintext_hex"]))["fields"]), 1)


def emergency_aad(fields, vault, epoch, label):
    return encode({
        "v": fields["v"],
        "id": fields["id"],
        "kind": fields["kind"],
        "epoch": epoch,
        "label": label,
        "owner": fields["owner"],
        "suite": fields["suite"],
        "vault": vault,
        "contact": fields["contact"],
        "owner_fp": fields["owner_fp"],
        "min_suite": fields["min_suite"],
        "wait_secs": fields["wait_secs"],
        "contact_fp": fields["contact_fp"],
    })


def check_emergency_anchor(vectors, anchor):
    registry = load("registry.json")
    sources = {
        "entries": [unhex(entry["body_hex"]) for entry in registry["entries"]],
        "suite_floor": [unhex(entry["body_hex"]) for entry in registry["suite_floor"]["entries"]],
    }
    seq, hash_ = anchor["seq"], anchor["hash"]
    expect("keys emergency anchor: names the shared registry entry", sha256(sources["entries"][seq]), hash_)
    cases = vectors["anchor_chains"]
    expect("keys emergency anchor: case count", len(cases), 4)
    for case in cases:
        label = f"keys emergency anchor: {case['name']}"
        chain = [body for source, take in case["chain"] for body in sources[source][:take]]
        for index, body in enumerate(chain):
            fields = decode(body)
            expect(f"{label}: entry {index} seq", fields["seq"], index)
            if index:
                expect(f"{label}: entry {index} links to its parent", fields["prev"], sha256(chain[index - 1]))
        holds = len(chain) > seq and sha256(chain[seq]) == hash_
        expect(f"{label}: result", "accepted" if holds else "tampered", case["result"])


def check_keys_emergency():
    vectors = load_keys("emergency.json")
    expect("keys emergency: label", vectors["label"], "obsidian/v1/emergency-grant")
    expect("keys emergency: kind", vectors["kind"], "emergency-grant")
    min_wait = vectors["min_waiting_period_secs"]
    default_wait = vectors["default_waiting_period_secs"]
    max_wait = vectors["max_waiting_period_secs"]
    expect("keys emergency: waiting bounds", (min_wait, default_wait, max_wait), (86400, 604800, 31536000))
    test_suite = vectors["test_suite"]
    expect("keys emergency: test suite is no real suite", test_suite > 2, True)
    identities = vectors["identities"]
    for name in ("owner", "contact", "other"):
        keys = identities[name]
        fingerprint = identity_fingerprint(keys)
        expect(f"keys emergency: {name}: fingerprint", fingerprint, unhex(keys["fingerprint_hex"]))
        expect(f"keys emergency: {name}: safety number", safety_number(fingerprint), keys["safety_number"])
    owner, contact = identities["owner"], identities["contact"]
    grant = vectors["grant"]
    raw = unhex(grant["grant_hex"])
    canonical("keys emergency: canonical", raw)
    fields = decode(raw)
    sig = fields.get("sig", b"")
    expect("keys emergency: signature length", len(sig), 64)
    expect("keys emergency: waiting period in bounds", min_wait <= grant["wait_secs"] <= max_wait, True)
    wire_vaults = fields.get("vaults", [])
    expect("keys emergency: vault count", len(wire_vaults), len(grant["vaults"]))
    vault_ids = [entry["vault"] for entry in wire_vaults]
    expect("keys emergency: vaults strictly sorted", all(a < b for a, b in zip(vault_ids, vault_ids[1:])), True)
    body = {
        "v": 1,
        "id": unhex(grant["id_hex"]),
        "kind": vectors["kind"],
        "owner": unhex(owner["account_id_hex"]),
        "suite": grant["suite"],
        "vaults": wire_vaults,
        "contact": unhex(contact["account_id_hex"]),
        "sig_alg": 1,
        "owner_fp": unhex(owner["fingerprint_hex"]),
        "registry": {"seq": grant["registry"]["seq"], "hash": unhex(grant["registry"]["hash_hex"])},
        "min_suite": grant["min_suite"],
        "wait_secs": grant["wait_secs"],
        "contact_fp": unhex(contact["fingerprint_hex"]),
    }
    expect("keys emergency: body", encode(body), unhex(grant["body_hex"]))
    check_emergency_anchor(vectors, body["registry"])
    expect("keys emergency: layout", encode({**body, "sig": sig}), raw)
    for index, (wire_vault, expected) in enumerate(zip(wire_vaults, grant["vaults"])):
        vault_id = unhex(expected["vault_id_hex"])
        expect(f"keys emergency: vault {index}: id and epoch",
               (wire_vault["vault"], wire_vault["epoch"]), (vault_id, expected["epoch"]))
        expect(f"keys emergency: vault {index}: enc length", len(wire_vault["enc"]), XWING_ENC_LEN)
        expect(f"keys emergency: vault {index}: ct length", len(wire_vault["ct"]), 32 + 16)
        aad = emergency_aad(body, vault_id, expected["epoch"], vectors["label"])
        expect(f"keys emergency: vault {index}: aad", aad, unhex(expected["aad_hex"]))
    for case in vectors["refused"]:
        label = f"keys emergency refused: {case['name']}"
        raw = unhex(case["grant_hex"])
        if case["name"] == "non-canonical cbor":
            expect(f"{label}: non-canonical", is_canonical(raw), False)
            continue
        canonical(f"{label}: canonical", raw)
        fields = decode(raw)
        sig = fields.get("sig", b"")
        expect(f"{label}: signature length", len(sig), 64)
        body_fields = {key: value for key, value in fields.items() if key != "sig"}
        expect(f"{label}: body", encode(body_fields), unhex(case["body_hex"]))
        error = case["error"]
        if error == "malformed":
            expect(f"{label}: no registry anchor", "registry" in fields, False)
        elif error == "signature":
            changed = case["body_hex"] != grant["body_hex"] or sig != decode(unhex(grant["grant_hex"]))["sig"]
            expect(f"{label}: body or signature differs from the signed grant", changed, True)
        elif error == "invalid-waiting-period":
            expect(f"{label}: outside waiting bounds", not (min_wait <= fields["wait_secs"] <= max_wait), True)
        elif error == "empty-vault-selection":
            expect(f"{label}: empty vaults", fields["vaults"], [])
        elif error == "duplicate-vault":
            ids = [entry["vault"] for entry in fields["vaults"]]
            expect(f"{label}: duplicate vault", len(set(ids)) < len(ids), True)
        elif error == "non-canonical":
            ids = [entry["vault"] for entry in fields["vaults"]]
            expect(f"{label}: unsorted vaults", any(a >= b for a, b in zip(ids, ids[1:])), True)
        elif error == "unsupported-suite":
            expect(f"{label}: unsupported suite",
                   fields["suite"] not in (2, test_suite) or fields["min_suite"] not in (2, test_suite), True)
        elif error == "downgrade":
            floor = case.get("suite_floor", 2)
            expect(f"{label}: downgrade",
                   fields["min_suite"] > fields["suite"] or fields["suite"] < floor or fields["min_suite"] < floor,
                   True)
        elif error == "wrong-sender":
            expect(f"{label}: owner mismatch",
                   unhex(identities[case["owner"]]["account_id_hex"]) != fields["owner"], True)
        elif error == "wrong-recipient":
            expect(f"{label}: contact mismatch",
                   unhex(identities[case["contact"]]["account_id_hex"]) != fields["contact"], True)


def org_recovery_record(vectors, kind, fields):
    member = vectors["identities"]["member"]
    return {
        "v": 1,
        "org": unhex(vectors["orgs"]["org"]),
        "kind": kind,
        "suite": fields["suite"],
        "member": unhex(member["account_id_hex"]),
        "ork_fp": unhex(vectors["orks"]["ork"]["fingerprint_hex"]),
        "sig_alg": 1,
        "member_fp": unhex(member["fingerprint_hex"]),
        "min_suite": fields["min_suite"],
    }


def check_org_recovery_refusals(vectors, kind, cases, identities):
    test_suite = vectors["test_suite"]
    for case in cases:
        label = f"keys org recovery {kind} refused: {case['name']}"
        raw = unhex(case["raw_hex"])
        if case["name"] == "non-canonical cbor":
            expect(f"{label}: non-canonical", is_canonical(raw), False)
            continue
        canonical(f"{label}: canonical", raw)
        fields = decode(raw)
        expect(f"{label}: signature length", len(fields.get("sig", b"")), 64)
        body = {key: value for key, value in fields.items() if key != "sig"}
        expect(f"{label}: body", encode(body), unhex(case["body_hex"]))
        error = case["error"]
        if error == "malformed":
            expect(f"{label}: malformed", fields["kind"] != kind or fields.get("user_epoch") == 0, True)
        elif error == "unsupported-suite":
            expect(f"{label}: unsupported suite",
                   fields["suite"] not in (2, test_suite) or fields["min_suite"] not in (2, test_suite), True)
        elif error == "downgrade":
            floor = case.get("suite_floor", 2)
            expect(f"{label}: downgrade",
                   fields["min_suite"] > fields["suite"] or fields["suite"] < floor or fields["min_suite"] < floor,
                   True)
        elif error == "wrong-sender":
            expect(f"{label}: member mismatch",
                   unhex(identities[case["member"]]["account_id_hex"]) != fields["member"], True)
        elif error == "wrong-organization":
            expect(f"{label}: org mismatch", unhex(vectors["orgs"][case["org"]]) != fields["org"], True)
        elif error == "wrong-key":
            expect(f"{label}: ork mismatch",
                   unhex(vectors["orks"][case["ork"]]["fingerprint_hex"]) != fields["ork_fp"], True)
        elif error == "policy-mismatch":
            expect(f"{label}: policy mismatch",
                   unhex(vectors["policies"][case["policy"]]) != fields["policy_digest"], True)
        elif error == "not-revoked":
            expect(f"{label}: other enrolment",
                   fields["enrolment_id"] != unhex(vectors["enrolment"]["id_hex"]), True)


def check_keys_org_recovery():
    vectors = load_keys("org-recovery.json")
    expect("keys org recovery: labels", (vectors["enrolment_label"], vectors["revocation_label"]),
           ("obsidian/v1/org-recovery-enrolment", "obsidian/v1/org-recovery-revocation"))
    expect("keys org recovery: kinds", (vectors["enrolment_kind"], vectors["revocation_kind"], vectors["ork_kind"]),
           ("org-recovery-enrolment", "org-recovery-revocation", "org-recovery-key"))
    expect("keys org recovery: test suite is no real suite", vectors["test_suite"] > 2, True)
    identities = vectors["identities"]
    for name in ("member", "other"):
        keys = identities[name]
        fingerprint = identity_fingerprint(keys)
        expect(f"keys org recovery: {name}: fingerprint", fingerprint, unhex(keys["fingerprint_hex"]))
        expect(f"keys org recovery: {name}: safety number", safety_number(fingerprint), keys["safety_number"])
    for name, ork in vectors["orks"].items():
        public = {"v": 1, "org": unhex(vectors["orgs"]["org"]), "kind": vectors["ork_kind"],
                  "suite": ork["suite"], "ork_pub": unhex(ork["public_hex"])}
        expect(f"keys org recovery: {name}: public layout", encode(public), unhex(ork["public_cbor_hex"]))
        expect(f"keys org recovery: {name}: fingerprint", sha256(encode(public)), unhex(ork["fingerprint_hex"]))
    stored = vectors["enrolment"]
    raw = unhex(stored["raw_hex"])
    canonical("keys org recovery: enrolment canonical", raw)
    fields = decode(raw)
    sig = fields.get("sig", b"")
    expect("keys org recovery: enrolment signature length", len(sig), 64)
    expect("keys org recovery: enc length", len(fields.get("enc", b"")), XWING_ENC_LEN)
    expect("keys org recovery: ct length", len(fields.get("ct", b"")), 32 + 16)
    expect("keys org recovery: user_epoch is set", stored["user_epoch"] > 0, True)
    body = {
        **org_recovery_record(vectors, vectors["enrolment_kind"], stored),
        "id": unhex(stored["id_hex"]),
        "ct": fields.get("ct", b""),
        "enc": fields.get("enc", b""),
        "user_epoch": stored["user_epoch"],
        "policy_digest": unhex(vectors["policies"]["policy"]),
    }
    expect("keys org recovery: enrolment body", encode(body), unhex(stored["body_hex"]))
    expect("keys org recovery: enrolment layout", encode({**body, "sig": sig}), raw)
    aad = {key: value for key, value in body.items() if key not in ("ct", "enc", "sig_alg")}
    aad["label"] = vectors["enrolment_label"]
    expect("keys org recovery: enrolment aad", encode(aad), unhex(stored["aad_hex"]))
    revocation = vectors["revocation"]
    raw = unhex(revocation["raw_hex"])
    canonical("keys org recovery: revocation canonical", raw)
    fields = decode(raw)
    sig = fields.get("sig", b"")
    expect("keys org recovery: revocation signature length", len(sig), 64)
    body = {
        **org_recovery_record(vectors, vectors["revocation_kind"], revocation),
        "enrolment_id": unhex(stored["id_hex"]),
    }
    expect("keys org recovery: revocation body", encode(body), unhex(revocation["body_hex"]))
    expect("keys org recovery: revocation layout", encode({**body, "sig": sig}), raw)
    check_org_recovery_refusals(vectors, vectors["enrolment_kind"], vectors["refused_enrolments"], identities)
    check_org_recovery_refusals(vectors, vectors["revocation_kind"], vectors["refused_revocations"], identities)


def check_keys_org_recovery_key():
    vectors = load_keys("org-recovery-key.json")
    prefix = "keys org recovery key"
    expect(f"{prefix}: label", vectors["label"], "obsidian/v1/org-recovery-key-statement")
    expect(f"{prefix}: kind", vectors["kind"], "org-recovery-key-statement")
    identities = vectors["identities"]
    for name, keys in identities.items():
        fingerprint = identity_fingerprint(keys)
        expect(f"{prefix}: {name}: fingerprint", fingerprint, unhex(keys["fingerprint_hex"]))
        expect(f"{prefix}: {name}: safety number", safety_number(fingerprint), keys["safety_number"])
    owner = identities["owner"]
    org = unhex(vectors["orgs"]["org"])
    statements = vectors["statements"]
    for name, stored in statements.items():
        raw = unhex(stored["raw_hex"])
        canonical(f"{prefix}: {name}: canonical", raw)
        sig = decode(raw).get("sig", b"")
        expect(f"{prefix}: {name}: signature length", len(sig), 64)
        body = {"v": 1, "org": org, "seq": stored["seq"], "kind": vectors["kind"], "suite": stored["suite"],
                "signer": unhex(owner["account_id_hex"]), "ork_pub": unhex(stored["ork_public_hex"]), "sig_alg": 1,
                "signer_fp": unhex(owner["fingerprint_hex"])}
        expect(f"{prefix}: {name}: body", encode(body), unhex(stored["body_hex"]))
        expect(f"{prefix}: {name}: layout", encode({**body, "sig": sig}), raw)
        expect(f"{prefix}: {name}: hash", sha256(raw), unhex(stored["hash_hex"]))
    expect(f"{prefix}: rotation raises seq", statements["rotated"]["seq"] > statements["first"]["seq"] > 0, True)
    unsigned = {"v": 1, "org": org, "kind": "org-recovery-key", "suite": statements["first"]["suite"],
                "ork_pub": unhex(statements["first"]["ork_public_hex"])}
    expect(f"{prefix}: unsigned key layout", encode(unsigned), unhex(vectors["unsigned_public_cbor_hex"]))
    for case in vectors["refused"]:
        label, raw = f"{prefix} refused: {case['name']}", unhex(case["raw_hex"])
        if case["error"] == "non-canonical":
            expect(f"{label}: non-canonical", is_canonical(raw), False)
            continue
        canonical(f"{label}: canonical", raw)
        fields = decode(raw)
        body = {key: value for key, value in fields.items() if key != "sig"}
        expect(f"{label}: body", encode(body), unhex(case["body_hex"]))
        signer = (fields["signer"], fields["signer_fp"])
        named = signer == (unhex(owner["account_id_hex"]), unhex(owner["fingerprint_hex"]))
        malformed = fields["kind"] != vectors["kind"] or fields["seq"] == 0 or "sig" not in fields
        reasons = {"malformed": malformed, "unsupported-suite": fields["suite"] != 2,
                   "wrong-organization": fields["org"] != org, "wrong-sender": not named}
        expect(f"{label}: reason", [reason for reason, holds in reasons.items() if holds],
               [] if case["error"] == "signature" else [case["error"]])


def owner_chain(vectors, roster):
    fields = decode(roster)
    entries = [decode(raw) for raw in (fields["owner"], *fields.get("handovers", []))]
    names = {unhex(keys["ask_pub_hex"]): name for name, keys in vectors["identities"].items()}
    return fields, entries, [names[entry["ask"]] for entry in entries]


def owner_chain_fault(vectors, entries, names):
    prints = [identity_fingerprint(vectors["identities"][name]) for name in names]
    if any(entry["account"] != entries[0]["account"] for entry in entries):
        return "account-mismatch"
    if len(set(prints)) != len(prints):
        return "malformed"
    linked = all(entry["seq"] == at + 1 and entry.get("previous") == (prints[at - 1] if at else None)
                 for at, entry in enumerate(entries))
    return None if linked else "key-changed"


def handover_fault(vectors, held, handover):
    fresh = decode(handover["entry"])
    new_fp = next(unhex(keys["fingerprint_hex"]) for keys in vectors["identities"].values()
                  if unhex(keys["ask_pub_hex"]) == fresh["ask"])
    old_policy, policy = decode(unhex(held["policy_hex"])), decode(handover["policy"])
    if policy["signer_fp"] != new_fp:
        return "wrong-sender"
    if policy["seq"] != old_policy["seq"] + 1 or policy["prev_hash"] != sha256(unhex(held["policy_hex"])):
        return "policy-out-of-order"
    if any(policy[rule] != old_policy[rule] for rule in ("mfa_required", "external_sharing")):
        return "policy-mismatch"
    if "recovery_key" not in handover:
        return None
    old, carried = decode(unhex(held["statement_hex"])), decode(handover["recovery_key"])
    if carried["signer_fp"] != new_fp:
        return "wrong-sender"
    return None if carried["seq"] == old["seq"] + 1 else "wrong-key"


def check_keys_org_owner():
    vectors = load_keys("org-owner.json")
    prefix = "keys org owner"
    expect(f"{prefix}: labels", [vectors[f"{name}_label"] for name in
                                 ("continuity", "directory", "genesis", "policy", "statement")],
           ["obsidian/v1/key-continuity", "obsidian/v1/key-directory", "obsidian/v1/org-genesis",
            "obsidian/v1/org-policy", "obsidian/v1/org-recovery-key-statement"])
    identities, org = vectors["identities"], unhex(vectors["org"])
    for name, keys in identities.items():
        expect(f"{prefix}: {name}: fingerprint", identity_fingerprint(keys), unhex(keys["fingerprint_hex"]))
    order = ["first", "second", "third"]
    for at, state in enumerate(vectors["published"]):
        label, raw = f"{prefix}: published {at}", unhex(state["roster_hex"])
        fields, entries, names = owner_chain(vectors, raw)
        expect(f"{label}: chain", (names, state["owner"]), (order[:at + 1], order[at]))
        expect(f"{label}: links", owner_chain_fault(vectors, entries, names), None)
        layout = {"v": 1, "owner": fields["owner"], "genesis": fields["genesis"]}
        expect(f"{label}: roster layout", encode({**layout, **({"handovers": fields["handovers"]} if at else {})}), raw)
        genesis = decode(fields["genesis"])
        first = {"v": 1, "org": org, "sig": genesis["sig"], "name": vectors["org_name"], "suite": 2, "sig_alg": 1,
                 "owner": unhex(identities["first"]["account_id_hex"]),
                 "owner_fp": unhex(identities["first"]["fingerprint_hex"])}
        expect(f"{label}: genesis layout", encode(first), fields["genesis"])
        for kind in ("policy_hex", "statement_hex"):
            canonical(f"{label}: {kind}", unhex(state[kind]))
            expect(f"{label}: {kind} signer", decode(unhex(state[kind]))["signer_fp"],
                   unhex(identities[order[at]]["fingerprint_hex"]))
    for at, handover in enumerate(vectors["handovers_hex"]):
        label, raw = f"{prefix}: handover {at}", unhex(handover)
        held, after, fields = vectors["published"][at], vectors["published"][at + 1], decode(raw)
        expect(f"{label}: layout", encode({"v": 1, "entry": fields["entry"], "policy": unhex(after["policy_hex"]),
                                           "recovery_key": unhex(after["statement_hex"])}), raw)
        expect(f"{label}: entry", decode(unhex(after["roster_hex"]))["handovers"][-1], fields["entry"])
        expect(f"{label}: accepted", handover_fault(vectors, held, fields), None)
    held = vectors["published"][0]
    for case, seq in zip(vectors["accepted_handovers"], (2, None), strict=True):
        label, raw = f"{prefix} accepted: {case['name']}", unhex(case["raw_hex"])
        canonical(f"{label}: canonical", raw)
        fields = decode(raw)
        carried = decode(fields["recovery_key"]) if "recovery_key" in fields else {}
        expect(f"{label}: accepted", handover_fault(vectors, held, fields), None)
        expect(f"{label}: version", carried.get("seq"), seq)
        expect(f"{label}: not the held key", carried.get("ork_pub") != decode(unhex(held["statement_hex"]))["ork_pub"], True)
    for case in vectors["refused_rosters"]:
        label, raw = f"{prefix} refused: {case['name']}", unhex(case["raw_hex"])
        canonical(f"{label}: canonical", raw)
        fields, entries, names = owner_chain(vectors, raw)
        if case["error"] == "non-canonical":
            expect(f"{label}: empty list", fields["handovers"], [])
            continue
        fault = owner_chain_fault(vectors, entries, names)
        expect(f"{label}: reason", fault, None if case["name"].startswith("link signed") else case["error"])
    for case in vectors["refused_handovers"]:
        raw = unhex(case["raw_hex"])
        canonical(f"{prefix} refused: {case['name']}: canonical", raw)
        expect(f"{prefix} refused: {case['name']}: reason",
               handover_fault(vectors, vectors["published"][0], decode(raw)), case["error"])
    for kind, case in vectors["refused_after"].items():
        late, held = decode(unhex(case["raw_hex"])), decode(unhex(vectors["published"][1][f"{kind}_hex"]))
        expect(f"{prefix} refused: {case['name']}: newer but by the replaced key", (late["seq"], late["signer_fp"]),
               (held["seq"] + 1, unhex(identities["first"]["fingerprint_hex"])))


def restart_fault(vectors, held, restart):
    identities, before = vectors["identities"], decode(unhex(held["roster_hex"]))
    fresh, statement, policy = (decode(restart[name]) for name in ("entry", "restart", "policy"))
    old_policy = decode(unhex(held["policy_hex"]))
    new_fp = next(unhex(keys["fingerprint_hex"]) for keys in identities.values()
                  if unhex(keys["ask_pub_hex"]) == fresh["ask"])
    if fresh["account"] != decode(before["owner"])["account"]:
        return "account-mismatch"
    if fresh["seq"] != 1:
        return "malformed"
    if statement["org"] != unhex(vectors["org"]):
        return "wrong-organization"
    if (statement["signer"], statement["signer_fp"]) != (fresh["account"], new_fp):
        return "wrong-sender"
    if (statement["replaced_fp"], statement["roster_hash"]) != (
            unhex(identities[held["owner"]]["fingerprint_hex"]), sha256(unhex(held["roster_hex"]))):
        return "key-changed"
    if policy["signer_fp"] != new_fp:
        return "wrong-sender"
    if statement["policy_hash"] != sha256(unhex(held["policy_hex"])):
        return "policy-out-of-order"
    if policy["seq"] != old_policy["seq"] + 1 or policy["prev_hash"] != sha256(unhex(held["policy_hex"])):
        return "policy-out-of-order"
    if any(policy[rule] != old_policy[rule] for rule in ("mfa_required", "external_sharing")):
        return "policy-mismatch"
    return None if statement.get("ended_ork_fp") == unhex(vectors["ended_ork_fp_hex"]) else "wrong-key"


def restarted_chain_fault(vectors, raw):
    fields, names = decode(raw), {unhex(keys["ask_pub_hex"]): name for name, keys in vectors["identities"].items()}
    before = {key: value for key, value in fields.items() if key != "restarts"}
    owner = names[decode([fields["owner"], *fields.get("handovers", [])][-1])["ask"]]
    for at, section in enumerate(fields["restarts"]):
        statement = decode(section["restart"])
        if at:
            before = {**before, "restarts": fields["restarts"][:at]}
        if statement["roster_hash"] != sha256(encode(before)) \
                or statement["replaced_fp"] != unhex(vectors["identities"][owner]["fingerprint_hex"]):
            return "key-changed"
        entries = [decode(entry) for entry in (section["owner"], *section.get("handovers", []))]
        chain = [names[entry["ask"]] for entry in entries]
        fault = owner_chain_fault(vectors, entries, chain)
        if fault:
            return fault
        owner = chain[-1]
    return None


def check_keys_org_owner_restart():
    vectors = load_keys("org-owner-restart.json")
    prefix, identities, org = "keys org owner restart", vectors["identities"], unhex(vectors["org"])
    expect(f"{prefix}: label and kind", (vectors["label"], vectors["kind"]),
           ("obsidian/v1/org-owner-restart", "org-owner-restart"))
    for name, keys in identities.items():
        expect(f"{prefix}: {name}: fingerprint", identity_fingerprint(keys), unhex(keys["fingerprint_hex"]))
    before, after, later = vectors["published"]
    for state in vectors["published"]:
        label, raw = f"{prefix}: published by {state['owner']}", unhex(state["roster_hex"])
        canonical(f"{label}: roster", raw)
        expect(f"{label}: roster hash", sha256(raw), unhex(state["roster_hash_hex"]))
        expect(f"{label}: policy signer", decode(unhex(state["policy_hex"]))["signer_fp"],
               unhex(identities[state["owner"]]["fingerprint_hex"]))
    raw = unhex(vectors["restart"]["raw_hex"])
    restart = decode(raw)
    sig = decode(restart["restart"])["sig"]
    body = {"v": 1, "org": org, "kind": vectors["kind"], "suite": 2, "sig_alg": 1,
            "signer": unhex(identities["second"]["account_id_hex"]),
            "signer_fp": unhex(identities["second"]["fingerprint_hex"]),
            "policy_hash": sha256(unhex(before["policy_hex"])),
            "replaced_fp": unhex(identities["first"]["fingerprint_hex"]),
            "roster_hash": sha256(unhex(before["roster_hex"])),
            "ended_ork_fp": unhex(vectors["ended_ork_fp_hex"])}
    expect(f"{prefix}: body", encode(body), unhex(vectors["restart"]["body_hex"]))
    expect(f"{prefix}: statement", encode({**body, "sig": sig}), restart["restart"])
    expect(f"{prefix}: request layout", encode({"v": 1, "entry": restart["entry"], "restart": restart["restart"],
                                                "policy": unhex(after["policy_hex"])}), raw)
    expect(f"{prefix}: accepted", restart_fault(vectors, before, restart), None)
    fields = decode(unhex(before["roster_hex"]))
    section = {"owner": restart["entry"], "restart": restart["restart"]}
    expect(f"{prefix}: roster after it", encode({**fields, "restarts": [section]}), unhex(after["roster_hex"]))
    entry = decode(unhex(vectors["handover_hex"]))["entry"]
    expect(f"{prefix}: roster after a handover", encode({**fields, "restarts": [{**section, "handovers": [entry]}]}),
           unhex(later["roster_hex"]))
    for state in (after, later):
        expect(f"{prefix}: chain up to {state['owner']}", restarted_chain_fault(vectors, unhex(state["roster_hex"])), None)
    for case in vectors["refused_restarts"]:
        label, raw = f"{prefix} refused: {case['name']}", unhex(case["raw_hex"])
        canonical(f"{label}: canonical", raw)
        expect(f"{label}: reason", restart_fault(vectors, before, decode(raw)),
               None if case["error"] == "signature" else case["error"])
    for case in vectors["refused_encodings"]:
        statement = decode(decode(unhex(case["raw_hex"]))["restart"])
        expect(f"{prefix} refused: {case['name']}: malformed",
               statement["kind"] != vectors["kind"] or "sig" not in statement, True)
    for case in vectors["refused_rosters"]:
        label, raw = f"{prefix} refused: {case['name']}", unhex(case["raw_hex"])
        canonical(f"{label}: canonical", raw)
        if case["error"] == "non-canonical":
            expect(f"{label}: empty list", decode(raw)["restarts"], [])
            continue
        expect(f"{label}: reason", restarted_chain_fault(vectors, raw),
               None if case["error"] == "signature" else case["error"])
    refused = vectors["refused_after"]
    for name, owner in (("policy", "first"), ("statement", "first"), ("ended", "second")):
        expect(f"{prefix} refused: {refused[name]['name']}: signer",
               decode(unhex(refused[name]["raw_hex"]))["signer_fp"], unhex(identities[owner]["fingerprint_hex"]))
    ended = decode(unhex(refused["ended"]["raw_hex"]))
    expect(f"{prefix} refused: ended recovery key is the ended one",
           sha256(encode({"v": 1, "org": org, "kind": "org-recovery-key", "suite": 2, "ork_pub": ended["ork_pub"]})),
           unhex(vectors["ended_ork_fp_hex"]))


def check_attachment_stream():
    vectors = load("attachment.json")
    label, chunk = vectors["label"], vectors["chunk_len"]
    expect("attachment: label", label, "obsidian/v1/attachment")
    expect("attachment: sealed chunk length", vectors["sealed_chunk_len"], chunk + 16)
    key, prefix = unhex(vectors["key_hex"]), unhex(vectors["nonce_prefix_hex"])
    ident = unhex(vectors["attachment_id_hex"])
    expect("attachment: prefix length", len(prefix), 19)
    expect("attachment: subkey", subkey(key, label), unhex(vectors["subkey_hex"]))
    for case in vectors["cases"]:
        name, size = case["name"], case["size"]
        data = bytes(index % 251 for index in range(size))
        chunks = size // chunk + 1
        expect(f"attachment {name}: plaintext", sha256(data), unhex(case["plaintext_sha256_hex"]))
        expect(f"attachment {name}: chunks", case["chunks"], chunks)
        expect(f"attachment {name}: sealed length", case["sealed_len"], chunks * (chunk + 16))
        aad = encode({"v": 1, "kind": "attachment-chunk", "label": label, "suite": 2, "chunks": chunks,
                      "attachment": ident})
        expect(f"attachment {name}: aad", aad, unhex(case["aad_hex"]))
        nonces = [prefix + index.to_bytes(4, "big") + bytes([index == chunks - 1]) for index in range(chunks)]
        expect(f"attachment {name}: nonces", [nonce.hex() for nonce in nonces], case["nonces_hex"])
        expect(f"attachment {name}: one hash and tag per chunk",
               (len(case["chunk_sha256_hex"]), len(case["tags_hex"])), (chunks, chunks))
    manifest = vectors["manifest"]
    last = vectors["cases"][-1]
    fields = {"id": ident, "key": key, "name": manifest["name"], "size": manifest["size"],
              "added": manifest["added"], "nonce": prefix, "sha256": unhex(last["plaintext_sha256_hex"])}
    canonical("attachment manifest: canonical", unhex(manifest["manifest_hex"]))
    expect("attachment manifest: layout", encode(fields), unhex(manifest["manifest_hex"]))


def check_share_links():
    vectors = load("share-link.json")
    label, ident, key = vectors["label"], unhex(vectors["id_hex"]), unhex(vectors["key_hex"])
    expect("share link: label", label, "obsidian/v1/share-link")
    expect("share link: address", f"{vectors['server']}/s/{b64url_nopad(ident)}#{b64url_nopad(key)}", vectors["url"])
    expect("share link: lengths", (len(ident), len(key)), (16, 32))
    expect("share link: status token", subkey(key, label + "-status"), unhex(vectors["status_token_hex"]))
    expect("share link: open token", subkey(key, label + "-open"), unhex(vectors["open_token_hex"]))
    expect("share link: sealing key", subkey(key, label), unhex(vectors["sealing_key_hex"]))
    passcode = vectors["passcode"]
    expect("share link: passcode nfkc", unicodedata.normalize("NFKC", passcode["passcode"]).encode(),
           unhex(passcode["normalized_hex"]))
    root = subkey(key + unhex(passcode["stretched_hex"]), label + "-passcode")
    expect("share link: passcode root", root, unhex(passcode["root_hex"]))
    expect("share link: passcode open token", subkey(root, label + "-open"), unhex(passcode["open_token_hex"]))
    expect("share link: passcode sealing key", subkey(root, label), unhex(passcode["sealing_key_hex"]))
    expect("share link: aad", encode({"v": 1, "id": ident, "kind": "share-link", "label": label, "suite": 2}),
           unhex(vectors["aad_hex"]))
    for case in vectors["cases"]:
        name, sealed, content = case["name"], unhex(case["sealed_hex"]), unhex(case["content_hex"])
        canonical(f"share link {name}: sealed", sealed)
        canonical(f"share link {name}: content", content)
        fields = decode(sealed)
        padded = (len(content) // vectors["bucket_len"] + 1) * vectors["bucket_len"]
        expect(f"share link {name}: header", (fields["v"], fields["suite"], fields["nonce"].hex(), len(fields["ct"])),
               (1, 2, case["nonce_hex"], padded + 16))
        expect(f"share link {name}: fields", sorted(fields), ["ct", "nonce", "suite", "v"])


def check_sync_non_canonical_cbor():
    vectors = load_sync("non-canonical-cbor.json")
    for item in vectors["valid"]:
        expect(f"sync non-canonical valid: {item['name']}", is_canonical(unhex(item["cbor_hex"])), True)
    for item in vectors["failures"]:
        expect(f"sync non-canonical failure: {item['name']}", is_canonical(unhex(item["cbor_hex"])), False)


def main():
    check_registry()
    check_receipts()
    check_rotation_blob()
    check_device_slots()
    check_password_normalization()
    check_password_identity()
    check_sign_in_identity()
    check_pending_identity()
    check_pending_rotation()
    check_commits()
    check_key_wrap()
    check_subkeys()
    check_backup()
    check_backup_chunked()
    check_restored_ids()
    check_recovery_blob()
    check_plans()
    check_sync_request_proof()
    check_sync_recovery_proof()
    check_sync_pairing()
    check_sync_api()
    check_sync_non_canonical_cbor()
    check_account_secret_key()
    check_account_derivation()
    check_account_slots()
    check_account_kit()
    check_model_items()
    check_keys_identity()
    check_keys_directory()
    check_keys_vault()
    check_keys_share()
    check_keys_rekey_job()
    check_keys_membership()
    check_keys_service_account()
    check_keys_service_write()
    check_keys_emergency()
    check_keys_org_recovery()
    check_keys_org_recovery_key()
    check_keys_org_owner()
    check_keys_org_owner_restart()
    check_import_export()
    check_export_chunked()
    check_attachment_stream()
    check_share_links()
    for failure in failures:
        print(f"mismatch: {failure}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print("vault, sync, account, model, keys, import, attachment and share link vectors match the independent checks")


if __name__ == "__main__":
    main()
