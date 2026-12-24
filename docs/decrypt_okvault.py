#!/usr/bin/env python3
"""Reference decryptor for okRemote vaults (*.okvault). Independent of the app: it shows exactly how the format works.

    pip install argon2-cffi pynacl
    python3 decrypt_okvault.py my.okvault            # prompts for the passphrase
    OKREMOTE_PASSPHRASE=... python3 decrypt_okvault.py my.okvault

Prints every connection and folder secret as JSON. The output contains PLAINTEXT passwords: protect it.
"""
import base64, getpass, json, os, sqlite3, sys

from argon2.low_level import Type, hash_secret_raw
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as xchacha_decrypt
from nacl.exceptions import CryptoError

PREFIX = "xc20p:v1:"


def open_sealed(key: bytes, sealed: str, owner_id: str, field: str) -> bytes:
    """Sealed value = PREFIX + base64(nonce[24] + ciphertext + tag[16]); AAD = owner_id 0x00 field."""
    if not sealed.startswith(PREFIX):
        raise ValueError("not a sealed value")
    blob = base64.b64decode(sealed[len(PREFIX):], validate=True)
    nonce, ciphertext = blob[:24], blob[24:]
    aad = owner_id.encode() + b"\x00" + field.encode()
    return xchacha_decrypt(ciphertext, aad, nonce, key)


def main(path: str) -> int:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    if db.execute("PRAGMA application_id").fetchone()[0] != 0x4F4B524D:
        sys.exit("not an okRemote vault")
    ws_id, kdf_json, wrapped = db.execute("SELECT id, kdf_params, wrapped_key FROM workspace").fetchone()
    kdf = json.loads(kdf_json)
    assert kdf["alg"] == "argon2id"

    passphrase = os.environ.get("OKREMOTE_PASSPHRASE") or getpass.getpass("Vault passphrase: ")
    kek = hash_secret_raw(
        secret=passphrase.encode("utf-8"), salt=base64.b64decode(kdf["salt"]),
        time_cost=kdf["t_cost"], memory_cost=kdf["m_cost"], parallelism=kdf["p_cost"],
        hash_len=32, type=Type.ID, version=19,
    )
    try:
        vault_key = open_sealed(kek, wrapped, ws_id, "wrapped_key")  # fails here on a wrong passphrase
        canary = open_sealed(vault_key, db.execute("SELECT value FROM settings WHERE key='canary'").fetchone()[0], ws_id, "canary")
    except CryptoError:
        sys.exit("wrong passphrase, or the vault is damaged")
    assert canary == b"okremote-vault"

    out = []
    for table, kind in (("folders", "folder"), ("connections", "connection")):
        for row_id, name, blob in db.execute(f"SELECT id, name, secret_blob FROM {table} WHERE secret_blob IS NOT NULL"):
            try:
                secret = json.loads(open_sealed(vault_key, blob, row_id, "secret"))
            except CryptoError:
                secret = {"error": "DAMAGED: failed authentication"}
            out.append({"kind": kind, "id": row_id, "name": name, "secret": secret})
    json.dump(out, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
