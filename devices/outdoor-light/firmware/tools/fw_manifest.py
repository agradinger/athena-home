#!/usr/bin/env python3
"""Signed firmware manifest of the outdoor light (README "Update (OTA)"). Standard library plus the openssl command.

The light installs an image from the app only with a manifest

    {"fw":1,"project":"OutdoorLight","seq":N,"version":"rN-<sha7>","size":S,"sha256":"<64 hex>","sig":"<b64url r||s>"}

whose signature (ECDSA P-256 over SHA-256) covers the message

    "OLFW1\\n" + project + "\\n" + seq + "\\n" + version + "\\n" + size + "\\n" + sha256hex + "\\n"

Usage:
    fw_manifest.py --sign KEY.pem --bin OutdoorLight.bin --seq N --version rN-abcdef0 OUT.json
        Sign (KEY: PEM "EC PRIVATE KEY", P-256, as written by `openssl ecparam -genkey -noout`). The image's own app
        description must name the same project and version. The key is only read by openssl; nothing of it is printed.
    fw_manifest.py --verify PUBKEY MANIFEST.json [--bin IMAGE]
        Check a manifest (and its image) against a public key: main/fw_key.c, a DER or PEM public key file, or 130 hex
        digits of the uncompressed point.
    fw_manifest.py --verify-vectors app/test/vectors/fw-sign-v1.json
        Check the vector file: versions, messages, hashes, and that exactly the valid cases verify.

Exit code 0 = done / all checks passed, 1 = a check failed, 2 = wrong usage.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

PROJECT = "OutdoorLight"
FW_MANIFEST_VERSION = 1
PROJECT_MAX = 31
VERSION_MAX = 31
U32_MAX = 4294967295
VERSION_RE = re.compile(r"r([0-9]{1,10})-[0-9a-f]{7}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
SIG_RE = re.compile(r"[A-Za-z0-9_-]{86}")
# SubjectPublicKeyInfo prefix of an uncompressed P-256 point (id-ecPublicKey, prime256v1, BIT STRING of 66 bytes)
SPKI_P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
# esp_image_header_t (24) + first segment header (8), then esp_app_desc_t: magic, secure_version, 2 reserved words,
# version[32], project_name[32]
APP_DESC_OFFSET = 32
APP_DESC_MAGIC = 0xABCD5432


class Fail(Exception):
    pass


def version_seq(version):
    """seq of "r<seq>-<sha7>" (same rules as fw_version_seq() in lamp_fw.h), 0 for anything else."""
    if not isinstance(version, str):
        return 0
    m = VERSION_RE.fullmatch(version)
    if m is None:
        return 0
    seq = int(m.group(1))
    return seq if seq <= U32_MAX else 0


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def from_b64url_sig(s):
    if not isinstance(s, str) or SIG_RE.fullmatch(s) is None:
        raise Fail("sig: not 86 base64url characters")
    raw = base64.urlsafe_b64decode(s + "==")
    if len(raw) != 64 or b64url(raw) != s:
        raise Fail("sig: not a canonical base64url encoding of 64 bytes")
    return raw


def is_u32(v):
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= U32_MAX


def printable(s, limit):
    return isinstance(s, str) and 1 <= len(s) <= limit and all(0x20 <= ord(c) <= 0x7E for c in s)


def check_fields(m):
    """The same field rules as fw_manifest_parse() in lamp_fw.h. Returns the raw signature."""
    if not isinstance(m, dict):
        raise Fail("manifest: not a JSON object")
    if m.get("fw") != FW_MANIFEST_VERSION or isinstance(m.get("fw"), bool):
        raise Fail("fw: must be 1")
    if not printable(m.get("project"), PROJECT_MAX):
        raise Fail("project: 1 to 31 printable ASCII characters expected")
    if not is_u32(m.get("seq")):
        raise Fail("seq: an integer 1..4294967295 expected")
    if not printable(m.get("version"), VERSION_MAX) or version_seq(m["version"]) != m["seq"]:
        raise Fail("version: r<seq>-<sha7> with the manifest's seq expected")
    if not is_u32(m.get("size")):
        raise Fail("size: an integer 1..4294967295 expected")
    if not isinstance(m.get("sha256"), str) or SHA_RE.fullmatch(m["sha256"]) is None:
        raise Fail("sha256: 64 lowercase hex digits expected")
    return from_b64url_sig(m.get("sig"))


def signed_message(m):
    return "OLFW1\n%s\n%d\n%s\n%d\n%s\n" % (m["project"], m["seq"], m["version"], m["size"], m["sha256"])


# ---------------------------------------------------------------- DER <-> raw r||s


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_int(v):
    b = v.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + der_len(len(b)) + b


def raw_to_der(sig):
    body = der_int(sig[:32]) + der_int(sig[32:])
    return b"\x30" + der_len(len(body)) + body


def read_der_len(d, i):
    n = d[i]
    i += 1
    if n < 0x80:
        return n, i
    k = n & 0x7F
    if k == 0 or k > 2:
        raise Fail("signature: bad DER length")
    return int.from_bytes(d[i : i + k], "big"), i + k


def der_to_raw(d):
    if len(d) < 8 or d[0] != 0x30:
        raise Fail("signature: not a DER sequence")
    total, i = read_der_len(d, 1)
    if i + total != len(d):
        raise Fail("signature: bad DER sequence length")
    out = b""
    for _ in range(2):
        if d[i] != 0x02:
            raise Fail("signature: DER integer expected")
        n, i = read_der_len(d, i + 1)
        v = d[i : i + n].lstrip(b"\x00")
        i += n
        if len(v) > 32:
            raise Fail("signature: integer longer than 32 bytes")
        out += v.rjust(32, b"\x00")
    if i != len(d):
        raise Fail("signature: trailing bytes")
    return out


# ---------------------------------------------------------------- keys and openssl


def openssl():
    path = shutil.which("openssl")
    if path is None:
        raise Fail("the openssl command is needed")
    return path


def run_openssl(args):
    """Run openssl; returns (exit code, stdout). Its own messages name files and errors, never key contents."""
    r = subprocess.run([openssl()] + args, stdin=subprocess.DEVNULL, capture_output=True)
    return r.returncode, r.stdout


def pem_public(raw65):
    der = SPKI_P256 + raw65
    lines = base64.b64encode(der).decode("ascii")
    body = "\n".join(lines[i : i + 64] for i in range(0, len(lines), 64))
    return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n"


def raw_public(raw65):
    if len(raw65) != 65 or raw65[0] != 0x04:
        raise Fail("public key: 65 bytes starting with 04 expected")
    return raw65


def load_public(spec):
    """PEM text of the public key named by spec (see the usage)."""
    if re.fullmatch(r"[0-9a-fA-F]{130}", spec):
        return pem_public(raw_public(bytes.fromhex(spec)))
    with open(spec, "rb") as f:
        data = f.read()
    if spec.endswith(".c"):
        text = re.sub(r"/\*.*?\*/|//[^\n]*", "", data.decode("utf-8"), flags=re.S)
        return pem_public(raw_public(bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})\b", text))))
    if data.startswith(b"-----BEGIN PUBLIC KEY-----"):
        return data.decode("ascii")
    if data.startswith(SPKI_P256) and len(data) == len(SPKI_P256) + 65:
        return pem_public(raw_public(data[len(SPKI_P256) :]))
    raise Fail("public key: unknown format (main/fw_key.c, DER, PEM or 130 hex digits)")


def verify_sig(pub_pem, message, sig_raw, tmp):
    pub = os.path.join(tmp, "pub.pem")
    msg = os.path.join(tmp, "msg.txt")
    sig = os.path.join(tmp, "sig.der")
    with open(pub, "w", encoding="ascii") as f:
        f.write(pub_pem)
    with open(msg, "wb") as f:
        f.write(message.encode("utf-8"))
    with open(sig, "wb") as f:
        f.write(raw_to_der(sig_raw))
    code, _ = run_openssl(["dgst", "-sha256", "-verify", pub, "-signature", sig, msg])
    return code == 0


def image_info(path):
    with open(path, "rb") as f:
        data = f.read()
    return data, len(data), hashlib.sha256(data).hexdigest()


def app_desc(data):
    """(project, version) from an ESP-IDF app image, or a Fail."""
    end = APP_DESC_OFFSET + 16 + 64
    if len(data) < end or data[0] != 0xE9:
        raise Fail("image: not an ESP-IDF app image")
    if int.from_bytes(data[APP_DESC_OFFSET : APP_DESC_OFFSET + 4], "little") != APP_DESC_MAGIC:
        raise Fail("image: no app description")
    field = lambda o: data[o : o + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
    return field(APP_DESC_OFFSET + 48), field(APP_DESC_OFFSET + 16)


# ---------------------------------------------------------------- commands


def cmd_sign(args):
    if not (args.bin and args.seq is not None and args.version and args.manifest):
        raise Fail("--sign needs --bin, --seq, --version and the output file")
    data, size, sha = image_info(args.bin)
    project, version = app_desc(data)
    if project != args.project or version != args.version:
        raise Fail("image: its app description says %r %r, expected %r %r" % (project, version, args.project, args.version))
    m = {"fw": FW_MANIFEST_VERSION, "project": args.project, "seq": args.seq, "version": args.version, "size": size, "sha256": sha}
    probe = dict(m, sig="A" * 86)
    check_fields(probe)  # every field but the signature
    message = signed_message(m)
    with tempfile.TemporaryDirectory() as tmp:
        msg = os.path.join(tmp, "msg.txt")
        sig = os.path.join(tmp, "sig.der")
        pub = os.path.join(tmp, "pub.pem")
        with open(msg, "wb") as f:
            f.write(message.encode("utf-8"))
        code, _ = run_openssl(["dgst", "-sha256", "-sign", args.sign, "-out", sig, msg])
        if code != 0:
            raise Fail("openssl could not sign (is the key a P-256 PEM private key?)")
        with open(sig, "rb") as f:
            raw = der_to_raw(f.read())
        code, _ = run_openssl(["ec", "-in", args.sign, "-pubout", "-out", pub])
        if code != 0:
            raise Fail("openssl could not read the public key from the private key")
        with open(pub, "r", encoding="ascii") as f:
            pub_pem = f.read()
        if not verify_sig(pub_pem, message, raw, tmp):
            raise Fail("the new signature does not verify with its own key")
    m["sig"] = b64url(raw)
    with open(args.manifest, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(m, separators=(",", ":")) + "\n")
    print("signed %s %s (%d bytes) -> %s" % (args.project, args.version, size, args.manifest))


def cmd_verify(args):
    if not args.manifest:
        raise Fail("--verify needs the manifest file")
    with open(args.manifest, "r", encoding="utf-8") as f:
        m = json.load(f)
    sig = check_fields(m)
    if args.bin:
        _, size, sha = image_info(args.bin)
        if size != m["size"] or sha != m["sha256"]:
            raise Fail("image: size or SHA-256 differ from the manifest")
    with tempfile.TemporaryDirectory() as tmp:
        if not verify_sig(load_public(args.verify), signed_message(m), sig, tmp):
            raise Fail("signature: does not verify with this public key")
    print("ok: %s %s, %d bytes%s" % (m["project"], m["version"], m["size"], ", image matches" if args.bin else ""))


def cmd_verify_vectors(path):
    with open(path, "r", encoding="utf-8") as f:
        v = json.load(f)
    bad = []
    for text, seq in v["versions"]:
        if version_seq(text) != seq:
            bad.append("version %r: %d, expected %d" % (text, version_seq(text), seq))
    image = bytes.fromhex(v["image_hex"])
    if hashlib.sha256(image).hexdigest() != v["image_sha256"]:
        bad.append("image_sha256")
    pub_pem = pem_public(raw_public(bytes.fromhex(v["test_key"]["pub"])))
    with tempfile.TemporaryDirectory() as tmp:
        for c in v["cases"]:
            m = c["manifest"]
            try:
                sig = check_fields(m)
            except Fail as e:
                bad.append("%s: %s" % (c["name"], e))
                continue
            message = signed_message(m)
            if message != c["message"]:
                bad.append("%s: message" % c["name"])
            if hashlib.sha256(message.encode("utf-8")).hexdigest() != c["message_sha256"]:
                bad.append("%s: message_sha256" % c["name"])
            if sig.hex() != c["sig_hex"]:
                bad.append("%s: sig_hex" % c["name"])
            if verify_sig(pub_pem, message, sig, tmp) != c["valid"]:
                bad.append("%s: verify gave %s" % (c["name"], not c["valid"]))
    for b in bad:
        print("FAIL " + b)
    if bad:
        raise Fail("%d vector check(s) failed" % len(bad))
    print("ok: %d versions, %d cases" % (len(v["versions"]), len(v["cases"])))


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sign", metavar="KEY", help="sign with this PEM private key file")
    mode.add_argument("--verify", metavar="PUBKEY", help="verify against main/fw_key.c, a DER/PEM file or hex")
    mode.add_argument("--verify-vectors", metavar="VECTORS", help="check app/test/vectors/fw-sign-v1.json")
    p.add_argument("manifest", nargs="?", help="--sign: the manifest to write; --verify: the manifest to check")
    p.add_argument("--bin", help="the image (.bin)")
    p.add_argument("--seq", type=int, help="--sign: the seq")
    p.add_argument("--version", help="--sign: the version r<seq>-<sha7>")
    p.add_argument("--project", default=PROJECT, help="--sign: the project name (default %(default)s)")
    args = p.parse_args()
    try:
        if args.sign:
            cmd_sign(args)
        elif args.verify:
            cmd_verify(args)
        else:
            cmd_verify_vectors(args.verify_vectors)
    except (Fail, OSError, ValueError, KeyError, TypeError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
