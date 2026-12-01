#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hw_decrypt.py - decrypt Huawei ``aescrypt2`` containers.

Huawei firmware stores its runtime configuration (``hw_ctree.xml``,
``hw_ctree_bak.xml``, ``hw_default_ctree.xml``, ``hw_shell_cli.xml`` ...) in a
small self-describing container produced by ``/bin/aescrypt2``.  This module
re-implements that container in portable Python.

Container layout (reverse-engineered from ``aescrypt2``, ARM/Thumb, uClibc)
---------------------------------------------------------------------------
    offset  size  field
    0x00    4     type          1 = "encrypted config"
    0x04    4     tag           CRC32 of the plaintext (informational)
    0x08    16    IV            random, also seeds the key derivation
    0x18    n     ciphertext    AES-256-CBC, n = filesize - 56
    n+24    32    HMAC-SHA256   keyed with the derived AES key, over ciphertext

Key derivation
--------------
    ks  = <token from /etc/wap/aes_string> + "A176" + "799F" + "6D56" + "A239"
    x   = IV || 00 * 16
    x   = SHA256(x || ks)                      # repeated 0x2000 times
    key = x                                    # 32 bytes -> AES-256

The four-byte groups of the suffix are the vendor constants stored in
``aescrypt2``'s ``.rodata``; the token is device/firmware specific and is read
from the extracted rootfs, never hard-coded here.

Payload handling
----------------
XML configurations are additionally gzip-compressed *inside* the container.
The gzip header used by the vendor does not survive ``gzip.decompress`` on all
Python builds, so a raw zlib window (``wbits = 16 + MAX_WBITS``) is used.
The container pads the plaintext to a 16-byte boundary; for text payloads the
trailing padding is dropped so the file ends at the last ``>``.

Examples
--------
    python hw_decrypt.py dump_out/jffs2/hw_ctree.xml
    python hw_decrypt.py -a rootfs/etc/wap/aes_string -o out/x.xml in.bin
    python hw_decrypt.py -d decrypted dump_out/jffs2/hw_ctree*.xml

Requires ``pycryptodome`` (``python -m pip install pycryptodome``).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import struct
import sys
import zlib

try:
    from Crypto.Cipher import AES
except ImportError:                                  # pragma: no cover
    sys.exit("error: pycryptodome is required (python -m pip install pycryptodome)")

AES_SUFFIX = b"A176" + b"799F" + b"6D56" + b"A239"
ROUNDS = 0x2000
HEADER = 56                                          # 8 + 16 + 32
DEFAULT_AES_STRING = os.path.join("dump_out", "rootfs", "etc", "wap", "aes_string")
DEFAULT_OUTDIR = os.path.join("dump_out", "decrypted")


# --------------------------------------------------------------------------- #
# crypto
# --------------------------------------------------------------------------- #
def read_key_token(path: str) -> bytes:
    """Return the first NUL-terminated, stripped token of aes_string."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw.split(b"\x00", 1)[0].strip()


def key_string(path: str = DEFAULT_AES_STRING) -> bytes:
    return read_key_token(path) + AES_SUFFIX


def stretch(iv: bytes, ks: bytes, rounds: int = ROUNDS) -> bytes:
    """SHA-256 chain used by aescrypt2 before AES is initialised."""
    value = iv + b"\x00" * 16
    for _ in range(rounds):
        value = hashlib.sha256(value + ks).digest()
    return value


def decrypt_bytes(data: bytes, ks: bytes, rounds: int = ROUNDS) -> dict:
    """Decrypt one container image; raises ValueError on truncated input."""
    if len(data) <= HEADER:
        raise ValueError("input shorter than container header (%d bytes)" % len(data))
    ftype, tag = struct.unpack_from("<II", data, 0)
    iv = data[8:24]
    ciphertext = data[24:-32]
    mac = data[-32:]
    key = stretch(iv, ks, rounds)
    try:
        plain = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
    except ValueError as exc:
        raise ValueError("AES setup failed: %s" % exc)
    return dict(type=ftype, tag=tag, iv=iv, plain=plain,
                mac_ok=hmac.compare_digest(
                    hmac.new(key, ciphertext, hashlib.sha256).digest(), mac))


def gunzip(body: bytes) -> bytes:
    """gzip payload with an explicit zlib window (vendor header quirk)."""
    return zlib.decompress(body, 16 + zlib.MAX_WBITS)


def unwrap(plain: bytes, trim: bool = True) -> tuple[bytes, str]:
    """Decompress and, for text payloads, strip container padding."""
    body, note = plain, "as-is"
    if body[:2] == b"\x1f\x8b":
        try:
            body = gunzip(body)
            note = "gunzip"
        except zlib.error as exc:
            note = "gunzip-failed:%s" % exc
    if trim:
        stripped = body.lstrip()
        if stripped[:1] == b"<":
            end = body.rfind(b">")
            if end > 0:
                body = body[:end + 1]
                note += "+trim"
    return body, note


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Розшифрувати конфігураційні контейнери Huawei aescrypt2.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("inputs", nargs="+", help="файли-контейнери для розшифрування")
    ap.add_argument("-a", "--aes-string", default=DEFAULT_AES_STRING,
                    help="шлях до /etc/wap/aes_string з розпакованого rootfs")
    ap.add_argument("-d", "--outdir", default=DEFAULT_OUTDIR,
                    help="каталог для розшифрованих файлів")
    ap.add_argument("-o", "--output",
                    help="явно заданий вихідний файл (лише для одного вхідного)")
    ap.add_argument("-r", "--rounds", type=lambda s: int(s, 0), default="0x2000",
                    help="кількість ітерацій виведення ключа")
    ap.add_argument("--raw", action="store_true",
                    help="не чіпати gzip-вміст і вирівнювальне доповнення контейнера")
    ap.add_argument("-q", "--quiet", action="store_true", help="повідомляти лише про помилки")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if not os.path.isfile(args.aes_string):
        print("error: key material not found: %s\n"
              "       pass -a <path to /etc/wap/aes_string> (extract the rootfs first)"
              % args.aes_string, file=sys.stderr)
        return 2
    if args.output and len(args.inputs) != 1:
        print("помилка: -o/--output потребує рівно одного вхідного файлу", file=sys.stderr)
        return 2

    ks = key_string(args.aes_string)
    if not args.output:
        os.makedirs(args.outdir, exist_ok=True)

    failures = 0
    for src in args.inputs:
        try:
            with open(src, "rb") as fh:
                data = fh.read()
            result = decrypt_bytes(data, ks, args.rounds)
        except (OSError, ValueError) as exc:
            print("%-52s error: %s" % (src, exc), file=sys.stderr)
            failures += 1
            continue

        body, note = unwrap(result["plain"], trim=not args.raw)
        dst = args.output or os.path.join(args.outdir, os.path.basename(src))
        parent = os.path.dirname(os.path.abspath(dst))
        os.makedirs(parent, exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(body)

        if not result["mac_ok"]:
            print("%-52s WARNING: HMAC mismatch (wrong key or damaged dump)"
                  % src, file=sys.stderr)
            failures += 1
        if not args.quiet:
            print("%-52s %6d B  mac=%-3s type=%d  %-13s -> %s"
                  % (src, len(data), "ok" if result["mac_ok"] else "BAD",
                     result["type"], note, dst))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
