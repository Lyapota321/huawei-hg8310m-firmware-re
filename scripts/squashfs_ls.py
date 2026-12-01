#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""squashfs_ls.py - minimal SquashFS 4.0 (XZ) lister / extractor, stdlib only.

The Huawei rootfs is a SquashFS 4.0 filesystem with XZ-compressed metadata and
data blocks, stored inside a vendor uImage header.  This reader needs neither
``unsquashfs`` nor ``liblzma`` bindings: ``lzma`` from the standard library is
enough.

Examples
--------
    python squashfs_ls.py --image dump.bin --list-only
    python squashfs_ls.py --image dump.bin --base 0x540094 -o dump_out/rootfs
    python squashfs_ls.py --image dump.bin --max-size 4M

Default layout (Huawei HG8310M): rootfsA at 0x540000 + 0x94 bytes of vendor
header -> SquashFS superblock at 0x540094.

Outputs
-------
    <outdir>_list.txt    one line per entry: path, type, mode, size, mtime
    <outdir>/<tree>      extracted files (modes preserved), symlinks logged
    <outdir>_extract.txt extraction log (symlinks, errors, skipped entries)
"""
from __future__ import annotations

import argparse
import lzma
import os
import struct
import sys

TYPES = {1: "dir", 2: "file", 3: "symlink", 4: "blk", 5: "chr", 6: "fifo",
         7: "sock", 8: "dir", 9: "file", 10: "symlink", 11: "blk", 12: "chr",
         13: "fifo", 14: "sock"}
DIR_TYPES = (1, 8)
FILE_TYPES = (2, 9)
NO_FRAGMENT = 0xFFFFFFFF


class Metadata:
    """Random access to the metadata blocks of a SquashFS image."""

    def __init__(self, fs: bytes):
        self.fs = fs
        self.cache = {}

    def block(self, off: int):
        if off in self.cache:
            return self.cache[off]
        header = struct.unpack_from("<H", self.fs, off)[0]
        size = header & 0x7FFF
        raw = self.fs[off + 2:off + 2 + size]
        data = raw if header & 0x8000 else lzma.decompress(raw, format=lzma.FORMAT_XZ)
        entry = (data, off + 2 + size)
        self.cache[off] = entry
        return entry

    def read(self, blk: int, off: int, count: int) -> bytes:
        out = b""
        cur, pos = blk, off
        while len(out) < count:
            data, nxt = self.block(cur)
            if not data:
                break
            if pos >= len(data):
                cur, pos = nxt, 0
                continue
            take = min(count - len(out), len(data) - pos)
            out += data[pos:pos + take]
            pos += take
        return out


class Cursor:
    """Sequential reader across metadata blocks (used by inode parsing)."""

    def __init__(self, meta: Metadata, blk: int, off: int = 0):
        self.meta, self.blk, self.off = meta, blk, off

    def read(self, count: int) -> bytes:
        out = b""
        while len(out) < count:
            data, nxt = self.meta.block(self.blk)
            if self.off >= len(data):
                self.blk, self.off = nxt, 0
                continue
            take = min(count - len(out), len(data) - self.off)
            out += data[self.off:self.off + take]
            self.off += take
            if self.off >= len(data):
                self.blk, self.off = nxt, 0
        return out


class SquashFS:
    def __init__(self, image: bytes, base: int):
        sb = image[base:base + 96]
        if len(sb) < 96 or sb[:4] != b"hsqs":
            raise ValueError("no SquashFS superblock at 0x%x" % base)
        (self.magic, self.inodes, self.mtime, self.bsize, self.frags,
         self.compression, self.block_log, self.flags, self.no_ids,
         self.major, self.minor, self.root_ino, self.bytes_used,
         self.id_start, self.xattr_start, self.inode_start, self.dir_start,
         self.frag_start, self.lookup_start) = \
            struct.unpack("<4sIIIIHHHHHHQQQQQQQQ", sb)
        if self.major != 4:
            raise ValueError("unsupported SquashFS version %d.%d"
                             % (self.major, self.minor))
        self.fs = image[base:base + self.bytes_used]
        self.meta = Metadata(self.fs)
        self.by_ino = {}
        self.order = []
        self._cache = {}

    # ------------------------------------------------------------------ inodes
    def parse_inode(self, read) -> dict | None:
        hdr = read(16)
        if len(hdr) < 16:
            return None
        typ, mode, uid, gid, mtime, ino = struct.unpack("<HHHHII", hdr)
        rec = dict(type=typ, mode=mode, uid=uid, gid=gid, mtime=mtime, ino=ino)
        if typ in DIR_TYPES:
            if typ == 1:
                sb, nlink, size, off, parent = struct.unpack("<IIHHI", read(16))
            else:
                nlink, size, sb, parent, icount, off, _xattr = \
                    struct.unpack("<IIIIHHI", read(24))
            rec.update(dir_block=sb, dir_off=off, dir_size=size - 3, nlink=nlink)
        elif typ in FILE_TYPES:
            if typ == 2:
                sb, frag, off, size = struct.unpack("<IIII", read(16))
            else:
                sb, size, _sparse, _nlink, frag, off, _xattr = \
                    struct.unpack("<QQQIIII", read(40))
            if frag == NO_FRAGMENT:
                nblocks = (size + self.bsize - 1) // self.bsize
            else:
                nblocks = size // self.bsize
            sizes = [struct.unpack("<I", read(4))[0] for _ in range(nblocks)]
            rec.update(size=size, start_block=sb, fragment=frag,
                       frag_off=off, blocks=sizes)
        elif typ in (3, 10):
            if typ == 3:
                _nlink, size = struct.unpack("<II", read(8))
            else:
                _nlink, size, _xattr = struct.unpack("<III", read(12))
            rec.update(size=size, target=read(size).decode("utf-8", "replace"))
        elif typ in (4, 5):
            read(8)
        elif typ in (11, 12):
            read(12)
        elif typ in (6, 7):
            read(4)
        elif typ in (13, 14):
            read(8)
        else:
            raise ValueError("bad inode type %d" % typ)
        return rec

    def load_inodes(self) -> None:
        """Linear scan of the inode table (SquashFS stores it unsorted)."""
        cur = Cursor(self.meta, self.inode_start)
        guard = self.inodes * 2 + 8
        while cur.blk < self.dir_start and len(self.order) < guard:
            rec = self.parse_inode(cur.read)
            if rec is None:
                break
            self.by_ino[rec["ino"]] = rec
            self.order.append(rec)

    # ------------------------------------------------------------------ tree
    def dir_entries(self, rec: dict):
        data = self.meta.read(self.dir_start + rec["dir_block"],
                              rec["dir_off"], rec["dir_size"])
        out, pos = [], 0
        while pos + 12 <= len(data):
            count, _sblk, base_ino = struct.unpack_from("<III", data, pos)
            pos += 12
            count += 1                      # header stores count-1
            for _ in range(count):
                if pos + 8 > len(data):
                    return out
                _e_off, ino_delta, typ, nsize = struct.unpack_from("<HhHH", data, pos)
                pos += 8
                name = data[pos:pos + nsize + 1].decode("utf-8", "replace")
                pos += nsize + 1
                out.append((name, base_ino + ino_delta, typ))
        return out

    def root(self) -> dict | None:
        cur = Cursor(self.meta, self.inode_start + (self.root_ino >> 16),
                     self.root_ino & 0xFFFF)
        return self.parse_inode(cur.read)

    def walk(self) -> dict:
        """Return {path: inode record} for the whole tree."""
        root = self.root()
        if root is None:
            raise ValueError("cannot read root inode")
        paths, queue, seen = {}, [("/", root)], set()
        while queue:
            path, rec = queue.pop(0)
            if rec["ino"] in seen:
                continue
            seen.add(rec["ino"])
            paths[path] = rec
            if rec["type"] not in DIR_TYPES:
                continue
            try:
                entries = self.dir_entries(rec)
            except (ValueError, lzma.LZMAError) as exc:
                print("[!] directory %s: %s" % (path, exc), file=sys.stderr)
                continue
            for name, ino, _typ in entries:
                child = self.by_ino.get(ino)
                if child is None:
                    paths[path.rstrip("/") + "/" + name] = dict(type=-1, ino=ino)
                    continue
                queue.append((path.rstrip("/") + "/" + name, child))
        return paths

    # ------------------------------------------------------------------ data
    def frag_block(self, idx: int) -> bytes:
        pos = self.frag_start + (idx // 512) * 8
        blk = struct.unpack_from("<Q", self.fs, pos)[0]
        data, _ = self.meta.block(blk)
        entry = data[(idx % 512) * 16:(idx % 512) * 16 + 16]
        sb, size, _unused = struct.unpack("<QII", entry)
        raw = self.fs[sb:sb + (size & 0xFFFFFF)]
        return raw if size & (1 << 24) else lzma.decompress(raw, format=lzma.FORMAT_XZ)

    def file_data(self, rec: dict) -> bytes:
        parts, pos = [], rec["start_block"]
        for size in rec["blocks"]:
            count = size & 0xFFFFFF
            raw = self.fs[pos:pos + count]
            pos += count
            parts.append(raw if size & (1 << 24)
                         else lzma.decompress(raw, format=lzma.FORMAT_XZ))
        if rec["fragment"] != NO_FRAGMENT:
            block = self.frag_block(rec["fragment"])
            start = rec["frag_off"]
            remain = rec["size"] - sum(len(p) for p in parts)
            parts.append(block[start:start + max(0, remain)])
        return b"".join(parts)[:rec["size"]]


def parse_size(text: str) -> int:
    text = text.strip().upper()
    mult = 1
    if text.endswith("K"):
        mult, text = 1 << 10, text[:-1]
    elif text.endswith("M"):
        mult, text = 1 << 20, text[:-1]
    try:
        return int(text, 0) * mult
    except ValueError:
        raise argparse.ArgumentTypeError("очікується розмір, наприклад 4096 або 4M")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Показати вміст та/або розпакувати образ SquashFS 4.0 (XZ) (лише стандартна бібліотека).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("-i", "--image", required=True, help="повний дамп флеш-пам'яті")
    ap.add_argument("-b", "--base", type=lambda s: int(s, 0), default="0x540094",
                    help="зміщення суперблоку SquashFS")
    ap.add_argument("-o", "--outdir", default=os.path.join("dump_out", "rootfs"),
                    help="каталог для розпакованих файлів")
    ap.add_argument("--list", help="файл зі списком (типово: <outdir>_list.txt)")
    ap.add_argument("--log", help="журнал розпакування (типово: <outdir>_extract.txt)")
    ap.add_argument("--list-only", action="store_true",
                    help="не записувати вміст файлів")
    ap.add_argument("--max-size", type=parse_size, default=8 << 20,
                    help="пропускати файли, більші за це значення")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    try:
        with open(args.image, "rb") as fh:
            image = fh.read()
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    try:
        fs = SquashFS(image, args.base)
    except (ValueError, struct.error) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    fs.load_inodes()
    print("[+] superblock: %d inodes, block=%d, fragments=%d, bytes_used=0x%x"
          % (fs.inodes, fs.bsize, fs.frags, fs.bytes_used))
    print("[+] inodes parsed: %d" % len(fs.order))

    paths = fs.walk()
    listing = sorted(paths.items(), key=lambda kv: kv[0])
    print("[+] entries: %d" % len(listing))

    outdir = os.path.abspath(args.outdir)
    list_path = args.list or (outdir + "_list.txt")
    log_path = args.log or (outdir + "_extract.txt")
    os.makedirs(os.path.dirname(os.path.abspath(list_path)) or ".", exist_ok=True)

    with open(list_path, "w", encoding="utf-8") as fh:
        fh.write("# SquashFS @0x%x: inodes=%d block=%d compression=%d\n"
                 % (args.base, fs.inodes, fs.bsize, fs.compression))
        fh.write("# type mode uid gid size mtime path\n")
        for path, rec in listing:
            fh.write("%-42s %-7s %04o %10d  %s\n"
                     % (path, TYPES.get(rec["type"], "missing"),
                        (rec.get("mode") or 0) & 0o7777, rec.get("size", 0),
                        rec.get("mtime") or ""))

    extracted = written = errors = 0
    os.makedirs(outdir, exist_ok=True)
    with open(log_path, "w", encoding="utf-8") as log:
        if not args.list_only:
            for path, rec in listing:
                typ = rec["type"]
                if typ == 3:
                    log.write("symlink %s -> %s\n" % (path, rec.get("target")))
                    continue
                if typ not in FILE_TYPES or path == "/":
                    continue
                if rec.get("size", 0) > args.max_size:
                    log.write("skip-big %s (%d)\n" % (path, rec.get("size", 0)))
                    continue
                dst = os.path.join(outdir, path.lstrip("/").replace("/", os.sep))
                if not os.path.abspath(dst).startswith(outdir + os.sep):
                    log.write("skip-path %s\n" % path)
                    continue
                try:
                    data = fs.file_data(rec)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as fh:
                        fh.write(data)
                    if rec.get("mode"):
                        try:
                            os.chmod(dst, rec["mode"] & 0o777)
                        except OSError:
                            pass
                    extracted += 1
                    written += len(data)
                except (OSError, lzma.LZMAError, struct.error) as exc:
                    errors += 1
                    log.write("error %s: %s: %s\n" % (path, type(exc).__name__, exc))

    print("[+] files written: %d, bytes: %d, errors: %d" % (extracted, written, errors))
    print("[+] listing: %s" % list_path)
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
