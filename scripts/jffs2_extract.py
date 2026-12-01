#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""jffs2_extract.py - extract the JFFS2 ``file_system`` partition from a raw
flash dump (Huawei HG8310M / HiSilicon SFC layout).

The tool is read-only and uses the Python standard library only: no external
unpackers, no kernel modules.  It understands the compression schemes a
BusyBox-era JFFS2 image normally contains (none / zero / rtime / zlib) and
rebuilds files from the per-inode data chunks.

Examples
--------
    python jffs2_extract.py --image dump.bin
    python jffs2_extract.py --image dump.bin --base 0xE40000 --size 0x180000
    python jffs2_extract.py --image dump.bin --outdir out/jffs2 --quiet

Outputs (defaults):
    dump_out/jffs2/<tree>        extracted files, original modes preserved
    dump_out/jffs2_list.txt      one line per path: type, mode, size
    dump_out/jffs2_nodes.txt     node histogram, per-inode assembly log, warnings

Image notes (measured on the reference dump, not assumed):
  * partition starts at 0xE40000 and is 0x180000 long (12 x 128 KiB blocks);
  * nodetype carries JFFS2_NODE_ACCURATE (0x2000): 0xE001/0xE002 are live
    nodes, 0xC001/0xC002 are superseded nodes that must be ignored;
  * dirent header is the stock 40 bytes (nsize@28, dtype@29, name@40);
  * inode header in this firmware is 68 bytes *including* the 12-byte common
    header and has no gid field: isize lives at +28 and the payload starts at
    +68.  Stock JFFS2 (gid present, payload at +72) is handled as a fallback
    by checking which offset yields a sane decompression result.
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
import zlib

MAGIC = 0x1985
ACCURATE = 0x2000

# JFFS2 node types with the ACCURATE bit masked off (nt & 0x1FFF)
T_DIRENT = 0x0001
T_INODE = 0x0002
T_CLEAN = 0x0003
T_PADDING = 0x0004
T_SUMMARY = 0x0006

DIRENT_HDR = 40                       # stock jffs2_raw_dirent
INODE_HDR_VENDOR = 68                 # this image: no gid field
INODE_HDR_STOCK = 72                  # upstream kernel layout

MODE_NAMES = {0: "---", 1: "--x", 2: "-w-", 3: "-wx",
              4: "r--", 5: "r-x", 6: "rw-", 7: "rwx"}
DTYPE_NAMES = {0: "unknown", 1: "fifo", 2: "chr", 3: "unknown",
               4: "dir", 5: "unknown", 6: "blk", 7: "unknown",
               8: "file", 9: "unknown", 10: "link", 11: "unknown",
               12: "sock", 13: "unknown", 14: "unknown"}


# --------------------------------------------------------------------------- #
# node scanning / parsing
# --------------------------------------------------------------------------- #
def align4(value: int) -> int:
    return (value + 3) & ~3


def scan_nodes(seg: bytes, base: int):
    """Walk the partition sequentially and return (nodes, resync_misses).

    A node is accepted only when the magic, the total length and the extent
    are plausible; otherwise the scanner advances by 4 bytes and tries again.
    Only a magic hit that turns out to be unusable counts as a resync miss.
    """
    nodes, misses = [], 0
    off, end = 0, len(seg)
    while off + 12 <= end:
        (magic,) = struct.unpack_from("<H", seg, off)
        if magic != MAGIC:
            off += 4
            continue
        _nt, total = struct.unpack_from("<HI", seg, off + 2)
        if total < 12 or total > 0x1F000 or off + total > end:
            off += 4
            misses += 1
            continue
        nodes.append((base + off, off, total))
        off += align4(total)
    return nodes, misses


def parse_dirent(seg: bytes, off: int, total: int) -> dict:
    pino, version, ino, mctime = struct.unpack_from("<IIII", seg, off + 12)
    nsize = seg[off + 28]
    dtype = seg[off + 29]
    if DIRENT_HDR + nsize > total:          # truncated name -> clamp
        nsize = max(0, total - DIRENT_HDR)
    name = seg[off + DIRENT_HDR:off + DIRENT_HDR + nsize].decode("utf-8", "replace")
    return dict(pino=pino, version=version, ino=ino, mctime=mctime,
                dtype=dtype, name=name)


def parse_inode(seg: bytes, off: int, total: int) -> dict:
    """Decode the inode header of this firmware (68 bytes, no gid field)."""
    (ino, version, mode, uid, isize, atime, mtime, ctime,
     offset, csize, dsize, compr, usercompr, flags, data_crc, node_crc) = \
        struct.unpack_from("<11IBBHII", seg, off + 12)
    payload = seg[off + INODE_HDR_VENDOR:off + INODE_HDR_VENDOR + csize]
    return dict(ino=ino, version=version, mode=mode, uid=uid, isize=isize,
                mtime=mtime, offset=offset, csize=csize, dsize=dsize,
                compr=compr, flags=flags, data=payload)


def parse_inode_stock(seg: bytes, off: int, total: int) -> dict:
    """Decode a stock (gid-bearing) 72-byte inode header - fallback path."""
    (ino, version, mode, uid, gid, isize, atime, mtime, ctime,
     offset, csize, dsize, compr, usercompr, flags, data_crc, node_crc) = \
        struct.unpack_from("<12IHBBHII", seg, off + 12)
    payload = seg[off + INODE_HDR_STOCK:off + INODE_HDR_STOCK + csize]
    return dict(ino=ino, version=version, mode=mode, uid=uid, isize=isize,
                mtime=mtime, offset=offset, csize=csize, dsize=dsize,
                compr=compr, flags=flags, data=payload)


# --------------------------------------------------------------------------- #
# decompression
# --------------------------------------------------------------------------- #
def rtime_decompress(src: bytes, dsize: int) -> bytes:
    """JFFS2 COMPR_RTIME (fs/jffs2/compr_rtime.c)."""
    positions = [0] * 256
    out = bytearray()
    pos = 0
    while pos < len(src) and len(out) < dsize:
        value = src[pos]
        pos += 1
        back = positions[value]
        positions[value] = len(out)
        if back:
            for _ in range(back):
                out.append(out[len(out) - back])
        else:
            out.append(value)
    return bytes(out)


def decompress(rec: dict):
    """Return the uncompressed chunk or None when the data looks corrupt."""
    data, compr, dsize = rec["data"], rec["compr"], rec["dsize"]
    if compr == 0:                              # JFFS2_COMPR_NONE
        return data[:dsize] if dsize else data
    if compr == 1:                              # JFFS2_COMPR_ZERO
        return b"\x00" * dsize
    if compr == 2:                              # JFFS2_COMPR_RTIME
        return rtime_decompress(data, dsize)
    if compr in (3, 4, 5):                      # LZO / ZLIB / LZMA: not used here
        return None
    # 6 = JFFS2_COMPR_ZLIB, 7 = DYNRUBIN (not expected); try zlib/raw deflate
    try:
        return zlib.decompress(data)
    except zlib.error:
        try:
            return zlib.decompressobj(-15).decompress(data)
        except zlib.error:
            return None


def decode_inode(seg: bytes, off: int, total: int, log: list):
    """Try the vendor header first, then the stock one; validate by decompressing."""
    rec = parse_inode(seg, off, total)
    if rec["csize"] and decompress(rec) is None:
        alt = parse_inode_stock(seg, off, total)
        if alt["csize"] and decompress(alt) is not None:
            return alt
    return rec


# --------------------------------------------------------------------------- #
# inode assembly / tree walk
# --------------------------------------------------------------------------- #
def collect(seg: bytes, base: int):
    nodes, misses = scan_nodes(seg, base)
    dirents, inodes, histogram = [], [], {}
    log = []

    for _abs, off, total in nodes:
        (nt,) = struct.unpack_from("<H", seg, off + 2)
        histogram[nt] = histogram.get(nt, 0) + 1
        if not nt & ACCURATE:                   # superseded node
            continue
        kind = nt & 0x1FFF
        if kind == T_DIRENT:
            dirents.append(parse_dirent(seg, off, total))
        elif kind == T_INODE:
            inodes.append(decode_inode(seg, off, total, log))

    # newest dirent wins for every (parent inode, name) pair
    best = {}
    for d in dirents:
        key = (d["pino"], d["name"])
        if key not in best or d["version"] >= best[key]["version"]:
            best[key] = d

    # rebuild each file from its data chunks, applied in version order
    per_ino = {}
    for rec in inodes:
        per_ino.setdefault(rec["ino"], []).append(rec)

    files = {}
    for ino, recs in per_ino.items():
        recs.sort(key=lambda r: r["version"])
        chunks, mode, size = {}, 0, 0
        for rec in recs:
            if rec["offset"] == 0 and rec["dsize"] == 0:
                chunks = {}                     # truncate-to-zero record
            mode = rec["mode"] or mode
            if rec["dsize"]:
                blob = decompress(rec)
                if blob is None:
                    log.append("ino %d ver %d: decompress failed (compr=%d, csize=%d)"
                               % (ino, rec["version"], rec["compr"], rec["csize"]))
                    continue
                if rec["offset"] not in chunks or len(blob) >= len(chunks[rec["offset"]]):
                    chunks[rec["offset"]] = blob
            size = max(size, rec["isize"])

        buf = bytearray()
        for off in sorted(chunks):
            if len(buf) < off:
                buf.extend(b"\x00" * (off - len(buf)))
            buf[off:off + len(chunks[off])] = chunks[off]
        files[ino] = dict(data=bytes(buf[:size]) if size else bytes(buf), mode=mode)

    return dict(nodes=nodes, misses=misses, dirents=dirents, inodes=inodes,
                histogram=histogram, files=files, best=best, log=log)


def mode_string(mode: int) -> str:
    if not mode:
        return "00000"
    return "%04o" % (mode & 0o7777)


def extract(seg: bytes, base: int, outdir: str):
    """Write the tree below *outdir*; return (rows, stats)."""
    state = collect(seg, base)
    files, best = state["files"], state["best"]

    children = {}
    for (pino, _name), d in best.items():
        children.setdefault(pino, []).append(d)

    rows = []
    stats = dict(written=0, bytes=0)

    def walk(ino: int, path: str, depth: int):
        if depth > 32:
            return
        for d in sorted(children.get(ino, []), key=lambda x: x["name"]):
            full = path + "/" + d["name"]
            if d["dtype"] == 4:
                rows.append((full, "dir", 0, 0))
                os.makedirs(os.path.join(outdir, full.lstrip("/")), exist_ok=True)
                walk(d["ino"], full, depth + 1)
            elif d["dtype"] == 8:
                rec = files.get(d["ino"])
                data = rec["data"] if rec else b""
                rows.append((full, "file", rec["mode"] if rec else 0, len(data)))
                dst = os.path.join(outdir, full.lstrip("/"))
                try:
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    if os.path.exists(dst):
                        try:
                            os.chmod(dst, 0o666)    # undo a previous read-only mode
                        except OSError:
                            pass
                    with open(dst, "wb") as fh:
                        fh.write(data)
                    stats["written"] += 1
                    stats["bytes"] += len(data)
                    if rec and rec["mode"]:
                        try:
                            os.chmod(dst, rec["mode"] & 0o777)
                        except OSError:
                            pass
                except OSError as exc:
                    state["log"].append("write %s: %s" % (full, exc))
            else:
                rows.append((full, DTYPE_NAMES.get(d["dtype"], str(d["dtype"])), 0, 0))

    walk(1, "", 0)                             # inode 1 is the root directory
    rows.sort(key=lambda r: r[0])
    return rows, state, stats


# --------------------------------------------------------------------------- #
# report files
# --------------------------------------------------------------------------- #
def write_listing(path: str, rows, state, stats, base, size):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# JFFS2 partition @0x%x, length 0x%x\n" % (base, size))
        fh.write("# nodes=%d resync_misses=%d dirents=%d inodes=%d files=%d bytes=%d\n"
                 % (len(state["nodes"]), state["misses"], len(state["dirents"]),
                    len(state["inodes"]), stats["written"], stats["bytes"]))
        fh.write("# type mode size path\n")
        for full, kind, mode, size_ in rows:
            fh.write("%-10s %-5s %9d %s\n"
                     % (kind, mode_string(mode), size_, full or "/"))


def write_nodes(path: str, state):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("node type histogram (live + superseded):\n")
        for nt in sorted(state["histogram"], key=lambda k: -state["histogram"][k]):
            fh.write("  0x%04x  %d\n" % (nt, state["histogram"][nt]))
        fh.write("\nresync misses: %d\n\nper-inode assembly:\n" % state["misses"])
        chunk_count = {}
        for rec in state["inodes"]:
            chunk_count[rec["ino"]] = chunk_count.get(rec["ino"], 0) + 1
        for ino in sorted(state["files"]):
            rec = state["files"][ino]
            fh.write("ino %-4d mode=%s size=%-6d chunks=%d\n"
                     % (ino, mode_string(rec["mode"]), len(rec["data"]),
                        chunk_count.get(ino, 0)))
        fh.write("\nwarnings:\n")
        for line in state["log"]:
            fh.write("  %s\n" % line)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_hex(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("очікується число, наприклад 0xE40000")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Видобути розділ JFFS2 із повного дампа флеш-пам'яті (лише стандартна бібліотека).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("-i", "--image", required=True,
                    help="повний дамп флеш-пам'яті з цим розділом")
    ap.add_argument("-b", "--base", type=parse_hex, default="0xE40000",
                    help="зміщення розділу в дампі")
    ap.add_argument("-s", "--size", type=parse_hex, default="0x180000",
                    help="довжина розділу")
    ap.add_argument("-o", "--outdir", default=os.path.join("dump_out", "jffs2"),
                    help="каталог для видобутих файлів")
    ap.add_argument("--list", default=os.path.join("dump_out", "jffs2_list.txt"),
                    help="файл зі списком дерева")
    ap.add_argument("--nodes", default=os.path.join("dump_out", "jffs2_nodes.txt"),
                    help="файл зі статистикою вузлів")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="не друкувати видобуте дерево")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if not os.path.isfile(args.image):
        print("error: image not found: %s" % args.image, file=sys.stderr)
        return 2
    with open(args.image, "rb") as fh:
        dump = fh.read()
    if len(dump) < args.base + args.size:
        print("error: image is shorter than partition (need 0x%x bytes)"
              % (args.base + args.size), file=sys.stderr)
        return 2

    seg = dump[args.base:args.base + args.size]
    os.makedirs(args.outdir, exist_ok=True)
    rows, state, stats = extract(seg, args.base, args.outdir)

    for path in (args.list, args.nodes):
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
    write_listing(args.list, rows, state, stats, args.base, args.size)
    write_nodes(args.nodes, state)

    print("[+] nodes parsed: %d (resync misses %d), live dirents %d, live inodes %d"
          % (len(state["nodes"]), state["misses"],
             len(state["dirents"]), len(state["inodes"])))
    print("[+] files written: %d, bytes: %d" % (stats["written"], stats["bytes"]))
    if not args.quiet:
        print("[+] tree:")
        for full, kind, mode, size in rows:
            print("    %-44s %-6s %8d" % (full, kind, size))
    return 0


if __name__ == "__main__":
    sys.exit(main())
