#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""make_report.py - build dump_out/full_config_report.txt from an extracted dump.

The report is a *local* working document: it intentionally contains the
decrypted configuration, device identifiers and password digests.  Do not
commit it (``dump_out/`` is excluded by .gitignore).

Pipeline assumed (run these first):

    python squashfs_ls.py                     # -> dump_out/rootfs
    python jffs2_extract.py -i dump.bin       # -> dump_out/jffs2
    python hw_decrypt.py ...                  # -> dump_out/decrypted
    python make_report.py                     # -> dump_out/full_config_report.txt

Missing decrypted files are produced on the fly with ``hw_decrypt``.
"""
from __future__ import annotations

import argparse
import datetime
import os
import sys
import zlib

import hw_decrypt as hwd

JFFS = os.path.join("dump_out", "jffs2")
DEC = os.path.join("dump_out", "decrypted")
AES_STRING = os.path.join("dump_out", "rootfs", "etc", "wap", "aes_string")

DECRYPTED = [
    ("hw_ctree.xml", "Runtime configuration of the ONT (TR-098 data model, "
                     "AES container + gzip).", os.path.join(JFFS, "hw_ctree.xml")),
    ("hw_ctree_bak.xml", "Previous/backup copy of hw_ctree.xml.",
     os.path.join(JFFS, "hw_ctree_bak.xml")),
    ("hw_default_ctree.xml", "Factory default configuration restored on long reset.",
     os.path.join("dump_out", "rootfs", "etc", "wap", "hw_default_ctree.xml")),
    ("hw_shell_cli.xml", "Command whitelist for the restricted WAP shell.",
     os.path.join("dump_out", "rootfs", "etc", "wap", "hw_shell_cli.xml")),
]

PLAIN = [
    ("hw_bootcfg.xml", "A/B boot slot selector (written by the bootloader logic)."),
    ("hw_boardinfo", "Board/line information in UCI-like key = \"value\" format."),
    ("hw_hardinfo_feature", "Hardware feature switches consumed by clid/wap."),
]

PARTITION_MAP = """\
    offset      size        name            content
    0x000000    0x040000    startcode       boot ROM header / bootloader signature
    0x040000    0x040000    ubootA          U-Boot (slot A)
    0x080000    0x040000    ubootB          U-Boot (slot B, identical on this dump)
    0x0C0000    0x040000    flash_config    XML partition table (start/end per area)
    0x100000    0x040000    slave_param     secondary parameter area
    0x140000    0x200000    kernelA         Linux 3.10.53 HULK2, vendor wrapper
    0x340000    0x200000    kernelB         identical copy (A/B)
    0x540000    0x480000    rootfsA         SquashFS 4.0, XZ compressed
    0x9C0000    0x480000    rootfsB         identical copy (A/B)
    0xE40000    0x180000    file_system     JFFS2, 12 x 128 KiB erase blocks
"""

MEMO = """\
2.1 BOOT CHAIN
--------------
   startcode -> U-Boot (A/B) -> kernel uImage (A/B) -> SquashFS rootfs (A/B)
   -> JFFS2 /mnt/jffs2.

   U-Boot environment (recovered from the uboot partition, not from a live
   device) contains:

       bootargs   = mem=120M console=ttyAMA1,115200 root=/dev/mtdblock2
                    rootfstype=cramfs mtdparts=hi_sfc:...
       bootdelay  = 1
       baudrate   = 115200

   The kernel image carries an 0x54-byte vendor header ("whwh", version field,
   then the standard uImage at +0x54, load/entry 0x80E08000).  The compressed
   payload has entropy ~8.0 bit/byte and does not match zlib/xz/lzma/lz4/lzo/
   bzip2 wrappers: it is a Huawei-specific container and was not unpacked.

2.2 ROOTFS (SquashFS)
---------------------
   Version 4.0, XZ compression, 915 inodes / 637 files, 12,154,345 bytes
   uncompressed.  Userland: BusyBox 1.18.4 (2016-07-20), uClibc 0.9.34.
   Images:  /etc/version = V300R017C00SPC100B104
            /etc/wap/wap_version = V800R017C00SPC180B001

2.3 JFFS2 PARTITION (file_system)
------------------------------------
   Located at 0xE40000, length 0x180000 (12 erase blocks of 0x20000).
   Cleanmarkers (nodetype 0x2003) sit at 0xE40000, 0xE80000, 0xEC0000,
   0xF00000 and 0xF80000; the live nodes are concentrated in 0xF40000.

   Vendor specifics found while parsing (all verified against the dump):
     * nodetype keeps the JFFS2_NODE_ACCURATE flag 0x2000:
           0xE001 = live dirent      0xC001 = superseded dirent
           0xE002 = live inode       0xC002 = superseded inode
       Superseded nodes keep a stale hdr_crc and must not be interpreted.
     * dirent header is the stock 40 bytes:
           pino @+12, version @+16, ino @+20, mtime @+24,
           nsize @+28, dtype @+29, name @+40
     * inode header is 68 bytes including the 12-byte common header and has
       NO gid field (isize @+28, atime @+32, mtime @+36, ctime @+40,
       offset @+44, csize @+48, dsize @+52, compr @+56, data @+68).
       Upstream JFFS2 uses 72 bytes (gid present, data @+72); the extractor
       probes both layouts and keeps whichever decompresses.
     * compression used: 0 = none, 1 = zero-fill, 2 = rtime, 6 = zlib.

   Result: 338 nodes, 0 resync misses, 30 live dirents, 56 live inodes,
   29 files, 20,660 bytes.

2.4 aescrypt2 CONTAINER
-----------------------
   Runtime XML files are wrapped by /bin/aescrypt2:

       [0x00] u32 type = 1
       [0x04] u32 tag  = crc32 of the plaintext (informational)
       [0x08] 16-byte IV
       [0x18] AES-256-CBC ciphertext (length = filesize - 56)
       [-32 ] HMAC-SHA256 over the ciphertext, keyed with the derived key

   Key derivation (aescrypt2 +0x9178 / +0x98bc):

       ks  = <first NUL-terminated token of /etc/wap/aes_string>
             + "A176" + "799F" + "6D56" + "A239"     # .rodata @0x9F74
       x   = IV || 00 * 16
       x   = SHA256(x || ks)  (0x2000 iterations)
       key = x                                          # 32 bytes

   The plaintext is padded to a 16-byte boundary; for XML payloads the
   padding is cut at the last '>'.  hw_ctree.xml, hw_ctree_bak.xml and
   hw_default_ctree.xml are additionally gzip-compressed inside the
   container, hw_shell_cli.xml is plain XML.  HMAC verifies for all four.

2.5 clid (CLI DAEMON)
---------------------
   /bin/clid is an ARM 32-bit ELF (621 functions) that implements the console
   UI.  Command tables are compiled in (a basecmd table with 0x30-byte
   entries in .data), while the visible help tree lives in /etc/wap/hw_cli.xml
   (181 CmdStr entries, CmdGroup bitmask).

   Password handling (HW_CLI_CheckPwd, selected by EncryptMode):
       mode 0 : MD5(password)                          -> 32 hex chars
       mode 1 : SHA256(MD5(password))                  -> 64 hex chars
       mode 2 : PBKDF2-HMAC-SHA256, 24-byte salt,
                5000 iterations, 64-byte output        -> 128 hex chars
       mode 3 : compare as-is (factory default only)

   Login throttling is implemented by HW_CLI_CheckLoginLock (attempt counter
   persisted between sessions).

2.6 su AND shell
----------------
   Neither command comes from hw_cli.xml - both are internal basecmds of clid:

     * su     registered when feature HW_SSMP_FEATURE_CLI_CHINA_MODE is
              enabled (it is: enable="1" in hw_hardinfo_feature).
              Permission test: su_flag = UserGroup & 1.
              The only CLI user ("root") has UserGroup="" -> 0, i.e. SU mode
              is not granted by this configuration.
     * shell  execv("/bin/sh", ["/bin/sh", "--wap"]) through a pty
              (/dev/ptmx, /dev/pts/N); exit status is read from
              /var/shellProcRet.txt.  Inside --wap mode only the commands
              listed in the decrypted hw_shell_cli.xml are accepted
              (getcustominfo.sh and exit), so it is not a real root shell.

2.7 UART AND TELNET
-------------------
   UART:  console=ttyAMA1,115200, bootdelay=1 -> the U-Boot prompt is
          reachable in a ~1 s window.  /etc/inittab spawns
          ttyAMA1::respawn:-/bin/console.sh; that script prints
          "Press any key", decrypts hw_ctree.xml, reads TelnetPort and runs
          `telnet 127.0.0.1 23`, i.e. UART ends up on the local clid login.
          /etc/rc.d/rc.ttyinit would silence the port
          (echo 1 > /proc/tty/uart_suspend) but that branch is skipped:
          program_key = "E8C,COMMON,CMCC" and /etc/wap/DebugVersionFlag is
          present, so rc.sysinit keeps /dev/console enabled.
          /etc/securetty is irrelevant: /bin/login is not used, clid does the
          authentication itself.

   Telnet: controlled by the ctree, not by inetd:
          X_HW_CLITelnetAccess Access=1, TelnetPort=23
          AclServices: TELNETLanEnable=1, TELNETWanEnable=0,
                       SSHLanEnable=0, SSHWanEnable=0,
                       HTTPLanEnable=1 (port 80), HTTPWanEnable=0.
          X_HW_AccessLimit Mode=Off (no terminal limit / lockout by address).

2.8 PASSWORD DIGEST TYPES OBSERVED IN THIS CONFIG
-------------------------------------------------
   CLI user "root"           32 hex chars      MD5, EncryptMode absent (=0)
   Web "root", "telecomadmin" 64 hex chars     PassMode=2 -> SHA256 family
                                                (SHA256(MD5(pwd)) digest)
   Factory default CLI user    5 chars         plaintext, EncryptMode=3
   /etc/shadow root           13 chars         legacy DES crypt (unused by clid)
"""


def banner(title: str, char: str = "=") -> str:
    return "%s\n%s\n%s\n" % (char * 78, title, char * 78)


def read_text(path: str) -> str:
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


def ensure_decrypted() -> None:
    """Decrypt any missing container into dump_out/decrypted."""
    need = [(src, name) for name, _comment, src in DECRYPTED
            if not os.path.isfile(os.path.join(DEC, name)) and os.path.isfile(src)]
    if not need:
        return
    if not os.path.isfile(AES_STRING):
        print("warning: %s missing, cannot decrypt %s"
              % (AES_STRING, ", ".join(n for _, n in need)), file=sys.stderr)
        return
    os.makedirs(DEC, exist_ok=True)
    ks = hwd.key_string(AES_STRING)
    for src, name in need:
        with open(src, "rb") as fh:
            body = hwd.decrypt_bytes(fh.read(), ks)["plain"]
        body, _ = hwd.unwrap(body)
        with open(os.path.join(DEC, name), "wb") as fh:
            fh.write(body)
        print("[+] decrypted %s -> %s" % (src, os.path.join(DEC, name)))


def dump_crc(path: str) -> str:
    with open(path, "rb") as fh:
        data = fh.read()
    return "%08x (%d bytes)" % (zlib.crc32(data) & 0xFFFFFFFF, len(data))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Створити локальний технічний звіт за розпакованим дампом.")
    ap.add_argument("-i", "--image", help="файл дампа; використовується лише для запису розміру та CRC")
    ap.add_argument("-o", "--out", default=os.path.join("dump_out", "full_config_report.txt"))
    args = ap.parse_args(argv)

    ensure_decrypted()

    out = []
    out.append(banner("HUAWEI HG8310M - FULL FIRMWARE / CONFIGURATION REPORT", "#"))
    out.append(
        "Generated: %s\n"
        "Target   : HG8310M GPON ONT (HiSilicon SFC, 16 MiB NOR)\n"
        "%s\n"
        "THIS FILE CONTAINS DECRYPTED CONFIGURATION, DEVICE IDENTIFIERS AND\n"
        "PASSWORD DIGESTS.  KEEP IT LOCAL - IT IS EXCLUDED FROM GIT.\n"
        % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
           ("Dump     : %s, crc32 %s" % (args.image, dump_crc(args.image)))
           if args.image and os.path.isfile(args.image) else "Dump     : (not specified)"))
    out.append("")

    # ------------------------------------------------------------------ 1
    out.append(banner("1. PARTITION MAP (from flash_config @0xC0000)"))
    out.append(PARTITION_MAP)

    # ------------------------------------------------------------------ 2
    out.append(banner("2. TECHNICAL MEMO - FIRMWARE ARCHITECTURE"))
    out.append(MEMO)

    # ------------------------------------------------------------------ 3
    out.append(banner("3. DECRYPTED CONFIGURATION FILES (aescrypt2)"))
    for name, comment, _src in DECRYPTED:
        path = os.path.join(DEC, name)
        out.append("-" * 78)
        out.append("FILE: %s" % path)
        out.append("NOTE: %s" % comment)
        if not os.path.isfile(path):
            out.append("!! missing - run hw_decrypt.py first\n")
            continue
        text = read_text(path)
        out.append("SIZE: %d bytes, %d lines" % (len(text), text.count("\n") + 1))
        out.append("-" * 78)
        out.append(text.rstrip("\n"))
        out.append("")

    # ------------------------------------------------------------------ 4
    out.append(banner("4. PLAINTEXT CONFIGURATION FILES"))
    for name, comment in PLAIN:
        path = os.path.join(JFFS, name)
        out.append("-" * 78)
        out.append("FILE: %s" % path)
        out.append("NOTE: %s" % comment)
        if not os.path.isfile(path):
            out.append("!! missing - run jffs2_extract.py first\n")
            continue
        text = read_text(path)
        out.append("SIZE: %d bytes, %d lines" % (len(text), text.count("\n") + 1))
        out.append("-" * 78)
        out.append(text.rstrip("\n"))
        out.append("")

    # ------------------------------------------------------------------ 5
    out.append(banner("5. EXTRACTED FILE INVENTORY"))
    listing = os.path.join("dump_out", "jffs2_list.txt")
    if os.path.isfile(listing):
        out.append(read_text(listing).rstrip("\n"))
    else:
        out.append("jffs2_list.txt not found")
    out.append("")

    report = "\n".join(out).rstrip("\n") + "\n"
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(report)

    print("[+] report written: %s (%d bytes, %d lines)"
          % (args.out, len(report.encode("utf-8")), report.count("\n")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
