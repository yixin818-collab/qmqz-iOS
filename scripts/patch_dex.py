#!/usr/bin/env python3
"""Compile clean Java replacements for com.crisisfire.local.* and merge into classes.dex.

Uses official Android SDK javac + d8 (zero hand-written Smali) by stripping old
com/crisisfire/local/* class_defs (except R) from the original classes.dex and
letting d8 rebuild & verify the merged DEX (automatically GC-ing dead 127.0.0.1 strings).
"""

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path


def read_uleb128(buf: bytes, pos: int):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, pos


def strip_local_classes(in_dex: Path, out_dex: Path) -> int:
    raw = bytearray(in_dex.read_bytes())
    if raw[:4] != b"dex\n":
        raise ValueError("Invalid DEX magic")

    _, str_off = struct.unpack_from("<II", raw, 56)
    _, type_off = struct.unpack_from("<II", raw, 64)
    cls_cnt, cls_off = struct.unpack_from("<II", raw, 96)
    map_off = struct.unpack_from("<I", raw, 52)[0]

    def get_str(idx: int) -> str:
        sdo = struct.unpack_from("<I", raw, str_off + idx * 4)[0]
        _, p = read_uleb128(raw, sdo)
        end = raw.index(0, p)
        return raw[p:end].decode("utf-8", errors="replace")

    def get_type(idx: int) -> str:
        return get_str(struct.unpack_from("<I", raw, type_off + idx * 4)[0])

    kept = []
    removed = []
    for i in range(cls_cnt):
        entry = bytes(raw[cls_off + i * 32 : cls_off + (i + 1) * 32])
        tidx = struct.unpack_from("<I", entry, 0)[0]
        desc = get_type(tidx)
        if desc.startswith("Lcom/crisisfire/local/") and desc != "Lcom/crisisfire/local/R;":
            removed.append(desc)
        else:
            kept.append(entry)

    if not removed:
        raise RuntimeError("No com.crisisfire.local classes found to replace in classes.dex!")

    for i, entry in enumerate(kept):
        raw[cls_off + i * 32 : cls_off + (i + 1) * 32] = entry
    for i in range(len(kept), cls_cnt):
        raw[cls_off + i * 32 : cls_off + (i + 1) * 32] = b"\x00" * 32
    struct.pack_into("<I", raw, 96, len(kept))

    # Update map_list TYPE_CLASS_DEF_ITEM (0x0006)
    map_cnt = struct.unpack_from("<I", raw, map_off)[0]
    for i in range(map_cnt):
        m_type, _, _, _ = struct.unpack_from("<HHII", raw, map_off + 4 + i * 12)
        if m_type == 0x0006:
            struct.pack_into("<I", raw, map_off + 4 + i * 12 + 4, len(kept))

    raw[12:32] = hashlib.sha1(raw[32:]).digest()
    struct.pack_into("<I", raw, 8, zlib.adler32(raw[12:]) & 0xFFFFFFFF)
    out_dex.write_bytes(raw)
    return len(removed)


def patch_dex(
    in_dex: Path,
    out_dex: Path,
    java_dir: Path,
    android_jar: Path,
    d8_bin: Path,
    dexdump_bin: Path,
    server_ip: str,
    target_fps: int,
) -> None:
    with tempfile.TemporaryDirectory(prefix="cf_dex_") as tmp_s:
        tmp = Path(tmp_s)
        src_dir = tmp / "src"
        cls_dir = tmp / "classes"
        out_dir = tmp / "dex_out"
        cls_dir.mkdir()
        out_dir.mkdir()

        # Copy and parameterize Java sources
        java_files = []
        for src in sorted(java_dir.rglob("*.java")):
            rel = src.relative_to(java_dir)
            dst = src_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            text = src.read_text(encoding="utf-8")
            text = text.replace("__SERVER_IP__", server_ip)
            text = text.replace("__TARGET_FPS__", str(target_fps))
            dst.write_text(text, encoding="utf-8")
            java_files.append(str(dst))

        if not java_files:
            raise RuntimeError(f"No Java sources found in {java_dir}")

        # Compile with javac targeting Java 8 bytecode for universal Android compatibility
        cmd_javac = [
            "javac",
            "--release",
            "8",
            "-encoding",
            "UTF-8",
            "-cp",
            str(android_jar),
            "-d",
            str(cls_dir),
            *java_files,
        ]
        subprocess.run(cmd_javac, check=True)

        class_files = sorted(str(p) for p in cls_dir.rglob("*.class"))
        stripped_dex = tmp / "stripped.dex"
        removed_cnt = strip_local_classes(in_dex, stripped_dex)

        # Merge stripped original DEX + newly compiled com.crisisfire.local classes via d8
        # Original CA-3.3-ashell.apk classes.dex is DEX 037 (API 24), so --min-api 24 matches the original format
        orig_header = in_dex.read_bytes()[:8]
        cmd_d8 = [
            str(d8_bin),
            "--min-api",
            "24",
            "--lib",
            str(android_jar),
            "--output",
            str(out_dir),
            str(stripped_dex),
            *class_files,
        ]
        subprocess.run(cmd_d8, check=True)

        merged = out_dir / "classes.dex"
        if not merged.exists():
            raise RuntimeError("d8 did not produce classes.dex")
        if (out_dir / "classes2.dex").exists():
            raise RuntimeError("Unexpected multidex split; expected single classes.dex")

        # Validate DEX integrity with dexdump -c
        subprocess.run([str(dexdump_bin), "-c", str(merged)], check=True, stdout=subprocess.DEVNULL)

        merged_bytes = merged.read_bytes()
        if merged_bytes[:8] != orig_header:
            raise AssertionError(
                f"DEX version mismatch with original APK: got {merged_bytes[:8]!r}, expected {orig_header!r}"
            )
        if b"127.0.0.1" in merged_bytes:
            raise AssertionError("Residual '127.0.0.1' found in rebuilt classes.dex!")
        if server_ip.encode("utf-8") not in merged_bytes:
            raise AssertionError(f"Expected '{server_ip}' not found in rebuilt classes.dex!")

        dex_ver = merged_bytes[4:7].decode("ascii", errors="replace")
        shutil.copyfile(merged, out_dex)
        print(
            f"[dex] Rebuilt classes.dex ({len(merged_bytes)} bytes, DEX {dex_ver}): "
            f"replaced {removed_cnt} com.crisisfire.local classes via javac+d8 (--min-api 24), "
            f"dexdump -c OK, zero 127.0.0.1."
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--java-dir", required=True, type=Path)
    ap.add_argument("--android-jar", required=True, type=Path)
    ap.add_argument("--d8", required=True, type=Path)
    ap.add_argument("--dexdump", required=True, type=Path)
    ap.add_argument("--server-ip", required=True)
    ap.add_argument("--target-fps", required=True, type=int)
    args = ap.parse_args()
    patch_dex(
        args.input,
        args.output,
        args.java_dir,
        args.android_jar,
        args.d8,
        args.dexdump,
        args.server_ip.strip(),
        args.target_fps,
    )


if __name__ == "__main__":
    main()
