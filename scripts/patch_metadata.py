#!/usr/bin/env python3
"""Surgical IL2CPP v31 global-metadata.dat patcher and integrity validator.

- Replaces game HTTP server endpoints (127.0.0.1:18080 -> <server_ip>:18080)
  in both stringLiteralData and fieldAndParameterDefaultValueData without
  in-place overflow.
- Preserves standalone '127.0.0.1' string literal shared with System.Net.Dns.
- Replaces Unity IMGUI CJK/symbol labels (ClassicPracticeMenu & LocalDisplayRate)
  with crisp ASCII text rendered reliably by the bundled Liberation Sans font
  under iOS Husk where Android CJK system fallback fonts are absent.
- Shifts all subsequent metadata section offsets cleanly (4-byte aligned) and
  re-parses the entire file to verify structure and read back every patched value.
"""

import argparse
import struct
import sys
from pathlib import Path

EXPECTED_MAGIC = 0xFAB11BAF
EXPECTED_VERSION = 31
HEADER_SIZE = 0x100
STRING_TYPE_INDEX = 11106  # System.String in this metadata build

# IMGUI-only labels (verified by IL2CPP XREF scan to belong exclusively to
# ClassicPracticeMenu / LocalDisplayRate / LocalBotDifficulty IMGUI).
IMGUI_ASCII_MAP = {
    "★": " [ON]",
    "☆": " [-]",
    " ✓": " *",
    "呼出": "MOD",
    "隱藏": "HIDE",
    "金手指功能": "MOD MENU",
    "爆头": "Headshot",
    "关闭": "HS:ON",
    "跟踪瞬移": "TrackTP",
    "挑战加弹": "Ammo+",
    # 18 main feature toggles in ClassicPracticeMenu::.cctor
    "自定义爆头": "Custom HS",
    "人物瞬移": "Teleport",
    "怪物集中": "GatherMob",
    "子弹穿墙": "WallShot",
    "自動開槍": "AutoFire",
    "人物穿墻": "NoClip",
    "踏空连跳": "AirJump",
    "自瞄分类": "Aimbot",
    "透视分类": "ESP",
    "開啟高跳": "HighJump",
    "攻击范围": "AtkRange",
    "更改地图": "MapMode",
    "枪械射速": "FireRate",
    "一键过关": "QuickWin",
    "挑战无敌": "GodMode",
    "枪械秒切": "FastSwap",
    "无预热": "NoHeat",
    "无后座": "NoRecoil",
    # Aimbot sub-buttons
    "頭": "Head",
    "胸": "Body",
    "隔瞄": "Wall",
    "瞬瞄": "Snap",
    "普瞄": "Norm",
    # ESP sub-buttons
    "方框": "Box",
    "线条": "Line",
    "名字": "Name",
    "距離": "Dist",
    "血量": "HP",
    "上色": "Glow",
    # WallShot / Gather / Map sub-buttons
    "超穿": "Full",
    "普穿": "Norm",
    "挑战吸怪 · 10米": "Pull Mob 10m",
    "应用到等候房": "Apply Lobby",
    # Hints & status labels
    "进入战斗后可用": "Available in match",
    "当前房主未提供金手指补给": "Host has no ammo resupply",
    "当前角色不能补给": "Cannot resupply now",
    "尚未启用本局自定义规则": "Custom rules not active",
    "标准服不提供快捷结束": "Standard server: no quick win",
    "标准服：本机显示和操作可用，服务端仍使用标准规则": "Standard server: local features only",
    "本局演练结束，不更改关卡存档": "Drill ended (save unchanged)",
    "请求结束当前挑战，不发未完成关卡的奖励": "Requested challenge end",
    "请由房主在等候房选择有效模式；进行中的房间不改规则": "Host must apply mode in lobby",
    "已按正常房间接口申请更改模式": "Map mode change requested",
    # LocalDisplayRate IMGUI settings
    "帧率上限 · 当前请求 ": "FPS Limit: ",
    "自动": "Auto",
}


def encode_il2cpp_cint32(value: int) -> bytes:
    """Encode a signed 32-bit int using IL2CPP v31 ReadCompressedInt32 format."""
    if value >= 0:
        u = value << 1
    else:
        u = ((-value - 1) << 1) | 1
    if u < 0x80:
        return bytes([u])
    if u < 0x4000:
        return bytes([0x80 | (u >> 8), u & 0xFF])
    if u < 0x20000000:
        return bytes([
            0xC0 | ((u >> 24) & 0x1F),
            (u >> 16) & 0xFF,
            (u >> 8) & 0xFF,
            u & 0xFF,
        ])
    return b"\xF0" + struct.pack("<I", u & 0xFFFFFFFF)


def decode_il2cpp_cint32(buf: bytes, pos: int):
    """Decode an IL2CPP v31 compressed signed 32-bit integer."""
    b0 = buf[pos]
    if b0 < 0x80:
        u, n = b0, 1
    elif (b0 & 0xC0) == 0x80:
        u, n = ((b0 & 0x3F) << 8) | buf[pos + 1], 2
    elif (b0 & 0xE0) == 0xC0:
        u = (
            ((b0 & 0x1F) << 24)
            | (buf[pos + 1] << 16)
            | (buf[pos + 2] << 8)
            | buf[pos + 3]
        )
        n = 4
    elif b0 == 0xF0:
        u, n = struct.unpack_from("<I", buf, pos + 1)[0], 5
    else:
        raise ValueError(f"Unsupported compressed int32 lead byte 0x{b0:02x} at 0x{pos:x}")
    val = (-(u >> 1) - 1) if (u & 1) else (u >> 1)
    return val, n


def parse_header(data: bytes):
    magic, version = struct.unpack_from("<II", data, 0)
    if magic != EXPECTED_MAGIC or version != EXPECTED_VERSION:
        raise ValueError(
            f"Unexpected metadata header: magic=0x{magic:08x} version={version}"
        )
    sections = []
    for hdr_off in range(8, HEADER_SIZE, 8):
        sec_off, sec_sz = struct.unpack_from("<ii", data, hdr_off)
        sections.append([hdr_off, sec_off, sec_sz])
    return sections


def pad4(buf: bytearray) -> None:
    rem = len(buf) & 3
    if rem:
        buf.extend(b"\x00" * (4 - rem))


def patch_metadata(in_path: Path, out_path: Path, server_ip: str) -> None:
    raw = in_path.read_bytes()
    sections = parse_header(raw)
    sec_by_hdr = {h: (o, s) for h, o, s in sections}

    # Verify sections are ordered cleanly and extract slices
    ordered = sorted(sections, key=lambda x: (x[1], x[0]))
    section_blobs = {}
    for hdr_off, sec_off, sec_sz in ordered:
        if sec_off < HEADER_SIZE or sec_off + sec_sz > len(raw):
            raise ValueError(f"Section 0x{hdr_off:02x} out of bounds")
        section_blobs[hdr_off] = bytearray(raw[sec_off : sec_off + sec_sz])

    # 1. Patch stringLiteral (0x08) & stringLiteralData (0x10)
    sl_blob = section_blobs[0x08]
    sld_blob = section_blobs[0x10]
    sl_count = len(sl_blob) // 8
    if len(sl_blob) % 8 != 0:
        raise ValueError("stringLiteral size is not a multiple of 8")

    url_replacements = {
        "http://127.0.0.1:18080/android13": f"http://{server_ip}:18080/android13",
        "http://127.0.0.1:18080/android13/clientcrash": f"http://{server_ip}:18080/android13/clientcrash",
        "http://127.0.0.1:18080/android13/clientexception": f"http://{server_ip}:18080/android13/clientexception",
    }

    all_entries = []
    for i in range(sl_count):
        length, idx = struct.unpack_from("<II", sl_blob, i * 8)
        all_entries.append((i, length, idx))

    replaced_urls = {}
    replaced_imgui = {}
    old_url_ranges = []

    for i, length, idx in all_entries:
        s = sld_blob[idx : idx + length].decode("utf-8", errors="surrogateescape")
        new_s = None
        if s in url_replacements:
            new_s = url_replacements[s]
            replaced_urls[i] = (s, new_s)
            old_url_ranges.append((i, idx, idx + length))
        elif s in IMGUI_ASCII_MAP:
            new_s = IMGUI_ASCII_MAP[s]
            replaced_imgui[i] = (s, new_s)

        if new_s is not None:
            enc = new_s.encode("utf-8")
            new_idx = len(sld_blob)
            sld_blob.extend(enc)
            struct.pack_into("<II", sl_blob, i * 8, len(enc), new_idx)

    if len(replaced_urls) != len(url_replacements):
        raise RuntimeError(
            f"Expected {len(url_replacements)} URL literals, patched {len(replaced_urls)}: {replaced_urls}"
        )

    # Safely scrub old unreferenced URL bytes so raw scans find zero 127.0.0.1:18080
    active_ranges = []
    for i in range(sl_count):
        length, idx = struct.unpack_from("<II", sl_blob, i * 8)
        active_ranges.append((idx, idx + length))

    for orig_i, r_start, r_end in old_url_ranges:
        overlaps = any(not (e <= r_start or s >= r_end) for s, e in active_ranges)
        if overlaps:
            raise RuntimeError(f"Old URL range for lit[{orig_i}] unexpectedly shared!")
        sld_blob[r_start:r_end] = b"\x00" * (r_end - r_start)

    pad4(sld_blob)

    # 2. Patch fieldDefaultValues (0x40) & fieldAndParameterDefaultValueData (0x48)
    pdv_blob = section_blobs[0x38]
    fdv_blob = section_blobs[0x40]
    fdvd_blob = section_blobs[0x48]

    fdv_count = len(fdv_blob) // 12
    pdv_count = len(pdv_blob) // 12

    old_fdvd_ranges = []
    replaced_fdv = []
    for i in range(fdv_count):
        fi, ti, di = struct.unpack_from("<iii", fdv_blob, i * 12)
        if di < 0 or ti != STRING_TYPE_INDEX:
            continue
        slen, hlen = decode_il2cpp_cint32(fdvd_blob, di)
        if slen < 0 or di + hlen + slen > len(fdvd_blob):
            continue
        val = fdvd_blob[di + hlen : di + hlen + slen].decode("utf-8", errors="surrogateescape")
        if val in url_replacements:
            new_val = url_replacements[val]
            enc = new_val.encode("utf-8")
            new_di = len(fdvd_blob)
            fdvd_blob.extend(encode_il2cpp_cint32(len(enc)))
            fdvd_blob.extend(enc)
            struct.pack_into("<iii", fdv_blob, i * 12, fi, ti, new_di)
            old_fdvd_ranges.append((i, di, di + hlen + slen))
            replaced_fdv.append((i, fi, val, new_val, new_di))

    if len(replaced_fdv) != 1:
        raise RuntimeError(
            f"Expected 1 fieldDefaultValue URL (EditorLocalPlatform.ResourceSite), found {len(replaced_fdv)}"
        )

    # Verify no other field or parameter default value points into scrubbed fdvd range
    all_dv_indices = set()
    for i in range(fdv_count):
        _, _, di = struct.unpack_from("<iii", fdv_blob, i * 12)
        if di >= 0:
            all_dv_indices.add(di)
    for i in range(pdv_count):
        _, _, di = struct.unpack_from("<iii", pdv_blob, i * 12)
        if di >= 0:
            all_dv_indices.add(di)
    for idx_i, r_start, r_end in old_fdvd_ranges:
        if any(r_start <= d < r_end for d in all_dv_indices):
            raise RuntimeError(f"Old fdvd range for fdv[{idx_i}] unexpectedly referenced!")
        fdvd_blob[r_start:r_end] = b"\x00" * (r_end - r_start)

    pad4(fdvd_blob)

    # 3. Reassemble global-metadata.dat in exact section order, shifting all offsets
    out = bytearray(HEADER_SIZE)
    struct.pack_into("<II", out, 0, EXPECTED_MAGIC, EXPECTED_VERSION)
    cursor = HEADER_SIZE
    for hdr_off, _, _ in ordered:
        blob = section_blobs[hdr_off]
        struct.pack_into("<ii", out, hdr_off, cursor, len(blob))
        out.extend(blob)
        cursor += len(blob)

    out_path.write_bytes(out)

    # 4. Full re-parse & integrity verification
    verify_metadata(out_path, server_ip, replaced_urls, replaced_imgui, replaced_fdv)


def verify_metadata(
    path: Path,
    server_ip: str,
    replaced_urls: dict,
    replaced_imgui: dict,
    replaced_fdv: list,
) -> None:
    data = path.read_bytes()
    sections = parse_header(data)
    ordered = sorted(sections, key=lambda x: (x[1], x[0]))

    # Assert contiguous sections covering exact file size
    cursor = HEADER_SIZE
    for hdr_off, sec_off, sec_sz in ordered:
        if sec_off != cursor:
            raise AssertionError(
                f"Metadata gap/overlap at hdr+0x{hdr_off:02x}: expected 0x{cursor:x}, got 0x{sec_off:x}"
            )
        cursor += sec_sz
    if cursor != len(data):
        raise AssertionError(f"Metadata final end 0x{cursor:x} != file size 0x{len(data):x}")

    sec_map = {h: (o, s) for h, o, s in sections}
    sl_off, sl_sz = sec_map[0x08]
    sld_off, sld_sz = sec_map[0x10]
    fdv_off, fdv_sz = sec_map[0x40]
    fdvd_off, fdvd_sz = sec_map[0x48]

    # Assert zero remaining 127.0.0.1:18080 anywhere in metadata
    if b"127.0.0.1:18080" in data:
        raise AssertionError("Residual '127.0.0.1:18080' found in patched global-metadata.dat!")

    # Read back all string literals and verify bounds + expected values
    sl_count = sl_sz // 8
    dns_loopback_intact = False
    for i in range(sl_count):
        length, idx = struct.unpack_from("<II", data, sl_off + i * 8)
        if idx + length > sld_sz:
            raise AssertionError(f"stringLiteral[{i}] out of bounds: {idx}+{length} > {sld_sz}")
        s = data[sld_off + idx : sld_off + idx + length].decode("utf-8")
        if s == "127.0.0.1":
            dns_loopback_intact = True
        if i in replaced_urls:
            expected = replaced_urls[i][1]
            if s != expected:
                raise AssertionError(f"lit[{i}] mismatch: got {s!r}, want {expected!r}")
        if i in replaced_imgui:
            expected = replaced_imgui[i][1]
            if s != expected:
                raise AssertionError(f"IMGUI lit[{i}] mismatch: got {s!r}, want {expected!r}")

    if not dns_loopback_intact:
        raise AssertionError("Standalone '127.0.0.1' literal for System.Net.Dns was accidentally lost!")

    # Read back patched fieldDefaultValue
    for fdv_idx, fi, old_v, new_v, new_di in replaced_fdv:
        r_fi, r_ti, r_di = struct.unpack_from("<iii", data, fdv_off + fdv_idx * 12)
        if r_fi != fi or r_di != new_di:
            raise AssertionError(f"fdv[{fdv_idx}] header mismatch")
        slen, hlen = decode_il2cpp_cint32(data, fdvd_off + r_di)
        got = data[fdvd_off + r_di + hlen : fdvd_off + r_di + hlen + slen].decode("utf-8")
        if got != new_v:
            raise AssertionError(f"fdv[{fdv_idx}] readback mismatch: got {got!r}, want {new_v!r}")

    print("[metadata] Patched global-metadata.dat verified successfully:")
    print(f"  File size: {len(data)} bytes ({len(sections)} contiguous 4B-aligned sections)")
    for i, (old_s, new_s) in sorted(replaced_urls.items()):
        print(f"  lit[{i}]: {old_s!r} -> {new_s!r}")
    for fdv_idx, fi, old_v, new_v, _ in replaced_fdv:
        print(f"  fdv[{fdv_idx}] (field {fi}): {old_v!r} -> {new_v!r}")
    print(f"  IMGUI ASCII labels replaced: {len(replaced_imgui)} strings (System.Net.Dns '127.0.0.1' preserved)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--server-ip", required=True)
    args = ap.parse_args()
    patch_metadata(args.input, args.output, args.server_ip.strip())


if __name__ == "__main__":
    main()
