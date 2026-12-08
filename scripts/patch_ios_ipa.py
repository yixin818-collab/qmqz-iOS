#!/usr/bin/env python3
"""Surgical iOS IPA display/framerate patcher for Crisis Action 3.16.2 (arm64).

Performs lossless, assertion-verified modifications on an extracted Payload/cmge.app:
  1. Verifies pure arm64 decrypted Mach-O (cryptid == 0) and records/verifies
     LC_BUILD_VERSION (modernized via vtool to ios minos=13.0, sdk=18.5 — strictly
     below iOS 27 SDK so legacy AppDelegate lifecycle never trips UIScene crash,
     while enabling iOS 14+ UILaunchScreen & iOS 15+ ProMotion 120Hz).
  2. Patches UnityAppController::application:supportedInterfaceOrientationsForWindow:
     (0x1010792c4) from UIInterfaceOrientationMaskAll (0x1e) -> Landscape (0x18).
  3. Appends LC_LOAD_DYLIB (@executable_path/Frameworks/libqmqz_display.dylib)
     into the existing Mach-O header padding (zero section/offset shifting).
  4. Removes legacy LaunchScreen.nib and configures Apple's modern iOS 14-27
     native UILaunchScreen dictionary in Info.plist, plus modernizes legacy
     Info.plist metadata (MinimumOSVersion=13.0, UIRequiredDeviceCapabilities=[arm64],
     DTSDKName=iphoneos18.5, DTPlatformVersion=18.5) so iOS 27 exits 16:9 classic
     compatibility mode and renders edge-to-edge full screen.
  5. Enforces landscape-only orientations, hidden status bar, 120Hz ProMotion
     opt-in (CADisableMinimumFrameDurationOnPhone=True), and optional tap-to-hide
     diagnostic HUD (QMQZDebugHUD).
  6. Removes stale App Store SC_Info/ and old _CodeSignature/ prior to re-signing.
"""

import argparse
import plistlib
import shutil
import struct
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_LOAD_DYLIB = 0x0C
LC_SEGMENT_64 = 0x19
LC_VERSION_MIN_IPHONEOS = 0x25
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
PLATFORM_IOS = 2

DYLIB_LOAD_PATH = "@executable_path/Frameworks/libqmqz_display.dylib"

# Verified static VA in com.crisisfire.cmge 3.16.2 (__TEXT vm=0x100000000, fileoff=0)
ORIENT_PATCH_VA = 0x1010792C4
ORIENT_ORIG_INSN = 0x321F0FE0  # orr w0, wzr, #0x1e (UIInterfaceOrientationMaskAll)
ORIENT_NEW_INSN = 0x52800300   # mov w0, #0x18      (UIInterfaceOrientationMaskLandscape)


def fmt_ver(v: int) -> str:
    return f"{v >> 16}.{(v >> 8) & 0xff}.{v & 0xff}"


def build_lc_load_dylib(install_path: str) -> bytes:
    path_bytes = install_path.encode("utf-8") + b"\x00"
    raw_len = 24 + len(path_bytes)
    cmdsize = (raw_len + 7) & ~7  # 8-byte aligned for 64-bit Mach-O
    pad_len = cmdsize - raw_len
    # struct dylib_command { cmd, cmdsize, name.offset(24), timestamp(2), current_version(1.0.0), compat_version(1.0.0) }
    hdr = struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 2, 0x00010000, 0x00010000)
    return hdr + path_bytes + (b"\x00" * pad_len)


def patch_macho(exe_path: Path, dylib_load_path: str = DYLIB_LOAD_PATH) -> None:
    data = bytearray(exe_path.read_bytes())

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_ARM64:
        raise AssertionError(f"Expected thin arm64 Mach-O, got magic=0x{magic:08x} cputype=0x{cputype:x}")

    off = 32
    first_sect_off = None
    text_vm = None
    crypt_ok = False
    build_info = None
    already_loaded = False

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            if segname == "__TEXT":
                text_vm = (vmaddr, fileoff)
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                if nsects > 0:
                    _, _, sect_foff = struct.unpack_from("<QQI", data, off + 72 + 32)
                    first_sect_off = sect_foff
        elif cmd == LC_ENCRYPTION_INFO_64:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", data, off + 8)
            if cryptid != 0:
                raise AssertionError(f"Mach-O is still FairPlay encrypted (cryptid={cryptid})")
            crypt_ok = True
        elif cmd == LC_BUILD_VERSION:
            platform, minos, sdk, ntools = struct.unpack_from("<IIII", data, off + 8)
            build_info = ("LC_BUILD_VERSION", platform, fmt_ver(minos), fmt_ver(sdk))
        elif cmd == LC_VERSION_MIN_IPHONEOS:
            ver, sdk = struct.unpack_from("<II", data, off + 8)
            build_info = ("LC_VERSION_MIN_IPHONEOS", PLATFORM_IOS, fmt_ver(ver), fmt_ver(sdk))
        elif cmd == LC_LOAD_DYLIB:
            str_off = struct.unpack_from("<I", data, off + 8)[0]
            existing = data[off + str_off : off + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if existing == dylib_load_path:
                already_loaded = True
        off += cmdsize

    if not crypt_ok:
        raise AssertionError("LC_ENCRYPTION_INFO_64 missing from cmge Mach-O")
    if text_vm is None or first_sect_off is None:
        raise AssertionError("__TEXT segment layout missing")
    if build_info is None:
        raise AssertionError("Neither LC_BUILD_VERSION nor LC_VERSION_MIN_IPHONEOS found in cmge Mach-O")

    # 1. Static patch: UnityAppController::application:supportedInterfaceOrientationsForWindow:
    patch_foff = (ORIENT_PATCH_VA - text_vm[0]) + text_vm[1]
    cur_insn = struct.unpack_from("<I", data, patch_foff)[0]
    if cur_insn == ORIENT_ORIG_INSN:
        struct.pack_into("<I", data, patch_foff, ORIENT_NEW_INSN)
        print(f"[macho] Patched orientation mask @ 0x{ORIENT_PATCH_VA:x}: 0x{cur_insn:08x} -> 0x{ORIENT_NEW_INSN:08x} (Landscape)")
    elif cur_insn == ORIENT_NEW_INSN:
        print(f"[macho] Orientation mask @ 0x{ORIENT_PATCH_VA:x} already patched (0x{ORIENT_NEW_INSN:08x})")
    else:
        raise AssertionError(
            f"Unexpected instruction at 0x{ORIENT_PATCH_VA:x}: got 0x{cur_insn:08x}, expected 0x{ORIENT_ORIG_INSN:08x}"
        )

    # 2. Append LC_LOAD_DYLIB into Mach-O header padding
    if not already_loaded:
        lc_bytes = build_lc_load_dylib(dylib_load_path)
        insert_pos = 32 + sizeofcmds
        if insert_pos + len(lc_bytes) > first_sect_off:
            raise AssertionError(
                f"Insufficient Mach-O header padding: need {len(lc_bytes)}B at 0x{insert_pos:x}, __text starts at 0x{first_sect_off:x}"
            )
        if any(b != 0 for b in data[insert_pos : insert_pos + len(lc_bytes)]):
            raise AssertionError(f"Non-zero bytes in Mach-O header padding at 0x{insert_pos:x}")
        data[insert_pos : insert_pos + len(lc_bytes)] = lc_bytes
        struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + len(lc_bytes))
        print(
            f"[macho] Injected LC_LOAD_DYLIB ({dylib_load_path}, {len(lc_bytes)}B) "
            f"at 0x{insert_pos:x}; ncmds {ncmds} -> {ncmds + 1}"
        )
    else:
        print(f"[macho] LC_LOAD_DYLIB ({dylib_load_path}) already present")

    exe_path.write_bytes(data)

    # 3. Verify patched Mach-O cleanly re-parses
    verify_macho(exe_path, dylib_load_path, build_info)


def verify_macho(exe_path: Path, dylib_load_path: str, expected_build_info) -> None:
    data = exe_path.read_bytes()
    magic, cputype, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    assert magic == MH_MAGIC_64 and cputype == CPU_TYPE_ARM64
    off = 32
    found_dylib = False
    found_build = None
    text_vm = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if segname == "__TEXT":
                vmaddr, _, fileoff, _ = struct.unpack_from("<QQQQ", data, off + 24)
                text_vm = (vmaddr, fileoff)
        elif cmd == LC_LOAD_DYLIB:
            str_off = struct.unpack_from("<I", data, off + 8)[0]
            s = data[off + str_off : off + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if s == dylib_load_path:
                found_dylib = True
        elif cmd == LC_BUILD_VERSION:
            platform, minos, sdk, _ = struct.unpack_from("<IIII", data, off + 8)
            found_build = ("LC_BUILD_VERSION", platform, fmt_ver(minos), fmt_ver(sdk))
        elif cmd == LC_VERSION_MIN_IPHONEOS:
            ver, sdk = struct.unpack_from("<II", data, off + 8)
            found_build = ("LC_VERSION_MIN_IPHONEOS", PLATFORM_IOS, fmt_ver(ver), fmt_ver(sdk))
        off += cmdsize
    assert off == 32 + sizeofcmds, f"Load command walk mismatch: 0x{off:x} != 0x{32+sizeofcmds:x}"
    assert found_dylib, f"Injected LC_LOAD_DYLIB {dylib_load_path} not found on readback"
    assert found_build == expected_build_info, f"Build version changed unexpectedly: {found_build} != {expected_build_info}"
    patch_foff = (ORIENT_PATCH_VA - text_vm[0]) + text_vm[1]
    assert struct.unpack_from("<I", data, patch_foff)[0] == ORIENT_NEW_INSN
    print(f"[macho] Verification PASS: arm64 decrypted, build={found_build}, orientation=Landscape, dylib linked")


def patch_info_plist(
    plist_path: Path,
    bundle_id: str,
    target_fps: int,
    debug_hud: bool,
    min_os: str = "13.0",
    sdk_ver: str = "18.5",
) -> None:
    pl = plistlib.loads(plist_path.read_bytes())
    old_bid = pl.get("CFBundleIdentifier")

    pl["CFBundleIdentifier"] = bundle_id

    # Modern iOS 14-27 full-screen launch screen via pure Info.plist UILaunchScreen dictionary.
    # Remove all legacy LaunchStoryboard / LaunchImages keys to avoid splashboardd fallback to 16:9 classic mode.
    for legacy_key in (
        "UILaunchStoryboardName",
        "UILaunchStoryboardName~iphone",
        "UILaunchStoryboardName~ipad",
        "UILaunchStoryboards",
        "UILaunchImages",
        "UILaunchImages~iphone",
        "UILaunchImages~ipad",
        "UILaunchScreens",
    ):
        pl.pop(legacy_key, None)
    pl["UILaunchScreen"] = {}
    pl["UIRequiresFullScreen"] = True
    pl["LSRequiresIPhoneOS"] = True

    # Modernize legacy iOS 7.0 / armv7 / SDK 12.1 metadata to match vtool LC_BUILD_VERSION
    pl["MinimumOSVersion"] = min_os
    pl["UIRequiredDeviceCapabilities"] = ["arm64"]
    pl["UIDeviceFamily"] = [1, 2]
    pl["DTPlatformName"] = "iphoneos"
    pl["DTPlatformVersion"] = sdk_ver
    pl["DTSDKName"] = f"iphoneos{sdk_ver}"
    pl["DTPlatformBuild"] = "22F76"
    pl["DTSDKBuild"] = "22F76"
    pl["DTXcode"] = "1640"
    pl["DTXcodeBuild"] = "16F6"
    pl.pop("DTAppStoreToolsBuild", None)
    pl.pop("BuildMachineOSBuild", None)

    # Forced landscape + hidden status bar (VC-based appearance enabled so prefersStatusBarHidden=YES applies on iOS 13-27)
    landscapes = [
        "UIInterfaceOrientationLandscapeRight",
        "UIInterfaceOrientationLandscapeLeft",
    ]
    pl["UISupportedInterfaceOrientations"] = landscapes
    pl["UISupportedInterfaceOrientations~ipad"] = landscapes
    pl["UIInterfaceOrientation"] = "UIInterfaceOrientationLandscapeRight"
    pl["UIStatusBarHidden"] = True
    pl["UIViewControllerBasedStatusBarAppearance"] = True

    # ProMotion 120Hz opt-in + runtime target FPS + optional diagnostic HUD
    pl["CADisableMinimumFrameDurationOnPhone"] = True
    pl["QMQZTargetFPS"] = int(target_fps)
    pl["QMQZDebugHUD"] = bool(debug_hud)

    # Preserve HTTP ATS compatibility for upcoming private server work
    pl["NSAppTransportSecurity"] = {"NSAllowsArbitraryLoads": True}

    plist_path.write_bytes(plistlib.dumps(pl, fmt=plistlib.FMT_BINARY))

    # Read back & assert
    rb = plistlib.loads(plist_path.read_bytes())
    assert rb["CFBundleIdentifier"] == bundle_id
    assert rb["UILaunchScreen"] == {}
    assert "UILaunchStoryboardName" not in rb
    assert "UILaunchStoryboardName~iphone" not in rb
    assert rb["MinimumOSVersion"] == min_os
    assert rb["UIRequiredDeviceCapabilities"] == ["arm64"]
    assert rb["DTSDKName"] == f"iphoneos{sdk_ver}"
    assert rb["UIStatusBarHidden"] is True
    assert rb["UIViewControllerBasedStatusBarAppearance"] is True
    assert rb["CADisableMinimumFrameDurationOnPhone"] is True
    assert rb["QMQZTargetFPS"] == int(target_fps)
    assert rb["QMQZDebugHUD"] is bool(debug_hud)
    assert rb["UISupportedInterfaceOrientations"] == landscapes
    print(
        f"[plist] Patched Info.plist verified: bundle_id {old_bid!r} -> {bundle_id!r}, "
        f"UILaunchScreen={{}}, MinOS={min_os}, SDK=iphoneos{sdk_ver}, arm64, "
        f"Landscape-only, StatusBarHidden=True, 120Hz ProMotion (QMQZTargetFPS={target_fps}, DebugHUD={debug_hud})"
    )


def patch_app_bundle(
    app_dir: Path,
    dylib_path: Path,
    bundle_id: str,
    target_fps: int,
    debug_hud: bool,
    min_os: str,
    sdk_ver: str,
) -> None:
    if not app_dir.is_dir():
        raise FileNotFoundError(f"App bundle not found: {app_dir}")
    if not dylib_path.is_file():
        raise FileNotFoundError(f"Compiled dylib not found: {dylib_path}")

    # 1. Remove stale FairPlay SC_Info and old _CodeSignature
    for stale in ("SC_Info", "_CodeSignature"):
        p = app_dir / stale
        if p.exists():
            shutil.rmtree(p)
            print(f"[bundle] Removed stale {stale}/")

    # 2. Remove legacy LaunchScreen.nib and any stale LaunchScreen.storyboardc
    for legacy_ls in ("LaunchScreen.nib", "LaunchScreen.storyboardc"):
        p = app_dir / legacy_ls
        if p.exists():
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()
            print(f"[bundle] Removed legacy {legacy_ls}")

    # 3. Install libqmqz_display.dylib under Frameworks/
    fw_dir = app_dir / "Frameworks"
    fw_dir.mkdir(exist_ok=True)
    dst_dylib = fw_dir / "libqmqz_display.dylib"
    shutil.copy2(dylib_path, dst_dylib)
    print(f"[bundle] Installed Frameworks/libqmqz_display.dylib ({dst_dylib.stat().st_size} bytes)")

    # 4. Patch main Mach-O executable
    plist_path = app_dir / "Info.plist"
    pl = plistlib.loads(plist_path.read_bytes())
    exe_name = pl["CFBundleExecutable"]
    patch_macho(app_dir / exe_name)

    # 5. Patch Info.plist
    patch_info_plist(
        plist_path,
        bundle_id=bundle_id,
        target_fps=target_fps,
        debug_hud=debug_hud,
        min_os=min_os,
        sdk_ver=sdk_ver,
    )

    # 6. Final bundle assertions
    assert not (app_dir / "LaunchScreen.nib").exists(), "Legacy LaunchScreen.nib still exists!"
    assert not (app_dir / "LaunchScreen.storyboardc").exists(), "Stale LaunchScreen.storyboardc still exists!"
    assert (app_dir / "Frameworks" / "libqmqz_display.dylib").is_file(), "libqmqz_display.dylib missing!"
    assert not (app_dir / "SC_Info").exists(), "Stale SC_Info still exists!"
    print("[bundle] All pre-sign bundle assertions PASS.")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app-dir", required=True, type=Path, help="Path to extracted Payload/cmge.app")
    ap.add_argument("--dylib", required=True, type=Path, help="Path to compiled libqmqz_display.dylib")
    ap.add_argument("--bundle-id", default="com.crisisfire.cmge.full2")
    ap.add_argument("--target-fps", default=120, type=int)
    ap.add_argument("--debug-hud", action="store_true", help="Enable compact tap-to-hide diagnostic HUD")
    ap.add_argument("--min-os", default="13.0")
    ap.add_argument("--sdk-ver", default="18.5")
    args = ap.parse_args()

    if not (30 <= args.target_fps <= 120):
        raise ValueError(f"target-fps must be 30..120, got {args.target_fps}")

    patch_app_bundle(
        app_dir=args.app_dir,
        dylib_path=args.dylib,
        bundle_id=args.bundle_id.strip(),
        target_fps=args.target_fps,
        debug_hud=args.debug_hud,
        min_os=args.min_os.strip(),
        sdk_ver=args.sdk_ver.strip(),
    )


if __name__ == "__main__":
    main()

