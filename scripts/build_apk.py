#!/usr/bin/env python3
"""End-to-end surgical APK patcher, 16 KiB aligner, v1+v2 signer, and hard-fail verifier.

Never uses `apktool b`. Surgically replaces only:
  1. assets/bin/Data/Managed/Metadata/global-metadata.dat
  2. lib/arm64-v8a/libil2cpp.so
  3. classes.dex
  4. res/ra.xml
while preserving all untouched entries verbatim (forcing lib/*/*.so and
resources.arsc to ZIP_STORED so 16 KiB page alignment holds).
"""

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MOD_METADATA = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
MOD_IL2CPP = "lib/arm64-v8a/libil2cpp.so"
MOD_DEX = "classes.dex"
MOD_NSC = "res/ra.xml"
PRESERVE_SO = ("lib/arm64-v8a/libunity.so", "lib/arm64-v8a/libmain.so")

SIGNATURE_PREFIXES = ("META-INF/",)
SIGNATURE_EXTS = (".SF", ".RSA", ".DSA", ".EC")


def is_old_signature(name: str) -> bool:
    if not name.startswith("META-INF/"):
        return False
    upper = name.upper()
    return upper == "META-INF/MANIFEST.MF" or upper.endswith(SIGNATURE_EXTS)


def version_key(p: Path):
    return tuple(int(x) for x in re.findall(r"\d+", p.name))


def find_android_sdk() -> Path:
    candidates = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        "/usr/local/lib/android/sdk",
        "/opt/android-sdk",
    ]
    for c in candidates:
        if c and Path(c).is_dir():
            return Path(c)
    raise RuntimeError("Android SDK not found (checked ANDROID_HOME, ANDROID_SDK_ROOT, /usr/local/lib/android/sdk, /opt/android-sdk)")


def zipalign_supports_p16(zipalign: Path) -> bool:
    r = subprocess.run([str(zipalign)], capture_output=True, text=True)
    help_text = (r.stdout or "") + (r.stderr or "")
    return "-P <pagesize_kb>" in help_text or "-P " in help_text


def select_sdk_tools(sdk: Path):
    bt_root = sdk / "build-tools"
    if not bt_root.is_dir():
        raise RuntimeError(f"build-tools directory missing under {sdk}")
    bt_versions = sorted(bt_root.iterdir(), key=version_key, reverse=True)
    chosen_bt = None
    for bt in bt_versions:
        za = bt / "zipalign"
        if (
            za.is_file()
            and (bt / "apksigner").is_file()
            and (bt / "d8").is_file()
            and (bt / "aapt2").is_file()
            and (bt / "dexdump").is_file()
            and zipalign_supports_p16(za)
        ):
            chosen_bt = bt
            break
    if chosen_bt is None:
        raise RuntimeError(
            f"No build-tools supporting `zipalign -P 16` found under {bt_root} "
            f"(available: {[p.name for p in bt_versions]})"
        )

    plat_root = sdk / "platforms"
    plats = sorted(
        (p for p in plat_root.iterdir() if (p / "android.jar").is_file()),
        key=version_key,
        reverse=True,
    )
    if not plats:
        raise RuntimeError(f"No android.jar found under {plat_root}")

    return {
        "build_tools": chosen_bt,
        "zipalign": chosen_bt / "zipalign",
        "apksigner": chosen_bt / "apksigner",
        "d8": chosen_bt / "d8",
        "aapt2": chosen_bt / "aapt2",
        "dexdump": chosen_bt / "dexdump",
        "android_jar": plats[0] / "android.jar",
    }


def sha256_zip_member(zf: zipfile.ZipFile, name: str) -> str:
    h = hashlib.sha256()
    with zf.open(name, "r") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def zip_data_offset(apk_path: Path, info: zipfile.ZipInfo) -> int:
    with apk_path.open("rb") as f:
        f.seek(info.header_offset)
        lh = f.read(30)
        sig, _, _, _, _, _, _, _, _, fname_len, extra_len = struct.unpack("<IHHHHHIIIHH", lh)
        if sig != 0x04034B50:
            raise AssertionError(f"Bad local header signature for {info.filename}")
        return info.header_offset + 30 + fname_len + extra_len


def surgical_repack(src_apk: Path, dst_unsigned: Path, replacements: dict) -> None:
    with zipfile.ZipFile(src_apk, "r") as zin, zipfile.ZipFile(dst_unsigned, "w", allowZip64=True) as zout:
        for info in zin.infolist():
            name = info.filename
            if is_old_signature(name):
                continue

            force_store = (
                name.endswith(".so")
                or name == "resources.arsc"
                or name == MOD_NSC
            )
            comp = zipfile.ZIP_STORED if force_store else info.compress_type

            out_info = zipfile.ZipInfo(filename=name, date_time=info.date_time)
            out_info.compress_type = comp
            out_info.external_attr = info.external_attr

            if name in replacements:
                data_path: Path = replacements[name]
                with data_path.open("rb") as src_f, zout.open(out_info, "w") as dst_f:
                    shutil.copyfileobj(src_f, dst_f, length=4 << 20)
            else:
                with zin.open(info, "r") as src_f, zout.open(out_info, "w") as dst_f:
                    shutil.copyfileobj(src_f, dst_f, length=4 << 20)


def verify_final_apk(
    src_apk: Path,
    final_apk: Path,
    tools: dict,
    server_ip: str,
    target_fps: int,
) -> dict:
    # 1. zipalign -c -P 16 4 verification
    subprocess.run(
        [str(tools["zipalign"]), "-c", "-P", "16", "4", str(final_apk)],
        check=True,
    )

    # 2. apksigner verify --verbose verification (check both default minSdk and minSdk=21 for v1+v2)
    subprocess.run(
        [str(tools["apksigner"]), "verify", "--verbose", str(final_apk)],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    verify_out = subprocess.check_output(
        [str(tools["apksigner"]), "verify", "--min-sdk-version", "21", "--verbose", str(final_apk)],
        text=True,
    )
    if "Verified using v1 scheme (JAR signing): true" not in verify_out:
        raise AssertionError(f"v1 signing not verified:\n{verify_out}")
    if "Verified using v2 scheme (APK Signature Scheme v2): true" not in verify_out:
        raise AssertionError(f"v2 signing not verified:\n{verify_out}")

    # 3. Inspect ZIP structure, SHA-256 preservation, 16 KiB .so alignment, and zero residual 127.0.0.1:18080
    with zipfile.ZipFile(src_apk, "r") as zsrc:
        orig_hashes = {name: sha256_zip_member(zsrc, name) for name in PRESERVE_SO}

    so_entries = []
    with zipfile.ZipFile(final_apk, "r") as zf:
        for name, expected_sha in orig_hashes.items():
            got_sha = sha256_zip_member(zf, name)
            if got_sha != expected_sha:
                raise AssertionError(f"Untouched Husk library {name} modified! {got_sha} != {expected_sha}")

        for info in zf.infolist():
            if info.filename.endswith(".so"):
                if info.compress_type != zipfile.ZIP_STORED:
                    raise AssertionError(f".so not STORED: {info.filename} (compress_type={info.compress_type})")
                data_off = zip_data_offset(final_apk, info)
                if data_off % 16384 != 0:
                    raise AssertionError(
                        f".so not 16 KiB aligned: {info.filename} data_offset=0x{data_off:x} (mod 16384 = {data_off % 16384})"
                    )
                so_entries.append((info.filename, data_off))
            elif info.filename == "resources.arsc":
                if info.compress_type != zipfile.ZIP_STORED:
                    raise AssertionError(f"resources.arsc not STORED (compress_type={info.compress_type})")

        # Scan metadata, dex, res/ra.xml, boot.config, and all small assets for residual 127.0.0.1:18080
        for check_name in (MOD_METADATA, MOD_DEX, MOD_NSC, "assets/bin/Data/boot.config"):
            blob = zf.read(check_name)
            if b"127.0.0.1:18080" in blob:
                raise AssertionError(f"Residual '127.0.0.1:18080' found in {check_name}!")
            if check_name == MOD_DEX and b"127.0.0.1" in blob:
                raise AssertionError("Residual '127.0.0.1' found in classes.dex!")

        meta_blob = zf.read(MOD_METADATA)
        expected_url = f"http://{server_ip}:18080/android13".encode("utf-8")
        if expected_url not in meta_blob:
            raise AssertionError(f"Expected {expected_url!r} missing from {MOD_METADATA}!")

        dex_blob = zf.read(MOD_DEX)
        if server_ip.encode("utf-8") not in dex_blob:
            raise AssertionError(f"Expected {server_ip!r} missing from {MOD_DEX}!")

        # Check Husk bypass and remote-server patches are intact in final libil2cpp.so
        il2cpp_blob = zf.read(MOD_IL2CPP)
        il2cpp_checks = (
            (0x7A3F0C, 0x52800040, "Husk startup patch"),
            (0x578944, 0xD65F03C0, "EditorLocalPlatform::RequireLoopbackHost ret"),
            (0x578804, 0xD65F03C0, "EditorLocalPlatform::RequireLocalUrl ret"),
            (0xB21278, 0x17FFFFF8, "ConnectionObject::LocalGameAddress allow public IPv4"),
            (0x7EA000, 0x14000017, "LoginUI::IsLanIPv4 allow public IPv4"),
        )
        for va, expected_insn, label in il2cpp_checks:
            got_insn = struct.unpack_from("<I", il2cpp_blob, va)[0]
            if got_insn != expected_insn:
                raise AssertionError(
                    f"{label} broken in final APK @ 0x{va:x}: got 0x{got_insn:08x}, expected 0x{expected_insn:08x}"
                )

    # 4. Verify res/ra.xml via aapt2 dump xmltree
    nsc_tree = subprocess.check_output(
        [str(tools["aapt2"]), "dump", "xmltree", str(final_apk), "--file", MOD_NSC],
        text=True,
    )
    if server_ip not in nsc_tree or "127.0.0.1" in nsc_tree:
        raise AssertionError(f"res/ra.xml verification failed:\n{nsc_tree}")

    return {
        "final_size": final_apk.stat().st_size,
        "so_entries": so_entries,
        "verify_out": verify_out,
    }


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    ap = argparse.ArgumentParser()
    ap.add_argument("--input-apk", required=True, type=Path)
    ap.add_argument("--output-apk", required=True, type=Path)
    ap.add_argument("--server-ip", default="101.32.95.157")
    ap.add_argument("--target-fps", default=60, type=int)
    args = ap.parse_args()

    server_ip = args.server_ip.strip()
    target_fps = args.target_fps
    repo_root = Path(__file__).resolve().parent.parent
    scripts_dir = repo_root / "scripts"
    java_dir = repo_root / "java"

    sdk = find_android_sdk()
    tools = select_sdk_tools(sdk)
    print(f"[sdk] Using build-tools: {tools['build_tools']} | android.jar: {tools['android_jar']}")

    with tempfile.TemporaryDirectory(prefix="cf_build_") as tmp_s:
        tmp = Path(tmp_s)
        orig_meta = tmp / "orig_global-metadata.dat"
        orig_il2cpp = tmp / "orig_libil2cpp.so"
        orig_dex = tmp / "orig_classes.dex"

        new_meta = tmp / "new_global-metadata.dat"
        new_il2cpp = tmp / "new_libil2cpp.so"
        new_dex = tmp / "new_classes.dex"
        new_nsc = tmp / "new_ra.xml"

        print(f"[extract] Reading 3 binary inputs from {args.input_apk} ...")
        with zipfile.ZipFile(args.input_apk, "r") as zin:
            for member, dst in (
                (MOD_METADATA, orig_meta),
                (MOD_IL2CPP, orig_il2cpp),
                (MOD_DEX, orig_dex),
            ):
                with zin.open(member, "r") as sf, dst.open("wb") as df:
                    shutil.copyfileobj(sf, df, length=4 << 20)

        # Step 1: Patch global-metadata.dat
        subprocess.run(
            [
                sys.executable,
                str(scripts_dir / "patch_metadata.py"),
                "--input",
                str(orig_meta),
                "--output",
                str(new_meta),
                "--server-ip",
                server_ip,
            ],
            check=True,
        )

        # Step 2: Patch libil2cpp.so
        subprocess.run(
            [
                sys.executable,
                str(scripts_dir / "patch_il2cpp.py"),
                "--input",
                str(orig_il2cpp),
                "--output",
                str(new_il2cpp),
                "--target-fps",
                str(target_fps),
            ],
            check=True,
        )

        # Step 3: Patch classes.dex
        subprocess.run(
            [
                sys.executable,
                str(scripts_dir / "patch_dex.py"),
                "--input",
                str(orig_dex),
                "--output",
                str(new_dex),
                "--java-dir",
                str(java_dir),
                "--android-jar",
                str(tools["android_jar"]),
                "--d8",
                str(tools["d8"]),
                "--dexdump",
                str(tools["dexdump"]),
                "--server-ip",
                server_ip,
                "--target-fps",
                str(target_fps),
            ],
            check=True,
        )

        # Step 4: Compile res/ra.xml (network security config)
        subprocess.run(
            [
                sys.executable,
                str(scripts_dir / "patch_nsc.py"),
                "--output",
                str(new_nsc),
                "--aapt2",
                str(tools["aapt2"]),
                "--android-jar",
                str(tools["android_jar"]),
                "--server-ip",
                server_ip,
            ],
            check=True,
        )

        # Step 5: Surgical ZIP repack
        unsigned_apk = tmp / "unsigned.apk"
        aligned_apk = tmp / "aligned.apk"
        print("[repack] Surgically rebuilding APK (preserving untouched entries, .so & resources.arsc STORED) ...")
        surgical_repack(
            args.input_apk,
            unsigned_apk,
            {
                MOD_METADATA: new_meta,
                MOD_IL2CPP: new_il2cpp,
                MOD_DEX: new_dex,
                MOD_NSC: new_nsc,
            },
        )

        # Step 6: 16 KiB zipalign
        print("[align] Running zipalign -f -P 16 4 ...")
        subprocess.run(
            [str(tools["zipalign"]), "-f", "-P", "16", "4", str(unsigned_apk), str(aligned_apk)],
            check=True,
        )

        # Step 7: Generate ephemeral keystore & sign (v1 + v2)
        ks_path = tmp / "release.keystore"
        subprocess.run(
            [
                "keytool",
                "-genkeypair",
                "-v",
                "-keystore",
                str(ks_path),
                "-alias",
                "cfcloud",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "10000",
                "-storepass",
                "android",
                "-keypass",
                "android",
                "-dname",
                "CN=CrisisFireCloud, OU=Mod, O=Local, L=Tokyo, ST=Tokyo, C=JP",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        args.output_apk.parent.mkdir(parents=True, exist_ok=True)
        print("[sign] Signing APK with apksigner (v1 + v2) ...")
        subprocess.run(
            [
                str(tools["apksigner"]),
                "sign",
                "--ks",
                str(ks_path),
                "--ks-key-alias",
                "cfcloud",
                "--ks-pass",
                "pass:android",
                "--key-pass",
                "pass:android",
                "--v1-signing-enabled",
                "true",
                "--v2-signing-enabled",
                "true",
                "--out",
                str(args.output_apk),
                str(aligned_apk),
            ],
            check=True,
        )

        # Step 8: Full hard-fail verification
        print("[verify] Running mandatory post-sign assertions ...")
        res = verify_final_apk(args.input_apk, args.output_apk, tools, server_ip, target_fps)

    # Concise <= 10-line final summary
    print("\n================ BUILD SUMMARY ================")
    print(f"Output APK : {args.output_apk.name} ({res['final_size'] / (1024 * 1024):.1f} MiB)")
    print(f"Server URL : http://{server_ip}:18080/android13 (zero residual 127.0.0.1:18080)")
    print("Remote Net : RequireLoopbackHost/RequireLocalUrl (ret) + LocalGameAddress/IsLanIPv4 (public IPv4 PASS)")
    print(f"Frame Rate : {target_fps} FPS forced (safe no-throw trampoline) + safe Java requestFrameRate")
    print("Mod Menu   : ClassicPracticeMenu ASCII text + high-contrast dark UI + safe-area + Input.GetTouch click fix")
    print("Modified   : global-metadata.dat, lib/arm64-v8a/libil2cpp.so, classes.dex (DEX 037), res/ra.xml")
    print("Preserved  : libunity.so, libmain.so, Husk bypass @ 0x7a3f0c (SHA-256 & insn verified)")
    print(f"Alignment  : {len(res['so_entries'])} .so STORED & 16 KiB aligned (zipalign -c -P 16 4 PASS)")
    print("Signature  : apksigner v1+v2 PASS")
    print("===============================================")


if __name__ == "__main__":
    main()
