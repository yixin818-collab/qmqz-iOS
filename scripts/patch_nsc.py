#!/usr/bin/env python3
"""Build a valid binary AXML network_security_config (res/ra.xml) via aapt2."""

import argparse
import subprocess
import tempfile
import zipfile
from pathlib import Path


def build_nsc(out_xml: Path, aapt2_bin: Path, android_jar: Path, server_ip: str) -> None:
    with tempfile.TemporaryDirectory(prefix="cf_nsc_") as tmp_s:
        tmp = Path(tmp_s)
        (tmp / "res" / "xml").mkdir(parents=True)
        (tmp / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="com.crisisfire.android.uc"/>\n',
            encoding="utf-8",
        )
        (tmp / "res" / "xml" / "ra.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<network-security-config>\n"
            '    <base-config cleartextTrafficPermitted="true" />\n'
            '    <domain-config cleartextTrafficPermitted="true">\n'
            f'        <domain includeSubdomains="true">{server_ip}</domain>\n'
            '        <domain includeSubdomains="false">localhost</domain>\n'
            "    </domain-config>\n"
            "</network-security-config>\n",
            encoding="utf-8",
        )
        flat_zip = tmp / "nsc.zip"
        mini_apk = tmp / "nsc.apk"
        subprocess.run(
            [str(aapt2_bin), "compile", str(tmp / "res" / "xml" / "ra.xml"), "-o", str(flat_zip)],
            check=True,
        )
        subprocess.run(
            [
                str(aapt2_bin),
                "link",
                "-I",
                str(android_jar),
                "--manifest",
                str(tmp / "AndroidManifest.xml"),
                "-o",
                str(mini_apk),
                str(flat_zip),
            ],
            check=True,
        )
        tree = subprocess.check_output(
            [str(aapt2_bin), "dump", "xmltree", str(mini_apk), "--file", "res/xml/ra.xml"],
            text=True,
        )
        if server_ip not in tree or "cleartextTrafficPermitted=true" not in tree:
            raise AssertionError(f"Unexpected compiled network security config:\n{tree}")
        if "127.0.0.1" in tree:
            raise AssertionError("Residual 127.0.0.1 in compiled res/ra.xml!")

        with zipfile.ZipFile(mini_apk, "r") as zf:
            axml = zf.read("res/xml/ra.xml")
        out_xml.write_bytes(axml)
        print(f"[nsc] Compiled binary AXML res/ra.xml ({len(axml)} bytes) allowing cleartext for {server_ip}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--aapt2", required=True, type=Path)
    ap.add_argument("--android-jar", required=True, type=Path)
    ap.add_argument("--server-ip", required=True)
    args = ap.parse_args()
    build_nsc(args.output, args.aapt2, args.android_jar, args.server_ip.strip())


if __name__ == "__main__":
    main()
