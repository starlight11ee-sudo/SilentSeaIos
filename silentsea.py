#!/usr/bin/env python3
"""Roman Urdu helper commands for a-Shell; no signing credentials are handled."""

import argparse
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from plistlib import InvalidFileException, loads


def pip_status(args):
    command = [sys.executable, "-m", "pip"]
    if args.pip_args:
        command.extend(args.pip_args)
    else:
        command.append("--version")
    try:
        return subprocess.run(command, check=False).returncode
    except OSError as error:
        print(f"Python/pip nahi chal saka: {error}", file=sys.stderr)
        return 1


def pairing_help(_args):
    print(
        "a-Shell iOS sandbox mein hai, is liye device pairing check ya "
        "pair nahi kar sakta.\n"
        "iPhone ko Mac se USB/Wi-Fi par joro, phir Finder ya Xcode > "
        "Devices and Simulators mein Trust/Pair karo."
    )
    return 0


def validate_app_id(args):
    app_id = args.identifier
    valid = (
        len(app_id) <= 255
        and "." in app_id
        and all(re.fullmatch(r"[A-Za-z0-9-]+", part) for part in app_id.split("."))
    )
    if not valid:
        print(
            "App ID ka format theek nahi. Misal: com.meraapp.ios "
            "(har hissa letters, numbers ya hyphen se ho).",
            file=sys.stderr,
        )
        return 2
    print(f"App ID format theek lagta hai: {app_id}")
    print("Yeh sirf format check hai; Apple Developer account mein ID register nahi hui.")
    return 0


def ipa_info(args):
    path = Path(args.file)
    if not path.is_file():
        print(f"IPA file nahi mili: {path}", file=sys.stderr)
        return 2
    try:
        with zipfile.ZipFile(path) as archive:
            candidates = [
                name for name in archive.namelist()
                if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", name)
            ]
            if not candidates:
                print("IPA mein Payload/*.app/Info.plist nahi mili.", file=sys.stderr)
                return 2
            info = loads(archive.read(candidates[0]))
            app_dir = candidates[0].rsplit("/", 1)[0]
            has_profile = f"{app_dir}/embedded.mobileprovision" in archive.namelist()
    except (OSError, zipfile.BadZipFile, InvalidFileException, KeyError) as error:
        print(f"IPA parhi nahi ja saki: {error}", file=sys.stderr)
        return 2

    print(f"App: {info.get('CFBundleDisplayName') or info.get('CFBundleName', 'maloom nahi')}")
    print(f"Bundle ID: {info.get('CFBundleIdentifier', 'maloom nahi')}")
    print(f"Version: {info.get('CFBundleShortVersionString', 'maloom nahi')}")
    print(f"Build: {info.get('CFBundleVersion', 'maloom nahi')}")
    print(f"Provisioning profile file: {'maujood' if has_profile else 'nahi mili'}")
    print("Yeh basic IPA inspection hai; signature ki validity verify nahi hoti.")
    return 0


def sign_help(_args):
    print(
        "IPA ko a-Shell/iPhone par sign nahi kiya ja sakta. Is ke liye "
        "macOS par Xcode signing tools, Apple Developer certificate aur "
        "provisioning profile darkaar hain.\n"
        "Mac par Xcode > Archive > Distribute App istemal karo. Apple ID "
        "password ya private key kisi script/service ko mat do."
    )
    return 2


def build_parser():
    parser = argparse.ArgumentParser(
        description="SilentSea: a-Shell ke liye iOS workflow helper"
    )
    commands = parser.add_subparsers(dest="command")

    pip_parser = commands.add_parser("pip", help="pip status ya pip command chalao")
    pip_parser.add_argument("pip_args", nargs=argparse.REMAINDER)
    pip_parser.set_defaults(handler=pip_status)

    pairing_parser = commands.add_parser("pairing", help="device pairing ki rehnumai")
    pairing_parser.set_defaults(handler=pairing_help)

    app_parser = commands.add_parser("app-id", help="App ID format check")
    app_parser.add_argument("identifier")
    app_parser.set_defaults(handler=validate_app_id)

    ipa_parser = commands.add_parser("ipa-info", help="IPA ki bunyadi maloomat")
    ipa_parser.add_argument("file")
    ipa_parser.set_defaults(handler=ipa_info)

    sign_parser = commands.add_parser("sign", help="iOS signing ki pabandi bataye")
    sign_parser.set_defaults(handler=sign_help)
    return parser


def interactive(parser):
    actions = {
        "1": ("pip", []),
        "2": ("pairing", []),
        "3": ("app-id", None),
        "4": ("ipa-info", None),
        "5": ("sign", []),
    }
    print("SilentSea — a-Shell helper")
    print("1) pip status   2) pairing guide   3) App ID check")
    print("4) IPA info     5) signing guide   q) band")
    while True:
        try:
            choice = input("\nChuno: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice.lower() == "q":
            return 0
        if choice not in actions:
            print("Yeh option nahi; 1-5 ya q chuno.")
            continue

        command, values = actions[choice]
        if values is None:
            prompt = "App ID: " if command == "app-id" else "IPA file ka path: "
            try:
                value = input(prompt).strip()
            except (EOFError, KeyboardInterrupt):
                print()
                continue
            if not value:
                print("Khaali input nahi chalega.")
                continue
            values = [value]
        args = parser.parse_args([command, *values])
        args.handler(args)


def main():
    parser = build_parser()
    if len(sys.argv) == 1:
        return interactive(parser)
    if sys.argv[1] == "pip":
        return pip_status(argparse.Namespace(pip_args=sys.argv[2:]))
    args = parser.parse_args()
    if not hasattr(args, "handler"):
        parser.print_help()
        return 2
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
