"""Local checks shared by the CLI and the a-Shell browser interface."""

import re
import zipfile
from pathlib import Path
from plistlib import InvalidFileException, loads


_APP_ID_PART = re.compile(r"[A-Za-z0-9-]+")
_IPA_INFO = re.compile(r"Payload/[^/]+\.app/Info\.plist")


def valid_app_id(identifier: str) -> bool:
    return (
        len(identifier) <= 255
        and "." in identifier
        and all(_APP_ID_PART.fullmatch(part) for part in identifier.split("."))
    )


def inspect_ipa(file_path: str | Path) -> dict[str, str | bool]:
    path = Path(file_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"IPA file nahi mili: {path}")

    try:
        with zipfile.ZipFile(path) as archive:
            candidates = [
                item for item in archive.infolist()
                if _IPA_INFO.fullmatch(item.filename)
            ]
            if not candidates:
                raise ValueError("IPA mein Payload/*.app/Info.plist nahi mili.")
            info_file = candidates[0]
            if info_file.file_size > 2 * 1024 * 1024:
                raise ValueError("App ki Info.plist ghair mamooli bari hai.")
            info = loads(archive.read(info_file))
            if not isinstance(info, dict):
                raise ValueError("App ki Info.plist ka format theek nahi.")
            app_dir = info_file.filename.rsplit("/", 1)[0]
            names = set(archive.namelist())
    except (zipfile.BadZipFile, InvalidFileException, KeyError) as error:
        raise ValueError(f"IPA parhi nahi ja saki: {error}") from error

    return {
        "name": str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "maloom nahi"),
        "bundleId": str(info.get("CFBundleIdentifier") or "maloom nahi"),
        "version": str(info.get("CFBundleShortVersionString") or "maloom nahi"),
        "build": str(info.get("CFBundleVersion") or "maloom nahi"),
        "hasProvisioningProfile": f"{app_dir}/embedded.mobileprovision" in names,
    }
