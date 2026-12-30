"""Read-only intake for local folders and archives. No repository code is executed."""

from __future__ import annotations

import ipaddress
import shutil
import socket
import tarfile
import zipfile
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

from securefix.isolation import inside
from securefix.languages import detect_languages

MAX_ARCHIVE_BYTES = 20_000_000
MAX_EXTRACTED_FILES = 5000
MAX_REDIRECTS = 3


class IntakeError(ValueError):
    pass


def list_local_files(folder: Path) -> list[str]:
    root = folder.resolve()
    if not root.is_dir():
        raise IntakeError("The selected folder does not exist.")
    paths = []
    for path in root.rglob("*"):
        if path.is_file():
            if not inside(root, path):
                raise IntakeError("A file resolved outside the selected folder.")
            paths.append(str(path.relative_to(root)).replace("\\", "/"))
    return paths


def inspect_folder(folder: str) -> dict:
    paths = list_local_files(Path(folder))
    return {"folder": str(Path(folder).resolve()), "file_count": len(paths), **detect_languages(paths),
            "execution": "blocked", "note": "Local inspection does not execute project code."}


def _blocked_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, 443)
    except socket.gaierror as exc:
        raise IntakeError("The archive host could not be resolved.") from exc
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
            return True
    return False


def validate_archive_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.port:
        raise IntakeError("Archive URLs must be HTTPS without credentials or a custom port.")
    if parts.query or parts.fragment:
        raise IntakeError("Archive URLs must not include a query string or fragment.")
    if _blocked_host(parts.hostname):
        raise IntakeError("Archive URLs must not target private or local addresses.")
    if not parts.path.endswith((".zip", ".tar.gz", ".tgz")):
        raise IntakeError("Only .zip, .tar.gz, and .tgz archives are accepted.")
    return url


def _safe_member(name: str) -> None:
    normalized = name.replace("\\", "/")
    path = Path(normalized)
    if path.is_absolute() or normalized.startswith("/") or ".." in path.parts:
        raise IntakeError("The archive contains an unsafe path.")


def extract_archive(archive: Path, destination: Path) -> list[str]:
    destination.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                _safe_member(info.filename)
                if not info.is_dir():
                    names.append(info.filename)
            if len(names) > MAX_EXTRACTED_FILES:
                raise IntakeError("The archive contains too many files.")
            zf.extractall(destination)
    else:
        with tarfile.open(archive, "r:*") as tf:
            members = tf.getmembers()
            for member in members:
                _safe_member(member.name)
                if member.isfile():
                    names.append(member.name)
            if len(names) > MAX_EXTRACTED_FILES:
                raise IntakeError("The archive contains too many files.")
            for member in members:
                tf.extract(member, destination)
    for path in destination.rglob("*"):
        if not inside(destination, path):
            raise IntakeError("Extraction left the destination folder.")
    return names


def download_archive(url: str, destination: Path) -> Path:
    current = validate_archive_url(url)
    destination.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(MAX_REDIRECTS + 1):
        response = requests.get(current, timeout=30, allow_redirects=False, stream=True)
        try:
            if response.is_redirect:
                location = response.headers.get("Location")
                if not location:
                    raise IntakeError("The archive redirect had no destination.")
                current = validate_archive_url(urljoin(current, location))
                continue
            if response.status_code != 200:
                raise IntakeError(f"The archive download failed with HTTP {response.status_code}.")
            data = bytearray()
            for chunk in response.iter_content(65536):
                data.extend(chunk)
                if len(data) > MAX_ARCHIVE_BYTES:
                    raise IntakeError("The archive is larger than the size limit.")
            destination.write_bytes(bytes(data))
            return destination
        finally:
            response.close()
    raise IntakeError("The archive redirected too many times.")


def cleanup(path: Path) -> None:
    if path.is_file():
        path.unlink(missing_ok=True)
    elif path.exists():
        shutil.rmtree(path, ignore_errors=True)
