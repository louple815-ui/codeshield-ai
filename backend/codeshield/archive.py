from __future__ import annotations

import io
import re
import stat
import zipfile
from pathlib import PurePosixPath


MAX_ARCHIVE_BYTES = 30 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 400
TEXT_EXTENSIONS = {
    ".py", ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".php", ".c",
    ".h", ".cc", ".cpp", ".hpp", ".cs", ".go", ".rs", ".html", ".css",
    ".sql", ".yml", ".yaml", ".json", ".xml", ".sh", ".toml", ".gradle",
}
TEXT_NAMES = {
    "dockerfile", "requirements.txt", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "go.mod", "go.sum", "cargo.lock", "composer.lock",
}


class ArchiveError(ValueError):
    pass


def _safe_path(raw: str) -> str:
    if "\\" in raw or "\x00" in raw:
        raise ArchiveError("Le ZIP contient un chemin non valide.")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ArchiveError("Le ZIP contient un chemin en dehors du projet.")
    normalized = str(path)
    if len(normalized) > 240:
        raise ArchiveError("Un chemin du ZIP est trop long.")
    return normalized


def read_source_archive(payload: bytes) -> list[tuple[str, str]]:
    if len(payload) > MAX_ARCHIVE_BYTES:
        raise ArchiveError("Le ZIP dépasse la limite de 30 Mo.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveError("Le fichier fourni n’est pas un ZIP valide.") from exc

    files: list[tuple[str, str]] = []
    seen: set[str] = set()
    total = 0
    entries = archive.infolist()
    if len(entries) > MAX_FILES * 2:
        raise ArchiveError("Le ZIP contient trop d’entrées.")
    for entry in entries:
        if entry.is_dir():
            continue
        path = _safe_path(entry.filename)
        if path in seen:
            raise ArchiveError("Le ZIP contient des chemins en double.")
        seen.add(path)
        mode = entry.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise ArchiveError("Les liens symboliques ne sont pas acceptés.")
        if entry.file_size > MAX_FILE_BYTES:
            raise ArchiveError("Un fichier dépasse la limite de 5 Mo.")
        total += entry.file_size
        if total > MAX_TOTAL_BYTES:
            raise ArchiveError("Le contenu décompressé dépasse la limite de 100 Mo.")
        basename = path.rsplit("/", 1)[-1].lower()
        extension = "." + basename.rsplit(".", 1)[-1] if "." in basename else ""
        if extension not in TEXT_EXTENSIONS and basename not in TEXT_NAMES:
            continue
        try:
            raw = archive.read(entry)
        except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
            raise ArchiveError("Impossible de lire un fichier du ZIP.") from exc
        if len(raw) != entry.file_size:
            raise ArchiveError("Un fichier du ZIP est incomplet.")
        if b"\x00" in raw:
            continue
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        files.append((path, content))
        if len(files) > MAX_FILES:
            raise ArchiveError("Le ZIP contient trop de fichiers source.")
    return files


def valid_project_name(name: str) -> str:
    cleaned = re.sub(r"\s+", " ", name).strip()
    if not cleaned or len(cleaned) > 80:
        raise ArchiveError("Le nom du projet doit contenir de 1 à 80 caractères.")
    return cleaned
