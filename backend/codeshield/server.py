from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .analyzer import analyze_files
from .archive import ArchiveError, read_source_archive, valid_project_name

MAX_REQUEST_BYTES = 32 * 1024 * 1024
PASSWORD_ITERATIONS = 310_000
DB_PATH = Path(os.environ.get("CODESHIELD_DB", Path(__file__).parent.parent / "data" / "codeshield.sqlite3"))
WEB_ROOT = Path(__file__).parent.parent / "web"
executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="codeshield-scan")


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def initialize() -> None:
    with connect() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                password_salt BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS project_files (
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                path TEXT NOT NULL,
                content TEXT NOT NULL,
                PRIMARY KEY (project_id, path)
            );
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                progress INTEGER NOT NULL DEFAULT 0,
                file_count INTEGER NOT NULL DEFAULT 0,
                completed_files INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                file TEXT NOT NULL,
                line INTEGER NOT NULL,
                evidence TEXT NOT NULL,
                explanation TEXT NOT NULL,
                recommendation TEXT NOT NULL
            );
            """
        )


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)


def start_scan(project_id: str) -> str:
    scan_id = secrets.token_urlsafe(18)
    with connect() as db:
        rows = db.execute(
            "SELECT path, content FROM project_files WHERE project_id = ? ORDER BY path",
            (project_id,),
        ).fetchall()
        db.execute(
            "INSERT INTO scans (id, project_id, status, progress, file_count, created_at) VALUES (?, ?, 'running', 0, ?, ?)",
            (scan_id, project_id, len(rows), int(time.time())),
        )
    executor.submit(_run_scan, scan_id, [(row["path"], row["content"]) for row in rows])
    return scan_id


def _run_scan(scan_id: str, files: list[tuple[str, str]]) -> None:
    try:
        for index, (path, content) in enumerate(files, start=1):
            findings = analyze_files([(path, content)])
            with connect() as db:
                db.executemany(
                    """INSERT INTO findings
                       (scan_id, rule_id, title, severity, file, line, evidence, explanation, recommendation)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    [
                        (
                            scan_id,
                            str(item["id"]),
                            str(item["title"]),
                            str(item["severity"]),
                            str(item["file"]),
                            int(item["line"]),
                            str(item["evidence"]),
                            str(item["explanation"]),
                            str(item["recommendation"]),
                        )
                        for item in findings
                    ],
                )
                db.execute(
                    "UPDATE scans SET completed_files = ?, progress = ? WHERE id = ?",
                    (index, round(index * 100 / max(len(files), 1)), scan_id),
                )
        with connect() as db:
            db.execute("UPDATE scans SET status = 'completed', progress = 100 WHERE id = ?", (scan_id,))
    except Exception as exc:
        with connect() as db:
            db.execute(
                "UPDATE scans SET status = 'failed', error = ?, progress = 100 WHERE id = ?",
                (f"Échec de l’analyse: {type(exc).__name__}", scan_id),
            )


def _public_scan(db: sqlite3.Connection, scan_id: str) -> dict[str, Any] | None:
    scan = db.execute(
        """SELECT scans.*, projects.name AS project_name
           FROM scans JOIN projects ON projects.id = scans.project_id
           WHERE scans.id = ?""",
        (scan_id,),
    ).fetchone()
    if scan is None:
        return None
    findings = db.execute(
        """SELECT id, rule_id AS ruleId, title, severity, file, line, evidence,
                  explanation, recommendation
           FROM findings WHERE scan_id = ? ORDER BY
           CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                         WHEN 'low' THEN 3 ELSE 4 END, file, line""",
        (scan_id,),
    ).fetchall()
    return {
        "id": scan["id"],
        "projectName": scan["project_name"],
        "status": scan["status"],
        "progress": scan["progress"],
        "fileCount": scan["file_count"],
        "completedFiles": scan["completed_files"],
        "error": scan["error"],
        "createdAt": scan["created_at"],
        "findings": [dict(row) for row in findings],
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "CodeShieldAI/0.1"

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.address_string()} - {fmt % args}")

    def _headers(self, status: int, content_type: str = "application/json; charset=utf-8", length: int = 0) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; "
            "img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        self.end_headers()

    def _send(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._headers(status, length=len(body))
        self.wfile.write(body)

    def _read_body(self, limit: int = MAX_REQUEST_BYTES) -> bytes:
        raw_length = self.headers.get("Content-Length", "")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("En-tête Content-Length invalide.") from exc
        if length < 0 or length > limit:
            raise ValueError("La requête dépasse la taille maximale autorisée.")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("Requête incomplète.")
        return body

    def _json_body(self) -> dict[str, Any]:
        try:
            body = json.loads(self._read_body(1024 * 1024))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("Le corps JSON n’est pas valide.") from exc
        if not isinstance(body, dict):
            raise ValueError("Le corps JSON doit être un objet.")
        return body

    def _user_id(self) -> str | None:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        token = header[7:]
        if len(token) < 32 or len(token) > 128:
            return None
        with connect() as db:
            row = db.execute(
                "SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?",
                (hash_token(token), int(time.time())),
            ).fetchone()
        return str(row["user_id"]) if row else None

    def _serve_static(self, path: str) -> None:
        relative = "index.html" if path in {"/", "/index.html"} else path.lstrip("/")
        if "/" in relative or relative.startswith("."):
            self._send(404, {"error": "Fichier introuvable."})
            return
        file_path = (WEB_ROOT / relative).resolve()
        if file_path.parent != WEB_ROOT.resolve() or not file_path.is_file():
            self._send(404, {"error": "Fichier introuvable."})
            return
        content_type = "text/css; charset=utf-8" if file_path.suffix == ".css" else "text/javascript; charset=utf-8" if file_path.suffix == ".js" else "text/html; charset=utf-8"
        data = file_path.read_bytes()
        self._headers(200, content_type, len(data))
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/favicon.ico":
            self._headers(204, "image/x-icon", 0)
            return
        if path == "/api/health":
            try:
                with connect() as db:
                    db.execute("SELECT 1").fetchone()
            except sqlite3.Error:
                self._send(503, {"status": "unavailable", "service": "codeshield-api"})
                return
            self._send(
                200,
                {
                    "status": "ok",
                    "service": "codeshield-api",
                    "apiVersion": "0.1",
                    "timestamp": int(time.time()),
                },
            )
            return
        if not path.startswith("/api/"):
            self._serve_static(path)
            return
        user_id = self._user_id()
        if not user_id:
            self._send(401, {"error": "Authentification requise."})
            return
        if path == "/api/projects":
            with connect() as db:
                projects = db.execute(
                    """SELECT p.id, p.name, p.created_at AS createdAt,
                              (SELECT COUNT(*) FROM project_files f WHERE f.project_id = p.id) AS fileCount,
                              (SELECT s.id FROM scans s WHERE s.project_id = p.id ORDER BY s.created_at DESC LIMIT 1) AS scanId
                       FROM projects p WHERE p.user_id = ? ORDER BY p.created_at DESC""",
                    (user_id,),
                ).fetchall()
                items = []
                for row in projects:
                    item = dict(row)
                    item["lastScan"] = _public_scan(db, item.pop("scanId")) if item["scanId"] else None
                    items.append(item)
            self._send(200, {"projects": items})
            return
        scan_match = re.fullmatch(r"/api/scans/([A-Za-z0-9_-]+)", path)
        if scan_match:
            with connect() as db:
                scan = _public_scan(db, scan_match.group(1))
                owner = db.execute(
                    "SELECT 1 FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ? AND p.user_id = ?",
                    (scan_match.group(1), user_id),
                ).fetchone()
            if not owner or scan is None:
                self._send(404, {"error": "Analyse introuvable."})
            else:
                self._send(200, {"scan": scan})
            return
        self._send(404, {"error": "Route introuvable."})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path in {"/api/auth/register", "/api/auth/login"}:
            self._auth(path.endswith("register"))
            return
        user_id = self._user_id()
        if not user_id:
            self._send(401, {"error": "Authentification requise."})
            return
        if path == "/api/projects":
            self._create_project(user_id)
            return
        if path == "/api/import/zip":
            self._import_zip(user_id, parsed.query)
            return
        if path == "/api/auth/logout":
            header = self.headers.get("Authorization", "")
            with connect() as db:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(header[7:]),))
            self._send(200, {"ok": True})
            return
        self._send(404, {"error": "Route introuvable."})

    def _auth(self, register: bool) -> None:
        try:
            data = self._json_body()
        except ValueError as exc:
            self._send(400, {"error": str(exc)})
            return
        email = data.get("email")
        password = data.get("password")
        if not isinstance(email, str) or not isinstance(password, str) or len(email) > 254:
            self._send(400, {"error": "Adresse e-mail ou mot de passe invalide."})
            return
        email = email.strip().lower()
        if "@" not in email or len(email) < 5 or len(password) > 1024:
            self._send(400, {"error": "Adresse e-mail ou mot de passe invalide."})
            return
        if register and len(password) < 12:
            self._send(400, {"error": "Le mot de passe doit contenir au moins 12 caractères."})
            return
        with connect() as db:
            user = db.execute("SELECT id, password_hash, password_salt FROM users WHERE email = ?", (email,)).fetchone()
            if register:
                if user:
                    self._send(409, {"error": "Un compte existe déjà pour cette adresse."})
                    return
                salt = secrets.token_bytes(16)
                user_id = secrets.token_urlsafe(16)
                db.execute(
                    "INSERT INTO users (id, email, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?)",
                    (user_id, email, password_digest(password, salt), salt, int(time.time())),
                )
            else:
                if not user or not hmac.compare_digest(
                    password_digest(password, bytes(user["password_salt"])),
                    bytes(user["password_hash"]),
                ):
                    self._send(401, {"error": "Identifiants incorrects."})
                    return
                user_id = str(user["id"])
            token = secrets.token_urlsafe(32)
            db.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (hash_token(token), user_id, int(time.time()) + 60 * 60 * 24 * 7),
            )
        self._send(201 if register else 200, {"token": token, "email": email})

    def _create_project(self, user_id: str) -> None:
        try:
            data = self._json_body()
            name = valid_project_name(data.get("name", ""))
            files = data.get("files", [])
            if not isinstance(files, list) or not files or len(files) > 400:
                raise ValueError("Ajoutez de 1 à 400 fichiers source.")
            checked: list[tuple[str, str]] = []
            seen: set[str] = set()
            total = 0
            for item in files:
                if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("content"), str):
                    raise ValueError("Un fichier fourni n’est pas valide.")
                file_path = item["path"]
                parts = Path(file_path).parts
                if (
                    not file_path
                    or file_path.startswith("/")
                    or "\\" in file_path
                    or any(part in {"", ".", ".."} for part in parts)
                    or len(file_path) > 240
                ):
                    raise ValueError("Un chemin de fichier n’est pas autorisé.")
                if file_path in seen or "\x00" in file_path:
                    raise ValueError("Les chemins doivent être valides et uniques.")
                seen.add(file_path)
                total += len(item["content"].encode("utf-8"))
                if total > 5 * 1024 * 1024:
                    raise ValueError("La taille totale des sources dépasse 5 Mo.")
                checked.append((file_path, item["content"]))
        except (ValueError, TypeError) as exc:
            self._send(400, {"error": str(exc)})
            return
        project_id = secrets.token_urlsafe(15)
        with connect() as db:
            db.execute(
                "INSERT INTO projects (id, user_id, name, created_at) VALUES (?, ?, ?, ?)",
                (project_id, user_id, name, int(time.time())),
            )
            db.executemany(
                "INSERT INTO project_files (project_id, path, content) VALUES (?, ?, ?)",
                [(project_id, path, content) for path, content in checked],
            )
        scan_id = start_scan(project_id)
        self._send(201, {"projectId": project_id, "scanId": scan_id})

    def _import_zip(self, user_id: str, query: str) -> None:
        params = urllib.parse.parse_qs(query)
        try:
            name = valid_project_name(params.get("name", [""])[0])
            payload = self._read_body(30 * 1024 * 1024)
            files = read_source_archive(payload)
            if not files:
                raise ArchiveError("Aucun fichier source pris en charge n’a été trouvé.")
        except (ValueError, ArchiveError) as exc:
            self._send(400, {"error": str(exc)})
            return
        project_id = secrets.token_urlsafe(15)
        with connect() as db:
            db.execute(
                "INSERT INTO projects (id, user_id, name, created_at) VALUES (?, ?, ?, ?)",
                (project_id, user_id, name, int(time.time())),
            )
            db.executemany(
                "INSERT INTO project_files (project_id, path, content) VALUES (?, ?, ?)",
                [(project_id, path, content) for path, content in files],
            )
        scan_id = start_scan(project_id)
        self._send(202, {"projectId": project_id, "scanId": scan_id, "fileCount": len(files)})

    def do_DELETE(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        user_id = self._user_id()
        if not user_id:
            self._send(401, {"error": "Authentification requise."})
            return
        project_match = re.fullmatch(r"/api/projects/([A-Za-z0-9_-]+)", path)
        if not project_match:
            self._send(404, {"error": "Route introuvable."})
            return
        with connect() as db:
            cursor = db.execute(
                "DELETE FROM projects WHERE id = ? AND user_id = ?",
                (project_match.group(1), user_id),
            )
        if cursor.rowcount == 0:
            self._send(404, {"error": "Projet introuvable."})
        else:
            self._send(200, {"ok": True})


def main() -> None:
    initialize()
    host = os.environ.get("CODESHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("CODESHIELD_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    print(f"CodeShield AI disponible sur http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt de CodeShield AI.")
    finally:
        server.server_close()
        executor.shutdown(wait=False, cancel_futures=True)


if __name__ == "__main__":
    main()
