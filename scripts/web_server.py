#!/usr/bin/env python3
"""
Morphe VPS Autobuilder — Backend da Interface Web (API REST + SPA).

Serve o painel web (web/index.html) e a API REST para:
  - Consultar status, manifest e estado da execução atual
  - Configurar apps, bundles, opções e assinaturas SHA-256 em /config/apps.json
  - Listar patches disponíveis diretamente dos bundles .mpp via `morphe-desktop list-patches`
  - Disparar execuções manuais (todos os apps ou 1 app específico, com --force opcional)
  - Consultar histórico de execuções (/data/history.json) e logs completos/ao vivo
  - Gerenciar e inspecionar APKs stock em cache (/data/stock-apks)

Segurança:
  - Escuta apenas na rede interna do Docker (0.0.0.0:8090), atrás do Caddy (Tailscale / Basic Auth).
  - Nunca expõe senhas de keystore, tokens ou arquivos de /keys.
  - Valida rigorosamente IDs, nomes de arquivo e entradas antes de gravar ou executar comandos.
"""

import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

import run_pipeline
from verify_apk import get_cert_sha256_hashes, verify_apk_signature

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("morphe-web")

WEB_DIR = Path(os.environ.get("WEB_DIR", "/app/web"))
WEB_PORT = int(os.environ.get("WEB_PORT", "8090"))
PHONE_RELAY_TOKEN = os.environ.get("PHONE_RELAY_TOKEN", "").strip()
PATCHES_CACHE_DIR = run_pipeline.DATA_DIR / "patches-cache"
MAX_UPLOAD_BYTES = 512 * 1024 * 1024  # 512 MB

SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
SAFE_PKG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,128}$")
SAFE_REPO_RE = re.compile(r"^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$")
SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SAFE_SHA256_RE = re.compile(r"^[0-9a-fA-F:]{64,95}$")
ALLOWED_APK_EXTS = {".apk", ".apkm", ".xapk", ".apks"}

_config_lock = threading.Lock()
_runner_lock = threading.Lock()
_active_proc: Optional[subprocess.Popen] = None
_active_meta: Dict[str, Any] = {}


def is_pipeline_running() -> bool:
    global _active_proc
    with _runner_lock:
        if _active_proc is not None and _active_proc.poll() is None:
            return True
        if _active_proc is not None and _active_proc.poll() is not None:
            _active_proc = None

    # Também checa o lock file caso o cron (supercronic) esteja rodando
    if run_pipeline.LOCK_FILE.exists():
        try:
            with open(run_pipeline.LOCK_FILE, "r+") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
                return False
        except BlockingIOError:
            return True
        except Exception:
            return False
    return False


def load_config() -> Dict[str, Any]:
    with _config_lock:
        if not run_pipeline.CONFIG_PATH.is_file():
            return {
                "cli_repo": "MorpheApp/morphe-desktop",
                "cli_prerelease": False,
                "default_abi": "arm64-v8a",
                "bundles": {
                    "morphe": {"repo": "MorpheApp/morphe-patches", "prerelease": False}
                },
                "apps": [],
            }
        return json.loads(run_pipeline.CONFIG_PATH.read_text(encoding="utf-8"))


def save_config(cfg: Dict[str, Any]) -> None:
    validate_config(cfg)
    with _config_lock:
        run_pipeline.CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = run_pipeline.CONFIG_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, run_pipeline.CONFIG_PATH)


def validate_app_entry(app: Dict[str, Any], valid_bundle_ids: set) -> Dict[str, Any]:
    if not isinstance(app, dict):
        raise ValueError("Item de app inválido")
    app_id = str(app.get("id", "")).strip().lower()
    if not SAFE_ID_RE.match(app_id):
        raise ValueError("ID do app inválido (use letras minúsculas, números, '-' ou '_')")
    name = str(app.get("name", "")).strip() or app_id
    pkg = str(app.get("package", "")).strip()
    if not SAFE_PKG_RE.match(pkg):
        raise ValueError(f"Package name inválido: '{pkg}'")

    bundles = [str(b).strip() for b in app.get("bundles", []) if str(b).strip()]
    if not bundles:
        raise ValueError(f"App '{app_id}' precisa selecionar pelo menos 1 bundle")
    unknown = [b for b in bundles if b not in valid_bundle_ids]
    if unknown:
        raise ValueError(f"Bundle(s) desconhecido(s) em '{app_id}': {', '.join(unknown)}")

    certs = []
    for c in app.get("allowed_cert_sha256", []):
        cs = str(c).strip()
        if not cs:
            continue
        norm = cs.replace(":", "").lower()
        if len(norm) != 64 or not re.fullmatch(r"[0-9a-f]{64}", norm):
            raise ValueError(f"SHA-256 inválido em '{app_id}': '{cs}' (precisa ter 64 caracteres hex)")
        certs.append(norm)

    enable_patches = [str(p).strip() for p in app.get("enable_patches", []) if str(p).strip()]
    disable_patches = [str(p).strip() for p in app.get("disable_patches", []) if str(p).strip()]
    raw_options = app.get("options", {})
    if not isinstance(raw_options, dict):
        raise ValueError(f"Campo 'options' de '{app_id}' deve ser um objeto JSON")
    options = {str(k).strip(): v for k, v in raw_options.items() if str(k).strip()}

    cleaned: Dict[str, Any] = {
        "id": app_id,
        "name": name,
        "package": pkg,
        "enabled": bool(app.get("enabled", True)),
        "version": str(app.get("version", "auto")).strip() or "auto",
        "bundles": bundles,
        "striplibs": str(app.get("striplibs", "")).strip(),
        "exclusive": bool(app.get("exclusive", False)),
        "force": bool(app.get("force", False)),
        "include_experimental": bool(app.get("include_experimental", False)),
        "enable_patches": enable_patches,
        "disable_patches": disable_patches,
        "options": options,
        "allowed_cert_sha256": certs,
    }
    dl_url = str(app.get("download_url", "")).strip()
    if dl_url:
        if not dl_url.startswith(("https://", "http://")):
            raise ValueError(f"download_url inválida em '{app_id}'")
        cleaned["download_url"] = dl_url
    return cleaned


def validate_config(cfg: Dict[str, Any]) -> None:
    if not isinstance(cfg, dict):
        raise ValueError("Configuração deve ser um objeto JSON")
    cli_repo = str(cfg.get("cli_repo", "")).strip()
    if not SAFE_REPO_RE.match(cli_repo):
        raise ValueError("cli_repo deve estar no formato 'owner/repo'")

    bundles = cfg.get("bundles")
    if not isinstance(bundles, dict) or not bundles:
        raise ValueError("É necessário configurar pelo menos 1 bundle")
    for bid, bcfg in bundles.items():
        if not SAFE_ID_RE.match(str(bid)):
            raise ValueError(f"ID de bundle inválido: '{bid}'")
        if not isinstance(bcfg, dict) or not SAFE_REPO_RE.match(str(bcfg.get("repo", "")).strip()):
            raise ValueError(f"Repo inválido no bundle '{bid}' (use 'owner/repo')")

    apps = cfg.get("apps")
    if not isinstance(apps, list):
        raise ValueError("Campo 'apps' deve ser uma lista")
    seen_ids = set()
    valid_bids = set(bundles.keys())
    for app in apps:
        cleaned = validate_app_entry(app, valid_bids)
        if cleaned["id"] in seen_ids:
            raise ValueError(f"ID de app duplicado: '{cleaned['id']}'")
        seen_ids.add(cleaned["id"])


def parse_list_patches_output(raw_output: str) -> List[Dict[str, Any]]:
    """
    Faz parse da saída de `morphe-desktop list-patches -d -o -u -f <package>` em uma lista
    estruturada de patches (name, description, enabled_by_default, options).
    """
    patches: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    in_options = False
    current_opt: Optional[Dict[str, Any]] = None

    for raw_line in raw_output.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("INFO:", "WARNING:", "SEVERE:", "Index:")):
            continue

        # Início de um novo patch (ex: "Name: Hide ads" ou "Patch: Hide ads")
        m_name = re.match(r"^(?:Name|Patch)\s*:\s*(.+)$", stripped)
        if m_name:
            if current:
                patches.append(current)
            current = {
                "name": m_name.group(1).strip(),
                "description": "",
                "enabled_by_default": True,
                "options": [],
            }
            in_options = False
            current_opt = None
            continue

        if current is None:
            continue

        m_desc = re.match(r"^Description\s*:\s*(.+)$", stripped)
        if m_desc and not in_options:
            current["description"] = m_desc.group(1).strip()
            continue

        m_enabled = re.match(r"^Enabled\s*:\s*(true|false)$", stripped, re.IGNORECASE)
        if m_enabled and not in_options:
            current["enabled_by_default"] = m_enabled.group(1).lower() == "true"
            continue

        if re.match(r"^Options\s*:$", stripped):
            in_options = True
            current_opt = None
            continue

        if in_options:
            m_title = re.match(r"^(?:Title|Key)\s*:\s*(.+)$", stripped)
            if m_title:
                if stripped.startswith("Key"):
                    if current_opt is None or "key" in current_opt:
                        current_opt = {"key": m_title.group(1).strip(), "title": "", "default": ""}
                        current["options"].append(current_opt)
                    else:
                        current_opt["key"] = m_title.group(1).strip()
                else:
                    current_opt = {"title": m_title.group(1).strip(), "key": "", "default": ""}
                    current["options"].append(current_opt)
                continue

            if current_opt is not None:
                m_def = re.match(r"^Default\s*:\s*(.*)$", stripped)
                if m_def:
                    current_opt["default"] = m_def.group(1).strip()
                    continue
                m_opt_desc = re.match(r"^Description\s*:\s*(.+)$", stripped)
                if m_opt_desc:
                    current_opt["description"] = m_opt_desc.group(1).strip()
                    continue

    if current:
        patches.append(current)

    # Deduplica por nome mantendo ordem
    dedup: Dict[str, Dict[str, Any]] = {}
    for p in patches:
        dedup.setdefault(p["name"], p)
    return list(dedup.values())


def get_available_patches(
    package_name: str,
    bundle_ids: List[str],
    refresh: bool = False,
    include_experimental: bool = False,
) -> Dict[str, Any]:
    if not SAFE_PKG_RE.match(package_name):
        raise ValueError("Package name inválido")

    cfg = load_config()
    cli_tag, cli_jar = run_pipeline.fetch_github_release_asset(
        repo=cfg["cli_repo"],
        asset_suffix="-all.jar",
        cache_dir=run_pipeline.TOOLS_DIR,
        prerelease=bool(cfg.get("cli_prerelease", False)),
    )

    bundles_cfg = cfg.get("bundles", {})
    selected_ids = bundle_ids or list(bundles_cfg.keys())
    bundle_paths: List[Path] = []
    bundle_tags: Dict[str, str] = {}

    for bid in selected_ids:
        bcfg = bundles_cfg.get(bid)
        if not bcfg:
            continue
        tag, path = run_pipeline.fetch_github_release_asset(
            repo=bcfg["repo"],
            asset_suffix=".mpp",
            cache_dir=run_pipeline.BUNDLES_DIR,
            prerelease=bool(bcfg.get("prerelease", False)),
        )
        bundle_tags[bid] = tag
        bundle_paths.append(path)

    if not bundle_paths:
        raise ValueError("Nenhum bundle válido encontrado")

    cache_key = hashlib.sha256(
        json.dumps(
            {"pkg": package_name, "cli": cli_tag, "bundles": bundle_tags, "exp": include_experimental},
            sort_keys=True,
        ).encode()
    ).hexdigest()[:16]
    PATCHES_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_file = PATCHES_CACHE_DIR / f"{cache_key}.json"

    if not refresh and cache_file.is_file():
        return json.loads(cache_file.read_text(encoding="utf-8"))

    cmd = ["java", "-Xmx512m", "-jar", str(cli_jar), "list-patches", "-d", "-o", "-u", "-f", package_name]
    if include_experimental:
        cmd.append("--include-experimental")
    for bp in bundle_paths:
        cmd += ["--patches", str(bp)]

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=90)
    raw = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(f"list-patches falhou: {raw[-600:]}")

    parsed = parse_list_patches_output(proc.stdout or "")
    rec_version = run_pipeline.resolve_recommended_version(
        cli_jar,
        bundle_paths,
        package_name,
        include_experimental=include_experimental,
    )

    payload = {
        "package": package_name,
        "cli_tag": cli_tag,
        "bundles": bundle_tags,
        "include_experimental": include_experimental,
        "recommended_version": rec_version,
        "patches": parsed,
        "cached_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    cache_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def trigger_manual_run(app_id: Optional[str] = None, force: bool = False) -> Dict[str, Any]:
    global _active_proc, _active_meta
    if is_pipeline_running():
        raise BlockingIOError("Já existe uma execução em andamento.")

    if app_id:
        if not SAFE_ID_RE.match(app_id):
            raise ValueError("app_id inválido")

    cmd = [sys.executable, str(Path(__file__).resolve().parent / "run_pipeline.py"), "--trigger", "manual"]
    if force:
        cmd.append("--force")
    if app_id:
        cmd += ["--app", app_id]

    run_pipeline.LOGS_DIR.mkdir(parents=True, exist_ok=True)
    live_log = run_pipeline.LOGS_DIR / "latest.log"
    live_log.write_text(
        f"[{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}] Disparando execução manual...\n",
        encoding="utf-8",
    )

    with _runner_lock:
        log_fh = open(live_log, "a", encoding="utf-8")
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
        _active_proc = proc
        _active_meta = {
            "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "app_id": app_id,
            "force": force,
            "pid": proc.pid,
        }

        def _reap(p: subprocess.Popen, fh: Any) -> None:
            p.wait()
            fh.close()

        threading.Thread(target=_reap, args=(proc, log_fh), daemon=True).start()

    return {"started": True, **_active_meta}


def schedule_manual_run(app_id: Optional[str] = None, force: bool = True) -> Dict[str, Any]:
    """
    Dispara imediatamente o build; se outra execução estiver em andamento, aguarda
    em background (até 15 min) e dispara assim que o lock ficar livre.
    """
    try:
        return {"queued": False, **trigger_manual_run(app_id=app_id, force=force)}
    except BlockingIOError:
        def _wait_and_run() -> None:
            deadline = time.monotonic() + 900
            while time.monotonic() < deadline:
                time.sleep(5)
                if not is_pipeline_running():
                    try:
                        trigger_manual_run(app_id=app_id, force=force)
                        log.info("Phone Relay disparou rebuild agendado para app=%s", app_id or "all")
                        return
                    except BlockingIOError:
                        continue
                    except Exception as exc:
                        log.warning("Falha ao disparar rebuild agendado do Phone Relay: %s", exc)
                        return
            log.warning("Timeout aguardando pipeline livre para rebuild do Phone Relay (app=%s)", app_id or "all")

        threading.Thread(target=_wait_and_run, daemon=True).start()
        return {"started": False, "queued": True, "app_id": app_id, "force": force}


def _check_relay_auth(headers: Any) -> Tuple[bool, int, str]:
    if not PHONE_RELAY_TOKEN:
        return False, HTTPStatus.SERVICE_UNAVAILABLE, "Phone Relay não configurado (defina PHONE_RELAY_TOKEN no .env)"
    auth = str(headers.get("Authorization", "")).strip()
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    elif headers.get("X-Relay-Token"):
        token = str(headers.get("X-Relay-Token", "")).strip()
    if not token or not hmac.compare_digest(token, PHONE_RELAY_TOKEN):
        return False, HTTPStatus.UNAUTHORIZED, "Token do Phone Relay inválido ou ausente"
    return True, HTTPStatus.OK, ""


def list_stock_apks() -> List[Dict[str, Any]]:
    run_pipeline.STOCK_DIR.mkdir(parents=True, exist_ok=True)
    items = []
    for p in sorted(run_pipeline.STOCK_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_file() and p.suffix.lower() in ALLOWED_APK_EXTS:
            st = p.stat()
            items.append({
                "filename": p.name,
                "size_bytes": st.st_size,
                "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            })
    return items


class Handler(BaseHTTPRequestHandler):
    server_version = "MorpheWeb/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        log.info("%s - %s", self.client_address[0], fmt % args)

    def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_text(self, text: str, content_type: str = "text/plain; charset=utf-8", status: int = HTTPStatus.OK) -> None:
        raw = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Any:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 2 * 1024 * 1024:
            raise ValueError("Corpo da requisição vazio ou grande demais")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        try:
            if path in ("/", "/index.html"):
                index_file = WEB_DIR / "index.html"
                if not index_file.is_file():
                    self._send_text("UI não encontrada", status=HTTPStatus.NOT_FOUND)
                    return
                self._send_text(index_file.read_text(encoding="utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/status":
                manifest_path = run_pipeline.OUTPUT_DIR / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
                cfg = load_config()
                running = is_pipeline_running()
                self._send_json({
                    "is_running": running,
                    "active_run": _active_meta if running else None,
                    "cron_schedule": os.environ.get("CRON_SCHEDULE", "0 3 * * *"),
                    "timezone": os.environ.get("TZ", "UTC"),
                    "keystore_present": run_pipeline.KEYSTORE_FILE.is_file(),
                    "notify_configured": bool(run_pipeline.NOTIFY_WEBHOOK_URL),
                    "manifest": manifest,
                    "apps_count": len(cfg.get("apps", [])),
                    "enabled_apps_count": sum(1 for a in cfg.get("apps", []) if a.get("enabled", True)),
                })
                return

            if path == "/api/config":
                self._send_json(load_config())
                return

            if path == "/api/history":
                self._send_json({"runs": run_pipeline.load_history()})
                return

            if path.startswith("/api/history/") and path.endswith("/log"):
                run_id = unquote(path[len("/api/history/") : -len("/log")]).strip("/")
                if run_id != "latest" and not SAFE_RUN_ID_RE.match(run_id):
                    self._send_json({"error": "run_id inválido"}, HTTPStatus.BAD_REQUEST)
                    return
                log_file = run_pipeline.LOGS_DIR / f"{run_id}.log"
                if not log_file.is_file():
                    self._send_text("Nenhum log encontrado ainda.", status=HTTPStatus.OK)
                    return
                self._send_text(log_file.read_text(encoding="utf-8", errors="replace"))
                return

            if path == "/api/patches":
                pkg = (qs.get("package") or [""])[0].strip()
                bundles_raw = (qs.get("bundles") or [""])[0].strip()
                bundle_ids = [b.strip() for b in bundles_raw.split(",") if b.strip()]
                refresh = (qs.get("refresh") or ["0"])[0] in ("1", "true", "yes")
                include_experimental = (qs.get("include_experimental") or ["0"])[0] in ("1", "true", "yes")
                data = get_available_patches(
                    pkg,
                    bundle_ids,
                    refresh=refresh,
                    include_experimental=include_experimental,
                )
                self._send_json(data)
                return

            if path == "/api/stock-apks":
                self._send_json({"files": list_stock_apks()})
                return

            self._send_json({"error": "Endpoint não encontrado"}, HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            log.exception("Erro em GET %s", path)
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/run":
                body = {}
                if int(self.headers.get("Content-Length", "0")) > 0:
                    body = self._read_json_body()
                res = trigger_manual_run(
                    app_id=body.get("app_id") or None,
                    force=bool(body.get("force", False)),
                )
                self._send_json(res, HTTPStatus.ACCEPTED)
                return

            if path == "/api/apps":
                body = self._read_json_body()
                cfg = load_config()
                cleaned = validate_app_entry(body, set(cfg.get("bundles", {}).keys()))
                if any(a["id"] == cleaned["id"] for a in cfg.get("apps", [])):
                    self._send_json({"error": f"Já existe um app com id '{cleaned['id']}'"}, HTTPStatus.CONFLICT)
                    return
                cfg.setdefault("apps", []).append(cleaned)
                save_config(cfg)
                self._send_json(cleaned, HTTPStatus.CREATED)
                return

            if path == "/api/stock-apks/inspect":
                body = self._read_json_body()
                fname = Path(str(body.get("filename", ""))).name
                target = run_pipeline.STOCK_DIR / fname
                if not fname or not target.is_file() or target.suffix.lower() not in ALLOWED_APK_EXTS:
                    self._send_json({"error": "Arquivo APK não encontrado"}, HTTPStatus.NOT_FOUND)
                    return
                hashes = sorted(get_cert_sha256_hashes(target))
                self._send_json({"filename": fname, "cert_sha256": hashes})
                return

            if path == "/api/stock-apks/upload":
                raw_name = unquote(self.headers.get("X-Filename", "")).strip()
                safe_name = Path(raw_name).name
                if not safe_name or Path(safe_name).suffix.lower() not in ALLOWED_APK_EXTS:
                    self._send_json({"error": "Nome de arquivo inválido (use .apk, .apkm, .xapk ou .apks)"}, HTTPStatus.BAD_REQUEST)
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > MAX_UPLOAD_BYTES:
                    self._send_json({"error": "Tamanho de arquivo inválido (máx 512 MB)"}, HTTPStatus.BAD_REQUEST)
                    return

                run_pipeline.STOCK_DIR.mkdir(parents=True, exist_ok=True)
                dest = run_pipeline.STOCK_DIR / safe_name
                tmp = dest.with_suffix(dest.suffix + ".upload")
                remaining = length
                try:
                    with open(tmp, "wb") as f:
                        while remaining > 0:
                            chunk = self.rfile.read(min(remaining, 1024 * 256))
                            if not chunk:
                                break
                            f.write(chunk)
                            remaining -= len(chunk)
                    os.replace(tmp, dest)
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise

                certs: List[str] = []
                cert_error: Optional[str] = None
                try:
                    certs = sorted(get_cert_sha256_hashes(dest))
                except Exception as exc:
                    cert_error = str(exc)

                self._send_json(
                    {"filename": safe_name, "size_bytes": dest.stat().st_size, "cert_sha256": certs, "cert_error": cert_error},
                    HTTPStatus.CREATED,
                )
                return

            if path == "/api/relay/upload":
                ok, err_status, err_msg = _check_relay_auth(self.headers)
                if not ok:
                    self._send_json({"error": err_msg}, err_status)
                    return

                qs = parse_qs(parsed.query)
                raw_name = unquote(self.headers.get("X-Filename") or (qs.get("filename") or [""])[0]).strip()
                safe_name = Path(raw_name).name
                if not safe_name or Path(safe_name).suffix.lower() not in ALLOWED_APK_EXTS:
                    self._send_json(
                        {"error": "Nome de arquivo inválido (use .apk, .apkm, .xapk ou .apks)"},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return

                app_id = unquote(self.headers.get("X-App-Id") or (qs.get("app_id") or [""])[0]).strip().lower() or None
                if app_id and not SAFE_ID_RE.match(app_id):
                    self._send_json({"error": "app_id inválido"}, HTTPStatus.BAD_REQUEST)
                    return

                auto_build_raw = (self.headers.get("X-Auto-Build") or (qs.get("auto_build") or ["1"])[0]).strip().lower()
                auto_build = auto_build_raw not in ("0", "false", "no")

                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > MAX_UPLOAD_BYTES:
                    self._send_json({"error": "Tamanho de arquivo inválido (máx 512 MB)"}, HTTPStatus.BAD_REQUEST)
                    return

                run_pipeline.STOCK_DIR.mkdir(parents=True, exist_ok=True)
                dest = run_pipeline.STOCK_DIR / safe_name
                tmp = dest.with_suffix(dest.suffix + ".relay")
                remaining = length
                try:
                    with open(tmp, "wb") as f:
                        while remaining > 0:
                            chunk = self.rfile.read(min(remaining, 1024 * 256))
                            if not chunk:
                                break
                            f.write(chunk)
                            remaining -= len(chunk)
                    if tmp.stat().st_size < 100_000 or not run_pipeline.is_valid_zip_archive(tmp):
                        tmp.unlink(missing_ok=True)
                        self._send_json({"error": "Arquivo enviado não é um APK/ZIP válido"}, HTTPStatus.BAD_REQUEST)
                        return
                    os.replace(tmp, dest)
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise

                # Verifica assinatura SHA-256 contra apps.json antes de aceitar
                try:
                    certs = sorted(get_cert_sha256_hashes(dest))
                except Exception as exc:
                    dest.unlink(missing_ok=True)
                    self._send_json({"error": f"Falha ao verificar certificado do APK: {exc}"}, HTTPStatus.BAD_REQUEST)
                    return

                if app_id:
                    cfg = load_config()
                    app_cfg = next((a for a in cfg.get("apps", []) if a.get("id") == app_id), None)
                    allowed_certs = (app_cfg or {}).get("allowed_cert_sha256", [])
                    if allowed_certs and not verify_apk_signature(dest, allowed_certs):
                        dest.unlink(missing_ok=True)
                        self._send_json(
                            {
                                "error": f"Assinatura SHA-256 inválida para '{app_id}'. Arquivo descartado.",
                                "cert_sha256": certs,
                            },
                            HTTPStatus.FORBIDDEN,
                        )
                        return

                log.info("Phone Relay recebeu %s (%.1f MB, app=%s)", safe_name, dest.stat().st_size / (1024 * 1024), app_id or "-")
                build_info: Optional[Dict[str, Any]] = None
                if auto_build:
                    build_info = schedule_manual_run(app_id=app_id, force=True)

                self._send_json(
                    {
                        "filename": safe_name,
                        "size_bytes": dest.stat().st_size,
                        "cert_sha256": certs,
                        "app_id": app_id,
                        "build": build_info,
                    },
                    HTTPStatus.CREATED,
                )
                return

            self._send_json({"error": "Endpoint não encontrado"}, HTTPStatus.NOT_FOUND)
        except BlockingIOError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.CONFLICT)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            log.exception("Erro em POST %s", path)
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/config":
                body = self._read_json_body()
                save_config(body)
                self._send_json(load_config())
                return

            if path == "/api/bundles":
                body = self._read_json_body()
                cfg = load_config()
                if "cli_repo" in body:
                    cfg["cli_repo"] = str(body["cli_repo"]).strip()
                if "cli_prerelease" in body:
                    cfg["cli_prerelease"] = bool(body["cli_prerelease"])
                if "default_abi" in body:
                    cfg["default_abi"] = str(body["default_abi"]).strip()
                if "bundles" in body:
                    cfg["bundles"] = body["bundles"]
                save_config(cfg)
                self._send_json(cfg)
                return

            if path.startswith("/api/apps/"):
                app_id = unquote(path[len("/api/apps/") :]).strip().lower()
                body = self._read_json_body()
                cfg = load_config()
                body["id"] = app_id
                cleaned = validate_app_entry(body, set(cfg.get("bundles", {}).keys()))
                apps = cfg.get("apps", [])
                idx = next((i for i, a in enumerate(apps) if a["id"] == app_id), None)
                if idx is None:
                    self._send_json({"error": f"App '{app_id}' não encontrado"}, HTTPStatus.NOT_FOUND)
                    return
                apps[idx] = cleaned
                save_config(cfg)
                self._send_json(cleaned)
                return

            self._send_json({"error": "Endpoint não encontrado"}, HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            log.exception("Erro em PUT %s", path)
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path.startswith("/api/apps/"):
                app_id = unquote(path[len("/api/apps/") :]).strip().lower()
                cfg = load_config()
                before = len(cfg.get("apps", []))
                cfg["apps"] = [a for a in cfg.get("apps", []) if a["id"] != app_id]
                if len(cfg["apps"]) == before:
                    self._send_json({"error": f"App '{app_id}' não encontrado"}, HTTPStatus.NOT_FOUND)
                    return
                save_config(cfg)
                self._send_json({"deleted": app_id})
                return

            if path.startswith("/api/stock-apks/"):
                fname = Path(unquote(path[len("/api/stock-apks/") :])).name
                target = run_pipeline.STOCK_DIR / fname
                if not fname or not target.is_file() or target.suffix.lower() not in ALLOWED_APK_EXTS:
                    self._send_json({"error": "Arquivo não encontrado"}, HTTPStatus.NOT_FOUND)
                    return
                target.unlink()
                self._send_json({"deleted": fname})
                return

            self._send_json({"error": "Endpoint não encontrado"}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            log.exception("Erro em DELETE %s", path)
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Handler)
    log.info("Morphe Web UI/API escutando em http://0.0.0.0:%d", WEB_PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
