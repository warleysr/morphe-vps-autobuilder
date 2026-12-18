#!/usr/bin/env python3
"""
Morphe VPS Autobuilder — Pipeline Headless de Patching e Distribuição Segura.

Fluxo por execução:
  1. Garante exclusão mútua via file lock.
  2. Atualiza (se necessário) o morphe-desktop CLI (.jar) e os bundles (.mpp) do GitHub.
  3. Para cada app habilitado em /config/apps.json:
     - Descobre a versão recomendada via `list-versions` (quando version == "auto").
     - Checa idempotência e circuit breaker em /data/state.json.
     - Obtém o APK stock (cache local -> URL direta / Morphe API -> APKPure).
     - Valida rigorosamente o SHA-256 do certificado do APK stock (verify_apk.py).
     - Executa `morphe-desktop patch` assinando com a keystore privada (/keys).
     - Publica atomicamente em /output/apps/<id>/ e remove builds antigos.
  4. Gera /output/apps/<id>/index.html (compatível com Obtainium), /output/index.html e /output/manifest.json.
  5. Envia notificação opcional via webhook (ntfy) se houver novidades ou erros.
"""

import argparse
import fcntl
import hashlib
import html
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

from apk_downloader import try_download_from_apkpure_api, try_download_from_uptodown_api
from verify_apk import get_cert_sha256_hashes, verify_apk_signature

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("morphe-builder")

CONFIG_PATH = Path(os.environ.get("CONFIG_PATH", "/config/apps.json"))
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
OUTPUT_DIR = Path(os.environ.get("OUTPUT_DIR", "/output"))
WORK_ROOT = Path(os.environ.get("WORK_ROOT", "/tmp/morphe-work"))
LOCK_FILE = Path(os.environ.get("LOCK_FILE", "/tmp/morphe-builder.lock"))

TOOLS_DIR = DATA_DIR / "tools"
BUNDLES_DIR = DATA_DIR / "bundles"
STOCK_DIR = DATA_DIR / "stock-apks"
LOGS_DIR = DATA_DIR / "logs"
STATE_PATH = DATA_DIR / "state.json"
HISTORY_PATH = DATA_DIR / "history.json"
MAX_HISTORY = int(os.environ.get("MAX_HISTORY", "50"))

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
JAVA_HEAP_MAX = os.environ.get("JAVA_HEAP_MAX", "2048m").strip()
KEEP_BUILDS = int(os.environ.get("KEEP_BUILDS", "3"))
NOTIFY_WEBHOOK_URL = os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()

KEYSTORE_FILE = Path(os.environ.get("KEYSTORE_FILE", "/keys/morphe.jks"))
KEYSTORE_PASSWORD = os.environ.get("KEYSTORE_PASSWORD", "")
KEYSTORE_ALIAS = os.environ.get("KEYSTORE_ALIAS", "Morphe")
KEYSTORE_ENTRY_PASSWORD = os.environ.get("KEYSTORE_ENTRY_PASSWORD", KEYSTORE_PASSWORD)

USER_AGENT = "Morphe-VPS-Autobuilder/1.0 (+https://github.com/MorpheApp)"
VERSION_LINE_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+){0,3})\b")


def http_session(github: bool = False) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    if github:
        s.headers.update({"Accept": "application/vnd.github+json"})
        if GITHUB_TOKEN:
            s.headers.update({"Authorization": f"Bearer {GITHUB_TOKEN}"})
    return s


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_file(session: requests.Session, url: str, dest: Path, timeout: int = 300) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        with session.get(url, stream=True, timeout=timeout, allow_redirects=True) as resp:
            resp.raise_for_status()
            with open(tmp, "wb") as f:
                for chunk in resp.iter_content(chunk_size=1024 * 256):
                    if chunk:
                        f.write(chunk)
        os.replace(tmp, dest)
        return dest
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


def fetch_github_release_asset(
    repo: str,
    asset_suffix: str,
    cache_dir: Path,
    prerelease: bool = False,
) -> Tuple[str, Path]:
    """Baixa (com cache por tag) um asset específico da última release de um repo GitHub."""
    session = http_session(github=True)
    if prerelease:
        api_url = f"https://api.github.com/repos/{repo}/releases?per_page=10"
        resp = session.get(api_url, timeout=30)
        resp.raise_for_status()
        releases = resp.json()
        release = next((r for r in releases if not r.get("draft")), None)
        if not release:
            raise RuntimeError(f"Nenhuma release encontrada em {repo}")
    else:
        api_url = f"https://api.github.com/repos/{repo}/releases/latest"
        resp = session.get(api_url, timeout=30)
        resp.raise_for_status()
        release = resp.json()

    tag = release["tag_name"]
    asset = next(
        (a for a in release.get("assets", []) if a["name"].endswith(asset_suffix)),
        None,
    )
    if not asset:
        raise RuntimeError(f"Asset '*{asset_suffix}' não encontrado na release {tag} de {repo}")

    safe_repo = repo.replace("/", "_")
    dest = cache_dir / f"{safe_repo}-{tag}-{asset['name']}"
    if dest.is_file() and dest.stat().st_size > 0:
        log.info("Cache hit: %s (%s)", repo, tag)
        return tag, dest

    log.info("Baixando %s %s (%s)...", repo, tag, asset["name"])
    download_file(session, asset["browser_download_url"], dest)
    return tag, dest


def _version_sort_key(version: str) -> Tuple[int, ...]:
    """Converte '21.23.483' em (21, 23, 483) para comparação numérica."""
    parts = [int(p) for p in re.findall(r"\d+", version)]
    return tuple(parts)


def resolve_recommended_version(
    cli_jar: Path,
    bundle_paths: List[Path],
    package_name: str,
    include_experimental: bool = False,
) -> Optional[str]:
    """Usa `morphe-desktop list-versions` para descobrir a versão recomendada (ou experimental mais recente) pelo bundle."""
    cmd = ["java", "-Xmx512m", "-jar", str(cli_jar), "list-versions"]
    for bp in bundle_paths:
        cmd += ["--patches", str(bp)]
    cmd += ["-f", package_name]
    if include_experimental:
        cmd.append("--include-experimental")

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        log.warning("list-versions falhou para %s: %s", package_name, output.strip())
        return None

    # A saída lista versões compatíveis ordenadas por contagem de patches (a primeira é a recomendada).
    # Quando include_experimental=True, seleciona a maior versão numérica entre as listadas.
    versions: List[str] = []
    in_pkg_block = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if package_name in line:
            in_pkg_block = True
            continue
        if in_pkg_block:
            if line.lower().startswith("package name:"):
                break
            if line.lower().startswith("any"):
                continue
            m = VERSION_LINE_RE.search(line)
            if m:
                versions.append(m.group(1))
                if not include_experimental:
                    return m.group(1)

    if versions:
        return max(versions, key=_version_sort_key) if include_experimental else versions[0]

    # Fallback: versões encontradas na saída se o filtro já restringiu ao pacote
    fallback_versions = [m.group(1) for raw_line in output.splitlines() if (m := VERSION_LINE_RE.search(raw_line))]
    if fallback_versions:
        return max(fallback_versions, key=_version_sort_key) if include_experimental else fallback_versions[0]
    return None


def find_cached_stock_apk(package_name: str, version: Optional[str]) -> Optional[Path]:
    STOCK_DIR.mkdir(parents=True, exist_ok=True)
    exts = (".apk", ".apkm", ".xapk", ".apks")
    if version:
        for ext in exts:
            candidate = STOCK_DIR / f"{package_name}-{version}{ext}"
            if candidate.is_file() and candidate.stat().st_size > 0:
                return candidate
    else:
        matches = sorted(
            [p for p in STOCK_DIR.glob(f"{package_name}*") if p.suffix.lower() in exts],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if matches:
            return matches[0]
    return None


def is_valid_zip_archive(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return bool(zf.namelist())
    except Exception:
        return False


def try_download_from_morphe_api(
    session: requests.Session,
    package_name: str,
    version: Optional[str],
    abi: str,
    dest_stem: Path,
) -> Optional[Path]:
    """Tenta resolver redirect direto via API do Morphe (funciona se apontar p/ arquivo direto)."""
    ver = version or "any"
    api_url = f"https://api.morphe.software/v2/web-search/{package_name}~{ver}~{abi}"
    try:
        resp = session.head(api_url, allow_redirects=True, timeout=15)
        final_url = resp.url
        ext = Path(final_url.split("?")[0]).suffix.lower()
        if ext in {".apk", ".apkm", ".xapk", ".apks"}:
            dest = Path(f"{dest_stem}{ext}")
            log.info("Baixando APK direto via redirect da API Morphe: %s", final_url)
            download_file(session, final_url, dest)
            if is_valid_zip_archive(dest):
                return dest
            dest.unlink(missing_ok=True)
    except Exception as exc:
        log.debug("Redirect direto via API Morphe indisponível para %s: %s", package_name, exc)
    return None


def try_download_from_apkpure(
    session: requests.Session,
    package_name: str,
    version: Optional[str],
    dest_stem: Path,
) -> Optional[Path]:
    """
    Tenta baixar o APK/XAPK via endpoint direto do APKPure.
    Nota: quando `version` é especificado, tenta primeiro a versão exata; caso o APKPure
    retorne apenas a última versão, o `morphe-desktop` validará compatibilidade de versão.
    """
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
        )
    }
    candidates = [
        ("APK", f"https://d.apkpure.com/b/APK/{package_name}?version=latest", ".apk"),
        ("XAPK", f"https://d.apkpure.com/b/XAPK/{package_name}?version=latest", ".xapk"),
    ]
    for kind, url, ext in candidates:
        dest = Path(f"{dest_stem}{ext}")
        try:
            log.info("Tentando download (%s) via APKPure para %s...", kind, package_name)
            with session.get(url, headers=headers, stream=True, timeout=180, allow_redirects=True) as resp:
                if resp.status_code != 200:
                    continue
                content_type = resp.headers.get("Content-Type", "").lower()
                if "text/html" in content_type:
                    continue
                tmp = dest.with_suffix(ext + ".part")
                with open(tmp, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=1024 * 256):
                        if chunk:
                            f.write(chunk)
                os.replace(tmp, dest)
                if dest.stat().st_size > 100_000 and is_valid_zip_archive(dest):
                    return dest
                dest.unlink(missing_ok=True)
        except Exception as exc:
            log.warning("Download APKPure (%s) falhou para %s: %s", kind, package_name, exc)
            dest.unlink(missing_ok=True)
    return None


def obtain_verified_stock_apk(
    app_cfg: Dict[str, Any],
    target_version: Optional[str],
    abi: str,
) -> Path:
    package_name = app_cfg["package"]
    allowed_certs = app_cfg.get("allowed_cert_sha256", [])

    cached = find_cached_stock_apk(package_name, target_version)
    downloaded_new = False

    if cached:
        log.info("APK stock encontrado em cache local: %s", cached.name)
        apk_path = cached
    else:
        session = http_session(github=False)
        stem_ver = target_version or "latest"
        dest_stem = STOCK_DIR / f"{package_name}-{stem_ver}"
        apk_path = None

        # 1. URL direta configurada manualmente em apps.json (opcional)
        custom_url = app_cfg.get("download_url")
        if custom_url:
            ext = Path(custom_url.split("?")[0]).suffix.lower() or ".apk"
            apk_path = download_file(session, custom_url, Path(f"{dest_stem}{ext}"))
            downloaded_new = True

        # 2. APKPure Mobile Version API (resolução exata de versão, sem WebView)
        if apk_path is None:
            apk_path = try_download_from_apkpure_api(session, package_name, target_version, dest_stem)
            downloaded_new = apk_path is not None

        # 3. Uptodown Mobile API (resolução exata de versão + URL assinada da CDN)
        if apk_path is None:
            apk_path = try_download_from_uptodown_api(session, package_name, target_version, dest_stem)
            downloaded_new = apk_path is not None

        # 4. Redirect direto da API Morphe
        if apk_path is None:
            apk_path = try_download_from_morphe_api(session, package_name, target_version, abi, dest_stem)
            downloaded_new = apk_path is not None

        # 5. APKPure endpoint direto (fallback apenas quando sem versão específica)
        if apk_path is None and not target_version:
            apk_path = try_download_from_apkpure(session, package_name, target_version, dest_stem)
            downloaded_new = apk_path is not None

        if apk_path is None:
            raise RuntimeError(
                f"Não foi possível baixar o APK stock de {package_name} (v{stem_ver}). "
                f"Você pode colocar o arquivo manualmente em ./data/stock-apks/{package_name}-{stem_ver}.apk"
            )

    # Verificação criptográfica obrigatória ANTES de patchear
    log.info("Verificando assinatura SHA-256 de %s...", apk_path.name)
    try:
        actual_certs = get_cert_sha256_hashes(apk_path)
    except Exception:
        if downloaded_new:
            apk_path.unlink(missing_ok=True)
        raise
    if not verify_apk_signature(apk_path, allowed_certs):
        if downloaded_new:
            apk_path.unlink(missing_ok=True)
        raise SecurityError(
            f"ASSINATURA INVÁLIDA para {package_name}! "
            f"Esperado: {allowed_certs} | Encontrado: {sorted(actual_certs)}. Arquivo descartado."
        )
    if not allowed_certs:
        log.warning(
            "allowed_cert_sha256 está vazio para %s. Cert encontrado: %s (fixe em apps.json para máxima segurança!)",
            package_name,
            sorted(actual_certs),
        )
    else:
        log.info("Assinatura verificada com sucesso para %s.", package_name)

    return apk_path


class SecurityError(RuntimeError):
    pass


def patch_app(
    cli_jar: Path,
    bundle_paths: List[Path],
    stock_apk: Path,
    app_cfg: Dict[str, Any],
    output_apk: Path,
) -> None:
    if not KEYSTORE_FILE.is_file():
        raise FileNotFoundError(
            f"Keystore não encontrada em {KEYSTORE_FILE}. Rode ./scripts/generate_keystore.sh primeiro."
        )
    if not KEYSTORE_PASSWORD:
        raise RuntimeError("KEYSTORE_PASSWORD não definida no .env.")

    app_work_dir = WORK_ROOT / app_cfg["id"]
    shutil.rmtree(app_work_dir, ignore_errors=True)
    app_work_dir.mkdir(parents=True, exist_ok=True)

    staged_out = app_work_dir / "patched.apk"
    result_json = app_work_dir / "result.json"

    cmd = [
        "nice",
        "-n",
        "19",
        "java",
        f"-Xmx{JAVA_HEAP_MAX}",
        "-XX:+UseSerialGC",
        "-XX:ActiveProcessorCount=1",
        "-jar",
        str(cli_jar),
        "patch",
        "-o",
        str(staged_out),
        "-t",
        str(app_work_dir / "tmp"),
        "-r",
        str(result_json),
        "--keystore",
        str(KEYSTORE_FILE),
        "--keystore-password",
        KEYSTORE_PASSWORD,
        "--keystore-entry-alias",
        KEYSTORE_ALIAS,
        "--keystore-entry-password",
        KEYSTORE_ENTRY_PASSWORD,
    ]

    for bp in bundle_paths:
        cmd += ["-p", str(bp)]

    striplibs = app_cfg.get("striplibs")
    if striplibs:
        cmd += ["--striplibs", str(striplibs)]

    if app_cfg.get("exclusive", False):
        cmd.append("--exclusive")

    if app_cfg.get("force", False):
        cmd.append("--force")

    for patch_name in app_cfg.get("enable_patches", []):
        cmd += ["-e", patch_name]

    for patch_name in app_cfg.get("disable_patches", []):
        cmd += ["-d", patch_name]

    for opt_k, opt_v in app_cfg.get("options", {}).items():
        cmd += [f"-O{opt_k}={opt_v}"]

    cmd.append(str(stock_apk))

    log.info("Iniciando patching de %s (%s)...", app_cfg["id"], stock_apk.name)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)

    if proc.returncode != 0 or not staged_out.is_file():
        tail_out = "\n".join((proc.stdout or "").splitlines()[-25:])
        tail_err = "\n".join((proc.stderr or "").splitlines()[-25:])
        raise RuntimeError(
            f"morphe-desktop patch falhou (exit={proc.returncode}).\nSTDOUT:\n{tail_out}\nSTDERR:\n{tail_err}"
        )

    output_apk.parent.mkdir(parents=True, exist_ok=True)
    tmp_pub = output_apk.with_suffix(".apk.tmp")
    shutil.copy2(staged_out, tmp_pub)
    os.replace(tmp_pub, output_apk)
    shutil.rmtree(app_work_dir, ignore_errors=True)
    log.info("APK patcheado publicado: %s (%.1f MB)", output_apk.name, output_apk.stat().st_size / (1024 * 1024))


def prune_old_apks(app_dir: Path, keep: int) -> None:
    apks = sorted(app_dir.glob("*.apk"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in apks[keep:]:
        log.info("Removendo build antigo: %s", old.name)
        old.unlink(missing_ok=True)


def write_app_index_html(app_cfg: Dict[str, Any], app_dir: Path) -> None:
    """
    Gera um index.html minimalista compatível com a fonte 'HTML' do Obtainium.
    O Obtainium lê as tags <a href="...apk"> e detecta novas versões automaticamente.
    """
    apks = sorted(app_dir.glob("*.apk"), key=lambda p: p.stat().st_mtime, reverse=True)
    links = []
    for apk in apks:
        size_mb = apk.stat().st_size / (1024 * 1024)
        mtime = datetime.fromtimestamp(apk.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        fname = html.escape(apk.name)
        links.append(
            f'<li><a href="{fname}">{fname}</a> '
            f'<small>({size_mb:.1f} MB — {mtime})</small></li>'
        )

    body = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <title>{html.escape(app_cfg["name"])}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f1115; color: #e6e8ec; max-width: 720px; margin: 2rem auto; padding: 0 1rem; }}
    a {{ color: #67b8ff; text-decoration: none; }} a:hover {{ text-decoration: underline; }}
    li {{ margin: 0.75rem 0; }} small {{ color: #9aa3b2; }}
  </style>
</head>
<body>
  <h1>{html.escape(app_cfg["name"])}</h1>
  <p>Pacote: <code>{html.escape(app_cfg["package"])}</code></p>
  <ul>
    {"".join(links) if links else "<li>Nenhum build disponível ainda.</li>"}
  </ul>
  <p><a href="../../">&larr; Voltar ao painel</a></p>
</body>
</html>
"""
    (app_dir / "index.html").write_text(body, encoding="utf-8")


def write_dashboard_and_manifest(manifest: Dict[str, Any]) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    rows = []
    for app_id, info in manifest.get("apps", {}).items():
        status = info.get("status", "unknown")
        badge_color = {
            "built": "#1f7a4c",
            "up_to_date": "#2b5b84",
            "skipped_circuit_breaker": "#9a6700",
            "failed": "#a4262c",
        }.get(status, "#555")
        apk_name = info.get("apk_filename")
        dl_cell = (
            f'<a href="apps/{html.escape(app_id)}/{html.escape(apk_name)}">{html.escape(apk_name)}</a>'
            if apk_name
            else "—"
        )
        rows.append(
            f"<tr>"
            f"<td><strong>{html.escape(info.get('name', app_id))}</strong><br>"
            f"<small><code>{html.escape(info.get('package', ''))}</code></small></td>"
            f"<td><span class='badge' style='background:{badge_color}'>{html.escape(status)}</span></td>"
            f"<td>{html.escape(str(info.get('app_version') or '—'))}</td>"
            f"<td>{html.escape(', '.join(info.get('bundles', [])))}</td>"
            f"<td>{dl_cell}<br><small><a href='apps/{html.escape(app_id)}/'>URL Obtainium</a></small></td>"
            f"<td><small>{html.escape(info.get('error') or info.get('updated_at', ''))}</small></td>"
            f"</tr>"
        )

    dashboard = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <title>Morphe VPS Autobuilder</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f1115; color: #e6e8ec; max-width: 1080px; margin: 2rem auto; padding: 0 1rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 1.5rem; }}
    th, td {{ text-align: left; padding: 0.75rem; border-bottom: 1px solid #252a34; vertical-align: top; }}
    th {{ color: #9aa3b2; font-size: 0.85rem; text-transform: uppercase; }}
    a {{ color: #67b8ff; text-decoration: none; }} a:hover {{ text-decoration: underline; }}
    .badge {{ padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.78rem; font-weight: 600; color: #fff; }}
    small {{ color: #9aa3b2; }}
  </style>
</head>
<body>
  <h1>Morphe VPS Autobuilder</h1>
  <p><small>Última execução: {html.escape(manifest.get("last_run_utc", ""))} | CLI: <code>{html.escape(manifest.get("cli_tag", ""))}</code></small></p>
  <table>
    <thead>
      <tr><th>App</th><th>Status</th><th>Versão</th><th>Bundles</th><th>APK / Obtainium</th><th>Detalhes</th></tr>
    </thead>
    <tbody>
      {"".join(rows)}
    </tbody>
  </table>
</body>
</html>
"""
    (OUTPUT_DIR / "index.html").write_text(dashboard, encoding="utf-8")


def send_notification(title: str, message: str) -> None:
    if not NOTIFY_WEBHOOK_URL:
        return
    try:
        requests.post(
            NOTIFY_WEBHOOK_URL,
            data=message.encode("utf-8"),
            headers={"Title": title, "User-Agent": USER_AGENT},
            timeout=15,
        )
    except Exception as exc:
        log.warning("Falha ao enviar notificação webhook: %s", exc)


def load_state() -> Dict[str, Any]:
    if STATE_PATH.is_file():
        try:
            return json.loads(STATE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"apps": {}}


def save_state(state: Dict[str, Any]) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, STATE_PATH)


def compute_build_key(app_cfg: Dict[str, Any], target_version: Optional[str], bundle_tags: Dict[str, str]) -> str:
    payload = json.dumps(
        {
            "package": app_cfg["package"],
            "version": target_version,
            "bundles": bundle_tags,
            "striplibs": app_cfg.get("striplibs"),
            "enable_patches": sorted(app_cfg.get("enable_patches", [])),
            "disable_patches": sorted(app_cfg.get("disable_patches", [])),
            "options": app_cfg.get("options", {}),
            "exclusive": app_cfg.get("exclusive", False),
            "include_experimental": bool(app_cfg.get("include_experimental", False)),
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def load_history() -> List[Dict[str, Any]]:
    if HISTORY_PATH.is_file():
        try:
            data = json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
        except Exception:
            pass
    return []


def append_history(record: Dict[str, Any]) -> None:
    history = load_history()
    history.insert(0, record)
    trimmed = history[:MAX_HISTORY]
    kept_ids = {r.get("run_id") for r in trimmed if r.get("run_id")}

    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = HISTORY_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(trimmed, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, HISTORY_PATH)

    # Remove logs antigos fora do histórico retido
    if LOGS_DIR.is_dir():
        for log_file in LOGS_DIR.glob("*.log"):
            if log_file.name == "latest.log":
                continue
            if log_file.stem not in kept_ids:
                log_file.unlink(missing_ok=True)


def attach_run_log_handler(run_id: str) -> Tuple[logging.Handler, Path]:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    run_log_path = LOGS_DIR / f"{run_id}.log"
    handler = logging.FileHandler(run_log_path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S"))
    logging.getLogger().addHandler(handler)
    return handler, run_log_path


def run(force: bool = False, only_app: Optional[str] = None, trigger: str = "scheduled") -> int:
    started_dt = datetime.now(timezone.utc)
    run_id = started_dt.strftime("%Y%m%dT%H%M%SZ")
    started_iso = started_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    file_handler, run_log_path = attach_run_log_handler(run_id)
    latest_log = LOGS_DIR / "latest.log"

    cli_tag = ""
    run_items: List[Dict[str, Any]] = []
    fatal_error: Optional[str] = None
    built_summary: List[str] = []
    failed_summary: List[str] = []

    try:
        log.info("=== Iniciando execução %s (trigger=%s, force=%s, app=%s) ===", run_id, trigger, force, only_app or "all")
        if not CONFIG_PATH.is_file():
            raise FileNotFoundError(f"Arquivo de configuração não encontrado: {CONFIG_PATH}")

        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        state = load_state()

        # 1. Atualiza CLI
        cli_tag, cli_jar = fetch_github_release_asset(
            repo=config["cli_repo"],
            asset_suffix="-all.jar",
            cache_dir=TOOLS_DIR,
            prerelease=bool(config.get("cli_prerelease", False)),
        )

        # 2. Atualiza todos os bundles configurados
        resolved_bundles: Dict[str, Tuple[str, Path]] = {}
        for bundle_id, b_cfg in config.get("bundles", {}).items():
            tag, path = fetch_github_release_asset(
                repo=b_cfg["repo"],
                asset_suffix=".mpp",
                cache_dir=BUNDLES_DIR,
                prerelease=bool(b_cfg.get("prerelease", False)),
            )
            resolved_bundles[bundle_id] = (tag, path)

        manifest: Dict[str, Any] = {
            "last_run_utc": started_iso,
            "last_run_id": run_id,
            "cli_repo": config["cli_repo"],
            "cli_tag": cli_tag,
            "apps": {},
        }

        default_abi = config.get("default_abi", "arm64-v8a")

        for app_cfg in config.get("apps", []):
            app_id = app_cfg["id"]
            if not app_cfg.get("enabled", True):
                continue
            if only_app and app_id != only_app:
                continue

            item_start = datetime.now(timezone.utc)
            app_dir = OUTPUT_DIR / "apps" / app_id
            app_dir.mkdir(parents=True, exist_ok=True)
            prev = state["apps"].get(app_id, {})

            bundle_ids = app_cfg.get("bundles", list(resolved_bundles.keys()))
            bundle_tags = {bid: resolved_bundles[bid][0] for bid in bundle_ids if bid in resolved_bundles}
            bundle_paths = [resolved_bundles[bid][1] for bid in bundle_ids if bid in resolved_bundles]
            bundle_labels = [f"{bid}@{tag}" for bid, tag in bundle_tags.items()]
            build_key: Optional[str] = None
            target_version: Optional[str] = None

            try:
                if not bundle_paths:
                    raise RuntimeError(f"Nenhum bundle válido configurado para '{app_id}' ({bundle_ids})")

                configured_ver = app_cfg.get("version", "auto")
                include_experimental = bool(app_cfg.get("include_experimental", False))
                if configured_ver == "auto":
                    target_version = resolve_recommended_version(
                        cli_jar,
                        bundle_paths,
                        app_cfg["package"],
                        include_experimental=include_experimental,
                    )
                    ver_label = "experimental/mais recente" if include_experimental else "recomendada"
                    log.info("[%s] Versão %s detectada: %s", app_id, ver_label, target_version or "qualquer")
                else:
                    target_version = str(configured_ver)

                build_key = compute_build_key(app_cfg, target_version, bundle_tags)
                prev_apk = app_dir / prev["apk_filename"] if prev.get("apk_filename") else None

                # Idempotência: já está compilado e atualizado
                if not force and prev.get("build_key") == build_key and prev.get("status") == "built" and prev_apk and prev_apk.is_file():
                    log.info("[%s] Já está atualizado (%s). Pulando.", app_id, prev["apk_filename"])
                    item_entry = {**prev, "id": app_id, "status": "up_to_date"}
                    manifest["apps"][app_id] = item_entry
                    run_items.append({
                        "id": app_id,
                        "name": app_cfg["name"],
                        "package": app_cfg["package"],
                        "app_version": prev.get("app_version"),
                        "bundles": bundle_labels,
                        "status": "up_to_date",
                        "apk_filename": prev.get("apk_filename"),
                        "duration_seconds": round((datetime.now(timezone.utc) - item_start).total_seconds(), 1),
                        "error": None,
                    })
                    write_app_index_html(app_cfg, app_dir)
                    continue

                # Circuit breaker: evita repetir a mesma falha toda madrugada até sair bundle/versão nova
                if not force and prev.get("failed_build_key") == build_key:
                    log.warning("[%s] Pulando via circuit breaker (mesma combinação já falhou antes). Use --force para tentar de novo.", app_id)
                    item_entry = {
                        **prev,
                        "id": app_id,
                        "name": app_cfg["name"],
                        "package": app_cfg["package"],
                        "bundles": bundle_labels,
                        "status": "skipped_circuit_breaker",
                    }
                    manifest["apps"][app_id] = item_entry
                    run_items.append({
                        "id": app_id,
                        "name": app_cfg["name"],
                        "package": app_cfg["package"],
                        "app_version": target_version,
                        "bundles": bundle_labels,
                        "status": "skipped_circuit_breaker",
                        "apk_filename": prev.get("apk_filename"),
                        "duration_seconds": round((datetime.now(timezone.utc) - item_start).total_seconds(), 1),
                        "error": prev.get("error"),
                    })
                    write_app_index_html(app_cfg, app_dir)
                    continue

                abi = app_cfg.get("striplibs") or default_abi
                stock_apk = obtain_verified_stock_apk(app_cfg, target_version, abi)

                safe_ver = (target_version or "latest").replace("/", "_")
                primary_bundle_tag = next(iter(bundle_tags.values()), "p0").lstrip("v")
                out_filename = f"{app_id}-v{safe_ver}-p{primary_bundle_tag}.apk"
                out_path = app_dir / out_filename

                patch_app(cli_jar, bundle_paths, stock_apk, app_cfg, out_path)
                prune_old_apks(app_dir, KEEP_BUILDS)
                apk_hash = sha256_file(out_path)
                item_dur = round((datetime.now(timezone.utc) - item_start).total_seconds(), 1)

                entry = {
                    "id": app_id,
                    "name": app_cfg["name"],
                    "package": app_cfg["package"],
                    "app_version": target_version or "latest",
                    "bundles": bundle_labels,
                    "apk_filename": out_filename,
                    "apk_sha256": apk_hash,
                    "build_key": build_key,
                    "status": "built",
                    "updated_at": started_iso,
                    "error": None,
                }
                state["apps"][app_id] = entry
                manifest["apps"][app_id] = entry
                run_items.append({
                    "id": app_id,
                    "name": app_cfg["name"],
                    "package": app_cfg["package"],
                    "app_version": target_version or "latest",
                    "bundles": bundle_labels,
                    "status": "built",
                    "apk_filename": out_filename,
                    "apk_sha256": apk_hash,
                    "duration_seconds": item_dur,
                    "error": None,
                })
                write_app_index_html(app_cfg, app_dir)
                built_summary.append(f"OK: {app_cfg['name']} ({safe_ver} / {primary_bundle_tag})")

            except Exception as exc:
                log.error("[%s] Falha no pipeline: %s", app_id, exc)
                item_dur = round((datetime.now(timezone.utc) - item_start).total_seconds(), 1)
                failed_entry = {
                    **prev,
                    "id": app_id,
                    "name": app_cfg["name"],
                    "package": app_cfg["package"],
                    "bundles": bundle_labels,
                    "status": "failed",
                    "failed_build_key": build_key or compute_build_key(app_cfg, target_version, bundle_tags),
                    "updated_at": started_iso,
                    "error": str(exc)[:400],
                }
                state["apps"][app_id] = failed_entry
                manifest["apps"][app_id] = failed_entry
                run_items.append({
                    "id": app_id,
                    "name": app_cfg["name"],
                    "package": app_cfg["package"],
                    "app_version": target_version,
                    "bundles": bundle_labels,
                    "status": "failed",
                    "apk_filename": prev.get("apk_filename"),
                    "duration_seconds": item_dur,
                    "error": str(exc)[:400],
                })
                write_app_index_html(app_cfg, app_dir)
                failed_summary.append(f"ERRO: {app_cfg['name']} — {str(exc)[:140]}")

        save_state(state)
        write_dashboard_and_manifest(manifest)

        if built_summary or failed_summary:
            lines = built_summary + failed_summary
            send_notification("Morphe VPS Autobuilder", "\n".join(lines))

    except Exception as exc:
        fatal_error = str(exc)
        log.error("Erro fatal na execução %s: %s", run_id, exc)
    finally:
        finished_dt = datetime.now(timezone.utc)
        counts = {
            "built": sum(1 for i in run_items if i["status"] == "built"),
            "up_to_date": sum(1 for i in run_items if i["status"] == "up_to_date"),
            "skipped": sum(1 for i in run_items if i["status"] == "skipped_circuit_breaker"),
            "failed": sum(1 for i in run_items if i["status"] == "failed"),
        }
        if fatal_error or (counts["failed"] > 0 and counts["built"] == 0):
            overall_status = "failed"
        elif counts["failed"] > 0:
            overall_status = "partial"
        elif counts["built"] > 0:
            overall_status = "success"
        else:
            overall_status = "noop"

        append_history({
            "run_id": run_id,
            "started_at": started_iso,
            "finished_at": finished_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_seconds": round((finished_dt - started_dt).total_seconds(), 1),
            "trigger": trigger,
            "force": force,
            "only_app": only_app,
            "cli_tag": cli_tag,
            "status": overall_status,
            "counts": counts,
            "fatal_error": fatal_error,
            "items": run_items,
        })

        log.info("=== Execução %s finalizada (%s) ===", run_id, overall_status)
        logging.getLogger().removeHandler(file_handler)
        file_handler.close()
        try:
            shutil.copy2(run_log_path, latest_log)
        except Exception:
            pass

    return 1 if (fatal_error or (failed_summary and not built_summary)) else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Morphe VPS Autobuilder")
    parser.add_argument("--force", action="store_true", help="Ignora cache de estado e circuit breaker")
    parser.add_argument("--app", type=str, default=None, help="Executa apenas o app com este id")
    parser.add_argument("--trigger", type=str, default="scheduled", choices=["scheduled", "manual"], help="Origem da execução")
    args = parser.parse_args()

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK_FILE, "w") as lf:
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log.warning("Outra execução já está em andamento. Encerrando.")
            return 0
        return run(force=args.force, only_app=args.app, trigger=args.trigger)


if __name__ == "__main__":
    sys.exit(main())
