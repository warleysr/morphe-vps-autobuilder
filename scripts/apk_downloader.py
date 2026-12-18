#!/usr/bin/env python3
"""
Downloaders automáticos de APK/XAPK stock com resolução exata de versão,
inspirados no morphe-download-helper:
  1. APKPure Mobile Version API (tapi.pureapk.com/v3/get_app_his_version)
  2. Uptodown Mobile API (www.uptodown.app/eapi)
  3. APKPure Direct Fallback (d.apkpure.com — apenas quando sem versão fixa)

Todos os arquivos baixados ainda passam pela verificação criptográfica SHA-256
do certificado em run_pipeline.py antes de qualquer patch.
"""

import hashlib
import hmac
import logging
import os
import secrets
import time
import urllib.parse
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

log = logging.getLogger("morphe-builder")

# --- APKPure Mobile API ---
APKPURE_HIS_API = "https://tapi.pureapk.com/v3/get_app_his_version"
APKPURE_HEADERS = {
    "User-Agent": "APKPure/3.20.0 (Android 14)",
    "Ual-Access-Businessid": "projecta",
    "Ual-Access-ProjectA": '{"device_info":{"os_ver":"34"}}',
    "Accept": "application/json",
}

# --- Uptodown Mobile API ---
UPTODOWN_API_BASE = "https://www.uptodown.app/eapi"
UPTODOWN_CLIENT_UA = (
    "Dalvik/2.1.0 (Linux; U; Android 16; Pixel 8 Pro Build/BP4A.260205.001)"
)
UPTODOWN_CLIENT_VERSION = "739"
UPTODOWN_BROWSER_UA = (
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)
UPTODOWN_HMAC_KEY = b"MDGMXUMdvHJBG/vjdFgmqX6LUdy7ecfwvYNd0gyfOCs="


def normalize_version(value: Optional[str]) -> str:
    if not value:
        return ""
    result = value.strip().replace(" ", "")
    while result.startswith(("v", "V")):
        result = result[1:]
    return result.lower()


def is_valid_zip_archive(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return bool(zf.namelist())
    except Exception:
        return False


def verify_file_sha256(path: Path, expected_hex: str) -> bool:
    expected = (expected_hex or "").strip().lower()
    if not expected:
        return True
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower() == expected


def _stream_download(
    session: requests.Session,
    url: str,
    dest: Path,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 300,
) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        with session.get(
            url,
            headers=headers or {},
            stream=True,
            timeout=timeout,
            allow_redirects=True,
        ) as resp:
            resp.raise_for_status()
            content_type = resp.headers.get("Content-Type", "").lower()
            if "text/html" in content_type:
                raise RuntimeError(f"Servidor retornou HTML em vez de APK ({url})")
            with open(tmp, "wb") as f:
                for chunk in resp.iter_content(chunk_size=262144):
                    if chunk:
                        f.write(chunk)
        os.replace(tmp, dest)
        if dest.stat().st_size < 100_000 or not is_valid_zip_archive(dest):
            dest.unlink(missing_ok=True)
            raise RuntimeError("Arquivo baixado está vazio ou não é um APK/ZIP válido")
        return dest
    except Exception:
        tmp.unlink(missing_ok=True)
        dest.unlink(missing_ok=True)
        raise


# ==============================================================================
# 1. APKPure Mobile Version API
# ==============================================================================


@dataclass
class ApkPureAsset:
    url: str
    asset_type: str
    version_name: str
    version_code: int
    size: int

    @property
    def is_split(self) -> bool:
        return self.asset_type.upper() in {"XAPK", "APKS"}

    @property
    def extension(self) -> str:
        t = self.asset_type.upper()
        if t == "XAPK":
            return ".xapk"
        if t == "APKS":
            return ".apks"
        return ".apk"


def pick_apkpure_asset(
    version_list: List[Dict[str, Any]],
    requested_version: Optional[str],
) -> Optional[ApkPureAsset]:
    """
    Seleciona o melhor asset na lista de versões da API do APKPure.
    Prioriza APK standalone; se só existir XAPK/APKS para a versão pedida, usa como fallback.
    """
    want = normalize_version(requested_version)
    split_fallback: Optional[ApkPureAsset] = None

    for item in version_list or []:
        if not isinstance(item, dict):
            continue
        ver_name = str(item.get("version_name") or "").strip()
        if want and ver_name and normalize_version(ver_name) != want:
            continue
        asset = item.get("asset")
        if not isinstance(asset, dict):
            continue
        url = str(asset.get("url") or "").strip()
        if not url:
            continue
        try:
            ver_code = int(str(item.get("version_code") or "-1").strip())
        except ValueError:
            ver_code = -1
        try:
            size = int(asset.get("size") or 0)
        except (TypeError, ValueError):
            size = 0

        candidate = ApkPureAsset(
            url=url,
            asset_type=str(asset.get("type") or "APK").strip(),
            version_name=ver_name,
            version_code=ver_code,
            size=size,
        )
        if not candidate.is_split:
            return candidate
        if split_fallback is None:
            split_fallback = candidate

    return split_fallback


def try_download_from_apkpure_api(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
) -> Optional[Path]:
    """Baixa APK/XAPK usando a API móvel de versões do APKPure (versão exata)."""
    url = f"{APKPURE_HIS_API}?package_name={urllib.parse.quote(package_name)}&hl=en"
    try:
        log.info(
            "Consultando APKPure Mobile API para %s (v%s)...",
            package_name,
            target_version or "latest",
        )
        resp = session.get(url, headers=APKPURE_HEADERS, timeout=30)
        if resp.status_code != 200:
            log.warning(
                "APKPure Mobile API retornou HTTP %s para %s",
                resp.status_code,
                package_name,
            )
            return None
        payload = resp.json()
        version_list = payload.get("version_list") or []
        if not version_list:
            log.warning("APKPure Mobile API não retornou versões para %s", package_name)
            return None

        best = pick_apkpure_asset(version_list, target_version)
        if best is None:
            log.warning(
                "Versão %s de %s não encontrada na APKPure Mobile API",
                target_version or "latest",
                package_name,
            )
            return None

        dest = dest_stem.with_suffix(best.extension)
        log.info(
            "Baixando via APKPure API: %s v%s (%s, %.1f MB)...",
            package_name,
            best.version_name,
            best.asset_type,
            best.size / (1024 * 1024) if best.size else 0.0,
        )
        return _stream_download(
            session,
            best.url,
            dest,
            headers={"User-Agent": APKPURE_HEADERS["User-Agent"]},
        )
    except Exception as exc:
        log.warning("APKPure Mobile API falhou para %s: %s", package_name, exc)
        return None


# ==============================================================================
# 2. Uptodown Mobile API
# ==============================================================================


@dataclass
class UptodownRelease:
    version: str
    file_id: int
    kind: str  # "apk" or "xapk"


def _normalize_uptodown_kind(value: Optional[str]) -> str:
    lower = (value or "").strip().lower()
    if lower in {"xapk", "apks", "apkm"}:
        return "xapk"
    return "apk"


def pick_uptodown_release(
    items: List[Dict[str, Any]],
    requested_version: Optional[str],
    wanted_kind: Optional[str] = None,
) -> Optional[UptodownRelease]:
    want = normalize_version(requested_version)
    for item in items or []:
        if not isinstance(item, dict):
            continue
        version = str(item.get("version") or "").strip()
        try:
            file_id = int(item.get("fileID") or 0)
        except (TypeError, ValueError):
            file_id = 0
        if file_id <= 0:
            continue
        kind = _normalize_uptodown_kind(item.get("kindFile"))
        if wanted_kind and kind != wanted_kind:
            continue
        if want and normalize_version(version) != want:
            continue
        return UptodownRelease(version=version, file_id=file_id, kind=kind)
    return None


class UptodownClient:
    def __init__(self, session: requests.Session) -> None:
        self.session = session
        self._token: Optional[str] = None
        self._token_expires_at: float = 0.0

    def _authorize(self, force: bool = False) -> str:
        now = time.time()
        if not force and self._token and now < self._token_expires_at - 60:
            return self._token
        timestamp = str(int(now))
        identifier = secrets.token_hex(8)
        signature = hmac.new(
            UPTODOWN_HMAC_KEY,
            timestamp.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        resp = self.session.post(
            f"{UPTODOWN_API_BASE}/auth/token?identifier={identifier}",
            headers={
                "User-Agent": UPTODOWN_CLIENT_UA,
                "Identificador": "Uptodown_Android",
                "Identificador-Version": UPTODOWN_CLIENT_VERSION,
            },
            data={
                "identifier": identifier,
                "id_plataforma": "13",
                "lang": "en",
                "unixtime": timestamp,
                "hmac": signature,
            },
            timeout=20,
        )
        resp.raise_for_status()
        token = str(resp.json().get("token") or "").strip()
        if not token:
            raise RuntimeError("Uptodown auth não retornou token")
        self._token = token
        self._token_expires_at = now + 1800
        return token

    def _api_get(self, path: str) -> Dict[str, Any]:
        last_exc: Optional[Exception] = None
        url = path if path.startswith("http") else f"{UPTODOWN_API_BASE}{path}"
        for attempt in range(2):
            try:
                token = self._authorize(force=attempt > 0)
                resp = self.session.get(
                    url,
                    headers={
                        "User-Agent": UPTODOWN_CLIENT_UA,
                        "Identificador": "Uptodown_Android",
                        "Identificador-Version": UPTODOWN_CLIENT_VERSION,
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/json",
                    },
                    timeout=20,
                )
                if resp.status_code == 401 and attempt == 0:
                    last_exc = RuntimeError("Uptodown API HTTP 401")
                    continue
                resp.raise_for_status()
                return resp.json()
            except Exception as exc:
                last_exc = exc
                if attempt > 0:
                    raise
        raise last_exc or RuntimeError("Uptodown API falhou")

    def resolve_app(self, package_name: str) -> Tuple[str, str]:
        lookup = self._api_get(
            f"/apps/byPackagename/{urllib.parse.quote(package_name)}"
        )
        app_id = str((lookup.get("data") or {}).get("appID") or "").strip()
        if not app_id:
            raise RuntimeError(f"Uptodown não encontrou {package_name}")
        detail = self._api_get(f"/v3/apps/{app_id}/device/0?countryIsoCode=US")
        url_share = str((detail.get("data") or {}).get("urlShare") or "").strip()
        if not url_share:
            raise RuntimeError(f"Uptodown não retornou urlShare para {package_name}")
        return app_id, url_share.rstrip("/")

    def find_release(
        self,
        app_id: str,
        base_url: str,
        target_version: Optional[str],
        max_pages: int = 30,
    ) -> Optional[UptodownRelease]:
        split_fallback: Optional[UptodownRelease] = None
        for page in range(1, max_pages + 1):
            url = f"{base_url}/apps/{app_id}/versions/{page}"
            resp = self.session.get(
                url,
                headers={
                    "User-Agent": UPTODOWN_BROWSER_UA,
                    "Accept": "application/json",
                },
                timeout=20,
            )
            if resp.status_code != 200:
                if page == 1:
                    resp.raise_for_status()
                break
            items = resp.json().get("data") or []
            if not items:
                break

            apk_rel = pick_uptodown_release(items, target_version, wanted_kind="apk")
            if apk_rel is not None:
                return apk_rel

            if split_fallback is None:
                split_fallback = pick_uptodown_release(
                    items, target_version, wanted_kind="xapk"
                )
                if split_fallback is not None and target_version:
                    # Encontrou a versão exata em XAPK; não precisa varrer 30 páginas
                    return split_fallback

            if not target_version and split_fallback is not None:
                return split_fallback

        return split_fallback

    def resolve_download_url(self, app_id: str, file_id: int) -> Tuple[str, str]:
        root = self._api_get(f"/apps/{app_id}/file/{file_id}/downloadUrl?update=0")
        data = root.get("data") or {}
        url = str(data.get("downloadURL") or "").strip()
        sha256 = str(data.get("sha256") or "").strip()
        if not url:
            raise RuntimeError("Uptodown não retornou downloadURL")
        return url, sha256


def try_download_from_uptodown_api(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
) -> Optional[Path]:
    """Baixa APK/XAPK usando a API móvel do Uptodown (versão exata + URL assinada)."""
    try:
        log.info(
            "Consultando Uptodown Mobile API para %s (v%s)...",
            package_name,
            target_version or "latest",
        )
        client = UptodownClient(session)
        app_id, base_url = client.resolve_app(package_name)
        release = client.find_release(app_id, base_url, target_version)
        if release is None:
            log.warning(
                "Versão %s de %s não encontrada no Uptodown",
                target_version or "latest",
                package_name,
            )
            return None

        download_url, expected_sha256 = client.resolve_download_url(
            app_id, release.file_id
        )
        ext = ".xapk" if release.kind == "xapk" else ".apk"
        dest = dest_stem.with_suffix(ext)
        log.info(
            "Baixando via Uptodown API: %s v%s (%s)...",
            package_name,
            release.version,
            release.kind.upper(),
        )
        downloaded = _stream_download(
            session,
            download_url,
            dest,
            headers={"User-Agent": UPTODOWN_CLIENT_UA},
        )
        if expected_sha256 and not verify_file_sha256(downloaded, expected_sha256):
            downloaded.unlink(missing_ok=True)
            raise RuntimeError("SHA-256 do arquivo baixado não confere com o Uptodown")
        return downloaded
    except Exception as exc:
        log.warning("Uptodown Mobile API falhou para %s: %s", package_name, exc)
        return None
