#!/usr/bin/env python3
"""
Downloaders automáticos de APK/XAPK/APKM stock com resolução exata de versão,
inspirados no morphe-download-helper (https://github.com/GeneralZyonix/morphe-download-helper):

  1. URL direta configurada manualmente em apps.json (arquivo direto, APKMirror ou GitHub)
  2. Morphe Resolver API (api.morphe.software/v2/web-search) -> arquivo direto, APKMirror ou GitHub
  3. APKPure Mobile Version API (tapi.pureapk.com/v3/get_app_his_version)
  4. APKMirror (busca, página do app, versão exata/slug, variante ABI e download)
  5. Uptodown Mobile API (www.uptodown.app/eapi)
  6. Aptoide API (ws75.aptoide.com/api/7) — apenas arquivos com rank TRUSTED
  7. Appteka API (appteka.store/api/1/app/info)
  8. F-Droid API (f-droid.org/api/v1/packages)
  9. GitHub Releases (quando `github_repo` estiver configurado ou resolvido via Morphe)
 10. APKPure Direct Fallback (d.apkpure.com — apenas quando sem versão fixa)

Todos os arquivos baixados ainda passam pela verificação criptográfica SHA-256
do certificado em run_pipeline.py antes de qualquer patch.
"""

import hashlib
import hmac
import html as html_lib
import logging
import os
import re
import secrets
import time
import urllib.parse
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests

log = logging.getLogger("morphe-builder")

# --- User-Agents ---
BROWSER_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)
MORPHE_API_BASE = "https://api.morphe.software"
APKMIRROR_BASE = "https://www.apkmirror.com"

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
UPTODOWN_BROWSER_UA = BROWSER_UA
UPTODOWN_HMAC_KEY = b"MDGMXUMdvHJBG/vjdFgmqX6LUdy7ecfwvYNd0gyfOCs="

# --- Aptoide / Appteka / F-Droid ---
APTOIDE_API_BASE = "https://ws75.aptoide.com/api/7"
APPTEKA_API_URL = "https://appteka.store/api/1/app/info"
FDROID_API_BASE = "https://f-droid.org/api/v1/packages"
FDROID_REPO_BASE = "https://f-droid.org/repo"

DIRECT_ARCHIVE_EXTS = (".apk", ".apkm", ".xapk", ".apks")


def normalize_version(value: Optional[str]) -> str:
    if not value:
        return ""
    result = value.strip().replace(" ", "")
    while result.startswith(("v", "V")):
        result = result[1:]
    return result.lower()


def versions_match(actual: Optional[str], requested: Optional[str]) -> bool:
    want = normalize_version(requested)
    if not want:
        return True
    got = normalize_version(actual)
    if not got:
        return False
    return got == want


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


def _host_of(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _is_host(host: str, domain: str) -> bool:
    host = (host or "").lower()
    domain = domain.lower()
    return host == domain or host.endswith("." + domain)


def _is_direct_archive_url(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in DIRECT_ARCHIVE_EXTS)


def _ext_from_headers_or_url(
    url: str,
    content_disposition: str = "",
    default_ext: str = ".apk",
) -> str:
    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)', content_disposition or "", re.IGNORECASE)
    if m:
        fname = urllib.parse.unquote(m.group(1)).strip().lower()
        for ext in DIRECT_ARCHIVE_EXTS:
            if fname.endswith(ext):
                return ext
    path = urllib.parse.urlparse(url).path.lower()
    for ext in DIRECT_ARCHIVE_EXTS:
        if path.endswith(ext):
            return ext
    return default_ext


def _stream_download(
    session: requests.Session,
    url: str,
    dest: Path,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 300,
    dest_stem_for_auto_ext: Optional[Path] = None,
    default_ext: str = ".apk",
) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    final_dest = dest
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
            if dest_stem_for_auto_ext is not None:
                detected_ext = _ext_from_headers_or_url(
                    resp.url,
                    resp.headers.get("Content-Disposition", ""),
                    default_ext=default_ext,
                )
                final_dest = Path(f"{dest_stem_for_auto_ext}{detected_ext}")
            with open(tmp, "wb") as f:
                for chunk in resp.iter_content(chunk_size=262144):
                    if chunk:
                        f.write(chunk)
        os.replace(tmp, final_dest)
        if final_dest.stat().st_size < 100_000 or not is_valid_zip_archive(final_dest):
            final_dest.unlink(missing_ok=True)
            raise RuntimeError("Arquivo baixado está vazio ou não é um APK/ZIP válido")
        return final_dest
    except Exception:
        tmp.unlink(missing_ok=True)
        final_dest.unlink(missing_ok=True)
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
    native_code: str = ""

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


def _apkpure_abi_compatible(native_codes: List[str], preferred_abi: Optional[str]) -> Tuple[bool, int]:
    """Retorna (compativel, prioridade). Prioridade menor = melhor."""
    if not native_codes:
        return True, 1  # universal / sem restrição declarada
    lowered = [c.strip().lower() for c in native_codes if str(c).strip()]
    if not lowered:
        return True, 1
    if not preferred_abi:
        return True, 0
    pref = preferred_abi.strip().lower()
    if pref in lowered:
        return True, 0
    if "universal" in lowered or "noarch" in lowered:
        return True, 1
    return False, 99


def pick_apkpure_asset(
    version_list: List[Dict[str, Any]],
    requested_version: Optional[str],
    preferred_abi: Optional[str] = None,
) -> Optional[ApkPureAsset]:
    """
    Seleciona o melhor asset na lista de versões da API do APKPure.
    Prioriza APK standalone compatível com a ABI; se só existir XAPK/APKS para
    a versão pedida, usa como fallback.
    """
    want = normalize_version(requested_version)
    candidates: List[Tuple[int, int, int, ApkPureAsset]] = []

    for idx, item in enumerate(version_list or []):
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
        native_list = item.get("native_code") or []
        if isinstance(native_list, str):
            native_list = [native_list]
        compat, abi_rank = _apkpure_abi_compatible(native_list, preferred_abi)
        if not compat:
            continue
        try:
            ver_code = int(str(item.get("version_code") or "-1").strip())
        except ValueError:
            ver_code = -1
        try:
            size = int(asset.get("size") or 0)
        except (TypeError, ValueError):
            size = 0

        cand = ApkPureAsset(
            url=url,
            asset_type=str(asset.get("type") or "APK").strip(),
            version_name=ver_name,
            version_code=ver_code,
            size=size,
            native_code=",".join(str(c) for c in native_list if c),
        )
        split_rank = 1 if cand.is_split else 0
        candidates.append((split_rank, abi_rank, idx, cand))

    if not candidates:
        return None
    candidates.sort(key=lambda t: (t[0], t[1], t[2]))
    return candidates[0][3]


def try_download_from_apkpure_api(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
    abi: Optional[str] = None,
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

        best = pick_apkpure_asset(version_list, target_version, preferred_abi=abi)
        if best is None:
            log.warning(
                "Versão %s de %s não encontrada na APKPure Mobile API",
                target_version or "latest",
                package_name,
            )
            return None

        dest = Path(f"{dest_stem}{best.extension}")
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
# 2. APKMirror (HTTP Search / App / Release / Variant / Key / Download)
# ==============================================================================

_APKMIRROR_RELEASE_LINK_RE = re.compile(
    r'<a\s+class="fontBlack"\s+href="([^"]+)"[^>]*>([^<]+)</a>',
    re.IGNORECASE | re.DOTALL,
)
_APKMIRROR_PLAY_LINK_RE = re.compile(
    r"play\.google\.com/store/apps/details\?id=([A-Za-z0-9._]+)",
    re.IGNORECASE,
)
_APKMIRROR_GENERIC_TOKENS = {
    "com", "org", "net", "android", "google", "app", "apps", "mobile",
    "client", "release", "beta", "free", "pro", "plus", "lite", "inc",
    "llc", "co", "io", "the", "and", "for", "with",
}


@dataclass
class ApkMirrorVariant:
    url: str
    bundle: bool
    version_code: int
    abi: str
    dpi: str


def _apkmirror_abs(url: str) -> str:
    if url.startswith(("http://", "https://")):
        return url
    if url.startswith("//"):
        return "https:" + url
    if url.startswith("/"):
        return APKMIRROR_BASE + url
    return APKMIRROR_BASE + "/" + url


def _apkmirror_path(url: str) -> str:
    return urllib.parse.urlparse(url).path


def _apkmirror_app_path(url: str) -> str:
    parts = [p for p in _apkmirror_path(url).split("/") if p]
    if len(parts) < 3 or parts[0].lower() != "apk":
        return ""
    return f"/{parts[0]}/{parts[1]}/{parts[2]}/"


def _apkmirror_parent_release_url(variant_url: str) -> Optional[str]:
    parsed = urllib.parse.urlparse(variant_url)
    path = parsed.path.rstrip("/")
    idx = path.rfind("/")
    if idx <= 0:
        return None
    parent_path = path[: idx + 1]
    if "-release/" not in parent_path.lower():
        return None
    return f"{parsed.scheme or 'https'}://{parsed.netloc or 'www.apkmirror.com'}{parent_path}"


def _apkmirror_slug(value: Optional[str]) -> str:
    if not value:
        return ""
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def _apkmirror_compact(value: Optional[str]) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _apkmirror_pkg_tokens(pkg: str) -> Set[str]:
    tokens = set()
    for raw in re.split(r"[^a-z0-9]+", (pkg or "").lower()):
        if len(raw) >= 4 and raw not in _APKMIRROR_GENERIC_TOKENS:
            tokens.add(raw)
    return tokens


def _apkmirror_score_candidate(
    href: str,
    text: str,
    app_name: Optional[str],
    pkg: str,
    version: Optional[str],
) -> int:
    app_path = _apkmirror_app_path(href)
    if not app_path:
        return 0
    app_slug = app_path.strip("/").split("/")[-1].lower()
    score = 0
    name_slug = _apkmirror_slug(app_name)
    if name_slug:
        if app_slug == name_slug:
            score += 200
        elif len(name_slug) >= 5 and name_slug in app_slug:
            score += 80
        elif len(app_slug) >= 5 and app_slug in name_slug:
            score += 60
    for tok in _apkmirror_pkg_tokens(pkg):
        if app_slug == tok:
            score += 150
        elif tok in app_slug:
            score += 50
    if name_slug and _apkmirror_compact(name_slug) in _apkmirror_compact(text):
        score += 40
    if score > 0 and version:
        ver_slug = version.replace(".", "-").lower()
        if ver_slug in href.lower() or _apkmirror_compact(version) in _apkmirror_compact(text):
            score += 20
    return score


def _apkmirror_page_matches_package(page_html: str, pkg: str) -> bool:
    if not page_html or not pkg:
        return True
    matches = _APKMIRROR_PLAY_LINK_RE.findall(page_html)
    if not matches:
        return True
    pkg_l = pkg.lower()
    return any(m.lower() == pkg_l for m in matches)


def _apkmirror_find_best_search_url(
    search_html: str,
    app_name: Optional[str],
    pkg: str,
    version: Optional[str],
) -> Optional[str]:
    best_href: Optional[str] = None
    best_score = 0
    for m in _APKMIRROR_RELEASE_LINK_RE.finditer(search_html or ""):
        href = html_lib.unescape(m.group(1))
        text = html_lib.unescape(m.group(2))
        if "-release/" not in href.lower():
            continue
        sc = _apkmirror_score_candidate(href, text, app_name, pkg, version)
        if sc > best_score:
            best_score = sc
            best_href = href
    return best_href


def _apkmirror_find_version_url(
    app_html: str,
    app_path: str,
    version: Optional[str],
) -> Optional[str]:
    first_any: Optional[str] = None
    first_stable: Optional[str] = None
    beta_match: Optional[str] = None
    ver_norm = (version or "").strip().lower()
    ver_slug = ver_norm.replace(".", "-") if ver_norm else ""

    for m in _APKMIRROR_RELEASE_LINK_RE.finditer(app_html or ""):
        href = html_lib.unescape(m.group(1))
        text = html_lib.unescape(m.group(2))
        if "-release/" not in href.lower():
            continue
        if app_path and not href.startswith(app_path):
            continue
        if first_any is None:
            first_any = href
        is_beta = "beta" in text.lower() or "beta" in href.lower()
        if not is_beta and first_stable is None:
            first_stable = href
        if ver_norm:
            if ver_norm in text.lower() or (ver_slug and ver_slug in href.lower()):
                if not is_beta:
                    return href
                if beta_match is None:
                    beta_match = href

    if ver_norm:
        return beta_match
    return first_stable or first_any


def _apkmirror_parse_variants(version_html: str) -> List[ApkMirrorVariant]:
    variants: List[ApkMirrorVariant] = []
    if not version_html:
        return variants
    for row in version_html.split('<div class="table-row'):
        m_href = re.search(r'href="([^"]+-android-apk-download/)"', row, re.IGNORECASE | re.DOTALL)
        if not m_href:
            continue
        href = html_lib.unescape(m_href.group(1))

        m_kind = re.search(
            r'class="[^"]*apkm-badge[^"]*"[^>]*>\s*(BUNDLE|APK)\s*<',
            row,
            re.IGNORECASE,
        )
        kind = m_kind.group(1).upper() if m_kind else ""
        if not kind:
            plain = re.sub(r"<[^>]*>", " ", row)
            if "BUNDLE" in plain:
                kind = "BUNDLE"
            elif "APK" in plain:
                kind = "APK"
        if kind not in {"APK", "BUNDLE"}:
            continue

        m_code = re.search(r'class="colorLightBlack">\s*(\d+)\s*</span>', row, re.IGNORECASE | re.DOTALL)
        ver_code = int(m_code.group(1)) if m_code else -1

        m_abi = re.search(r"(arm64-v8a|armeabi-v7a|x86_64|x86|universal)", row, re.IGNORECASE)
        row_abi = m_abi.group(1).lower() if m_abi else ""

        m_dpi = re.search(r"(\d+(?:-\d+)?dpi|nodpi)", row, re.IGNORECASE)
        row_dpi = m_dpi.group(1).lower() if m_dpi else ""

        variants.append(
            ApkMirrorVariant(
                url=href,
                bundle=(kind == "BUNDLE"),
                version_code=ver_code,
                abi=row_abi,
                dpi=row_dpi,
            )
        )
    return variants


def pick_apkmirror_variant(
    version_html: str,
    preferred_abi: Optional[str] = None,
) -> Optional[ApkMirrorVariant]:
    """
    Seleciona a melhor variante numa página -release/ do APKMirror.
    Prioriza APK standalone compatível com a ABI (ou universal); se só houver
    BUNDLE (APKM), seleciona o melhor BUNDLE compatível com a ABI.
    """
    variants = _apkmirror_parse_variants(version_html)
    if not variants:
        return None

    pref = (preferred_abi or "arm64-v8a").strip().lower()

    def _abi_supported(v_abi: str) -> bool:
        if not v_abi or v_abi == "universal":
            return True
        return v_abi == pref

    supported = [v for v in variants if _abi_supported(v.abi)]
    pool = supported or variants

    def _sort_key(v: ApkMirrorVariant) -> Tuple[int, int, int]:
        bundle_rank = 1 if v.bundle else 0
        if v.abi == pref:
            abi_rank = 0
        elif v.abi == "universal":
            abi_rank = 1
        elif not v.abi:
            abi_rank = 2
        else:
            abi_rank = 3
        dpi_rank = 0 if v.dpi == "nodpi" else 1
        return (bundle_rank, abi_rank, dpi_rank)

    pool.sort(key=_sort_key)
    return pool[0]


def _apkmirror_strip_forcebaseapk(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    params = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() != "forcebaseapk"
    ]
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(params)))


class ApkMirrorClient:
    def __init__(self, session: requests.Session) -> None:
        self.session = session

    def _get_html(self, url: str, referer: Optional[str] = None) -> str:
        headers = {
            "User-Agent": BROWSER_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if referer:
            headers["Referer"] = referer
        resp = self.session.get(url, headers=headers, timeout=30, allow_redirects=True)
        if resp.status_code == 403:
            raise RuntimeError(f"APKMirror bloqueou requisição (HTTP 403) em {url}")
        resp.raise_for_status()
        return resp.text

    def _download_from_key_page(
        self,
        key_url: str,
        dest_stem: Path,
        is_bundle: bool,
        referer: Optional[str] = None,
    ) -> Path:
        if is_bundle:
            key_url = _apkmirror_strip_forcebaseapk(key_url)
        key_html = self._get_html(key_url, referer=referer)
        m_file = re.search(r'id="download-link"[^>]*href="([^"]+)"', key_html, re.IGNORECASE)
        if not m_file:
            m_file = re.search(
                r'href="(/wp-content/themes/APKMirror/download\.php\?id=[^"]+)"',
                key_html,
                re.IGNORECASE,
            )
        if not m_file:
            raise RuntimeError("Link final de download não encontrado na key page do APKMirror")
        file_url = _apkmirror_abs(html_lib.unescape(m_file.group(1)))
        default_ext = ".apkm" if is_bundle else ".apk"
        log.info("Baixando via APKMirror (%s)...", "APKM" if is_bundle else "APK")
        return _stream_download(
            self.session,
            file_url,
            Path(f"{dest_stem}{default_ext}"),
            headers={"User-Agent": BROWSER_UA, "Referer": key_url},
            dest_stem_for_auto_ext=dest_stem,
            default_ext=default_ext,
        )

    def _download_from_variant_page(
        self,
        variant_url: str,
        package_name: str,
        dest_stem: Path,
        is_bundle: bool = False,
        referer: Optional[str] = None,
    ) -> Path:
        v_html = self._get_html(variant_url, referer=referer)
        if not _apkmirror_page_matches_package(v_html, package_name):
            raise RuntimeError(f"Página de variante do APKMirror não corresponde a {package_name}")
        m_key = re.search(r'class="[^"]*downloadButton[^"]*"[^>]*href="([^"]+)"', v_html, re.IGNORECASE)
        if not m_key:
            m_key = re.search(r'href="([^"]*download/\?key=[^"]+)"', v_html, re.IGNORECASE)
        if not m_key:
            raise RuntimeError("Botão de download não encontrado na página de variante do APKMirror")
        key_url = _apkmirror_abs(html_lib.unescape(m_key.group(1)))
        # Se o próprio botão indica BUNDLE/APKM ou não tem forcebaseapk quando é bundle
        if not is_bundle and "download apk bundle" in v_html.lower() and "forcebaseapk=true" not in key_url.lower():
            is_bundle = True
        return self._download_from_key_page(key_url, dest_stem, is_bundle=is_bundle, referer=variant_url)

    def _download_from_release_page(
        self,
        release_url: str,
        package_name: str,
        abi: Optional[str],
        dest_stem: Path,
        referer: Optional[str] = None,
    ) -> Path:
        r_html = self._get_html(release_url, referer=referer)
        if not _apkmirror_page_matches_package(r_html, package_name):
            raise RuntimeError(f"Página de release do APKMirror não corresponde a {package_name}")
        variant = pick_apkmirror_variant(r_html, preferred_abi=abi)
        if variant is None:
            raise RuntimeError("Nenhuma variante compatível encontrada na página de release do APKMirror")
        return self._download_from_variant_page(
            _apkmirror_abs(variant.url),
            package_name,
            dest_stem,
            is_bundle=variant.bundle,
            referer=release_url,
        )

    def _find_exact_version_slug(
        self,
        app_path: str,
        app_html: str,
        version: str,
        referer: str,
    ) -> Optional[str]:
        latest = _apkmirror_find_version_url(app_html, app_path, None)
        if not latest or not version:
            return None
        last_seg = latest.rstrip("/").rsplit("/", 1)[-1]
        m = re.match(r"^(.*?-)(\d+(?:-\d+)*)-release$", last_seg, re.IGNORECASE)
        if not m:
            return None
        prefix = m.group(1)
        normalized = version.split("-")[0].replace(".", "-")
        candidate = f"{app_path}{prefix}{normalized}-release/"
        try:
            self._get_html(_apkmirror_abs(candidate), referer=referer)
            return candidate
        except Exception:
            return None

    def _download_from_app_page(
        self,
        app_url: str,
        package_name: str,
        target_version: Optional[str],
        abi: Optional[str],
        dest_stem: Path,
        referer: Optional[str] = None,
    ) -> Path:
        app_path = _apkmirror_app_path(app_url)
        if not app_path:
            raise RuntimeError(f"URL de app do APKMirror inválida: {app_url}")
        abs_app = _apkmirror_abs(app_path)
        app_html = self._get_html(abs_app, referer=referer)
        if not _apkmirror_page_matches_package(app_html, package_name):
            raise RuntimeError(f"Página do app no APKMirror não corresponde a {package_name}")

        version_url = _apkmirror_find_version_url(app_html, app_path, target_version)
        if version_url is None and target_version:
            version_url = self._find_exact_version_slug(app_path, app_html, target_version, abs_app)
        if version_url is None:
            raise RuntimeError(
                f"Versão {target_version or 'latest'} de {package_name} não encontrada no APKMirror"
            )
        return self._download_from_release_page(
            _apkmirror_abs(version_url),
            package_name,
            abi,
            dest_stem,
            referer=abs_app,
        )

    def download_from_url(
        self,
        url: str,
        package_name: str,
        target_version: Optional[str],
        abi: Optional[str],
        dest_stem: Path,
    ) -> Path:
        lower = url.lower()
        if "/download.php?" in lower:
            return _stream_download(
                self.session,
                url,
                Path(f"{dest_stem}.apk"),
                headers={"User-Agent": BROWSER_UA},
                dest_stem_for_auto_ext=dest_stem,
                default_ext=".apk",
            )
        if "/download/?key=" in lower:
            return self._download_from_key_page(url, dest_stem, is_bundle=False)
        if "-android-apk-download/" in lower:
            # Tenta a variante exata primeiro; se falhar, tenta selecionar da página -release/ pai
            try:
                return self._download_from_variant_page(url, package_name, dest_stem)
            except Exception as exc:
                parent = _apkmirror_parent_release_url(url)
                if parent:
                    log.info("Variante direta do APKMirror falhou (%s); tentando página de release...", exc)
                    return self._download_from_release_page(parent, package_name, abi, dest_stem)
                raise
        if "-release/" in lower:
            return self._download_from_release_page(url, package_name, abi, dest_stem)
        if re.search(r"/apk/[^/]+/[^/]+/?$", lower):
            return self._download_from_app_page(url, package_name, target_version, abi, dest_stem)
        raise RuntimeError(f"Formato de URL do APKMirror não reconhecido: {url}")

    def search_and_download(
        self,
        package_name: str,
        target_version: Optional[str],
        abi: Optional[str],
        dest_stem: Path,
        app_name: Optional[str] = None,
    ) -> Path:
        search_url = f"{APKMIRROR_BASE}/?s={urllib.parse.quote(package_name)}"
        search_html = self._get_html(search_url)
        best_release = _apkmirror_find_best_search_url(search_html, app_name, package_name, target_version)
        if not best_release:
            raise RuntimeError(f"Nenhum resultado plausível para {package_name} no APKMirror")
        app_path = _apkmirror_app_path(best_release)
        if not app_path:
            raise RuntimeError(f"Caminho de app não encontrado no APKMirror para {package_name}")
        return self._download_from_app_page(
            _apkmirror_abs(app_path),
            package_name,
            target_version,
            abi,
            dest_stem,
            referer=search_url,
        )


def try_download_from_apkmirror(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
    abi: Optional[str] = None,
    app_name: Optional[str] = None,
    direct_url: Optional[str] = None,
) -> Optional[Path]:
    """Baixa APK/APKM do APKMirror (por URL exata ou busca automática)."""
    try:
        client = ApkMirrorClient(session)
        if direct_url:
            log.info("Resolvendo link do APKMirror para %s (v%s)...", package_name, target_version or "latest")
            return client.download_from_url(direct_url, package_name, target_version, abi, dest_stem)
        log.info("Consultando APKMirror para %s (v%s)...", package_name, target_version or "latest")
        return client.search_and_download(package_name, target_version, abi, dest_stem, app_name=app_name)
    except Exception as exc:
        log.warning("APKMirror falhou para %s: %s", package_name, exc)
        return None


# ==============================================================================
# 3. Uptodown Mobile API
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
        dest = Path(f"{dest_stem}{ext}")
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


# ==============================================================================
# 4. Aptoide API (somente arquivos TRUSTED)
# ==============================================================================


def try_download_from_aptoide(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
) -> Optional[Path]:
    """Baixa APK via Aptoide API v7 (exige malware.rank == TRUSTED)."""
    try:
        log.info(
            "Consultando Aptoide API para %s (v%s)...",
            package_name,
            target_version or "latest",
        )
        search_url = f"{APTOIDE_API_BASE}/apps/search?query={urllib.parse.quote(package_name)}&limit=10"
        resp = session.get(search_url, headers={"User-Agent": BROWSER_UA}, timeout=25)
        resp.raise_for_status()
        apps = ((resp.json().get("datalist") or {}).get("list")) or []
        app = next((a for a in apps if isinstance(a, dict) and a.get("package") == package_name), None)

        file_obj: Optional[Dict[str, Any]] = None
        if app and isinstance(app.get("file"), dict):
            cand = app["file"]
            if versions_match(cand.get("vername"), target_version):
                file_obj = cand

        if file_obj is None:
            versions_url = (
                f"{APTOIDE_API_BASE}/listAppVersions"
                f"?package_name={urllib.parse.quote(package_name)}&limit=50"
            )
            v_resp = session.get(versions_url, headers={"User-Agent": BROWSER_UA}, timeout=25)
            v_resp.raise_for_status()
            for item in v_resp.json().get("list") or []:
                cand = item.get("file") if isinstance(item, dict) else None
                if isinstance(cand, dict) and versions_match(cand.get("vername"), target_version):
                    file_obj = cand
                    break

        if file_obj is None:
            log.warning(
                "Versão %s de %s não encontrada no Aptoide",
                target_version or "latest",
                package_name,
            )
            return None

        rank = str((file_obj.get("malware") or {}).get("rank") or "").upper()
        if rank != "TRUSTED":
            log.warning("Aptoide retornou arquivo não-TRUSTED (%s) para %s; ignorando.", rank or "none", package_name)
            return None

        dl_url = str(file_obj.get("path") or file_obj.get("path_alt") or "").strip()
        if not dl_url:
            log.warning("Aptoide não retornou URL de download para %s", package_name)
            return None

        log.info(
            "Baixando via Aptoide: %s v%s...",
            package_name,
            file_obj.get("vername") or target_version or "latest",
        )
        return _stream_download(
            session,
            dl_url,
            Path(f"{dest_stem}.apk"),
            headers={"User-Agent": BROWSER_UA, "Referer": "https://aptoide.com"},
            dest_stem_for_auto_ext=dest_stem,
            default_ext=".apk",
        )
    except Exception as exc:
        log.warning("Aptoide API falhou para %s: %s", package_name, exc)
        return None


# ==============================================================================
# 5. Appteka API
# ==============================================================================


def try_download_from_appteka(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
) -> Optional[Path]:
    """Baixa APK via Appteka API (appteka.store/api/1/app/info)."""
    try:
        log.info(
            "Consultando Appteka API para %s (v%s)...",
            package_name,
            target_version or "latest",
        )
        lookup_url = f"{APPTEKA_API_URL}?package={urllib.parse.quote(package_name)}&locale=en"
        resp = session.get(lookup_url, headers={"User-Agent": BROWSER_UA}, timeout=25)
        resp.raise_for_status()
        result = resp.json().get("result")
        if not isinstance(result, dict):
            log.warning("Appteka não retornou dados para %s", package_name)
            return None
        info = result.get("info")
        if not isinstance(info, dict) or info.get("package") != package_name:
            log.warning("Appteka retornou pacote divergente para %s", package_name)
            return None

        info_matches = versions_match(info.get("ver_name"), target_version)
        selected_ver: Optional[Dict[str, Any]] = None
        if target_version:
            for cand in result.get("versions") or []:
                if isinstance(cand, dict) and versions_match(cand.get("ver_name"), target_version):
                    selected_ver = cand
                    break

        link = ""
        ver_label = info.get("ver_name") or target_version or "latest"
        if selected_ver is not None and str(selected_ver.get("app_id") or "") != str(info.get("app_id") or ""):
            app_id = str(selected_ver.get("app_id") or "")
            ver_url = f"{APPTEKA_API_URL}?app_id={urllib.parse.quote(app_id)}&locale=en"
            v_resp = session.get(ver_url, headers={"User-Agent": BROWSER_UA}, timeout=25)
            v_resp.raise_for_status()
            v_result = v_resp.json().get("result") or {}
            v_info = v_result.get("info") or {}
            if v_info.get("package") != package_name:
                log.warning("Appteka (app_id=%s) retornou pacote divergente", app_id)
                return None
            link = html_lib.unescape(str(v_result.get("link") or "").strip())
            ver_label = v_info.get("ver_name") or ver_label
        elif info_matches:
            link = html_lib.unescape(str(result.get("link") or "").strip())
        else:
            log.warning(
                "Versão %s de %s não encontrada na Appteka",
                target_version or "latest",
                package_name,
            )
            return None

        if not link or not _is_host(_host_of(link), "appteka.store") or "/download/" not in link:
            log.warning("Appteka não retornou link de download válido para %s", package_name)
            return None

        log.info("Baixando via Appteka: %s v%s...", package_name, ver_label)
        return _stream_download(
            session,
            link,
            Path(f"{dest_stem}.apk"),
            headers={"User-Agent": BROWSER_UA, "Referer": "https://appteka.store/"},
            dest_stem_for_auto_ext=dest_stem,
            default_ext=".apk",
        )
    except Exception as exc:
        log.warning("Appteka API falhou para %s: %s", package_name, exc)
        return None


# ==============================================================================
# 6. F-Droid API
# ==============================================================================


def try_download_from_fdroid(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
) -> Optional[Path]:
    """Baixa APK via F-Droid package API (f-droid.org/api/v1/packages)."""
    try:
        log.info(
            "Consultando F-Droid API para %s (v%s)...",
            package_name,
            target_version or "latest",
        )
        url = f"{FDROID_API_BASE}/{urllib.parse.quote(package_name)}"
        resp = session.get(url, headers={"User-Agent": BROWSER_UA}, timeout=20)
        if resp.status_code == 404:
            log.info("Pacote %s não existe no F-Droid", package_name)
            return None
        resp.raise_for_status()
        root = resp.json()
        packages = root.get("packages") or []
        if not packages:
            return None

        selected: Optional[Dict[str, Any]] = None
        if target_version:
            for entry in packages:
                if isinstance(entry, dict) and versions_match(entry.get("versionName"), target_version):
                    selected = entry
                    break
        else:
            suggested = root.get("suggestedVersionCode")
            if suggested is not None:
                selected = next(
                    (e for e in packages if isinstance(e, dict) and e.get("versionCode") == suggested),
                    None,
                )
            if selected is None:
                selected = packages[0]

        if selected is None:
            log.warning(
                "Versão %s de %s não encontrada no F-Droid",
                target_version or "latest",
                package_name,
            )
            return None

        apk_name = str(selected.get("apkName") or "").strip()
        if not apk_name:
            ver_code = selected.get("versionCode")
            if not ver_code:
                return None
            apk_name = f"{package_name}_{ver_code}.apk"

        dl_url = f"{FDROID_REPO_BASE}/{apk_name}"
        log.info(
            "Baixando via F-Droid: %s v%s...",
            package_name,
            selected.get("versionName") or target_version or "latest",
        )
        return _stream_download(
            session,
            dl_url,
            Path(f"{dest_stem}.apk"),
            headers={"User-Agent": BROWSER_UA, "Referer": "https://f-droid.org"},
        )
    except Exception as exc:
        log.warning("F-Droid API falhou para %s: %s", package_name, exc)
        return None


# ==============================================================================
# 7. GitHub Releases
# ==============================================================================


def _github_repo_from_url(url: str) -> Optional[str]:
    if not _is_host(_host_of(url), "github.com"):
        return None
    parts = [p for p in urllib.parse.urlparse(url).path.split("/") if p]
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return None


def try_download_from_github_releases(
    session: requests.Session,
    repo: str,
    package_name: str,
    target_version: Optional[str],
    dest_stem: Path,
    abi: Optional[str] = None,
    github_token: Optional[str] = None,
) -> Optional[Path]:
    """Baixa APK/APKS/APKM das Releases de um repositório GitHub."""
    try:
        log.info(
            "Consultando GitHub Releases (%s) para %s (v%s)...",
            repo,
            package_name,
            target_version or "latest",
        )
        headers = {
            "User-Agent": BROWSER_UA,
            "Accept": "application/vnd.github+json",
        }
        if github_token:
            headers["Authorization"] = f"Bearer {github_token}"

        resp = session.get(
            f"https://api.github.com/repos/{repo}/releases?per_page=20",
            headers=headers,
            timeout=25,
        )
        resp.raise_for_status()
        releases = [r for r in resp.json() if isinstance(r, dict) and not r.get("draft")]
        if not releases:
            return None

        want = normalize_version(target_version)
        pref_abi = (abi or "arm64-v8a").lower()

        def _pick_asset(assets: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
            candidates: List[Tuple[int, int, Dict[str, Any]]] = []
            for a in assets:
                name = str(a.get("name") or "").lower()
                if not any(name.endswith(ext) for ext in DIRECT_ARCHIVE_EXTS):
                    continue
                split_rank = 0 if name.endswith(".apk") else 1
                if pref_abi in name:
                    abi_rank = 0
                elif "universal" in name or not any(
                    x in name for x in ("arm64", "armeabi", "x86_64", "x86")
                ):
                    abi_rank = 1
                else:
                    abi_rank = 2
                candidates.append((split_rank, abi_rank, a))
            if not candidates:
                return None
            candidates.sort(key=lambda t: (t[0], t[1]))
            return candidates[0][2]

        chosen_asset: Optional[Dict[str, Any]] = None
        chosen_tag = ""
        for rel in releases:
            tag = str(rel.get("tag_name") or "")
            name = str(rel.get("name") or "")
            if want:
                if normalize_version(tag) != want and want not in normalize_version(tag) and want not in normalize_version(name):
                    continue
            asset = _pick_asset(rel.get("assets") or [])
            if asset is not None:
                chosen_asset = asset
                chosen_tag = tag
                break

        if chosen_asset is None:
            log.warning(
                "Versão %s de %s não encontrada nas releases de %s",
                target_version or "latest",
                package_name,
                repo,
            )
            return None

        dl_url = str(chosen_asset.get("browser_download_url") or "").strip()
        if not dl_url:
            return None
        ext = _ext_from_headers_or_url(dl_url, default_ext=".apk")
        log.info("Baixando via GitHub Releases (%s %s): %s...", repo, chosen_tag, chosen_asset.get("name"))
        return _stream_download(
            session,
            dl_url,
            Path(f"{dest_stem}{ext}"),
            headers={"User-Agent": BROWSER_UA},
        )
    except Exception as exc:
        log.warning("GitHub Releases (%s) falhou para %s: %s", repo, package_name, exc)
        return None


# ==============================================================================
# 8. Morphe Resolver API (api.morphe.software/v2/web-search)
# ==============================================================================


def resolve_morphe_url(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    abi: str = "arm64-v8a",
) -> Optional[str]:
    """
    Consulta o endpoint de web-search do Morphe e segue redirects até sair de
    api.morphe.software (retornando URL do APKMirror, GitHub, arquivo direto, etc.).
    """
    ver = target_version or "any"
    query = f"{package_name}~{ver}~{abi}"
    encoded = urllib.parse.quote(query, safe="~")
    url = f"{MORPHE_API_BASE}/v2/web-search/{encoded}"
    headers = {"User-Agent": BROWSER_UA}

    for _ in range(6):
        try:
            resp = session.head(url, headers=headers, allow_redirects=False, timeout=15)
        except Exception as exc:
            log.warning("Morphe Resolver falhou para %s: %s", package_name, exc)
            return None
        location = resp.headers.get("Location")
        if not location:
            return None if _is_host(_host_of(url), "api.morphe.software") else url
        url = urllib.parse.urljoin(url, location)
        if not _is_host(_host_of(url), "api.morphe.software"):
            return url
    return None


def try_download_from_morphe_resolver(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    abi: str,
    dest_stem: Path,
    github_token: Optional[str] = None,
) -> Optional[Path]:
    """Resolve link via API do Morphe e baixa do destino (arquivo direto, APKMirror ou GitHub)."""
    log.info(
        "Consultando Morphe Resolver API para %s (v%s, %s)...",
        package_name,
        target_version or "any",
        abi,
    )
    target_url = resolve_morphe_url(session, package_name, target_version, abi)
    if not target_url:
        log.info("Morphe Resolver não retornou link para %s (v%s)", package_name, target_version or "any")
        return None

    host = _host_of(target_url)
    log.info("Morphe Resolver apontou para %s (%s)", host, target_url)

    if _is_direct_archive_url(target_url):
        try:
            ext = _ext_from_headers_or_url(target_url, default_ext=".apk")
            return _stream_download(
                session,
                target_url,
                Path(f"{dest_stem}{ext}"),
                headers={"User-Agent": BROWSER_UA},
            )
        except Exception as exc:
            log.warning("Download direto via Morphe Resolver falhou: %s", exc)
            return None

    if _is_host(host, "apkmirror.com"):
        return try_download_from_apkmirror(
            session,
            package_name,
            target_version,
            dest_stem,
            abi=abi,
            direct_url=target_url,
        )

    gh_repo = _github_repo_from_url(target_url)
    if gh_repo:
        return try_download_from_github_releases(
            session,
            gh_repo,
            package_name,
            target_version,
            dest_stem,
            abi=abi,
            github_token=github_token,
        )

    # Links do APKPure/Uptodown/Google são tratados pelas etapas dedicadas na sequência
    return None


# ==============================================================================
# 9. APKPure Direct Fallback (apenas quando sem versão específica)
# ==============================================================================


def try_download_from_apkpure_direct(
    session: requests.Session,
    package_name: str,
    dest_stem: Path,
) -> Optional[Path]:
    """Fallback direto d.apkpure.com (somente quando nenhuma versão específica foi pedida)."""
    candidates = [
        ("APK", f"https://d.apkpure.com/b/APK/{package_name}?version=latest", ".apk"),
        ("XAPK", f"https://d.apkpure.com/b/XAPK/{package_name}?version=latest", ".xapk"),
    ]
    for kind, url, ext in candidates:
        try:
            log.info("Tentando fallback direto APKPure (%s) para %s...", kind, package_name)
            return _stream_download(
                session,
                url,
                Path(f"{dest_stem}{ext}"),
                headers={"User-Agent": BROWSER_UA},
                timeout=180,
            )
        except Exception as exc:
            log.warning("APKPure direto (%s) falhou para %s: %s", kind, package_name, exc)
    return None


# ==============================================================================
# Orquestrador Multi-Fonte
# ==============================================================================


def download_stock_apk(
    session: requests.Session,
    package_name: str,
    target_version: Optional[str],
    abi: str,
    dest_stem: Path,
    app_name: Optional[str] = None,
    custom_url: Optional[str] = None,
    github_repo: Optional[str] = None,
    github_token: Optional[str] = None,
) -> Optional[Path]:
    """
    Tenta baixar o APK/APKM/XAPK stock percorrendo todas as fontes disponíveis
    (mesma filosofia multi-fonte do morphe-download-helper):
      1. URL customizada em apps.json (arquivo direto, APKMirror ou GitHub)
      2. Morphe Resolver API (redirect exato para APKMirror / GitHub / direto)
      3. APKPure Mobile Version API
      4. APKMirror (busca + versão exata)
      5. Uptodown Mobile API
      6. Aptoide API (TRUSTED)
      7. Appteka API
      8. F-Droid API
      9. GitHub Releases (se github_repo configurado)
     10. APKPure Direct Fallback (somente quando target_version é None)
    """
    # 1. URL customizada em apps.json
    if custom_url:
        host = _host_of(custom_url)
        if _is_host(host, "apkmirror.com"):
            res = try_download_from_apkmirror(
                session, package_name, target_version, dest_stem, abi=abi, direct_url=custom_url
            )
            if res is not None:
                return res
        elif _github_repo_from_url(custom_url) and not _is_direct_archive_url(custom_url):
            res = try_download_from_github_releases(
                session,
                _github_repo_from_url(custom_url) or "",
                package_name,
                target_version,
                dest_stem,
                abi=abi,
                github_token=github_token,
            )
            if res is not None:
                return res
        else:
            try:
                ext = _ext_from_headers_or_url(custom_url, default_ext=".apk")
                log.info("Baixando APK via download_url customizada: %s", custom_url)
                return _stream_download(
                    session,
                    custom_url,
                    Path(f"{dest_stem}{ext}"),
                    headers={"User-Agent": BROWSER_UA},
                    dest_stem_for_auto_ext=dest_stem,
                    default_ext=ext,
                )
            except Exception as exc:
                log.warning("download_url customizada falhou para %s: %s", package_name, exc)

    # 2. Morphe Resolver API (frequentemente já aponta direto para a página exata do APKMirror)
    res = try_download_from_morphe_resolver(
        session,
        package_name,
        target_version,
        abi,
        dest_stem,
        github_token=github_token,
    )
    if res is not None:
        return res

    # 3. APKPure Mobile Version API
    res = try_download_from_apkpure_api(session, package_name, target_version, dest_stem, abi=abi)
    if res is not None:
        return res

    # 4. APKMirror (busca + página do app + versão exata)
    res = try_download_from_apkmirror(
        session,
        package_name,
        target_version,
        dest_stem,
        abi=abi,
        app_name=app_name,
    )
    if res is not None:
        return res

    # 5. Uptodown Mobile API
    res = try_download_from_uptodown_api(session, package_name, target_version, dest_stem)
    if res is not None:
        return res

    # 6. Aptoide API (TRUSTED)
    res = try_download_from_aptoide(session, package_name, target_version, dest_stem)
    if res is not None:
        return res

    # 7. Appteka API
    res = try_download_from_appteka(session, package_name, target_version, dest_stem)
    if res is not None:
        return res

    # 8. F-Droid API
    res = try_download_from_fdroid(session, package_name, target_version, dest_stem)
    if res is not None:
        return res

    # 9. GitHub Releases (quando configurado em apps.json)
    if github_repo:
        res = try_download_from_github_releases(
            session,
            github_repo,
            package_name,
            target_version,
            dest_stem,
            abi=abi,
            github_token=github_token,
        )
        if res is not None:
            return res

    # 10. APKPure Direct Fallback (somente sem versão específica)
    if not target_version:
        res = try_download_from_apkpure_direct(session, package_name, dest_stem)
        if res is not None:
            return res

    return None
