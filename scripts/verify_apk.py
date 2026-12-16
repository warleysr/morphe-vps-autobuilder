#!/usr/bin/env python3
"""
Validador de assinatura criptográfica (SHA-256 do certificado) para APKs e split archives
(.apk, .apkm, .xapk, .apks) antes de aplicar patches.

Uso standalone:
  python3 verify_apk.py /caminho/app.apk
  python3 verify_apk.py /caminho/app.apkm --expected <sha256_hex>
"""

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import List, Set

SPLIT_EXTENSIONS = {".apkm", ".xapk", ".apks", ".zip"}
SHA256_RE = re.compile(r"SHA-256\s+digest:\s*([0-9a-fA-F:]+)", re.IGNORECASE)
KEYTOOL_SHA256_RE = re.compile(r"SHA256:\s*([0-9a-fA-F:]+)", re.IGNORECASE)


def normalize_hex(value: str) -> str:
    return value.replace(":", "").strip().lower()


def _extract_representative_apk(archive_path: Path, tmp_dir: Path) -> Path:
    """Extrai base.apk (ou o maior .apk) de um split archive (.apkm/.xapk/.apks)."""
    with zipfile.ZipFile(archive_path, "r") as zf:
        apk_entries = [
            info for info in zf.infolist()
            if not info.is_dir() and info.filename.lower().endswith(".apk")
        ]
        if not apk_entries:
            raise ValueError(f"Nenhum arquivo .apk encontrado dentro de {archive_path.name}")

        # Prioriza base.apk; caso contrário pega o maior .apk (normalmente o base)
        base_entry = next(
            (e for e in apk_entries if Path(e.filename).name.lower() == "base.apk"),
            max(apk_entries, key=lambda e: e.file_size),
        )
        target = tmp_dir / "base.apk"
        with zf.open(base_entry) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
        return target


def _certs_via_apksigner(apk_path: Path) -> Set[str]:
    proc = subprocess.run(
        ["apksigner", "verify", "--print-certs", str(apk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"apksigner falhou ao verificar {apk_path.name}: {(proc.stderr or proc.stdout).strip()}"
        )
    return {normalize_hex(m.group(1)) for m in SHA256_RE.finditer(proc.stdout)}


def _certs_via_keytool(apk_path: Path) -> Set[str]:
    proc = subprocess.run(
        ["keytool", "-printcert", "-jarfile", str(apk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"keytool falhou ao ler certificados de {apk_path.name}: {(proc.stderr or proc.stdout).strip()}"
        )
    return {normalize_hex(m.group(1)) for m in KEYTOOL_SHA256_RE.finditer(proc.stdout)}


def get_cert_sha256_hashes(file_path: Path) -> Set[str]:
    """Retorna o conjunto de fingerprints SHA-256 (lowercase hex) do APK ou split archive."""
    if not file_path.is_file():
        raise FileNotFoundError(f"Arquivo não encontrado: {file_path}")

    with tempfile.TemporaryDirectory(prefix="morphe-verify-") as tmp:
        if file_path.suffix.lower() in SPLIT_EXTENSIONS:
            apk_to_check = _extract_representative_apk(file_path, Path(tmp))
        else:
            apk_to_check = file_path

        if shutil.which("apksigner"):
            hashes = _certs_via_apksigner(apk_to_check)
        elif shutil.which("keytool"):
            hashes = _certs_via_keytool(apk_to_check)
        else:
            raise RuntimeError("Nem 'apksigner' nem 'keytool' encontrados no PATH.")

        if not hashes:
            raise RuntimeError(f"Nenhum certificado SHA-256 encontrado em {file_path.name}")
        return hashes


def verify_apk_signature(file_path: Path, allowed_sha256: List[str]) -> bool:
    """
    Valida se o APK possui assinatura correspondente a pelo menos um SHA-256 em allowed_sha256.
    Se allowed_sha256 estiver vazio, apenas verifica se o arquivo tem assinatura válida.
    """
    actual = get_cert_sha256_hashes(file_path)
    if not allowed_sha256:
        return True
    expected = {normalize_hex(h) for h in allowed_sha256 if h.strip()}
    return bool(actual & expected)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verifica assinatura SHA-256 de APK/APKM/XAPK")
    parser.add_argument("apk", type=Path, help="Caminho para o arquivo .apk/.apkm/.xapk/.apks")
    parser.add_argument(
        "--expected",
        action="append",
        default=[],
        help="SHA-256 esperado (pode ser repetido)",
    )
    args = parser.parse_args()

    try:
        hashes = get_cert_sha256_hashes(args.apk)
    except Exception as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2

    for h in sorted(hashes):
        print(f"CERT_SHA256={h}")

    if args.expected:
        expected = {normalize_hex(h) for h in args.expected}
        if not (hashes & expected):
            print(
                f"FALHA: assinatura não confere! Esperado: {sorted(expected)} | Obtido: {sorted(hashes)}",
                file=sys.stderr,
            )
            return 1
        print("OK: assinatura verificada com sucesso.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
