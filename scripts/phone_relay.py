#!/usr/bin/env python3
"""
Morphe Phone Relay — Executa no celular (Termux / Tasker / MacroDroid) para baixar
APKs stock pelo IP residencial/4G quando a VPS sofrer bloqueio (ex.: HTTP 403 no APKMirror)
e enviá-los automaticamente via POST para POST /api/relay/upload na VPS.

Modos de uso:
  1. Sob demanda (recomendado — zero bateria em standby, via ntfy + MacroDroid/Tasker + Termux:Tasker):
       python3 phone_relay.py --event-json '{"event":"need_stock_apk", ...}'

  2. Listener contínuo no Termux (streaming JSON do tópico ntfy):
       python3 phone_relay.py --listen

Variáveis de ambiente (ou argumentos CLI):
  PHONE_RELAY_NTFY_URL  URL do tópico ntfy (ex.: https://ntfy.sh/morphe-relay-segredo)
  PHONE_RELAY_TOKEN     Mesmo token Bearer configurado no .env da VPS
  PUBLIC_BASE_URL       URL pública da VPS (fallback se o evento não trouxer upload_url)
"""

import argparse
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional

import requests

# Permite importar apk_downloader.py da mesma pasta
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from apk_downloader import download_stock_apk

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("morphe-phone-relay")


def upload_to_vps(
    session: requests.Session,
    apk_path: Path,
    upload_url: str,
    token: str,
    app_id: Optional[str],
    expected_filename: Optional[str] = None,
) -> Dict[str, Any]:
    """Envia o APK em streaming (baixo uso de RAM) para POST /api/relay/upload na VPS."""
    # Preserva a extensão real baixada (.apk / .apkm / .xapk / .apks)
    if expected_filename:
        stem = Path(expected_filename).stem
        filename = f"{stem}{apk_path.suffix.lower()}"
    else:
        filename = apk_path.name

    size_bytes = apk_path.stat().st_size
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Filename": filename,
        "X-Auto-Build": "1",
        "Content-Type": "application/octet-stream",
        "Content-Length": str(size_bytes),
    }
    if app_id:
        headers["X-App-Id"] = app_id

    log.info("Enviando %s (%.1f MB) para %s...", filename, size_bytes / (1024 * 1024), upload_url)
    with open(apk_path, "rb") as fh:
        resp = session.post(upload_url, data=fh, headers=headers, timeout=600)
    if resp.status_code >= 400:
        raise RuntimeError(f"VPS retornou HTTP {resp.status_code}: {resp.text[:300]}")
    data = resp.json()
    log.info("Upload concluído com sucesso! Resposta da VPS: %s", json.dumps(data, ensure_ascii=False))
    return data


def handle_event(
    event: Dict[str, Any],
    token: str,
    default_base_url: str = "",
    dry_run: bool = False,
) -> bool:
    if event.get("event") != "need_stock_apk":
        log.debug("Ignorando evento desconhecido: %s", event.get("event"))
        return False

    package = str(event.get("package") or "").strip()
    version = str(event.get("version") or "").strip() or None
    abi = str(event.get("abi") or "arm64-v8a").strip()
    app_id = str(event.get("app_id") or "").strip() or None
    app_name = str(event.get("app_name") or app_id or package).strip()
    resolver_url = str(event.get("resolver_url") or "").strip() or None
    filename = str(event.get("filename") or "").strip() or None

    upload_url = str(event.get("upload_url") or "").strip()
    if not upload_url and default_base_url:
        upload_url = f"{default_base_url.rstrip('/')}/api/relay/upload"

    if not package:
        raise ValueError("Evento sem campo 'package'")
    if not upload_url and not dry_run:
        raise ValueError("Evento sem 'upload_url' e PUBLIC_BASE_URL não definida")
    if not token and not dry_run:
        raise ValueError("PHONE_RELAY_TOKEN não definido")

    log.info("=== Processando pedido do Phone Relay: %s (%s v%s) ===", app_id or package, package, version or "latest")
    session = requests.Session()

    with tempfile.TemporaryDirectory(prefix="morphe-relay-") as tmp_dir:
        stem_ver = version or "latest"
        dest_stem = Path(tmp_dir) / f"{package}-{stem_ver}"

        apk_path = download_stock_apk(
            session=session,
            package_name=package,
            target_version=version,
            abi=abi,
            dest_stem=dest_stem,
            app_name=app_name,
            custom_url=resolver_url,
        )
        if apk_path is None:
            log.error("Não foi possível baixar %s v%s mesmo pelo celular.", package, version or "latest")
            return False

        if dry_run:
            log.info("[DRY-RUN] APK baixado em %s (%.1f MB); upload pulado.", apk_path.name, apk_path.stat().st_size / (1024 * 1024))
            return True

        upload_to_vps(
            session=session,
            apk_path=apk_path,
            upload_url=upload_url,
            token=token,
            app_id=app_id,
            expected_filename=filename,
        )
        return True


def poll_ntfy_latest(
    ntfy_url: str,
    token: str,
    default_base_url: str = "",
    since: str = "15m",
    state_file: Path = Path.home() / ".morphe-relay-last-id",
    dry_run: bool = False,
) -> bool:
    """
    Busca a mensagem mais recente de `need_stock_apk` no tópico ntfy (poll=1)
    e processa se ainda não tiver sido tratada. Ideal para MacroDroid Send Intent
    sem precisar passar argumentos.
    """
    poll_url = f"{ntfy_url.rstrip('/')}/json?poll=1&since={since}"
    log.info("Consultando última mensagem no ntfy (%s)...", poll_url)
    session = requests.Session()
    resp = session.get(poll_url, timeout=20)
    resp.raise_for_status()

    last_seen = state_file.read_text(encoding="utf-8").strip() if state_file.is_file() else ""
    latest_id = ""
    latest_payload: Optional[Dict[str, Any]] = None

    for raw_line in resp.text.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            envelope = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if envelope.get("event") != "message":
            continue
        msg_text = str(envelope.get("message") or "").strip()
        if not msg_text.startswith("{"):
            continue
        try:
            payload = json.loads(msg_text)
        except json.JSONDecodeError:
            continue
        if payload.get("event") == "need_stock_apk":
            latest_id = str(envelope.get("id") or "")
            latest_payload = payload

    if latest_payload is None:
        log.info("Nenhum pedido need_stock_apk recente nos últimos %s.", since)
        return False

    if latest_id and latest_id == last_seen:
        log.info("Mensagem %s já foi processada anteriormente; ignorando.", latest_id)
        return True

    ok = handle_event(latest_payload, token=token, default_base_url=default_base_url, dry_run=dry_run)
    if ok and latest_id:
        state_file.write_text(latest_id, encoding="utf-8")
    return ok


def listen_ntfy(ntfy_url: str, token: str, default_base_url: str = "") -> None:
    stream_url = ntfy_url.rstrip("/") + "/json"
    log.info("Escutando tópico ntfy em streaming: %s", stream_url)
    session = requests.Session()

    while True:
        try:
            with session.get(stream_url, stream=True, timeout=(15, 90)) as resp:
                resp.raise_for_status()
                for raw_line in resp.iter_lines(decode_unicode=True):
                    if not raw_line:
                        continue
                    try:
                        envelope = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    if envelope.get("event") != "message":
                        continue
                    msg_text = str(envelope.get("message") or "").strip()
                    if not msg_text.startswith("{"):
                        continue
                    try:
                        payload = json.loads(msg_text)
                    except json.JSONDecodeError:
                        continue
                    try:
                        handle_event(payload, token=token, default_base_url=default_base_url)
                    except Exception as exc:
                        log.error("Falha ao processar evento do relay: %s", exc)
        except KeyboardInterrupt:
            log.info("Encerrando listener.")
            return
        except Exception as exc:
            log.warning("Conexão com ntfy interrompida (%s). Reconectando em 10s...", exc)
            time.sleep(10)


def main() -> int:
    parser = argparse.ArgumentParser(description="Morphe Phone Relay (Termux / Tasker / MacroDroid)")
    parser.add_argument("--event-json", type=str, default=None, help="JSON do evento recebido do ntfy")
    parser.add_argument("--event-file", type=Path, default=None, help="Arquivo contendo o JSON do evento")
    parser.add_argument("--poll", action="store_true", help="Busca a última mensagem recente do tópico ntfy e encerra (ideal para MacroDroid Send Intent)")
    parser.add_argument("--since", type=str, default="15m", help="Janela de busca do --poll (padrão: 15m)")
    parser.add_argument("--listen", action="store_true", help="Escuta o tópico ntfy continuamente")
    parser.add_argument("--ntfy-url", type=str, default=os.environ.get("PHONE_RELAY_NTFY_URL", "").strip())
    parser.add_argument("--token", type=str, default=os.environ.get("PHONE_RELAY_TOKEN", "").strip())
    parser.add_argument("--base-url", type=str, default=os.environ.get("PUBLIC_BASE_URL", "").strip())
    parser.add_argument("--dry-run", action="store_true", help="Apenas baixa o APK sem enviar para a VPS")
    args = parser.parse_args()

    if args.listen:
        if not args.ntfy_url:
            log.error("Informe --ntfy-url ou defina PHONE_RELAY_NTFY_URL")
            return 2
        listen_ntfy(args.ntfy_url, token=args.token, default_base_url=args.base_url)
        return 0

    if args.poll:
        if not args.ntfy_url:
            log.error("Informe --ntfy-url ou defina PHONE_RELAY_NTFY_URL")
            return 2
        ok = poll_ntfy_latest(
            args.ntfy_url,
            token=args.token,
            default_base_url=args.base_url,
            since=args.since,
            dry_run=args.dry_run,
        )
        return 0 if ok else 1

    raw_json = args.event_json
    if args.event_file:
        raw_json = args.event_file.read_text(encoding="utf-8")
    if not raw_json and not sys.stdin.isatty():
        raw_json = sys.stdin.read().strip()

    if not raw_json:
        parser.print_help()
        return 2

    payload = json.loads(raw_json)
    # Permite passar tanto o payload direto quanto o envelope completo do ntfy
    if payload.get("event") == "message" and isinstance(payload.get("message"), str):
        payload = json.loads(payload["message"])

    ok = handle_event(payload, token=args.token, default_base_url=args.base_url, dry_run=args.dry_run)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
