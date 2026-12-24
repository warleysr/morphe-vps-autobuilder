# Phone Relay sob demanda (`ntfy` + Celular → VPS)

Quando o APKMirror bloqueia o IP de datacenter da VPS com `HTTP 403` e a versão solicitada (ex.: versões experimentais recém-lançadas) ainda não está no APKPure/Uptodown, o **Phone Relay** resolve o problema automaticamente sem precisar deixar VPN ou proxy aberto 24/7 no celular:

```mermaid
sequenceDiagram
    participant VPS as VPS (run_pipeline.py)
    participant Ntfy as ntfy.sh (FCM Push)
    participant Phone as Celular (MacroDroid/Tasker + Termux)
    participant API as VPS (POST /api/relay/upload)

    VPS->>VPS: Tenta todas as fontes (APKMirror dá 403)
    VPS->>Ntfy: Publica JSON need_stock_apk
    Ntfy-->>Phone: Push FCM acorda o celular em standby
    Phone->>Phone: phone_relay.py baixa o APK (IP residencial/4G)
    Phone->>API: POST APK + Bearer Token
    API->>API: Valida SHA-256 do certificado e dispara rebuild
```

---

## 1. Configuração na VPS

1. Gere um token secreto forte na VPS:
   ```bash
   openssl rand -hex 32
   ```
2. Adicione no `.env` da VPS:
   ```env
   PHONE_RELAY_NTFY_URL=https://ntfy.sh/morphe-relay-SEU-SEGREDO-LONGO
   PHONE_RELAY_TOKEN=cole-o-token-gerado-acima
   PUBLIC_BASE_URL=https://seu-dominio-ou-ip
   ```
3. Se você usa `basic_auth` no `Caddyfile`, descomente o bloco `@not_relay` no `Caddyfile` para que `/api/relay/*` use apenas o Bearer Token próprio.
4. Reconstrua e suba o container:
   ```bash
   git pull
   docker compose up -d --build
   ```

---

## 2. Configuração no Celular (sob demanda, zero bateria em standby)

### Passo A — Instalar scripts no Termux
Instale **Termux** e **Termux:Tasker** (ambos pelo F-Droid / GitHub) e rode no Termux:

```bash
pkg update && pkg install -y python
pip install requests

mkdir -p ~/.termux/tasker
curl -fsSL https://raw.githubusercontent.com/warleysr/morphe-vps-autobuilder/main/scripts/apk_downloader.py -o ~/.termux/tasker/apk_downloader.py
curl -fsSL https://raw.githubusercontent.com/warleysr/morphe-vps-autobuilder/main/scripts/phone_relay.py -o ~/.termux/tasker/phone_relay.py
```

Crie o wrapper `~/.termux/tasker/morphe-relay.sh` com o seu token:

```bash
#!/data/data/com.termux/files/usr/bin/bash
export PHONE_RELAY_TOKEN="cole-o-mesmo-token-da-vps"
export PUBLIC_BASE_URL="https://seu-dominio-ou-ip"
exec python3 ~/.termux/tasker/phone_relay.py --event-json "$1" >> ~/morphe-relay.log 2>&1
```

Dê permissão de execução e libere acesso externo do Termux:
```bash
chmod +x ~/.termux/tasker/morphe-relay.sh
mkdir -p ~/.termux
echo "allow-external-apps = true" >> ~/.termux/termux.properties
termux-reload-settings
```

### Passo B — Acionar automaticamente pelo push do `ntfy`
1. Instale o app **ntfy** no celular (Play Store ou F-Droid) e inscreva-se no tópico `morphe-relay-SEU-SEGREDO-LONGO` (pode silenciar a notificação para não apitar de madrugada).
2. No **MacroDroid** (ou **Tasker**):
   - **Gatilho:** Notificação recebida do app `ntfy` cujo título contém `Morphe Relay:`.
   - **Ação:** Plugin **Termux:Tasker** → Executable: `morphe-relay.sh` → Arguments: `{not_text}` (no MacroDroid) ou `%evtprm3` (no Tasker) → marcar *Execute in background*.
3. Desative a otimização de bateria (**Sem restrições**) para **ntfy**, **MacroDroid/Tasker** e **Termux**.

> **Pronto!** O celular fica 100% em standby normal, sem VPN nem proxy ligado. Quando a VPS precisar de um APK bloqueado, o push FCM do `ntfy` acorda o macro, o Termux baixa o APK no IP do celular, envia para `/api/relay/upload` e apaga o temporário — e a VPS valida o SHA-256 e gera o APK patcheado automaticamente.

---

## Alternativa sem MacroDroid/Tasker (apenas Termux)

Se preferir deixar rodando direto no Termux (ex.: em um celular reserva ligado na tomada):

```bash
export PHONE_RELAY_NTFY_URL="https://ntfy.sh/morphe-relay-SEU-SEGREDO-LONGO"
export PHONE_RELAY_TOKEN="cole-o-mesmo-token-da-vps"
export PUBLIC_BASE_URL="https://seu-dominio-ou-ip"
termux-wake-lock
python3 ~/.termux/tasker/phone_relay.py --listen
```
