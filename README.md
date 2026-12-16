# Morphe VPS Autobuilder — Guia Completo (VPS Linux + Interface Web + Android)

Este projeto executa o patching automático dos seus apps com o **`morphe-desktop` CLI** toda madrugada em uma **VPS Linux** isolada via Docker, valida a assinatura SHA-256 do APK original antes de aplicar qualquer patch, assina o resultado com a **sua keystore privada**, oferece uma **Interface Web completa** para configurar apps/patches/histórico e publica os APKs prontos para o **Obtainium** atualizar silenciosamente no seu celular.

---

## O que a Interface Web oferece

Acessando a URL da sua VPS (via Tailscale ou HTTPS + Basic Auth), você tem:
- **Visão Geral**: status de cada app, botão **"Executar Agora"** (todos os apps ou 1 app específico), link direto do APK, botão **"Copiar URL Obtainium"** e **log ao vivo**.
- **Apps & Patches**: adicionar, editar, ativar/desativar e remover apps; **seletor visual de patches** (consulta diretamente o `morphe-desktop list-patches` dos bundles `.mpp` para marcar/desmarcar patches sem digitar nomes na mão); edição de opções JSON e fixação de certificados SHA-256.
- **Bundles & APKs Stock**: adicionar repositórios extras de bundles `.mpp`, fazer **upload de APKs stock** pelo navegador e clicar em **"Ler SHA-256"** para inspecionar e copiar o certificado oficial.
- **Histórico & Logs**: lista das últimas 50 execuções (cron ou manuais), duração, status por app e visualizador do log completo de cada execução.

---

## Arquitetura do Fluxo

1. **03:00 (VPS — container `morphe-builder`)**:
   - Baixa automaticamente a última versão do `morphe-desktop` CLI e dos bundles `.mpp` configurados em `config/apps.json`.
   - Descobre a versão recomendada do app (`list-versions`).
   - Checa `data/state.json` (se não houve mudança de bundle/versão, não recompila).
   - Baixa o APK original (ou reutiliza o cache em `data/stock-apks/`) e **valida o SHA-256 do certificado** via `apksigner`. Se divergir, aborta e descarta o arquivo.
   - Aplica os patches, remove bibliotecas de arquiteturas não usadas (`--striplibs arm64-v8a`), assina com sua keystore e publica atomicamente em `output/apps/<id>/`.
   - Salva histórico em `data/history.json`, logs em `data/logs/` e gera `output/apps/<id>/index.html` (compatível com **Obtainium**).
2. **Madrugada / Manhã (Celular — `Obtainium` + `Shizuku` / `Root` / Android 12+)**:
   - O Obtainium acessa a URL privada da sua VPS (`/apps/<id>/`), detecta o novo APK e instala silenciosamente em segundo plano.

---

## Parte 1: Preparar a VPS Linux

### Requisitos mínimos
- **OS**: Ubuntu 22.04 / 24.04 ou Debian 12 (x86_64 ou ARM64).
- **RAM**: 2 GB (se a VPS tiver 1 GB, crie 2 GB de swap antes).
- **Disco**: 10 GB livres.
- **Docker** + **Docker Compose v2**.

### 1.1 Instalar Docker na VPS (se ainda não tiver)

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker "$USER"
# Saia e entre novamente no SSH para aplicar o grupo docker
```

*(Opcional — se sua VPS tiver menos de 2 GB de RAM, adicione swap de 2 GB)*:
```bash
sudo fallocate -l 2G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

### 1.2 Clonar este repositório na VPS

```bash
git clone https://github.com/warleysr/morphe-vps-autobuilder.git
cd morphe-vps-autobuilder
```

### 1.3 Configurar a Keystore de assinatura (IMPORTANTE)

Você tem duas opções:

- **Opção A (Recomendada se já usa o Morphe Manager no celular)** — mantém a mesma assinatura para atualizar os apps **sem desinstalar e sem perder login/dados**:
  1. No Morphe Manager: **Settings → Advanced → Export Keystore**.
  2. Copie o arquivo exportado para a VPS em `./secrets/morphe.jks` (ou `morphe.p12`) e ajuste permissão:
     ```bash
     mkdir -p secrets && chmod 700 secrets
     # após copiar o arquivo via scp:
     chmod 600 secrets/morphe.jks
     ```
- **Opção B (Gerar uma keystore nova exclusiva para a VPS)**:
  ```bash
  ./scripts/generate_keystore.sh
  ```
  > **Faça backup da pasta `secrets/` em local seguro fora da VPS!** Se perder a keystore, precisará reinstalar os apps no celular.

### 1.4 Configurar `.env` e `config/apps.json`

```bash
cp .env.example .env
chmod 600 .env
nano .env
```

Preencha no `.env`:
- `TZ=America/Sao_Paulo`
- `CRON_SCHEDULE=0 3 * * *` (todo dia às 03:00)
- `KEYSTORE_FILE=/keys/morphe.jks` (ou o nome do arquivo que você colocou em `./secrets/`)
- `KEYSTORE_PASSWORD`, `KEYSTORE_ALIAS` (padrão `Morphe`) e `KEYSTORE_ENTRY_PASSWORD`
- *(Opcional)* `NOTIFY_WEBHOOK_URL=https://ntfy.sh/seu-topico-privado` para receber push quando sair build novo ou erro.

Revise `config/apps.json` para habilitar/desabilitar apps (`"enabled": true/false`), adicionar patches extras em `enable_patches` / `disable_patches` ou ajustar `striplibs` (`arm64-v8a` para praticamente todo Android moderno).

> **Dica de segurança para novos apps**: para descobrir o `allowed_cert_sha256` oficial de um APK confiável antes de fixá-lo no `apps.json`, rode:
> ```bash
> docker compose run --rm --entrypoint python3 morphe-builder /app/scripts/verify_apk.py /data/stock-apks/seu-app.apk
> ```

### 1.5 Subir os containers e testar o primeiro build

```bash
mkdir -p data output
docker compose up -d --build
```

Dispare uma execução imediata para validar tudo sem esperar às 03:00:
```bash
docker compose exec morphe-builder python3 /app/scripts/run_pipeline.py
```

Acompanhe os logs:
```bash
docker compose logs -f morphe-builder
```

Se algum mirror bloquear o download automático de um APK específico, basta baixar o APK original uma vez e colocá-lo em `./data/stock-apks/<package>-<versao>.apk` — o pipeline o encontrará automaticamente no cache e validará sua assinatura SHA-256.

---

## Parte 2: Colocar Online com Segurança

Escolha **UMA** das duas opções abaixo.

### Opção A (Recomendada): Tailscale Serve — Zero portas abertas na internet

Com Tailscale, sua VPS **não precisa abrir portas 80/443 no firewall** e ganha HTTPS válido (`*.ts.net`) acessível **somente pelos seus dispositivos**.

1. Instale o Tailscale na VPS e faça login:
   ```bash
   curl -fsSL https://tailscale.com/install.sh | sh
   sudo tailscale up
   ```
2. Ative **MagicDNS** e **HTTPS Certificates** no painel do Tailscale (`https://login.tailscale.com/admin/dns`).
3. Exponha o Caddy local (`127.0.0.1:8080`) apenas para a sua rede Tailscale:
   ```bash
   sudo tailscale serve --bg http://127.0.0.1:8080
   ```
4. O comando imprimirá sua URL privada HTTPS, por exemplo:
   ```
   https://morphe-vps.tail12345.ts.net/
   ```
5. Acesse essa URL no navegador do celular (com o Tailscale ligado) para ver o painel de status!

### Opção B: Domínio Público com HTTPS + Basic Auth obrigatório

Se preferir acessar sem VPN usando um domínio próprio (ex.: `apks.seudominio.com`):

1. Crie um registro DNS tipo `A` apontando `apks.seudominio.com` para o IP da VPS.
2. Gere o hash bcrypt da senha de acesso:
   ```bash
   docker run --rm caddy:2-alpine caddy hash-password --plaintext 'SUA_SENHA_FORTE'
   ```
3. Adicione no `.env`:
   ```env
   BASIC_AUTH_USER=morphe
   BASIC_AUTH_HASH=$2a$14$...cole_o_hash_aqui...
   ```
4. Edite o `Caddyfile`: troque `:8080` por `apks.seudominio.com` e descomente o bloco `basic_auth { ... }`.
5. Edite o `docker-compose.yml` no serviço `morphe-server`: troque `ports` para `"80:80"` e `"443:443"`.
6. Libere apenas SSH, HTTP e HTTPS no firewall da VPS:
   ```bash
   sudo ufw allow 22/tcp
   sudo ufw allow 80/tcp
   sudo ufw allow 443/tcp
   sudo ufw enable
   ```
7. Reinicie o Caddy:
   ```bash
   docker compose up -d morphe-server
   ```

---

## Parte 3: Setup no Celular Android (Instalação Automática)

### 3.1 Pré-requisitos no celular
1. **MicroG-RE / GmsCore** instalado (se usar YouTube / YouTube Music sem Root).
2. **Tailscale** instalado e conectado (se escolheu a Opção A).
3. **Obtainium** instalado ([GitHub Releases](https://github.com/ImranR98/Obtainium/releases)).
4. **Para instalação 100% silenciosa em segundo plano** (escolha um):
   - **Shizuku** (ou **Shizuku+** que reinicia sozinho após reboot) — funciona sem root via Depuração Wi-Fi.
   - **Root** (Magisk / KernelSU).
   - **Android 12+ sem Root/Shizuku**: se o primeiro APK for instalado **pelo próprio Obtainium**, o Android 12+ pode permitir atualizações silenciosas (`Update Owner`), embora o Shizuku seja muito mais confiável.

### 3.2 Configurar o Obtainium para atualização automática
1. Abra o **Obtainium** → **Configurações**:
   - **Intervalo de verificação em segundo plano**: ex. `6 horas` ou `12 horas`.
   - **Verificar atualizações apenas no Wi-Fi**: **Ativado**.
   - **Usar Shizuku para instalar atualizações**: **Ativado** (autorize o Obtainium dentro do app Shizuku).
   - **Instalações silenciosas em segundo plano (Background updates)**: **Ativado**.
   - Desative a **Otimização de Bateria** do Android para o **Obtainium** (e para o **Tailscale**, se usar).

### 3.3 Adicionar cada app no Obtainium
Para cada app publicado no seu painel (ex.: YouTube):
1. No Obtainium, toque em **Adicionar App**.
2. Em **URL da Fonte**, cole a URL específica do app:
   - Tailscale: `https://morphe-vps.tail12345.ts.net/apps/youtube/`
   - Domínio público: `https://apks.seudominio.com/apps/youtube/`
3. Em **Substituir Fonte (Override Source)**, selecione **HTML**.
4. *(Apenas se usar Opção B com Basic Auth)*: em **Cabeçalhos da Requisição (Request Headers)**, adicione:
   - `Authorization: Basic <base64 de usuario:senha>`
5. Ative **Atualizar automaticamente em segundo plano (Enable Background Updates)** para este app.
6. Toque em **Adicionar** e depois em **Instalar** na primeira vez.

> A partir daí, toda madrugada às **03:00** a VPS verifica se há novos patches/versões, gera e assina o APK novo, e nas horas seguintes o **Obtainium** baixa e instala silenciosamente no seu celular!

---

## Comandos Úteis de Manutenção

```bash
# Forçar rebuild de todos os apps (ignorando cache/circuit breaker)
docker compose exec morphe-builder python3 /app/scripts/run_pipeline.py --force

# Rodar apenas 1 app específico
docker compose exec morphe-builder python3 /app/scripts/run_pipeline.py --app youtube --force

# Ver status atual em JSON
cat output/manifest.json

# Ver logs do cron e dos builds
docker compose logs -n 100 morphe-builder
```
