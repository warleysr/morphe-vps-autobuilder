#!/usr/bin/env bash
set -euo pipefail

# Gera uma keystore PKCS12 dedicada (RSA 4096 bits) em ./secrets/morphe.jks
# com permissão restrita 600 para uso no Morphe VPS Autobuilder.

SECRETS_DIR="$(cd "$(dirname "$0")/.." && pwd)/secrets"
KEYSTORE_PATH="${SECRETS_DIR}/morphe.jks"
ALIAS="${1:-Morphe}"

mkdir -p "${SECRETS_DIR}"
chmod 700 "${SECRETS_DIR}"

if [[ -f "${KEYSTORE_PATH}" ]]; then
  echo "ERRO: Já existe uma keystore em ${KEYSTORE_PATH}. Remova ou faça backup antes."
  exit 1
fi

read -r -s -p "Digite a senha forte para a keystore: " PASS1
echo
read -r -s -p "Confirme a senha: " PASS2
echo

if [[ -z "${PASS1}" || "${PASS1}" != "${PASS2}" ]]; then
  echo "ERRO: Senhas vazias ou não conferem."
  exit 1
fi

if command -v keytool >/dev/null 2>&1; then
  keytool -genkeypair -v \
    -keystore "${KEYSTORE_PATH}" \
    -storetype PKCS12 \
    -alias "${ALIAS}" \
    -keyalg RSA \
    -keysize 4096 \
    -validity 10000 \
    -storepass "${PASS1}" \
    -keypass "${PASS1}" \
    -dname "CN=Morphe Personal Builder, O=Personal, C=BR"
else
  docker run --rm -v "${SECRETS_DIR}:/keys" eclipse-temurin:21-jre-noble \
    keytool -genkeypair -v \
      -keystore /keys/morphe.jks \
      -storetype PKCS12 \
      -alias "${ALIAS}" \
      -keyalg RSA \
      -keysize 4096 \
      -validity 10000 \
      -storepass "${PASS1}" \
      -keypass "${PASS1}" \
      -dname "CN=Morphe Personal Builder, O=Personal, C=BR"
fi

chmod 600 "${KEYSTORE_PATH}"
echo
echo "Keystore criada com sucesso em: ${KEYSTORE_PATH} (chmod 600)"
echo "Configure KEYSTORE_PASSWORD e KEYSTORE_ENTRY_PASSWORD no seu arquivo .env."
echo "IMPORTANTE: Faça backup seguro dessa keystore fora da VPS!"
