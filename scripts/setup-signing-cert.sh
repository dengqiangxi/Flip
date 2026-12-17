#!/usr/bin/env bash
set -euo pipefail

# Creates a stable, 10-year self-signed macOS Code Signing certificate in the user's
# login Keychain so every rebuilt `flip.app` keeps the EXACT same Designated Requirement
# and macOS Keychain ACL never re-prompts after rebuilds (PRODUCT_DESIGN.md §7.8).

CERT_NAME="${FLIP_SIGNING_IDENTITY:-Flip Code Signing}"
KEYCHAIN="${HOME}/Library/Keychains/login.keychain-db"

if security find-identity -v -p codesigning "$KEYCHAIN" 2>/dev/null | grep -Fq "\"${CERT_NAME}\""; then
  echo "[flip] Fixed signing identity already exists in login Keychain:"
  security find-identity -v -p codesigning "$KEYCHAIN" | grep -F "\"${CERT_NAME}\""
  exit 0
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

OPENSSL_CFG="${TMP_DIR}/codesign.cnf"
cat > "$OPENSSL_CFG" <<EOF
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_codesign
prompt = no

[req_distinguished_name]
CN = ${CERT_NAME}
O = flip
OU = Local Release Signing

[v3_codesign]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
EOF

KEY_FILE="${TMP_DIR}/flip.key"
CRT_FILE="${TMP_DIR}/flip.crt"
P12_FILE="${TMP_DIR}/flip.p12"
P12_PASS="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)"

echo "[flip] Generating 10-year self-signed Code Signing certificate: ${CERT_NAME}"
/usr/bin/openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -keyout "$KEY_FILE" \
  -out "$CRT_FILE" \
  -config "$OPENSSL_CFG" \
  2>/dev/null

/usr/bin/openssl pkcs12 -export -legacy \
  -inkey "$KEY_FILE" \
  -in "$CRT_FILE" \
  -out "$P12_FILE" \
  -passout "pass:${P12_PASS}" \
  -name "$CERT_NAME" 2>/dev/null || \
/usr/bin/openssl pkcs12 -export \
  -inkey "$KEY_FILE" \
  -in "$CRT_FILE" \
  -out "$P12_FILE" \
  -passout "pass:${P12_PASS}" \
  -name "$CERT_NAME"

echo "[flip] Importing certificate into login Keychain (${KEYCHAIN})..."
security import "$P12_FILE" \
  -k "$KEYCHAIN" \
  -P "$P12_PASS" \
  -T /usr/bin/codesign \
  -T /usr/bin/security

echo "[flip] Marking certificate trusted for macOS Code Signing (may prompt macOS authentication once)..."
if ! security add-trusted-cert -r trustRoot -p codeSign -k "$KEYCHAIN" "$CRT_FILE"; then
  echo "[flip] Warning: could not automatically set codeSign trust (headless or canceled)."
  echo "[flip] You can trust '${CERT_NAME}' manually in Keychain Access -> Login -> Certificates -> Trust -> Code Signing: Always Trust."
fi

echo "[flip] Available code-signing identities:"
security find-identity -v -p codesigning "$KEYCHAIN" || true
