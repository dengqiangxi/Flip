#!/usr/bin/env bash
set -euo pipefail

# Formal macOS .app & .dmg build, fixed code-signing, optional /Applications install,
# optional /usr/local/bin/flip CLI install, and optional Ed25519 latest.json manifest signing.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="/opt/homebrew/opt/rustup/bin:${PATH}"

SIGN_IDENTITY="${FLIP_SIGNING_IDENTITY:-${APPLE_SIGNING_IDENTITY:-}}"
REQUIRE_SIGNED=0
SKIP_FRONTEND=0
SKIP_CARGO=0
INSTALL_APP=0
INSTALL_CLI=0
NOTARIZE=0
UPDATE_SECRET_KEY=""
DOWNLOAD_BASE_URL=""
NOTES_FILE=""
NOTES_TEXT=""
OUT_DIR="${ROOT_DIR}/dist-release"

usage() {
  cat <<'EOF'
Usage: scripts/build-macos-release.sh [options]

Options:
  --identity <NAME>           Code signing identity (default: auto-detect "Flip Code Signing" or Developer ID)
  --require-signed            Fail if no fixed certificate identity is available (disallow ad-hoc fallback)
  --skip-frontend             Skip `npm run build`
  --skip-cargo                Skip `cargo build --release -p flip`
  --install                   Atomically install signed Flip.app into /Applications/Flip.app
  --install-cli               Also install `/usr/local/bin/flip` symlink pointing to the built/installed app
  --notarize                  Notarize and staple the built .dmg via `xcrun notarytool` (requires Developer ID + APPLE_NOTARY_* env vars)
  --update-secret-key <PATH>  Sign the built .dmg with Ed25519 secret key and emit dist-release/latest.json
  --download-base-url <URL>   Base URL prefix for latest.json asset URL (e.g. https://github.com/org/flip/releases/download/v0.1.0)
  --notes-file <PATH>         Release notes markdown file for latest.json
  --notes <TEXT>              Inline release notes string for latest.json
  --out-dir <DIR>             Output directory (default: dist-release)
  -h, --help                  Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --identity) SIGN_IDENTITY="$2"; shift 2 ;;
    --require-signed) REQUIRE_SIGNED=1; shift ;;
    --skip-frontend) SKIP_FRONTEND=1; shift ;;
    --skip-cargo) SKIP_CARGO=1; shift ;;
    --install) INSTALL_APP=1; shift ;;
    --install-cli) INSTALL_CLI=1; shift ;;
    --notarize) NOTARIZE=1; shift ;;
    --update-secret-key) UPDATE_SECRET_KEY="$2"; shift 2 ;;
    --download-base-url) DOWNLOAD_BASE_URL="$2"; shift 2 ;;
    --notes-file) NOTES_FILE="$2"; shift 2 ;;
    --notes) NOTES_TEXT="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

VERSION="$(node -p "require('./src-tauri/tauri.conf.json').version")"
BUNDLE_ID="$(node -p "require('./src-tauri/tauri.conf.json').identifier")"
PRODUCT_NAME="$(node -p "require('./src-tauri/tauri.conf.json').productName")"
HOST_ARCH="$(uname -m)"
if [[ "$HOST_ARCH" == "arm64" ]]; then
  ARCH_LABEL="aarch64"
  PLATFORM_KEY="darwin-aarch64"
else
  ARCH_LABEL="$HOST_ARCH"
  PLATFORM_KEY="darwin-${HOST_ARCH}"
fi

echo "[flip] Building macOS release v${VERSION} (${PLATFORM_KEY}, bundle=${BUNDLE_ID})"

if [[ "$SKIP_FRONTEND" -eq 0 ]]; then
  echo "[flip] 1/5 Building frontend production bundle..."
  npm run build
fi

if [[ "$SKIP_CARGO" -eq 0 ]]; then
  echo "[flip] 2/5 Building optimized Rust binary..."
  # Cargo only warns if rust-objcopy cannot load libLLVM. Strip with Xcode before signing instead.
  CARGO_PROFILE_RELEASE_STRIP=none cargo build --release -p flip
fi

BIN_PATH="${ROOT_DIR}/target/release/flip"
ICON_PATH="${ROOT_DIR}/src-tauri/icons/icon.icns"
ENTITLEMENTS_PATH="${ROOT_DIR}/src-tauri/entitlements.plist"

if [[ ! -f "$BIN_PATH" ]]; then
  echo "[flip] Error: release binary not found at ${BIN_PATH}" >&2
  exit 1
fi

# Auto-detect signing identity if not explicitly passed
if [[ -z "$SIGN_IDENTITY" ]]; then
  IDENTITIES="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  if echo "$IDENTITIES" | grep -Fq '"Flip Code Signing"'; then
    SIGN_IDENTITY="Flip Code Signing"
  elif echo "$IDENTITIES" | grep -q 'Developer ID Application:'; then
    SIGN_IDENTITY="$(echo "$IDENTITIES" | grep 'Developer ID Application:' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')"
  fi
fi

IS_DEVELOPER_ID=0
IS_ADHOC=0
if [[ -z "$SIGN_IDENTITY" || "$SIGN_IDENTITY" == "-" ]]; then
  if [[ "$REQUIRE_SIGNED" -eq 1 ]]; then
    echo "[flip] Error: --require-signed set, but no fixed code-signing identity found." >&2
    echo "[flip] Run: npm run signing:setup" >&2
    exit 1
  fi
  echo "[flip] Warning: no fixed signing certificate found; falling back to ad-hoc signing (-)."
  echo "[flip] Tip: run 'npm run signing:setup' once to create a fixed local cert so macOS Keychain ACL never re-prompts."
  SIGN_IDENTITY="-"
  IS_ADHOC=1
elif [[ "$SIGN_IDENTITY" == Developer\ ID\ Application:* ]]; then
  IS_DEVELOPER_ID=1
fi

echo "[flip] 3/5 Assembling ${PRODUCT_NAME}.app bundle..."
mkdir -p "$OUT_DIR"
APP_DIR="${OUT_DIR}/${PRODUCT_NAME}.app"
if [[ "$PRODUCT_NAME" != "flip" ]]; then
  rm -rf "${OUT_DIR}/flip.app"
fi
rm -rf "$APP_DIR"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

xcrun strip -o "${APP_DIR}/Contents/MacOS/${PRODUCT_NAME}" "$BIN_PATH"
chmod 755 "${APP_DIR}/Contents/MacOS/${PRODUCT_NAME}"

if [[ -f "$ICON_PATH" ]]; then
  cp "$ICON_PATH" "${APP_DIR}/Contents/Resources/icon.icns"
fi

printf 'APPL????' > "${APP_DIR}/Contents/PkgInfo"

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>${PRODUCT_NAME}</string>
  <key>CFBundleExecutable</key>
  <string>${PRODUCT_NAME}</string>
  <key>CFBundleIconFile</key>
  <string>icon</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>${PRODUCT_NAME}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeRole</key>
      <string>Viewer</string>
      <key>CFBundleURLName</key>
      <string>${BUNDLE_ID}.ssh</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>ssh</string>
      </array>
    </dict>
  </array>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.developer-tools</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
  <key>NSSupportsAutomaticGraphicsSwitching</key>
  <true/>
</dict>
</plist>
EOF

# Strip extended attributes / quarantine flags before signing
find "$APP_DIR" -exec /usr/bin/xattr -c {} + 2>/dev/null || true

echo "[flip] 4/5 Signing ${APP_DIR} with identity: ${SIGN_IDENTITY}"
if [[ "$IS_DEVELOPER_ID" -eq 1 ]]; then
  codesign --force --deep --options runtime --timestamp \
    --entitlements "$ENTITLEMENTS_PATH" \
    --identifier "$BUNDLE_ID" \
    --sign "$SIGN_IDENTITY" \
    "$APP_DIR"
elif [[ "$IS_ADHOC" -eq 0 ]]; then
  # Resolve exact certificate CN (handles either CN or SHA-1 identity argument)
  CERT_CN="$SIGN_IDENTITY"
  if [[ "$SIGN_IDENTITY" =~ ^[0-9A-Fa-f]{40}$ ]]; then
    MATCHED_LINE="$(security find-identity -v -p codesigning 2>/dev/null | grep -i "$SIGN_IDENTITY" | head -n 1 || true)"
    if [[ -n "$MATCHED_LINE" ]]; then
      CERT_CN="$(echo "$MATCHED_LINE" | sed -E 's/.*"([^"]+)".*/\1/')"
    fi
  fi
  # Pin Designated Requirement to Bundle ID + Fixed Certificate CN so Keychain ACL survives every rebuild!
  DESIGNATED_REQ="=designated => identifier \"${BUNDLE_ID}\" and certificate leaf[subject.CN] = \"${CERT_CN}\""
  codesign --force --deep \
    --identifier "$BUNDLE_ID" \
    --requirements "$DESIGNATED_REQ" \
    --sign "$SIGN_IDENTITY" \
    "$APP_DIR"
else
  codesign --force --deep \
    --identifier "$BUNDLE_ID" \
    --sign - \
    "$APP_DIR"
fi

codesign --verify --deep --strict --verbose=2 "$APP_DIR"
echo "[flip] Designated Requirement:"
codesign -dr - "$APP_DIR" 2>&1 || true

# Mirror to Tauri bundle convention directory too
TAURI_MACOS_DIR="${ROOT_DIR}/target/release/bundle/macos"
TAURI_DMG_DIR="${ROOT_DIR}/target/release/bundle/dmg"
mkdir -p "$TAURI_MACOS_DIR" "$TAURI_DMG_DIR"
if [[ "$PRODUCT_NAME" != "flip" ]]; then
  rm -rf "${TAURI_MACOS_DIR}/flip.app"
fi
rm -rf "${TAURI_MACOS_DIR}/${PRODUCT_NAME}.app"
ditto "$APP_DIR" "${TAURI_MACOS_DIR}/${PRODUCT_NAME}.app"

echo "[flip] 5/5 Packaging compressed DMG installer..."
DMG_NAME="${PRODUCT_NAME}_${VERSION}_${ARCH_LABEL}.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

ditto "$APP_DIR" "${STAGE_DIR}/${PRODUCT_NAME}.app"
ln -s /Applications "${STAGE_DIR}/Applications"

DMG_CREATED=0
for ATTEMPT in 1 2 3 4 5; do
  rm -f "$DMG_PATH"
  if hdiutil create \
    -volname "${PRODUCT_NAME}" \
    -srcfolder "$STAGE_DIR" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "$DMG_PATH" >/dev/null; then
    DMG_CREATED=1
    break
  fi
  if [[ "$ATTEMPT" -lt 5 ]]; then
    WAIT_SEC=$((ATTEMPT * 3))
    echo "[flip] Warning: hdiutil create failed (attempt ${ATTEMPT}/5); retrying in ${WAIT_SEC}s..." >&2
    sleep "$WAIT_SEC"
  fi
done
if [[ "$DMG_CREATED" -ne 1 ]]; then
  echo "[flip] Error: hdiutil create failed after 5 attempts." >&2
  exit 1
fi

if [[ "$IS_DEVELOPER_ID" -eq 1 ]]; then
  codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"
elif [[ "$IS_ADHOC" -eq 0 ]]; then
  codesign --force --sign "$SIGN_IDENTITY" "$DMG_PATH"
fi

if [[ "$NOTARIZE" -eq 1 ]]; then
  if [[ "$IS_DEVELOPER_ID" -ne 1 ]]; then
    echo "[flip] Error: --notarize requires a Developer ID Application signing identity." >&2
    exit 1
  fi
  if [[ -z "${APPLE_NOTARY_APPLE_ID:-}" || -z "${APPLE_NOTARY_PASSWORD:-}" || -z "${APPLE_TEAM_ID:-}" ]]; then
    echo "[flip] Error: --notarize requires APPLE_NOTARY_APPLE_ID, APPLE_NOTARY_PASSWORD, and APPLE_TEAM_ID." >&2
    exit 1
  fi
  echo "[flip] Notarizing ${DMG_PATH} via Apple notarytool..."
  xcrun notarytool submit "$DMG_PATH" \
    --apple-id "$APPLE_NOTARY_APPLE_ID" \
    --password "$APPLE_NOTARY_PASSWORD" \
    --team-id "$APPLE_TEAM_ID" \
    --wait
  xcrun stapler staple "$DMG_PATH"
  xcrun stapler validate "$DMG_PATH"
fi

cp "$DMG_PATH" "${TAURI_DMG_DIR}/${DMG_NAME}"
(cd "$OUT_DIR" && shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256")
SHA256_VAL="$(awk '{print $1}' "${OUT_DIR}/${DMG_NAME}.sha256")"

echo "[flip] Built artifacts:"
echo "  APP    : ${APP_DIR}"
echo "  DMG    : ${DMG_PATH}"
echo "  SHA256 : ${SHA256_VAL}"

if [[ -n "$UPDATE_SECRET_KEY" ]]; then
  ASSET_URL="file://${DMG_PATH}"
  if [[ -n "$DOWNLOAD_BASE_URL" ]]; then
    ASSET_URL="${DOWNLOAD_BASE_URL%/}/${DMG_NAME}"
  fi
  SIGN_ARGS=(
    update sign
    --version "$VERSION"
    --platform "$PLATFORM_KEY"
    --artifact "$DMG_PATH"
    --url "$ASSET_URL"
    --secret-key "$UPDATE_SECRET_KEY"
    --output "${OUT_DIR}/latest.json"
    --merge
  )
  if [[ -n "$NOTES_FILE" ]]; then
    SIGN_ARGS+=(--notes-file "$NOTES_FILE")
  elif [[ -n "$NOTES_TEXT" ]]; then
    SIGN_ARGS+=(--notes "$NOTES_TEXT")
  fi
  "${APP_DIR}/Contents/MacOS/${PRODUCT_NAME}" "${SIGN_ARGS[@]}"
  echo "  UPDATE : ${OUT_DIR}/latest.json"
fi

if [[ "$INSTALL_APP" -eq 1 ]]; then
  echo "[flip] Installing ${APP_DIR} -> /Applications/${PRODUCT_NAME}.app ..."
  APP_TMP="/Applications/.${PRODUCT_NAME}.app.new.$$"
  rm -rf "$APP_TMP"
  ditto "$APP_DIR" "$APP_TMP"
  if [[ "$PRODUCT_NAME" != "flip" ]]; then
    rm -rf "/Applications/flip.app"
  fi
  rm -rf "/Applications/${PRODUCT_NAME}.app"
  mv "$APP_TMP" "/Applications/${PRODUCT_NAME}.app"
  echo "[flip] Installed /Applications/${PRODUCT_NAME}.app"
fi

if [[ "$INSTALL_CLI" -eq 1 ]]; then
  CLI_SOURCE="${APP_DIR}/Contents/MacOS/${PRODUCT_NAME}"
  if [[ -x "/Applications/${PRODUCT_NAME}.app/Contents/MacOS/${PRODUCT_NAME}" ]]; then
    CLI_SOURCE="/Applications/${PRODUCT_NAME}.app/Contents/MacOS/${PRODUCT_NAME}"
  fi
  echo "[flip] Installing /usr/local/bin/flip -> ${CLI_SOURCE}"
  "$CLI_SOURCE" cli install --target-exe "$CLI_SOURCE"
fi
