#!/usr/bin/env bash
# Stage on the destination volume and keep the previous bundle until validation passes.
set -euo pipefail

source_app="${1:?expected a Flip.app source}"
directory="${2:?expected an installation directory}"
target="$directory/Flip.app"

validate_app() {
  [[ -x "$1/Contents/MacOS/Flip" ]] &&
    [[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$1/Contents/Info.plist")" == com.flip.terminal ]] &&
    codesign --verify --deep --strict "$1"
}

validate_app "$source_app" || { echo "Invalid Flip bundle" >&2; exit 1; }
if [[ -L "$target" ]] || { [[ -e "$target" ]] && ! validate_app "$target"; }; then
  echo "Refusing to replace an unrelated or invalid application at $target" >&2
  exit 1
fi

stage="$(mktemp -d "$directory/.Flip-install.XXXXXXXX")"
restore() {
  local status=$?
  trap - EXIT
  if [[ -d "$stage/previous.app" ]]; then
    if [[ ! -e "$target" ]] && mv "$stage/previous.app" "$target"; then
      echo "Restored the previous Flip application" >&2
    else
      echo "Previous application kept at $stage/previous.app" >&2
      exit 1
    fi
  fi
  rm -rf "$stage"
  exit "$status"
}
trap restore EXIT
trap 'exit 1' HUP INT TERM
ditto "$source_app" "$stage/new.app"
validate_app "$stage/new.app"
if [[ -d "$target" ]]; then
  mv "$target" "$stage/previous.app"
fi
mv "$stage/new.app" "$target"
if ! validate_app "$target"; then
  mv "$target" "$stage/rejected.app"
  exit 1
fi
trap - EXIT HUP INT TERM
rm -rf "$stage"
