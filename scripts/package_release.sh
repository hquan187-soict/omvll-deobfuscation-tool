#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]]; then
  echo "Usage: scripts/package_release.sh <version>" >&2
  exit 2
fi

name="odeob-$1"
mkdir -p dist
archive() {
  local platform=$1
  shift
  git archive --format=zip --prefix="$name/" -o "dist/$name-$platform.zip" HEAD -- . "$@"
}

archive macos   ':(exclude)odeob.bat' ':(exclude)odeob.ps1' ':(exclude)docker'
archive linux   ':(exclude)odeob.bat' ':(exclude)odeob.ps1' ':(exclude)demo/*.command'
archive windows ':(exclude)odeob' ':(exclude)demo/*.command'

cd dist
if command -v sha256sum >/dev/null; then
  sha256sum "$name"-{macos,linux,windows}.zip > SHA256SUMS
else
  shasum -a 256 "$name"-{macos,linux,windows}.zip > SHA256SUMS
fi
