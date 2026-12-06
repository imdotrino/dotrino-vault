#!/usr/bin/env bash
# Los binarios de macOS de una release: «Dotrino Vault.app» universal (la bóveda SEA + la ventana)
# en un .zip, en release/. Lo corre dotrino-forge/bin/native-agent.sh en la Mac, desde la raíz
# del repo (el árbol del tag), con VERSION y TAG; la release de la forja lo recoge.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(node -p "require('./package.json').version")" = "$VERSION" ] || { echo "package.json is not at $VERSION"; exit 1; }
grep -q "^version = \"$VERSION\"" desktop/Cargo.toml || { echo "desktop/Cargo.toml is not at $VERSION"; exit 1; }

npm ci --no-audit --no-fund
bash packaging/build-mac.sh       # dist/dotrino-vaultd-macos (universal)

rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null
( cd desktop
  cargo build --release --locked --target aarch64-apple-darwin
  cargo build --release --locked --target x86_64-apple-darwin
  mkdir -p target/universal
  lipo -create -output target/universal/dotrino-vault-desktop \
    target/aarch64-apple-darwin/release/dotrino-vault-desktop \
    target/x86_64-apple-darwin/release/dotrino-vault-desktop )
sh desktop/scripts/macos-bundle.sh "$PWD/desktop/target/universal/dotrino-vault-desktop" "$PWD/dist/dotrino-vaultd-macos"

rm -rf release && mkdir release
cp "desktop/dist/dotrino-vault-$VERSION-macos-universal.zip" release/
