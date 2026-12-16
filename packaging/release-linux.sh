#!/usr/bin/env bash
# Los binarios de Linux de una release, en la forja (dotrino-forge/ci/release.sh, línea `v` de
# dotrino.release): el .deb, el .rpm, el tarball, la Lambda (zip + plantilla) y el SBOM, en
# release/. La forja los firma con KMS y los sube al espejo junto a los de macOS y Windows
# (release-macos.sh, release-windows.ps1, que compilan las máquinas del dueño).
#
# Corre desde la raíz del repo, después del `check` de la línea (npm ci + pruebas), con VERSION y
# TAG en el entorno.
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(node -p "require('./package.json').version")
[ "$V" = "$VERSION" ] || { echo "package.json is at $V, the tag $TAG says $VERSION"; exit 1; }
grep -q "^version = \"$VERSION\"" desktop/Cargo.toml || { echo "desktop/Cargo.toml is not at $VERSION"; exit 1; }

# La ventana (desktop/, Rust) va dentro del .deb, el .rpm y el tarball.
command -v cargo >/dev/null || [ -x "$HOME/.cargo/bin/cargo" ] || curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
export PATH=$HOME/.cargo/bin:$PATH
# rpmbuild: la imagen del worker (dotrino-forge/ci/image) ya lo trae; esto queda para otra máquina.
command -v rpmbuild >/dev/null || { apt-get update -qq && apt-get install -y -qq rpm >/dev/null; }

rm -rf dist
bash packaging/build-deb.sh     # el binario, la ventana, el tarball y el .deb
bash packaging/build-rpm.sh     # el mismo binario en .rpm

# La Lambda apunta al zip en el espejo. Dónde está el espejo lo dice el directorio de fuentes
# (@dotrino/update/sources, CONVENCIONES §15.2), no este script.
URL=$(node --input-type=module -e "
import { loadSources, sourcesFor, releaseUrls } from '@dotrino/update/sources'
const repo = 'imdotrino/dotrino-vault'
const [url] = releaseUrls(sourcesFor(loadSources().sources, { repo }).releases, { repo, tag: process.env.TAG, file: 'dotrino-vault-lambda-$V.zip' })
if (!url) throw new Error('the sources directory has no release location for ' + repo)
process.stdout.write(url)")
bash lambda/build.sh "$URL"

npx --yes @cyclonedx/cyclonedx-npm@latest --omit dev --output-format JSON \
  --output-file "dist/dotrino-vault-$V-sbom.cdx.json"

rm -rf release && mkdir release
cp "dist/dotrino-vault_${V}_amd64.deb" "dist/dotrino-vault-$V-1.x86_64.rpm" "dist/dotrino-vault-$V-linux-x64.tar.gz" \
   "dist/dotrino-vault-lambda-$V.zip" "dist/dotrino-vault-lambda-$V.yaml" "dist/dotrino-vault-$V-sbom.cdx.json" release/
ls -l release
