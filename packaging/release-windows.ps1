# Los binarios de Windows de una release: el instalador (Inno Setup, por usuario) con la bóveda SEA y
# la ventana, en release\. Lo corre dotrino-forge/bin/native-agent.sh en la VM de Windows, desde la
# raíz del repo (el árbol del tag), con VERSION y TAG; la release de la forja lo recoge.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-Location (Join-Path $PSScriptRoot '..')
if ((node -p "require('./package.json').version") -ne $env:VERSION) { throw "package.json is not at $env:VERSION" }
if (-not (Select-String -Path desktop/Cargo.toml -Pattern "^version = `"$env:VERSION`"" -Quiet)) { throw "desktop/Cargo.toml is not at $env:VERSION" }

# El node.exe que se inyecta (el mismo que usa build-win.sh), y con él npm.
$NodeVer = 'v22.20.0'
$NodeHome = Join-Path $HOME '.dotrino-node'
$NodeDir = Join-Path $NodeHome "node-$NodeVer-win-x64"
if (-not (Test-Path (Join-Path $NodeDir 'node.exe'))) {
  New-Item -ItemType Directory -Force $NodeHome | Out-Null
  $zip = Join-Path $env:TEMP "node-$NodeVer-win-x64.zip"
  Invoke-WebRequest -UseBasicParsing "https://nodejs.org/dist/$NodeVer/node-$NodeVer-win-x64.zip" -OutFile $zip
  Expand-Archive $zip -DestinationPath $NodeHome -Force
  Remove-Item $zip
}
$env:Path = "$NodeDir;" + $env:Path

npm ci --no-audit --no-fund
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node packaging/build-win-native.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Push-Location desktop
cargo build --release --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Pop-Location
Copy-Item desktop/target/release/dotrino-vault-desktop.exe dist/win/

ISCC.exe "/DAppVersion=$env:VERSION" "/DSrc=$pwd\dist\win" packaging\windows\dotrino-vault.iss
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (Test-Path release) { Remove-Item -Recurse -Force release }
New-Item -ItemType Directory release | Out-Null
Copy-Item "dist/dotrino-vault-$env:VERSION-windows-x64-setup.exe" release/
