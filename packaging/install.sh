#!/usr/bin/env sh
# install.sh — instalador idempotente de dotrino-vault (Linux, sin sudo).
#
# Qué hace:
#   1. copia el binario autosuficiente `dotrino-vaultd` (Node embebido) a ~/.local/bin
#   2. copia el CLI de control `dotrino-vault`
#   3. instala la unit systemd --user, la habilita y la arranca
#   4. activa linger para que el vault corra aunque no haya sesión iniciada
#   5. imprime el fingerprint para emparejar dispositivos
#
# Reejecutable sin efectos secundarios: actualiza binario + unit y reinicia.
#
# Uso:  sh install.sh        (desde el tarball descomprimido)
#
# La SALIDA de los instaladores va en INGLÉS (decisión del dueño, 2026-07-28): se
# lee en terminales de cualquier parte y se pega tal cual en un issue. Los
# comentarios del código siguen en español, como el resto del repo.
set -eu

# --- rutas XDG (con defaults) -------------------------------------------------
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
# Los binarios de verdad: la carpeta que la unidad deja escribir, para que la bóveda se
# actualice sola sin sudo. En BIN_DIR quedan ENLACES, así un binario nuevo vale también
# para el CLI sin tocar nada más.
APP_DIR="$HOME/.local/share/dotrino/bin"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
# Literal (no $XDG_DATA_HOME): debe coincidir con la unit (%h/.local/share) y con
# el default de paths.js (dataDir), o el CLI no halla al daemon. Para mover los
# datos usá DOTRINO_VAULT_DIR en la unit, no XDG_DATA_HOME.
DATA_DIR="$HOME/.local/share/dotrino/vault"
SRC="$(cd "$(dirname "$0")" && pwd)"

echo "dotrino-vault · installing…"

# --- 0. comprobaciones --------------------------------------------------------
if ! command -v systemctl >/dev/null 2>&1; then
  echo "ERROR: systemd (systemctl) not found. v1 only supports Linux with systemd." >&2
  echo "       You can start the daemon by hand:  $BIN_DIR/dotrino-vaultd" >&2
  exit 1
fi

# --- 1. binario + CLI ---------------------------------------------------------
mkdir -p "$BIN_DIR" "$APP_DIR"
install -m 0755 "$SRC/dotrino-vaultd" "$APP_DIR/dotrino-vaultd"
install -m 0755 "$SRC/dotrino-vault"  "$APP_DIR/dotrino-vault"
# `ln -sfn` reemplaza también un archivo de verdad de una instalación anterior.
ln -sfn "$APP_DIR/dotrino-vaultd" "$BIN_DIR/dotrino-vaultd"
ln -sfn "$APP_DIR/dotrino-vault"  "$BIN_DIR/dotrino-vault"
# LA VENTANA (si viene en el tarball): al lado del daemon, que es donde lo busca, y con su
# entrada en el menú de aplicaciones.
if [ -f "$SRC/dotrino-vault-desktop" ]; then
  install -m 0755 "$SRC/dotrino-vault-desktop" "$APP_DIR/dotrino-vault-desktop"
  ln -sfn "$APP_DIR/dotrino-vault-desktop" "$BIN_DIR/dotrino-vault-desktop"
  APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
  mkdir -p "$APPS_DIR" "$ICON_DIR"
  install -m 0644 "$SRC/icon.svg" "$ICON_DIR/dotrino-vault.svg"
  sed "s|^Exec=.*|Exec=$APP_DIR/dotrino-vault-desktop|" "$SRC/dotrino-vault.desktop" > "$APPS_DIR/dotrino-vault.desktop"
  echo "  window    → $APP_DIR/dotrino-vault-desktop (in your applications menu as «Dotrino Vault»)"
fi
echo "  binary    → $APP_DIR/dotrino-vaultd"
echo "  cli       → $APP_DIR/dotrino-vault (linked from $BIN_DIR)"
echo "  updates   → on its own, no sudo (first it asks a device that approves — a phone or a browser — if the account has one)"
if [ -x /usr/bin/dotrino-vaultd ]; then
  echo "  NOTE: the system package (.deb or .rpm) is still installed. This user install takes over"
  echo "        the service; you can remove the package with:  sudo apt remove dotrino-vault"
  echo "        (or, where it came as an .rpm:  sudo dnf remove dotrino-vault)"
fi

# Aviso si ~/.local/bin no está en el PATH (no es fatal: el CLI es opcional).
case ":$PATH:" in
  *":$BIN_DIR:"*) : ;;
  *) echo "  NOTE: $BIN_DIR is not in your PATH. Add it to ~/.profile to use 'dotrino-vault'." ;;
esac

# --- 2. dir de datos (0700) ---------------------------------------------------
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR" 2>/dev/null || true

# --- 3. unit systemd --user ---------------------------------------------------
mkdir -p "$UNIT_DIR"
install -m 0644 "$SRC/dotrino-vault.service" "$UNIT_DIR/dotrino-vault.service"
echo "  service   → $UNIT_DIR/dotrino-vault.service"

# --- 4. linger: corre sin sesión iniciada (al boot) ---------------------------
# loginctl enable-linger normalmente NO pide sudo para el propio usuario.
if command -v loginctl >/dev/null 2>&1; then
  if loginctl enable-linger "$USER" >/dev/null 2>&1; then
    echo "  linger    → enabled (the vault starts at boot, no graphical login needed)"
  else
    echo "  linger    → could NOT be enabled automatically."
    echo "              Run this once:  sudo loginctl enable-linger $USER"
    echo "              (without it, the vault stops when you log out.)"
  fi
fi

# --- 5. enable + (re)start ----------------------------------------------------
systemctl --user daemon-reload
systemctl --user enable dotrino-vault.service >/dev/null 2>&1 || true
# restart cubre tanto primer arranque como actualización idempotente.
systemctl --user restart dotrino-vault.service

# --- 6. esperar primer arranque y mostrar el fingerprint ----------------------
echo
echo "dotrino-vault · waiting for the identity to be ready…"
i=0
while [ "$i" -lt 30 ]; do
  if [ -f "$DATA_DIR/state.json" ]; then break; fi
  i=$((i + 1))
  sleep 1
done

echo
if "$BIN_DIR/dotrino-vault" status 2>/dev/null; then
  :
else
  echo "The service is starting. Check it with:  dotrino-vault status"
fi

cat <<EOF

Done. The vault runs as a service: it restarts itself and starts at boot.

  Status:        dotrino-vault status
  Live logs:     journalctl --user -u dotrino-vault -f
  Your account:  dotrino-vault profile add <name>   (a new install starts with none)
  Pair a device: dotrino-vault pair        (shows a QR for your phone/laptop)
  Uninstall:     sh uninstall.sh

Your data (master key included) lives in:
  $DATA_DIR   (0600/0700 permissions, in the clear in v1)
EOF
