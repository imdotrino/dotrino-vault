//! `--tray`: el icono de la bóveda en la bandeja del sistema (Windows y Linux).
//!
//! Lo lanza el daemon (`src/tray.js`) con la entrada por tubería, y vive lo que vive esa
//! tubería: cuando el daemon se va, la entrada llega a su fin y el icono se quita. Así el icono
//! está exactamente mientras la bóveda corre, sin preguntarle nada.
//!
//! - Clic (o «Abrir Dotrino Vault» en el menú): abre la ventana.
//! - Sale con el código 3 si en esta sesión no puede haber icono (sin escritorio): el daemon
//!   entonces no lo vuelve a lanzar.

#![cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]

use std::path::PathBuf;

/// El código que el daemon entiende como «aquí no hay bandeja».
pub const NO_TRAY_EXIT: i32 = dotrino_tray::NO_TRAY_EXIT;

/// La marca que el daemon busca en este binario ANTES de lanzarlo con `--tray` (ver
/// `TRAY_MARKER` en `src/tray.js`). Una ventana anterior a la 0.199.0 no entiende `--tray` y,
/// lanzada así, abre la interfaz entera; sin esta marca el daemon no la lanza. Si cambia lo que
/// el daemon espera de `--tray`, se sube el número aquí y allí a la vez.
pub static TRAY_MARKER: &[u8] = b"dotrino-vault-desktop:tray:v1";

/// Que el enlazador no quite la marca: se lee desde `run()`, que es código vivo.
fn keep_marker() {
    std::hint::black_box(TRAY_MARKER);
}

fn open_label() -> &'static str {
    if super::es() { "Abrir Dotrino Vault" } else { "Open Dotrino Vault" }
}

fn running_label() -> &'static str {
    if super::es() { "La bóveda está en marcha" } else { "Your vault is running" }
}

/// Abre la ventana: este mismo programa sin argumentos, desligado del icono.
fn open_window() {
    let Ok(exe) = std::env::current_exe() else { return };
    let mut cmd = launcher(exe);
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    let _ = cmd.spawn();
}

#[cfg(target_os = "linux")]
fn launcher(exe: PathBuf) -> std::process::Command {
    // Bajo systemd el icono está dentro de la unidad de la bóveda, que tiene el home de solo
    // lectura y su propio /tmp: la ventana no podría guardar un respaldo ni abrir el
    // navegador, y moriría con cada reinicio del servicio. La lanza el gestor, fuera de ella.
    if std::env::var_os("INVOCATION_ID").is_some() {
        let mut cmd = std::process::Command::new("systemd-run");
        cmd.args(["--user", "--collect", "--quiet"]);
        if let Ok(dir) = std::env::var("DOTRINO_VAULT_DIR") {
            cmd.arg(format!("--setenv=DOTRINO_VAULT_DIR={dir}"));
        }
        cmd.arg(exe);
        return cmd;
    }
    std::process::Command::new(exe)
}

#[cfg(windows)]
fn launcher(exe: PathBuf) -> std::process::Command {
    std::process::Command::new(exe)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn launcher(exe: PathBuf) -> std::process::Command {
    std::process::Command::new(exe)
}

/// Pinta el icono (`dotrino-tray`, el mismo que usa el nodo) hasta que el daemon se vaya.
pub fn run() -> i32 {
    keep_marker();
    let open: dotrino_tray::Action = std::sync::Arc::new(open_window);
    dotrino_tray::run(dotrino_tray::Tray {
        id: "dotrino-vault".into(),
        title: "Dotrino Vault".into(),
        status: running_label().into(),
        icon_png: super::ICON_PNG,
        on_activate: Some(open.clone()),
        items: vec![dotrino_tray::Item { label: open_label().into(), action: open }],
    })
}
