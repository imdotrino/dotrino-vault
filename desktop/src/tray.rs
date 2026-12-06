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
pub const NO_TRAY_EXIT: i32 = 3;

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

/// El icono de la ventana a `size` px, en RGBA.
fn icon_rgba(size: u32) -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory(super::ICON_PNG).ok()?;
    let img = img.resize_exact(size, size, image::imageops::FilterType::Lanczos3).to_rgba8();
    let (w, h) = img.dimensions();
    Some((img.into_raw(), w, h))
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

// ---------------------------------- Linux -----------------------------------

#[cfg(target_os = "linux")]
struct VaultTray {
    icons: Vec<ksni::Icon>,
    theme_path: String,
}

#[cfg(target_os = "linux")]
impl ksni::Tray for VaultTray {
    fn id(&self) -> String {
        "dotrino-vault".into()
    }
    fn title(&self) -> String {
        "Dotrino Vault".into()
    }
    // Tres formas del mismo icono, porque cada panel lee una: el indicador de Ayatana (XFCE,
    // Ubuntu) ignora los píxeles y busca el NOMBRE, primero en `icon_theme_path` y después en
    // el tema (el .deb y install.sh dejan `dotrino-vault` en hicolor); KDE usa los píxeles.
    fn icon_name(&self) -> String {
        "dotrino-vault".into()
    }
    fn icon_theme_path(&self) -> String {
        self.theme_path.clone()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icons.clone()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "Dotrino Vault".into(), description: running_label().into(), ..Default::default() }
    }
    fn activate(&mut self, _x: i32, _y: i32) {
        open_window();
    }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        vec![
            ksni::menu::StandardItem {
                label: open_label().into(),
                activate: Box::new(|_: &mut Self| open_window()),
                ..Default::default()
            }
            .into(),
        ]
    }
    // Sin panel (aún no arrancó, o se reinicia) el icono espera a que vuelva.
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        true
    }
}

/// ARGB32 en orden de red, que es lo que pide StatusNotifierItem.
#[cfg(target_os = "linux")]
fn sni_icon(size: u32) -> Option<ksni::Icon> {
    let (rgba, w, h) = icon_rgba(size)?;
    let data = rgba.chunks_exact(4).flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
    Some(ksni::Icon { width: w as i32, height: h as i32, data })
}

/// Deja `dotrino-vault.png` en una carpeta propia para `icon_theme_path`. Va bajo
/// `~/.local/share/dotrino`, la única carpeta del home que la unidad de systemd deja escribir.
/// Si no se puede, queda el icono del tema.
#[cfg(target_os = "linux")]
fn write_theme_icon() -> String {
    let Some(home) = std::env::var_os("HOME") else { return String::new() };
    let dir = PathBuf::from(home).join(".local/share/dotrino/tray-icon");
    let ok = icon_rgba(64)
        .and_then(|(rgba, w, h)| image::RgbaImage::from_raw(w, h, rgba))
        .is_some_and(|img| std::fs::create_dir_all(&dir).is_ok() && img.save(dir.join("dotrino-vault.png")).is_ok());
    if ok { dir.to_string_lossy().into_owned() } else { String::new() }
}

#[cfg(target_os = "linux")]
pub fn run() -> i32 {
    keep_marker();
    use ksni::TrayMethods;
    use tokio::io::AsyncReadExt;
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return 1 };
    rt.block_on(async {
        let icons = [22, 32, 48, 64].into_iter().filter_map(sni_icon).collect();
        // El panel puede no estar todavía (la bóveda arranca al entrar): se espera, no se falla.
        let theme_path = write_theme_icon();
        let handle = match (VaultTray { icons, theme_path }).assume_sni_available(true).spawn().await {
            Ok(h) => h,
            Err(e) => {
                eprintln!("tray: {e}");
                return NO_TRAY_EXIT;
            }
        };
        let mut stdin = tokio::io::stdin();
        let mut buf = [0u8; 256];
        while matches!(stdin.read(&mut buf).await, Ok(n) if n > 0) {}
        handle.shutdown().await;
        0
    })
}

// --------------------------------- Windows ----------------------------------

#[cfg(windows)]
pub fn run() -> i32 {
    keep_marker();
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use windows_sys::Win32::UI::WindowsAndMessaging::{DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage};

    let Some(icon) = icon_rgba(32).and_then(|(rgba, w, h)| Icon::from_rgba(rgba, w, h).ok()) else { return 1 };
    let menu = Menu::new();
    let open = MenuItem::new(open_label(), true, None);
    if menu.append(&open).is_err() {
        return 1;
    }
    let tray = match TrayIconBuilder::new()
        .with_icon(icon)
        .with_tooltip(format!("Dotrino Vault · {}", running_label()))
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
    {
        Ok(t) => t,
        Err(_) => return NO_TRAY_EXIT,
    };

    let gone = Arc::new(AtomicBool::new(false));
    {
        let gone = gone.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            let mut stdin = std::io::stdin();
            while matches!(stdin.read(&mut buf), Ok(n) if n > 0) {}
            gone.store(true, Ordering::SeqCst);
        });
    }

    while !gone.load(Ordering::SeqCst) {
        // Los mensajes de la ventana oculta del icono (clics, menú, explorador reiniciado).
        unsafe {
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == *open.id() {
                open_window();
            }
        }
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                open_window();
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
    drop(tray);
    0
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn run() -> i32 {
    keep_marker();
    NO_TRAY_EXIT
}
