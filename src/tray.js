/**
 * tray.js — el icono de la bóveda en la bandeja del sistema (Windows y Linux), mientras corre.
 *
 * El daemon es Node empaquetado (SEA) y no puede dibujar un icono: un `.node` no entra en el
 * binario. Lo dibuja la ventana, `dotrino-vault-desktop --tray`, que el daemon lanza como hijo
 * con la entrada por tubería. Cuando el daemon se va (apagado, reinicio, caída), la tubería se
 * cierra y el icono se va con él: el icono dice la verdad sin tener que preguntar nada.
 *
 * Solo con sesión gráfica:
 *   Linux    `DISPLAY` o `WAYLAND_DISPLAY`. Bajo systemd se mira también el entorno del
 *            gestor (`systemctl --user show-environment`): la unidad arranca al entrar, a
 *            veces antes de que el escritorio publique su `DISPLAY`, y por eso se vuelve a
 *            mirar cada 30 s hasta que aparece.
 *   Windows  siempre se intenta; si no hay escritorio (una sesión por SSH) el icono sale con
 *            el código 3 y no se reintenta.
 *   macOS    todavía no (pendiente).
 *
 * Solo en el binario (SEA): desde npm no hay ventana al lado, y en desarrollo cada prueba que
 * arranca un daemon sacaría un icono.
 */
import fs from 'node:fs'
import path from 'node:path'
import { execFile, spawn } from 'node:child_process'

const RETRY_MS = 30_000
/** Código con el que sale `--tray` cuando en esta sesión no puede haber icono. */
export const NO_TRAY_EXIT = 3

const GUI_NAME = (platform) => platform === 'win32' ? 'dotrino-vault-desktop.exe' : 'dotrino-vault-desktop'

/** La ventana: al lado del binario de la bóveda, o en el PATH (el .deb la pone en /usr/bin). */
export function findGui ({ platform = process.platform, execPath = process.execPath, env = process.env, exists = fs.existsSync } = {}) {
  const name = GUI_NAME(platform)
  const side = path.join(path.dirname(execPath), name)
  if (exists(side)) return side
  for (const dir of String(env.PATH || '').split(path.delimiter).filter(Boolean)) {
    const p = path.join(dir, name)
    if (exists(p)) return p
  }
  return null
}

/** Las variables de una sesión gráfica en Linux, sacadas de un entorno. `null` = no hay. */
export function graphicalEnv (env) {
  const out = {}
  for (const k of ['DISPLAY', 'WAYLAND_DISPLAY', 'XAUTHORITY', 'DBUS_SESSION_BUS_ADDRESS', 'XDG_CURRENT_DESKTOP']) {
    if (env[k]) out[k] = env[k]
  }
  return out.DISPLAY || out.WAYLAND_DISPLAY ? out : null
}

/** `KEY=valor` por línea (lo que imprime `systemctl --user show-environment`). */
export function parseEnvLines (text) {
  const env = {}
  for (const line of String(text).split('\n')) {
    const i = line.indexOf('=')
    if (i > 0) env[line.slice(0, i)] = line.slice(i + 1)
  }
  return env
}

const managerEnv = () => new Promise((resolve) => {
  execFile('systemctl', ['--user', 'show-environment'], { timeout: 5000 }, (err, out) => resolve(err ? {} : parseEnvLines(out)))
})

/** ¿Hay sesión gráfica ahora? Devuelve las variables que hay que pasarle al icono, o null. */
async function sessionNow (platform, env) {
  if (platform === 'win32') return {}
  if (platform !== 'linux') return null
  const own = graphicalEnv(env)
  if (own) return own
  if (env.INVOCATION_ID) return graphicalEnv(await managerEnv())
  return null
}

/**
 * Lanza y mantiene el icono mientras viva este proceso. No hace nada si no es el binario, si
 * no hay ventana instalada o si el sistema no tiene icono todavía.
 */
export function startTray ({ log = console.log, platform = process.platform, env = process.env, sea = !!globalThis.__DOTRINO_SEA__ } = {}) {
  if (!sea || (platform !== 'linux' && platform !== 'win32')) return null
  const gui = findGui({ platform, env })
  if (!gui) return null
  let stopped = false
  let timer = null
  let child = null

  const later = () => { if (!stopped) { timer = setTimeout(tick, RETRY_MS); timer.unref?.() } }

  async function tick () {
    timer = null
    if (stopped) return
    const session = await sessionNow(platform, env)
    if (!session) return later()
    try {
      // La entrada por tubería ES el hilo de vida: el icono termina al leer su fin.
      child = spawn(gui, ['--tray'], { env: { ...env, ...session }, stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true })
    } catch (e) {
      log('[vault] tray icon: could not start %s (%s)', gui, e.message)
      return later()
    }
    child.on('error', (e) => log('[vault] tray icon: %s', e.message))
    child.on('exit', (code) => {
      child = null
      if (stopped) return
      if (code === NO_TRAY_EXIT) { log('[vault] tray icon: this session has no system tray'); return }
      later()
    })
    // El icono no debe retener al daemon: el daemon se va cuando le toca y la tubería se cierra.
    child.unref()
    child.stdin.on('error', () => {})
    child.stdin.unref?.()
  }

  tick()
  return {
    stop () {
      stopped = true
      if (timer) clearTimeout(timer)
      try { child?.stdin.end() } catch (_) {}
    }
  }
}
