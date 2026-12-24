/**
 * app.js — TUI del vault (pantalla completa, sin dependencias).
 *
 * Le habla al daemon por `vaultControl.js` (archivos + señales); NO abre la
 * identidad ni la red. Cubre lo que pidió el dueño:
 *
 *   · Bóvedas (perfiles): crear · cambiar activa · renombrar · borrar · candado
 *   · Dispositivos (pares): ver · emparejar · aprobar/rechazar · revocar
 *   · Scopes y variables (secretos): ver · agregar · quitar
 *
 * LAS VARIABLES DE ENTORNO SE PONEN EN DOS SITIOS, y cada uno está donde se elige lo
 * que las distingue: las del SCOPE, que comparten todos los aparatos del perfil que
 * sirven ese namespace, en su pestaña; las de UN APARATO, que solo lee él y pisan a
 * las del scope, dentro de Dispositivos (tecla `e`), que es donde ya elegiste el
 * aparato. No se repiten en las dos pantallas a propósito: la de scopes enlaza a la
 * otra en vez de duplicarla.
 *
 * Cada "bóveda" es un PERFIL (maestra propia, dir propio, dispositivos y secretos
 * propios). Las acciones operan sobre la bóveda ACTIVA; para operar otra, cámbiala
 * en la pantalla de bóvedas.
 *
 * BILINGÜE (CONVENCIONES §9): todo el texto sale de `i18n.js` según `st.lang`; la
 * tecla `l` conmuta es/en en cualquier pantalla y recuerda la elección.
 *
 * LAS TECLAS NO CAMBIAN CON EL IDIOMA: son mnemónicos en INGLÉS y son las mismas
 * en español (lo que se traduce es la palabra que las explica en la barra de
 * ayuda). new · rename · delete · password · unlock · locK · pair · join · approve ·
 * reject · reVoke · refresh · back · language · quit. Una tecla significa LO MISMO
 * en todas las pantallas: `p` es SIEMPRE emparejar (también en Bóvedas, sin tener
 * que entrar antes), el candado es `k` (la `l` es el idioma) y la contraseña `c`.
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { parseEnvInput } from '../../lib/src/envtext.js'
import { createTerm, widthOf, makeTheme } from './term.js'
import { qrToString } from '../qr.js'
import { dict, otherLang, loadLang, saveLang } from './i18n.js'
import * as vc from '../vaultControl.js'
import { readSettings, writeSettings } from '../settings.js'
import * as hw from '../hwkeys.js'
import { VERSION } from '../version.js'
import * as up from '../update.js'
import * as service from '../service.js'
import { startDaemonService, restartDaemonService } from '../service.js'
import { DEVICE_CAPS } from '@dotrino/identity/acta'
import { machineLine } from '@dotrino/identity/machine'
import { groupMembers, isCommKey } from '../../lib/src/core/memberGroups.js'
import { deprecationFor, deprecationSummary } from '../../lib/src/deprecation.js'

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// Regex de validación (mismas que el store de secretos, protocol.js).
// El mínimo de la contraseña de un inicio de sesión. No es manía: quien tenga una COPIA
// DEL DISCO de la bóveda puede probar contraseñas contra el registro de OPAQUE sin límite y
// sin que nadie se entere (`temporary-access.md` §4). Contra eso lo único que aguanta es la
// contraseña. Mismo número que la CLI, que es la misma regla.
const MIN_LOGIN_PASSWORD = 12

const NS_RE = /^[a-z0-9-]{1,32}$/
const KEY_RE = /^[A-Z0-9_]{1,64}$/

// ------------------------------- utilidades --------------------------------

/** Diccionario del idioma activo (español si el estado aún no lo trae). */
const L = (st) => dict(st?.lang)

/**
 * Errores en el idioma de la TUI. Los que nacen aquí o en `vaultControl` tienen
 * `code` y se traducen; los que REENVÍA el daemon llegan como texto y se muestran
 * tal cual (son diagnósticos del servicio, no copy de la interfaz).
 */
function humanErr (e, st) {
  const t = L(st)
  // Con dato: «contraseña incorrecta (van 9 intentos)» y «espera 32 s» son lo que hace
  // falta para saber qué está pasando; «error» a secas parece que la pantalla se colgó.
  if (e?.code === 'WRONG_PASSWORD') return t.errWrongPassword(e.tries)
  if (e?.code === 'TOO_MANY_TRIES') return t.errTooManyTries(e.waitSec)
  const byCode = {
    DAEMON_DOWN: t.errDaemonDown,
    NO_REPLY: t.errNoReply,
    NOT_APPLIED: t.errNotApplied,
    NOT_DELETED: t.errNotDeleted,
    PAIR_FAILED: t.errPairFailed,
    INVITE_INVALID: t.errInviteInvalid,
    JOIN_BUSY: t.errJoinBusy,
    APPROVE_FAILED: t.errWrongCode,
    MASTER_WITH_MEMBERS: t.errMasterWithMembers,
    PROFILE_LOCKED: t.errProfileLocked,
    NEEDS_SECURITY_KEY: t.errNeedsKey,
    NEEDS_PASSWORD: t.errNeedsPassword,
    MASTER_SEALED_ELSEWHERE: t.errMasterSealedElsewhere,
    HWKEY_NO_DEVICE: t.hwNoDevice,
    HWKEY_NOT_TOUCHED: t.hwNotTouched,
    HWKEY_WRONG_KEY: t.hwWrongKey,
    HWKEY_WRONG_PIN: t.hwWrongPin,
    HWKEY_PIN_BLOCKED: t.hwPinBlocked
  }
  if (e?.code === 'HWKEY_TOOLS_MISSING') return t.hwToolsMissing(e.tool, e.pkg)
  return byCode[e?.code] || e?.message || String(e)
}

function flash (st, text, kind = 'ok') { st.flash = { text, kind, at: Date.now() } }

function fmtExp (exp) {
  if (!exp) return '—'
  const d = new Date(exp)
  return isNaN(d.getTime()) ? String(exp) : d.toISOString().slice(0, 10)
}

const shortScope = (scope) => {
  const arr = Array.isArray(scope) ? scope : (scope ? [scope] : [])
  return arr.map((s) => String(s).replace(/^vault:/, '')).join(',') || '—'
}

/**
 * Un aparato = una llave (`sub`), aunque tenga varios certificados vigentes. Se queda con
 * el de vencimiento más lejano (el último emitido) y suma los alcances de todos, para que
 * la fila no prometa menos de lo que el aparato puede hacer de verdad.
 */
function groupByDevice (issued) {
  const by = new Map()
  for (const d of issued) {
    const key = d.sub || d.deviceId || d.nonce
    const prev = by.get(key)
    if (!prev) { by.set(key, { ...d, certCount: 1, scope: [...(Array.isArray(d.scope) ? d.scope : [d.scope])] }); continue }
    prev.certCount++
    for (const s of (Array.isArray(d.scope) ? d.scope : [d.scope])) if (!prev.scope.includes(s)) prev.scope.push(s)
    if ((d.exp || 0) > (prev.exp || 0)) { prev.exp = d.exp; prev.nonce = d.nonce; prev.label = d.label || prev.label }
  }
  return [...by.values()]
}

/**
 * LA lista de dispositivos: el acta, con el certificado de cada uno pegado.
 *
 * El acta es quien dice de quién es el perfil; los certificados son el reflejo de esa
 * decisión y pueden faltar (retirados, vencidos). Un miembro sin certificado sale igual,
 * marcado como «sin acceso», porque es exactamente el que hay que poder quitar.
 *
 * Si todavía no hay acta (bóveda anterior al acta, o sin volcar), se cae a los
 * certificados: peor lista, pero lista.
 */
function mergeMembersAndCerts (members, issued) {
  const certs = new Map()
  for (const d of groupByDevice(issued)) certs.set(d.sub || d.deviceId || d.nonce, d)
  if (!Array.isArray(members) || !members.length) return [...certs.values()]
  return members.map((m) => {
    const cert = certs.get(m.pub)
    return {
      ...(cert || {}),
      sub: m.pub,
      deviceId: m.id || cert?.deviceId || '????-????',
      label: m.label || cert?.label || '',
      isMaster: !!m.isMaster,
      // La bóveda donde corre esta TUI (las demás que sellan son hermanas: Lambda, otra PC).
      isMe: !!m.isMe,
      cn: m.cn || null,
      // De una llave de comunicación: la maestra de SU bóveda, para pintarla debajo de ella.
      vault: m.vault || null,
      // CUÁNDO ENTRÓ. Venía en el acta y se perdía aquí, así que la lista no podía
      // enseñarlo por mucho que se quisiera. El nombre lo pone el propio aparato y muchas
      // veces no distingue nada: la fecha es lo que deja reconocer cuál es cuál.
      addedAt: m.addedAt || null,
      // El master es la propia bóveda: no tiene (ni necesita) certificado. Un servicio
      // tampoco lleva uno de dispositivo. Marcarlos «sin acceso» sería una alarma falsa.
      noAccess: !cert && !m.isMaster && !m.cn,
      // QUÉ CORRE ESE APARATO (CONVENCIONES §14). Lo apunta la bóveda cuando le habla, así
      // que aquí solo hay que dejarlo pasar — que es justo lo que le faltaba a `addedAt`.
      running: m.running || null,
      // LO QUE NECESITA Y EL ACTA NO LE DA (`needs` de su anuncio). Se pinta como aviso.
      missing: m.missing || [],
      // DÓNDE CORRE (`@dotrino/identity/machine`): lo último que dijo firmado o, si no, lo
      // que dijo al emparejarse. Es lo que distingue tres navegadores que se llaman igual.
      machine: m.machine || cert?.machine || null,
      // SI LE LLEGAN LOS AVISOS, solo en quien aprueba (`undefined` = no aprueba, no se pinta).
      notifiedAt: (m.caps || []).includes('approve') && 'notifiedAt' in m ? m.notifiedAt : undefined
    }
  })
}

/** La entrada de bloqueo de un aparato (por su llave), o `null` si no está bloqueado. */
const blockedOf = (st, pub) => (pub && (st.blocked || []).find((b) => b.pub === pub)) || null

function activeProfile (st) {
  const list = st.profiles?.profiles || []
  return list.find((p) => p.current) || list[0] || null
}
const activeId = (st) => activeProfile(st)?.id || undefined
/**
 * La contraseña del perfil ACTIVO, que la TUI ya guarda para toda la sesión al
 * desbloquear (ver `reunlockSilently`). Las operaciones que SELLAN una variable la
 * necesitan: sin ella el daemon cae a la llave de la máquina, que no abre la copia
 * maestra de un perfil con contraseña, y la escritura falla con «wrong password».
 */
const activePwd = (st) => st.sessionPwd?.get(activeId(st)) || undefined

function lockGlyph (p) {
  if (!p?.protected) return ''
  return p.locked ? '🔒' : '🔓'
}

/**
 * AL ENTRAR SE DICE SI HAY VERSIÓN NUEVA, Y SE OFRECE INSTALARLA (dueño, 2026-10-13: como
 * hace la app de Terminal). El servicio ya se actualiza solo; esto es para quien está
 * mirando: enterarse ahí mismo, instalarla sin salir y, al terminar, reiniciar.
 *
 * Se mira EN SEGUNDO PLANO: la pantalla sale al momento y el aviso llega cuando el registro
 * contesta. «No se pudo mirar» no es «estás al día»: no se dice nada y queda en `st.update`.
 */
function checkForUpdate (st, { latest = up.latestRelease } = {}) {
  if (VERSION === 'dev') return
  st.update = { checking: true }
  Promise.resolve().then(() => latest()).then((r) => {
    if (!r || r.ok === false) { st.update = { failed: (r && 'reason' in r && r.reason) || 'unknown' }; return }
    st.update = up.isNewer(r.version, VERSION) ? { release: r, offer: true } : { current: true }
  }).catch((e) => { st.update = { failed: e?.message || String(e) } })
}

/** Pregunta UNA vez por sesión. Decir que no deja el aviso arriba, sin volver a preguntar. */
function offerUpdate (term, st) {
  const i = L(st)
  const r = st.update.release
  st.update = { release: r }
  setConfirm(st, { text: i.updateOffer(r.version, VERSION), onYes: () => installUpdate(term, st, r) })
}

async function installUpdate (term, st, release, { install = (rel) => up.installRelease(rel), userInstall = up.canSelfUpdate } = {}) {
  const i = L(st)
  // Solo una instalación que puede cambiarse sola (la de usuario de Linux, el instalador de
  // Windows, la app de macOS) se cambia desde aquí. Un paquete del sistema es de root: no se
  // pide la contraseña por dentro, se dice el comando.
  if (!userInstall()) { flash(st, i.updateNeedsCommand, 'warn'); return }
  const r = await guard(term, st, i.updateInstalling(release.version), () => install(release))
  if (!r.ok) return
  if (!r.v.ok) { flash(st, i.updateFailed(r.v.reason), 'danger'); return }
  try { up.noteUpdated(vc.vaultDir(), { from: st.state?.version || VERSION, to: r.v.version }) } catch (e) {
    flash(st, i.updateNoteFailed(e.message), 'warn')
  }
  st.update = { installed: r.v.version }
  // WINDOWS: el instalador ya corre; cierra la bóveda y esta pantalla (son el mismo .exe), las
  // cambia y vuelve a arrancar la bóveda. La ventana vuelve sola. No hay nada que preguntar.
  if (r.v.then === 'exit' && process.platform === 'win32') { flash(st, i.updateWindowsInstalling(r.v.version), 'warn'); return }
  // Reiniciar se PREGUNTA: cierra las bóvedas abiertas y corta lo que estén haciendo los
  // aparatos. Si dices que no, el servicio se reinicia solo en un par de minutos.
  setConfirm(st, {
    text: i.updateRestartOffer(r.v.version),
    onYes: async () => {
      const rr = await guard(term, st, i.updateRestarting, () => restartDaemonService({ pid: st.state?.pid, alive: vc.daemonAlive }))
      if (!rr.ok) return
      st.relaunch = true
      st.quit = true
    },
    onNo: () => { flash(st, i.updateRestartLater(r.v.version)) }
  })
}

// -------------------- render: modelo de filas + listas ---------------------

/**
 * Dibuja una lista con scroll. `rows`: [{ text, sel?, meta? }]. `selIdx` indexa el
 * SUBCONJUNTO seleccionable. Devuelve exactamente `height` líneas.
 */
function renderList (rows, selIdx, height, cols, t, scrollRef) {
  const selectable = []
  rows.forEach((r, i) => { if (r.sel) selectable.push(i) })
  const curRow = selectable.length ? selectable[Math.max(0, Math.min(selIdx, selectable.length - 1))] : -1

  let top = scrollRef.value || 0
  if (curRow >= 0) {
    if (curRow < top) top = curRow
    else if (curRow >= top + height) top = curRow - height + 1
  }
  top = Math.max(0, Math.min(top, Math.max(0, rows.length - height)))
  scrollRef.value = top

  const out = []
  for (let i = 0; i < height; i++) {
    const r = rows[top + i]
    if (!r) { out.push(''); continue }
    if (top + i === curRow) out.push(t.sel(r.text, cols))
    else out.push(r.text)
  }
  return out
}

/**
 * Scroll simple para una lista de líneas planas (no seleccionables). Igual idea
 * que `renderList`, pero sin índice de selección: solo desplaza la ventana.
 */
function scrollBody (lines, height, scrollRef) {
  let top = scrollRef.value || 0
  top = Math.max(0, Math.min(top, Math.max(0, lines.length - height)))
  scrollRef.value = top
  const out = []
  for (let i = 0; i < height; i++) out.push(lines[top + i] ?? '')
  return out
}

/**
 * Barra de ayuda que SIEMPRE deja ver lo global (idioma y salir): si los segmentos
 * no caben, recorta desde el MEDIO y marca el corte con «…». Sin esto, en 80
 * columnas la ayuda se cortaba por la derecha y las teclas del final (justo las
 * globales) no existían para quien no las supiera de memoria.
 */
function fitHelp (segs, cols) {
  const join = (a) => a.join(' · ')
  if (widthOf(join(segs)) + 1 <= cols) return join(segs)
  const head = segs.slice(0, 1)
  const tail = segs.slice(-2)
  const mid = segs.slice(1, -2)
  while (mid.length) {
    mid.pop()
    const cand = join([...head, ...mid, '…', ...tail])
    if (widthOf(cand) + 1 <= cols) return cand
  }
  return join([...head, '…', ...tail])
}

/**
 * La barra de ayuda en VARIAS líneas cuando no cabe en una. Recortar del medio escondía
 * justo las teclas de la pantalla —en 80 columnas, Bóvedas perdía la mitad—, y una tecla
 * que no se ve es una tecla que no existe para quien no la sepa de memoria.
 *
 * Se reparte por segmentos enteros (una tecla nunca se parte en dos líneas). `maxLines`
 * es lo que deja el alto del terminal: si ni así caben, la última línea vuelve a recortar
 * del medio con `fitHelp`, que conserva el idioma y la salida.
 */
function wrapHelp (segs, cols, maxLines = Infinity) {
  const sep = ' · '
  const lines = []
  let cur = []
  for (const seg of segs) {
    if (cur.length && widthOf([...cur, seg].join(sep)) + 1 > cols) { lines.push(cur); cur = [seg] } else cur.push(seg)
  }
  if (cur.length) lines.push(cur)
  if (!lines.length) return ['']
  if (lines.length <= maxLines) return lines.map((l) => l.join(sep))
  const keep = Math.max(0, maxLines - 1)
  return [...lines.slice(0, keep).map((l) => l.join(sep)), fitHelp(lines.slice(keep).flat(), cols)]
}

/** Texto corrido partido por palabras para que quepa en `width` columnas. */
function wrapWords (text, width) {
  const out = []
  let line = ''
  for (const word of String(text).split(/\s+/).filter(Boolean)) {
    const cand = line ? line + ' ' + word : word
    if (line && widthOf(cand) > width) { out.push(line); line = word } else line = cand
  }
  if (line) out.push(line)
  return out
}

// --------------------------------- pantallas -------------------------------

function profileRows (st, t) {
  const i = L(st)
  const list = st.profiles?.profiles || []
  // SIN CUENTAS (instalación nueva): en vez de una lista vacía, las dos salidas que hay.
  // Se espera a tener la lista: mientras carga, `st.profiles` es null y no hay que
  // proponer crear una cuenta a quien ya tiene varias.
  if (st.profiles && !list.length) {
    return [
      { text: ' ' + t.muted(i.noAccountsIntro), sel: false },
      { text: '', sel: false },
      { text: ` ${t.bold(i.firstCreate)}`, sel: true, meta: { action: 'new' } },
      { text: t.muted('     ' + i.firstCreateHint), sel: false },
      { text: '', sel: false },
      { text: ` ${t.bold(i.firstJoin)}`, sel: true, meta: { action: 'join' } },
      { text: t.muted('     ' + i.firstJoinHint), sel: false }
    ]
  }
  return list.map((p) => {
    const mark = p.current ? t.accent('●') : ' '
    const lk = !p.protected
      ? t.muted(i.noPassword)
      : `${p.locked ? t.warn(i.locked) : t.ok(i.unlocked)} ${t.muted('· ' + doorsSummary(i, p))}`
    const name = p.current ? t.bold(p.name || i.noName) : (p.name || i.noName)
    return { text: ` ${mark} ${name}   ${t.muted(p.id)}   ${t.muted(p.fingerprint || '—')}   ${lk}`, sel: true, meta: p }
  })
}

/** `n`: una bóveda (cuenta) nueva y vacía. También la primera, desde la pantalla sin cuentas. */
function promptNewVault (term, st) {
  const i = L(st)
  setInput(st, {
    label: i.newVaultLabel,
    hint: i.newVaultHint,
    onSubmit: async (name) => {
      st.input = null
      if (!name.trim()) { flash(st, i.nameEmpty, 'danger'); return }
      const r = await guard(term, st, i.creatingVault, () => vc.addProfile(name.trim()))
      if (r.ok) { flash(st, i.vaultCreated(name.trim())); st.sel.profiles = 0; await refreshProfiles(term, st) }
    },
    onCancel: () => { st.input = null }
  })
}

/** Una puerta dicha corta: «llave (toque) + contraseña». */
function doorLabel (i, d) {
  const base = d.kind === 'password' ? i.doorPassword : d.kind === 'fido2' ? i.doorTouch : d.kind === 'chalresp' ? i.doorNoTouch : d.kind
  return d.withPassword ? base + i.doorPlusPassword : base
}
/** Con qué se abre un perfil: «contraseña o llave (toque)». */
const doorsSummary = (i, p) => (p.doors || []).map((d) => doorLabel(i, d)).join(i.doorsOr) || i.doorPassword

/**
 * CON QUÉ SE ABRE LA BÓVEDA (`docs/llaves-de-hardware.md` §2bis). Las puertas que tiene y las
 * que se le pueden añadir. La contraseña se sigue poniendo con `c` en Perfiles; aquí se ve y
 * se puede quitar como cualquier otra puerta.
 */
function doorRows (st, t) {
  const i = L(st)
  const p = (st.profiles?.profiles || []).find((x) => x.id === st.doorsFor)
  if (!p) return [{ text: t.muted(' —'), sel: false }]
  const rows = [{ text: t.muted(' ' + i.doorsIntro(p.name || p.id)), sel: false }, { text: '', sel: false }]
  if (!p.protected) rows.push({ text: ' ' + t.muted(i.doorsNone), sel: false })
  for (const d of p.doors || []) {
    const when = d.createdAt ? new Date(d.createdAt).toISOString().slice(0, 10) : ''
    rows.push({ text: ` ${t.bold(doorLabel(i, d))}   ${t.muted(d.label || '')}   ${t.muted(when)}`, sel: true, meta: { door: d } })
  }
  rows.push({ text: '', sel: false })
  for (const [add, label, hint] of [
    ['touch', i.addTouchKey, i.addTouchKeyHint],
    ['notouch', i.addNoTouchKey, i.addNoTouchKeyHint],
    ['touchpwd', i.addKeyWithPassword, i.addKeyWithPasswordHint]
  ]) {
    rows.push({ text: ' ' + t.accent(label), sel: true, meta: { add } })
    rows.push({ text: t.muted('     ' + hint), sel: false })
  }
  return rows
}

/**
 * AJUSTES DE LA BÓVEDA (no de un perfil). Cada regla se lee como una frase con su estado, y
 * Enter la cambia. Hoy hay una: pedir aprobación para actualizarse.
 *
 * `st.settings` es lo leído al entrar: `{ updateApproval }`, o `{ error }` si el ajuste no se
 * pudo leer — que se DICE, no se pinta como apagado: apagado es «se actualiza sola».
 */
const settingsDir = (st) => st.settingsDir || vc.vaultDir()
function loadSettings (st) {
  try { st.settings = readSettings(settingsDir(st)) } catch (e) { st.settings = { error: e?.message || String(e) } }
}
function settingsRows (st, t) {
  const i = L(st)
  const cfg = st.settings
  if (!cfg) return [{ text: t.muted(' —'), sel: false }]
  const rows = []
  if (cfg.error) {
    rows.push({ text: ' ' + t.warn(i.settingsUnreadable), sel: false })
    rows.push({ text: t.muted('   ' + i.settingsUnreadableHint), sel: false })
    rows.push({ text: '', sel: false })
  }
  const phrase = cfg.error ? i.settingUpdateUnknown : cfg.updateApproval ? i.settingUpdateAsks : i.settingUpdateAlone
  rows.push({ text: ` ${t.bold(phrase)}   ${t.accent(i.settingChange)}`, sel: true, meta: { setting: 'updateApproval' } })
  rows.push({ text: t.muted('   ' + i.settingUpdateHint1), sel: false })
  rows.push({ text: t.muted('   ' + i.settingUpdateHint2), sel: false })
  // ARRANCAR AL INICIAR SESIÓN. En Linux lo deja la unidad de systemd; en Windows y macOS no
  // había forma de pedirlo sin la línea de comandos, y una bóveda que hay que arrancar a mano
  // cada día es una bóveda que un día no está.
  const as = st.autostart
  if (as) {
    rows.push({ text: '', sel: false })
    if (as.how === 'none') {
      rows.push({ text: ' ' + t.muted(i.settingAutostartNoUnit), sel: false })
    } else {
      const f = as.error ? i.settingAutostartUnknown : as.on ? i.settingAutostartOn : i.settingAutostartOff
      rows.push({ text: ` ${t.bold(f)}   ${t.accent(i.settingChange)}`, sel: true, meta: { setting: 'autostart' } })
      rows.push({ text: t.muted('   ' + i.settingAutostartHint), sel: false })
    }
  }
  return rows
}

/** Mira si la bóveda arranca sola al iniciar sesión (`service.js`). `st.autostartApi`: pruebas. */
async function loadAutostart (st) {
  const api = st.autostartApi || service
  try { st.autostart = await api.autostartStatus() } catch (e) { st.autostart = { error: e?.message || String(e) } }
}
async function onKeySettings (term, st, key) {
  const i = L(st)
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  if (key.name === 'escape' || ch === 'b') { st.screen = 'profiles'; return true }
  const selectable = settingsRows(st, makeTheme()).filter((r) => r.sel)
  if (['up', 'down', 'pageup', 'pagedown', 'home', 'end'].includes(key.name)) { moveSel(st, key, 'settings', selectable.length); return true }
  const cur = selectable[Math.min(st.sel.settings || 0, selectable.length - 1)]?.meta
  if (cur?.setting === 'autostart' && (key.name === 'enter' || (key.name === 'char' && key.ch === ' '))) {
    const api = st.autostartApi || service
    const on = !st.autostart?.on
    const r = await guard(term, st, i.settingAutostartSaving, () => (on ? api.enableAutostart() : api.disableAutostart()))
    if (!r.ok) return true
    if (!r.v?.ok) { flash(st, i.settingSaveFailed(r.v?.err || '?'), 'danger'); return true }
    await loadAutostart(st)
    flash(st, st.autostart?.on ? i.settingAutostartNowOn : i.settingAutostartNowOff)
    return true
  }
  if (key.name === 'enter' || (key.name === 'char' && key.ch === ' ')) {
    // Con el ajuste ilegible, Enter lo ESCRIBE de nuevo (encendido: es lo prudente cuando
    // no se sabe qué había); así la pantalla también es la salida del atasco.
    const next = st.settings?.error ? true : !st.settings?.updateApproval
    try {
      writeSettings(settingsDir(st), { updateApproval: next })
      loadSettings(st)
      flash(st, next ? i.settingUpdateNowAsks : i.settingUpdateNowAlone)
    } catch (e) { flash(st, i.settingSaveFailed(e?.message || String(e)), 'danger') }
  }
  return true
}

function deviceRows (st, t) {
  const i = L(st)
  const rows = []
  const pend = st.pending
  if (pend) {
    rows.push({ text: t.warn(i.pendingDevice(pend.deviceId)) + t.muted(i.pendingHint), sel: false })
    rows.push({ text: '', sel: false })
  }
  // UNA FILA POR APARATO, no por certificado. Antes se pintaba `issued` tal cual y un
  // aparato con dos certs (el viejo + el de la renovación) salía dos veces: parecían dos
  // máquinas. Se agrupa por llave y se muestra el cert vigente más largo.
  //
  // Y la lista sale del ACTA, no de los certificados: el acta dice quién es del perfil, y
  // los certificados son su reflejo. Un miembro sin certificado vigente —porque le
  // retiraron el papel pero no lo sacaron del acta, o porque se le venció— no salía en
  // ninguna pantalla del PC: invisible aquí, presente en la del navegador, y sin forma de
  // quitarlo más que adivinando su ID para el `revoke` de la línea de comandos.
  const devices = mergeMembersAndCerts(st.members, st.devices?.issued || [])
  if (!devices.length) {
    rows.push({ text: t.muted(i.noDevices), sel: false })
  }
  // FUNCIONAN Y CONVIENE SUBIRLOS: cuántos, arriba y en gris. Cuál, en su fila; el porqué, en la
  // consola web y en `dotrino-vault members`, que tienen sitio para una frase.
  const oldOf = (d) => deprecationFor(d.running, { os: d.machine?.os })
  const behind = deprecationSummary(devices.map(oldOf), st.lang === 'en' ? 'en' : 'es')
  if (behind) rows.push({ text: t.muted(' ' + behind), sel: false }, { text: '', sel: false })
  // PERMISOS SIN GUARDAR en uno o varios aparatos: se dice ARRIBA y se marca cada uno con
  // `*`, porque G los firma todos juntos y hay que ver qué entra antes de pulsarlo.
  const draft = draftChanges(st)
  const withChanges = new Set(draft.map((c) => c.pub))
  if (draft.length) {
    rows.unshift({ text: t.bold(' ' + i.devicesDraft(draft.length)), sel: false }, { text: '', sel: false })
  }
  // EN TRES GRUPOS: bóvedas (con su llave de comunicación debajo), aparatos y servicios. La regla
  // vive en `lib/src/core/memberGroups.js`, la misma que usa la consola.
  const isComm = isCommKey
  const GROUP_TITLE = { vaults: i.groupVaults, devices: i.groupDevices, services: i.groupServices }
  const ordered = groupMembers(devices, { keyOf: (d) => d.sub }).flatMap((g) => [{ title: GROUP_TITLE[g.group] }, ...g.items])
  for (const d of ordered) {
    if (d.title) {
      if (rows.length && rows[rows.length - 1].text !== '') rows.push({ text: '', sel: false })
      rows.push({ text: t.bold(' ' + d.title), sel: false })
      continue
    }
    const label = isComm(d) ? t.muted(i.commKey) : (d.label || t.muted(i.noLabel))
    // Dónde corre (`node · Linux 7.0 · mi-pc`), pegado al nombre: es con lo que se reconoce.
    const machine = machineLine(d.machine)
    const where = machine ? t.muted(`  ${machine}`) : ''
    const vars = devVarsOf(st, d.sub).length
    const debt = debtOf(st, d.sub)
    const since = d.addedAt ? t.muted(`  ${i.deviceSince}:${fmtExp(d.addedAt)}`) : ''
    // QUÉ VERSIÓN CORRE, y en color de aviso si no cuadra con la nuestra.
    //
    // Sin esto una incompatibilidad de versiones se ve como que ese aparato «no responde»,
    // que es el fallo más caro que ha tenido el ecosistema: el apagón del 1-2 de septiembre
    // fueron tres servicios reintentando cada 60 s contra una bóveda que ya no les
    // entendía, un día entero y sin una sola línea que lo dijera.
    //
    // Un aparato que todavía no ha hablado desde que arrancamos no sale: `null` es «no lo
    // sé», y escribir «desconocido» en cada fila sería ruido, no información.
    const old = oldOf(d)
    const running = d.running
      ? (d.running.compatible
          ? t.muted(`  ${i.runs}:${d.running.version}${old && old.available !== 'no' ? ` · ${i.worthUpdating(old.to)}` : ''}`)
          : t.warn(`  ${i.mismatch(d.running.product, d.running.version)}`))
      : ''
    const extra = (d.certCount > 1 ? t.muted(`  certs:${d.certCount}`) : '') +
      (vars ? t.muted(`  vars:${vars}`) : '') +
      running +
      (d.missing?.length ? t.warn(`  ${i.needsCaps(d.missing.map((c) => i.capName[c] || c).join(', '))}`) : '') +
      // En quien aprueba: si dijo que le llegan los avisos. No cambia a quién se le pide
      // (a todos); deja ver a cuál no le suena el pedido. Es un dato, va en gris.
      (d.notifiedAt === undefined ? '' : t.muted(`  ${d.notifiedAt ? i.notifyYes : i.notifyUnknown}`)) +
      // EN DEUDA: en el acta y sin poder abrir lo suyo. Va en color de aviso al lado de
      // sus variables, que es donde se mira cuando algo no arranca.
      (debt ? t.warn(`  ${i.deviceDebt(debt)}`) : '')
    // SIN ACCESO: está en el acta y no puede entrar. Es un aviso, no un adorno, así que va
    // en el color de aviso y en el sitio donde estaría su vencimiento.
    // BLOQUEADO: sigue en el acta pero la bóveda y los agentes no le atienden. Es un
    // aviso (lo decidió un aprobador o el dueño), así que va en el color de aviso y
    // delante de todo lo demás: es lo primero que hay que ver de esa fila.
    const bloq = blockedOf(st, d.sub)
    const status = (bloq ? t.warn(i.deviceBlocked) + '  ' : '') + (d.noAccess
      ? t.warn(i.deviceNoAccess)
      : d.isMaster
        ? t.muted(d.isMe ? i.thisVault : i.otherVault)
        : isComm(d)
          ? ''
          : t.muted('scope:' + shortScope(d.scope)) + '  ' + t.muted('exp:' + fmtExp(d.exp)))
    const mark = withChanges.has(d.sub) ? t.bold('*') : ' '
    const indent = d.child ? t.muted('  └ ') : ''
    rows.push({ text: `${mark}${indent}${t.bold(d.deviceId)}  ${label}${where}${since}  ${status}${extra}`, sel: true, meta: d })
  }
  const revoked = st.devices?.revoked || []
  if (revoked.length) {
    rows.push({ text: '', sel: false })
    rows.push({ text: t.muted(i.revokedCount(revoked.length)), sel: false })
  }
  return rows
}

/**
 * ENTRAR CON USUARIO Y CONTRASEÑA (`docs/temporary-access.md`).
 *
 * Esto estaba SOLO en la línea de comandos, y es lo que la regla de las tres versiones no
 * admite: lo que hace el binario tiene que poder hacerse en su pantalla. El canal es el
 * MISMO que usa `dotrino-vault logins` —una pieza, no dos—, así que no se pueden
 * desincronizar.
 *
 * Lo que se ve de cada uno es lo que hace falta para decidir: su DIRECCIÓN (que es lo que
 * se teclea en el equipo prestado), cuántas sesiones tiene abiertas, y si está esperando
 * por intentos fallidos.
 */
function loginRows (st, t) {
  const i = L(st)
  const rows = []
  const list = st.logins || []
  if (!list.length) {
    rows.push({ text: t.muted(i.noLogins), sel: false })
    rows.push({ text: '', sel: false })
    rows.push({ text: t.muted(i.loginsHint), sel: false })
    return rows
  }
  for (const l of list) {
    const wait = l.blockedUntil > Date.now() ? Math.ceil((l.blockedUntil - Date.now()) / 1000) : 0
    const opened = (l.sessions || []).length
    const extra = [
      opened ? t.warn('  ' + i.loginOpen(opened)) : t.muted('  ' + i.loginOpen(0)),
      l.label ? t.muted('  «' + l.label + '»') : '',
      wait ? t.danger('  ' + i.loginWait(wait)) : '',
      l.createdAt ? t.muted('  ' + i.loginCreated(fmtExp(l.createdAt))) : ''
    ].join('')
    rows.push({ text: ` ${t.bold(l.address || l.user)}  ${t.muted(l.deviceId || '????-????')}${extra}`, sel: true, meta: l })
  }
  return rows
}

/**
 * LA PREGUNTA DEL EMPAREJAMIENTO. La decisión es del vault (es quien lo inicia) y
 * este daemon puede tener varias cuentas: antes de mostrar el QR hay que decir a
 * cuál entra el dispositivo. Se responde con las tres formas que existen —una
 * cuenta que ya vive aquí, una nueva que se estrena para él, o un SERVICIO de la
 * cuenta activa—; la cuarta («adoptar la que trae el aparato») necesita el
 * protocolo de adopción y se muestra desactivada para no prometer lo que todavía
 * no hace (docs/vinculacion-de-cuentas.md §5).
 *
 * Lo del servicio estaba SOLO en la línea de comandos (`pair --service <ns>`), y una
 * máquina que sirve el proxy no se empareja de otra manera: sin esta opción, la TUI
 * te dejaba a medio camino y había que salirse a la terminal a terminar el trabajo.
 */
function pairModeRows (st, t) {
  const i = L(st)
  const ap = activeProfile(st)
  const rows = [{ text: t.muted(' ' + i.pairModeIntro), sel: false }, { text: '', sel: false }]
  rows.push({ text: ` ${t.bold(i.pairModeHere(ap?.name || ap?.id || '—'))}`, sel: true, meta: { mode: 'here' } })
  rows.push({ text: t.muted('     ' + i.pairModeHereHint), sel: false })
  rows.push({ text: '', sel: false })
  rows.push({ text: ` ${t.bold(i.pairModeNew)}`, sel: true, meta: { mode: 'new' } })
  rows.push({ text: t.muted('     ' + i.pairModeNewHint), sel: false })
  rows.push({ text: '', sel: false })
  rows.push({ text: ` ${t.bold(i.pairModeService)}`, sel: true, meta: { mode: 'service' } })
  rows.push({ text: t.muted('     ' + i.pairModeServiceHint), sel: false })
  rows.push({ text: '', sel: false })
  rows.push({ text: ' ' + t.muted(i.pairModeAdopt), sel: false })
  rows.push({ text: t.muted('     (' + i.pairModeAdoptSoon + ')'), sel: false })
  return rows
}

/**
 * PERMISOS de un dispositivo. Los cuatro que existen, con lo que significan en cristiano y
 * una marca de si los tiene. El de administrar va aparte y avisado: es el único que deja
 * a ese aparato meter y sacar dispositivos sin venir aquí.
 */
/**
 * TODOS los permisos que el acta reconoce para un aparato, en el orden en que se leen: de
 * lo cotidiano a lo que cambia quién manda.
 *
 * `approve` y `sealer` faltaban, y solo se podían conceder por la CLI. Un permiso que
 * existe y no se ve en la pantalla que se llama «permisos» hace creer que no existe — y
 * `sealer` es justo el que hay que entender para el multivault. Se ven siempre, aunque en
 * un teléfono normal `sealer` no lo vaya a usar nadie: verlo apagado explica el modelo
 * (dueño, 2026-08-31).
 *
 * `unattended` entró por lo mismo (dueño, 2026-09-01): era una marca local de la bóveda
 * —invisible aquí y solo tocable por la CLI— y encima con el sentido invertido. Es EL
 * permiso que hay que entender para un servidor: dice si esa máquina se lleva tus claves
 * privadas sola o si te lo pregunta. Verlo apagado es la mitad del mensaje.
 */
/**
 * EL ORDEN LO ELIGE ESTA PANTALLA; LA LISTA LA MANDA EL ACTA.
 *
 * Antes esto era una lista suelta escrita a mano, y por eso cada permiso nuevo se quedó
 * invisible aquí durante semanas —`sealer`, `unattended` y `secrets`, tres veces el mismo
 * fallo—. Ahora el orden se cura a mano, que es una decisión de diseño, pero lo que no
 * esté nombrado se añade al final: un permiso puede salir en mal sitio, nunca desaparecer.
 * `test/tui-permissions.test.mjs` exige además que todos tengan nombre en los dos idiomas.
 */
const ORDER = ['sign', 'store', 'read', 'admin', 'approve', 'passwords', 'terminal', 'desktop', 'sealer', 'unattended', 'replica']
const CAPS_ORDER = [...ORDER.filter((c) => DEVICE_CAPS.includes(c)),
  ...DEVICE_CAPS.filter((c) => !ORDER.includes(c))]

/**
 * EL CAJÓN NO ES UNA CASILLA (dueño, 2026-10-13: «no entiendo por qué es un permiso el
 * acceso a un cajón, el cn ya garantiza eso»). Antes un servicio traía aquí «secretos
 * «passmanager»» al lado de «contrasenas», y parecían dos permisos sobre lo mismo. Un
 * servicio abre el cajón de su nombre por ser ese servicio: se DICE arriba de la lista
 * (`capsDrawer`), y no se marca ni se desmarca.
 */

/** Con lo que entra un aparato si no eliges otra cosa: lo mismo que `pair` sin `--scope`. */
const PAIR_DEFAULT_CAPS = ['sign', 'read', 'store']

/**
 * La lista de casillas de permisos, la MISMA para editar un aparato y para elegir con qué
 * entra uno nuevo: una pantalla que dice lo mismo de dos maneras acaba diciendo dos cosas.
 * `real` es contra qué se marca el `*` (lo que hay en el acta); al emparejar no hay acta
 * todavía y se pasa `has`, así que no sale ninguna marca.
 */
function capChecklist (i, t, { cn = null, has, real = has }) {
  const rows = []
  let touched = 0
  if (cn) rows.push({ text: t.muted(' ' + i.capsDrawer(cn)), sel: false }, { text: '', sel: false })
  for (const cap of CAPS_ORDER) {
    const mark = has.has(cap) ? '[x]' : '[ ]'
    const name = i.capName[cap]
    // LO QUE CAMBIA SE SEÑALA. Sin esto el borrador es indistinguible del acta y no sabes
    // qué vas a firmar — que es justo lo que hace peligroso acumular cambios.
    const cambia = has.has(cap) !== real.has(cap)
    if (cambia) touched++
    // El título ES el nombre del permiso —el mismo que se teclea en `caps <ID> +admin`—
    // así que no hay que repetirlo al lado. Lo que hace va debajo.
    const line = ` ${mark}${cambia ? t.bold('*') : ' '} ${cap === 'admin' ? t.bold(name) : name}`
    rows.push({ text: line, sel: true, meta: { cap } })
    rows.push({ text: t.muted('      ' + i.capHint[cap]), sel: false })
  }
  return { rows, tocados: touched }
}

/**
 * EL BORRADOR ES DE TODA LA BÓVEDA, no de un aparato (dueño, 2026-09-26: «hay que
 * extenderlo a guardar después de cambiar permisos de varios dispositivos, con esto me
 * evito más actas inútiles»). `st.capsDrafts` guarda, por llave, la lista que QUEDARÍA;
 * un aparato que vuelve a coincidir con el acta sale del borrador.
 */
const sameCaps = (a, b) => { const x = new Set(a || []); const y = new Set(b || []); return x.size === y.size && [...x].every((c) => y.has(c)) }
const draftCapsOf = (st, member) => st.capsDrafts?.[member.pub] || member.caps || []
function setCapsDraft (st, member, caps) {
  const drafts = { ...(st.capsDrafts || {}) }
  if (sameCaps(caps, member.caps)) delete drafts[member.pub]
  else drafts[member.pub] = [...caps]
  st.capsDrafts = drafts
}
/**
 * DISPOSITIVO O SERVICIO (dueño, 2026-10-28): el cajón (`cn`) va en el mismo borrador y se
 * guarda en la misma acta que los permisos. `st.cnDrafts[pub]` es el cajón que QUEDARÍA
 * (`null` = dispositivo); si vuelve a coincidir con el acta, sale del borrador.
 */
const draftCnOf = (st, member) => (member.pub in (st.cnDrafts || {}) ? st.cnDrafts[member.pub] : (member.cn || null))
function setCnDraft (st, member, cn) {
  const drafts = { ...(st.cnDrafts || {}) }
  if ((cn || null) === (member.cn || null)) delete drafts[member.pub]
  else drafts[member.pub] = cn || null
  st.cnDrafts = drafts
}
/** Lo que se firmaría ahora: un cambio por aparato que sigue en el acta y difiere de ella. */
function draftChanges (st) {
  const out = []
  const pubs = new Set([...Object.keys(st.capsDrafts || {}), ...Object.keys(st.cnDrafts || {})])
  for (const pub of pubs) {
    const member = (st.members || []).find((m) => m.pub === pub)
    if (!member) continue
    const caps = draftCapsOf(st, member)
    const cn = draftCnOf(st, member)
    const cnChanged = cn !== (member.cn || null)
    if (sameCaps(caps, member.caps) && !cnChanged) continue
    const real = new Set(member.caps || []); const has = new Set(caps)
    const n = [...new Set([...has, ...real])].filter((c) => has.has(c) !== real.has(c)).length + (cnChanged ? 1 : 0)
    out.push({ pub, caps: [...caps], ...(cnChanged ? { cn } : {}), member, n })
  }
  return out
}

/**
 * CON CAMBIOS SIN GUARDAR, IRSE SE PREGUNTA. Tirarlos callando es perder trabajo sin
 * decirlo, y es justo lo que un borrador no debe hacer. Sin cambios, se va sin preguntar:
 * confirmar por nada es ruido.
 */
function unlessDrafts (st, fn) {
  const n = draftChanges(st).length
  if (!n) return fn()
  setConfirm(st, { text: L(st).capsDiscardAll(n), onYes: async () => { st.capsDrafts = {}; st.cnDrafts = {}; await fn() } })
}

/**
 * GUARDAR: UNA sola acta con todo lo que hayas tocado, en uno o en varios aparatos.
 * Administrar se PREGUNTA, y se pregunta AL GUARDAR: es cuando pasa a ser verdad.
 */
async function saveCapsDrafts (term, st) {
  const i = L(st)
  const changes = draftChanges(st)
  if (!changes.length) { flash(st, i.capsNothing); return }
  const save = async () => {
    const r = await guard(term, st, i.applyingCaps, () => vc.setDevicesCaps(changes.map(({ pub, caps, cn }) => ({ pub, caps, ...(cn !== undefined ? { cn } : {}) })), activeId(st)))
    if (!r.ok) return
    applyDump(st, r.v)
    st.capsDrafts = {}; st.cnDrafts = {}
    await refreshMembers(term, st)
    flash(st, i.capsSavedMany(changes.reduce((a, c) => a + c.n, 0), changes.length))
  }
  const newAdmins = changes.filter((c) => c.caps.includes('admin') && !(c.member.caps || []).includes('admin'))
  if (newAdmins.length) {
    setConfirm(st, { text: i.confirmAdmin(newAdmins.map((c) => c.member.id || deviceIdOf(st, c.pub)).join(', ')), onYes: save })
    return
  }
  await save()
}

function capsRows (st, t) {
  const i = L(st)
  const target = st.capsFor
  if (!target) return [{ text: t.muted(i.loading), sel: false }]
  const member = (st.members || []).find((m) => m.pub === target.pub)
  if (!member) return [{ text: t.muted(i.capsNoMember), sel: false }]

  // EL BORRADOR manda sobre lo que hay en el acta: es lo que estás a punto de dejar.
  const real = new Set(member.caps || [])
  const has = new Set(draftCapsOf(st, member))
  const comm = isCommKey(member)
  const { rows: list, tocados: capsTouched } = capChecklist(i, t, { cn: comm ? member.cn : null, has, real })
  // EL CAJÓN, última fila: decide si es un dispositivo o un servicio, y se cambia sin
  // re-enrolar. La llave de comunicación de la bóveda no tiene esta fila.
  const cn = draftCnOf(st, member)
  const cnChanged = cn !== (member.cn || null)
  const drawer = comm
    ? []
    : [
        { text: ` ${cnChanged ? t.bold('*') : ' '} ${cn ? i.capsDrawerRow(cn) : i.capsDeviceRow}`, sel: true, meta: { drawer: true } },
        { text: t.muted('      ' + (cn ? i.capsDrawer(cn) + ' ' + i.capsServiceHint : i.capsDeviceHint)), sel: false }
      ]
  const touched = capsTouched + (cnChanged ? 1 : 0)
  const rows = [
    { text: ' ' + t.bold(i.capsFor(target.deviceId, member.label || '')), sel: false },
    { text: '', sel: false },
    ...list,
    ...drawer,
    { text: '', sel: false }
  ]
  // Lo que hay pendiente en OTROS aparatos también se dice aquí: G los guarda juntos.
  const others = draftChanges(st).filter((c) => c.pub !== member.pub)
  if (touched) rows.push({ text: ' ' + t.bold(i.capsPending(touched)), sel: false })
  if (others.length) rows.push({ text: ' ' + t.bold(i.capsPendingOthers(others.length)), sel: false })
  if (!touched && !others.length) rows.push({ text: t.muted(' ' + i.capsApplyHint), sel: false })
  return rows
}

/**
 * PERMISOS CON LOS QUE ENTRA el aparato que se va a emparejar (dueño, 2026-09-26: «al
 * emparejar debería escoger los permisos, caso contrario estoy obligado a hacer dos
 * actas»). Se eligen ANTES del QR y viajan a la bóveda, no al QR: el aparato entra al acta
 * ya con ellos, en la misma que lo admite.
 */
function pairCapsRows (st, t) {
  const i = L(st)
  const pc = st.pairCaps
  if (!pc) return [{ text: t.muted(i.loading), sel: false }]
  const { rows: list } = capChecklist(i, t, { cn: pc.service || null, has: new Set(pc.caps) })
  return [
    { text: ' ' + t.bold(pc.service ? i.pairCapsService(pc.service) : i.pairCapsFor(pc.label || '')), sel: false },
    { text: '', sel: false },
    ...list,
    { text: '', sel: false },
    { text: t.muted(' ' + i.pairCapsHint), sel: false }
  ]
}

/** Las variables por SCOPE: las que comparten todos los aparatos que sirven ese ns. */
function secretRows (st, t) {
  const i = L(st)
  const ns = st.secrets?.ns || {}
  const names = Object.keys(ns).sort()
  const rows = []
  // El puntero a la otra pantalla va SIEMPRE, con scopes y sin ellos: es la mitad de la
  // función y quien la busca no tiene por qué adivinar que vive en Dispositivos.
  const footer = [{ text: '', sel: false }, { text: t.muted(' ' + i.devVarsElsewhere), sel: false }]
  // ARRIBA DEL TODO, antes que las variables: lo que está sin sellar significa que esos
  // aparatos NO están leyendo su configuración ahora mismo, y que solo la contraseña lo
  // arregla. Un aviso que hay que buscar no es un aviso.
  const head = []
  for (const [owner, info] of Object.entries(st.secrets?.pending || {})) {
    const who = (info?.members || []).map((m) => deviceIdOf(st, m.pub) + ' (' + m.keys.join(', ') + ')').join(', ')
    head.push({ text: t.warn(' ' + i.pendingSeal(owner, info?.kind, who)), sel: false })
  }
  const p = activeProfile(st)
  if (p && !p.protected) head.push({ text: t.warn(' ' + i.noPasswordWarn), sel: false })
  if (head.length) head.push({ text: '', sel: false })
  if (!names.length) return [...head, { text: t.muted(i.noScopes), sel: false }, ...footer]
  rows.push(...head)
  for (const n of names) {
    rows.push({ text: t.accent(` ▸ ${n}`) + t.muted(i.scopeOf(n)), sel: true, meta: { ns: n, key: null } })
    for (const k of sortByKey(ns[n])) {
      rows.push({ text: varLine(k, t, i), sel: true, meta: { ns: n, key: k.key, public: k.public } })
    }
  }
  return [...rows, ...footer]
}

/** Las claves guardadas para UN aparato (`pub`), o `[]`. Cada una es `{key, public}`. */
const devVarsOf = (st, pub) => (st.secrets?.dev || []).find((x) => x.pub === pub)?.keys || []

/**
 * Lo que ese aparato NO puede abrir (§8.11). Un servicio que entra después de escrita
 * una variable no tiene envoltura de ella, y hasta que alguien se la reparta está en el
 * acta sin poder arrancar del todo. Aquí se cuenta cuántas, que es lo que cabe en una
 * fila; el detalle está en la consola.
 */
/** El ID corto de un aparato a partir de su llave, tal como lo enseña la lista de Aparatos. */
const deviceIdOf = (st, pub) =>
  (st.devices?.issued || []).find((d) => d.sub === pub)?.deviceId || (st.members || []).find((m) => m.pub === pub)?.id || pub.slice(0, 8)

const debtOf = (st, pub) => {
  const d = (st.secrets?.incomplete || []).find((x) => x.pub === pub)
  return d ? [...new Set(Object.values(d.owners || {}).flat())].length : 0
}

const sortByKey = (list) => (list || []).slice().sort((a, b) => a.key.localeCompare(b.key))

/**
 * Una variable: su nombre y su valor. La PÚBLICA enseña el suyo —pública significa que ese
 * valor puede salir de esta máquina, así que taparlo delante de su dueño, en la máquina
 * donde vive, era lo único que la marca no quería decir— con el aviso de que viaja cuando
 * la consola remota lo pide. La privada sigue tapada: no sale ni a esta pantalla.
 */
const varLine = (v, t, i) => `      ${v.key}   ` +
  (v.public ? `${short(v.value)}   ${t.warn(i.varPublic)}` : t.muted('••••••'))

/** Un valor largo no puede empujar la marca «pública» fuera de la pantalla. */
const short = (s) => {
  const v = String(s ?? '')
  return v.length > 40 ? v.slice(0, 39) + '…' : v
}

/**
 * Las variables de UN aparato. Se entra desde Dispositivos con `e`, ya con el aparato
 * elegido: por eso aquí no se vuelve a elegir, solo se agrega y se quita.
 */
function devVarRows (st, t) {
  const i = L(st)
  const target = st.varsFor
  if (!target) return [{ text: t.muted(i.loading), sel: false }]
  const keys = sortByKey(devVarsOf(st, target.pub))
  const rows = [
    { text: ' ' + t.bold(i.devVarsFor(target.deviceId, target.label || '')), sel: false },
    // Dato, no explicación: qué servicio es este aparato es lo que decide qué namespace
    // lee, y por lo tanto a qué variables del scope le ganan estas.
    { text: t.muted(' ' + i.devVarsService(target.cn)), sel: false },
    { text: '', sel: false }
  ]
  if (!keys.length) rows.push({ text: t.muted(' ' + i.noDevVars), sel: false })
  for (const k of keys) rows.push({ text: varLine(k, t, i), sel: true, meta: { key: k.key, public: k.public } })
  return rows
}

/**
 * PERFIL del usuario: nombre, foto y datos, tal como los tiene la bóveda. Es lo que se
 * edita en un dispositivo emparejado y se sincroniza aquí; esta pantalla sirve para
 * comprobar que llegó.
 *
 * Solo lectura A PROPÓSITO: el perfil se edita donde lo usas (el aparato), no en el
 * servidor donde vive la bóveda. Aquí se mira.
 */
function meRows (st, t) {
  const i = L(st)
  const me = st.me
  if (me === undefined) return [{ text: t.muted(i.loading), sel: false }]
  if (!me) return [{ text: t.muted(i.noProfile), sel: false }, { text: '', sel: false }, { text: t.muted(i.noProfileHint), sel: false }]

  const rows = []
  const field = (label, value, hidden) => rows.push({
    text: `  ${t.muted(String(label).padEnd(12))} ${value}${hidden ? t.muted(i.hidden) : ''}`, sel: false
  })
  rows.push({ text: t.muted(i.profileUpdated(me.updatedAt ? new Date(me.updatedAt).toLocaleString() : '—')), sel: false })
  rows.push({ text: '', sel: false })
  field(i.fieldName, me.nickname ? t.bold(me.nickname) : t.muted(i.noName))
  field(i.fieldPhoto, me.avatar
    ? `${me.avatar.type || '?'} · ${(me.avatar.bytes / 1024).toFixed(1)} KB`
    : t.muted(i.no))

  const STD = [['nombres', i.fieldFirstName], ['apellidos', i.fieldLastName], ['email', i.fieldEmail],
    ['telefono', i.fieldPhone], ['direccion', i.fieldAddress]]
  const filled = STD.filter(([k]) => me[k])
  if (filled.length) rows.push({ text: '', sel: false })
  for (const [k, label] of filled) field(label, me[k], me[k + 'Visible'] === false)

  // Lo PRIVADO viaja sellado y la bóveda no lo abre: se dice qué hay, no qué dice.
  if (Array.isArray(me.privateKeys) && me.privateKeys.length) {
    rows.push({ text: '', sel: false })
    field(i.privateData, me.privateKeys.join(', ') + t.muted(i.privateDataHint))
  }
  for (const [title, list] of [[i.links, me.links], [i.otherData, me.fields]]) {
    if (!Array.isArray(list) || !list.length) continue
    rows.push({ text: '', sel: false })
    rows.push({ text: t.accent(' ▸ ' + title), sel: false })
    for (const x of list) field(x.type || x.label || '', x.value, x.visible === false)
  }
  return rows
}

// --------------------------------- entrada ---------------------------------

function setInput (st, opts) {
  st.input = { value: '', mask: false, hint: '', ...opts }
}
function setConfirm (st, opts) { st.confirm = { ...opts } }

// --------------------------------- refresco --------------------------------

async function guard (term, st, msg, fn) {
  st.busy = msg
  render(term, st)
  try { const v = await fn(); st.busy = null; return { ok: true, v } } catch (e) { st.busy = null; flash(st, humanErr(e, st), 'danger'); return { ok: false, e } }
}

/**
 * ¿La bóveda ACTIVA está cerrada? El candado es POR BÓVEDA, no del vault: que una esté
 * cerrada no puede dejarte sin la lista ni sin poder entrar a otra.
 */
const activeLocked = (st) => { const p = activeProfile(st); return !!(p?.protected && p.locked) }

/** Los minutos que el daemon aguanta abierto (viene en `state.json`; 5 por defecto). */
const autoLockMin = (st) => Math.max(1, Math.round((st.state?.autoLockMs || 5 * 60 * 1000) / 60000))

/**
 * ¿Alguna de las bóvedas que abrió ESTA sesión se cerró sola?
 *
 * El plazo lo lleva el daemon (`profiles.js`), no la TUI: aquí solo se MIRA su foto
 * (`state.json`, que se reescribe cada dos segundos). Así hay un único reloj y no dos
 * que se desincronizan — y lo que decida el daemon es lo que manda, porque es quien
 * atiende.
 */
const autoLockedIds = (st) => (st.state?.profiles || [])
  .filter((p) => p.protected && p.locked && (st.sessionPwd?.has(p.id) || st.unlockedHere?.has(p.id)))
  .map((p) => p.id)

/**
 * Cuándo hay que despertar para enterarse. Sin esto la TUI se queda dormida en
 * `readKey()` hasta la siguiente tecla y seguiría enseñando los aparatos y los nombres
 * de las variables de una bóveda que el daemon ya cerró. Se suman ~2 s porque la foto
 * se reescribe cada dos: despertar en el instante justo leería la anterior.
 */
function autoLockWakeIn (st, now = Date.now()) {
  let at = 0
  for (const p of st.state?.profiles || []) {
    if (!p.until || !(st.sessionPwd?.has(p.id) || st.unlockedHere?.has(p.id))) continue
    at = at ? Math.min(at, p.until) : p.until
  }
  if (!at) return 0
  const left = at - now + 2200
  // El plazo ya pasó y la foto sigue diciendo que está abierta: el daemon no la está
  // reescribiendo (caído o colgado). Se insiste un rato y luego se deja de despertar, o
  // la TUI se quedaría dando vueltas contra una foto que no va a cambiar.
  if (left <= 0) return now - at > 15000 ? 0 : 1000
  return Math.max(250, left)
}

/**
 * BLOQUEO AUTOMÁTICO. Se cerró sola: se OLVIDA su contraseña y se sale de lo que se
 * estaba mirando (dentro se ven los aparatos, las variables y tus datos, que es justo
 * lo que el candado tapa).
 *
 * Olvidarla es la mitad que importa: sin esto la TUI la seguiría teniendo y la
 * reabriría sola en cuanto alguien pulsara Enter (ver `reunlockSilently`), así que el
 * candado del daemon no habría cerrado nada.
 */
/**
 * ¿Esta «tecla» la pulsó alguien? `tick` es el despertar del sondeo y `resize` lo manda el
 * terminal: ninguno de los dos es una persona delante, así que no estiran el candado.
 */
const isUse = (key) => key?.name !== 'tick' && key?.name !== 'resize'

/** Cada cuánto se le dice al daemon «sigo aquí». Muy por debajo del plazo del candado. */
const TOUCH_MS = 60_000
let lastTouch = 0

/**
 * Le dice al daemon que sigues delante, sin pedirle nada. Se llama al teclear.
 *
 * No se espera (`await`): estirar el candado no puede meterse en medio de lo que estabas
 * haciendo, y si se pierde un aviso, el siguiente llega un minuto después — con cinco de
 * plazo, no pasa nada.
 */
function stayHere (st, api = vc) {
  const now = Date.now()
  if (now - lastTouch < TOUCH_MS) return
  const p = (st.state?.profiles || []).find((x) => x.current)
  // Solo tiene sentido en un perfil con contraseña y abierto: sin candado no hay plazo
  // que estirar, y cerrado no hay nada que mantener abierto.
  if (!p?.protected || p.locked) return
  lastTouch = now
  try { Promise.resolve(api.touchProfile(p.id)).catch(() => {}) } catch (_) {}
}

async function forgetAutoLocked (term, st, api = vc) {
  const ids = autoLockedIds(st)
  if (!ids.length) return false
  for (const id of ids) { st.sessionPwd?.delete(id); st.unlockedHere?.delete(id) }
  const cur = (st.state?.profiles || []).find((p) => p.current)
  if (ids.includes(cur?.id) && st.screen !== 'profiles') {
    // Un modal abierto (una pregunta a medias) también se cierra: quien lo dejó abierto
    // ya no está delante.
    st.input = null
    st.confirm = null
    st.screen = 'profiles'
  }
  // Suelta lo cargado y repinta la lista con el candado ya echado (`refreshAll` no pide
  // el contenido de una bóveda cerrada).
  await refreshAll(term, st, api)
  // El aviso va DESPUÉS del refresco: si no, un tropiezo al refrescar lo pisaría con su
  // error rojo y el candado se cerraría en silencio.
  flash(st, L(st).autoLocked(autoLockMin(st)), 'warn')
  return true
}

// `api` es `vaultControl` — se recibe para poder probar ESTA función (la que se rompió)
// sin un daemon detrás, que es donde vive la regla de qué se pide y en qué orden.
async function refreshAll (term, st, api = vc) {
  // LA LISTA DE BÓVEDAS VA PRIMERO Y APARTE. Antes esto pedía el volcado de la bóveda
  // activa y, si esa era la cerrada, se salía sin llegar a guardar la lista: la TUI abría
  // en blanco, sin bóvedas y con un error rojo. O sea que la contraseña de UNA bóveda te
  // dejaba fuera del vault entero, que es exactamente lo que un candado por perfil no debe
  // hacer.
  const p = await guard(term, st, L(st).loadingVaults, () => api.listProfiles())
  if (p.ok) st.profiles = p.v
  // Sin cuentas todavía (instalación nueva): no hay contenido que pedir, y pedirlo solo
  // pintaría un error rojo encima de la pantalla que propone crear o unirse.
  if (p.ok && !(p.v?.profiles || []).length) {
    st.devices = null; st.secrets = null; st.members = []; st.blocked = []; st.me = undefined; st.capsDrafts = {}; st.cnDrafts = {}
    return
  }
  // Cerrada: no se pide su contenido, y tampoco se enseña un error por mirarla desde
  // fuera. Lo que hubiera cargado se suelta, para no dejar en pantalla lo de antes.
  if (activeLocked(st)) {
    st.devices = null; st.secrets = null; st.members = []; st.blocked = []; st.me = undefined; st.capsDrafts = {}; st.cnDrafts = {}
    return
  }
  const r = await guard(term, st, L(st).loading, () => api.snapshot(activeId(st)))
  if (!r.ok) return
  const { devices, secrets, profiles, record } = r.v
  if (profiles) st.profiles = profiles
  // Los DOS cajones de variables viajan juntos: `ns` (por scope) y `dev` (por aparato).
  if (secrets) st.secrets = { ns: secrets.ns || {}, dev: Array.isArray(secrets.dev) ? secrets.dev : [] }
  // El ACTA entra en el volcado normal: es de donde sale la lista de dispositivos (ver
  // `mergeMembersAndCerts`). Antes solo se pedía al abrir la pantalla de permisos.
  if (record) { st.members = record.members || []; st.blocked = Array.isArray(record.blocked) ? record.blocked : [] }
  if (devices) {
    const issued = (devices.issued || devices.active || devices.delegations || [])
    st.devices = { issued: await Promise.all(issued.map(async (d) => ({ ...d, deviceId: d.sub ? await api.deviceIdOf(d.sub) : '????-????' }))), revoked: devices.revoked || [] }
  }
}

/**
 * Guarda un volcado de dispositivos EN LOS DOS SITIOS.
 *
 * La lista se pinta desde el ACTA (`st.members`) con los certificados pegados
 * (`st.devices`), así que quedarse solo con la mitad deja la pantalla mintiendo: aprobar
 * un aparato no lo hacía aparecer y quitarlo no lo hacía desaparecer, hasta que algo
 * volviera a pedir el acta. Peor todavía en una lista: el aparato recién entrado no salía,
 * así que la fila «la última» era otra y quitarla se llevaba por delante a quien no era.
 */
function applyDump (st, v) {
  st.devices = v
  if (Array.isArray(v?.members)) st.members = v.members
  if (Array.isArray(v?.blocked)) st.blocked = v.blocked
}

async function refreshDevices (term, st) {
  const r = await guard(term, st, L(st).loadingDevices, () => vc.listDevices(activeId(st)))
  if (r.ok) applyDump(st, r.v)
}
async function refreshSecrets (term, st) {
  const r = await guard(term, st, L(st).loadingSecrets, () => vc.listSecrets(activeId(st)))
  if (r.ok) st.secrets = r.v
}
async function refreshMembers (term, st) {
  const r = await guard(term, st, L(st).loadingMembers, () => vc.listMembers(activeId(st)))
  if (r.ok) st.members = r.v
}
/**
 * Los inicios de sesión de la bóveda activa. Es una petición aparte del volcado normal a
 * propósito: no hace falta para nada más, y pedirla siempre sería sacar del cifrado algo
 * que nadie está mirando.
 */
async function refreshLogins (term, st, api = vc) {
  const r = await guard(term, st, L(st).loadingLogins, () => api.listLogins(activeId(st)))
  if (r.ok) st.logins = r.v
  else st.logins = []
}

async function refreshMe (term, st) {
  const r = await guard(term, st, L(st).loadingProfile, () => vc.getMe(activeId(st)))
  st.me = r.ok ? r.v : null
}
async function refreshProfiles (term, st, api = vc) {
  const r = await guard(term, st, L(st).loadingVaults, () => api.listProfiles())
  if (r.ok) st.profiles = r.v
}

/**
 * TECLEADA UNA VEZ, VALE PARA TODA LA SESIÓN de la TUI.
 *
 * El candado vive en la MEMORIA DEL DAEMON, así que cualquier cosa que se lleve ese
 * estado —un `systemctl restart` al actualizar, un reinicio del servicio, una petición
 * que se perdió— dejaba la bóveda cerrada otra vez EN MITAD de la sesión, y la TUI
 * volvía a pedir la contraseña como si nunca se hubiera tecleado.
 *
 * Por eso la contraseña de lo que se abre aquí se guarda en `st.sessionPwd` (SOLO en
 * memoria de este proceso) y se vuelve a usar en silencio para reabrir la misma bóveda.
 * Se olvida con el candado (`k`), al quitar la contraseña y al salir de la TUI, que es
 * exactamente donde el dueño dijo que tiene que volver a hacer falta.
 */
// `api` es `vaultControl` — se recibe para poder probar esto sin un daemon detrás.
async function reunlockSilently (term, st, p, api = vc) {
  const pwd = st.sessionPwd?.get(p.id)
  if (!pwd) return false
  const r = await guard(term, st, L(st).unlocking, () => api.unlockProfile(p.id, pwd))
  // Ya no vale (se la cambiaron desde otro sitio, o el freno está esperando): se olvida
  // y se vuelve al camino normal, que es preguntar diciendo por qué.
  if (!r.ok) { st.sessionPwd.delete(p.id); return false }
  await refreshProfiles(term, st, api)
  return true
}

/**
 * Pide la contraseña si hace falta y sigue. Lo que se abre aquí queda anotado en
 * `st.unlockedHere` para volver a cerrarlo AL SALIR (ver `runTui`): la contraseña dura lo
 * que dura la sesión, no hasta que alguien reinicie el servicio. Lo que ya estaba abierto
 * antes de entrar no se toca — no lo abrió esta pantalla, no le toca cerrarlo.
 */
async function ensureUnlocked (term, st, p, thenFn, reason = null, api = vc, key = undefined) {
  if (!p.protected || !p.locked) return thenFn()
  // Cerrada, pero la contraseña ya se tecleó en esta sesión: se reabre sin molestar.
  if (await reunlockSilently(term, st, p, api)) {
    const fresh = (st.profiles?.profiles || []).find((x) => x.id === p.id) || p
    return thenFn(fresh)
  }
  const i = L(st)
  const fresh = () => (st.profiles?.profiles || []).find((x) => x.id === p.id) || p
  const hasPassword = (p.doors || []).some((d) => d.kind === 'password')
  // CON LA LLAVE DE SEGURIDAD, si la bóveda tiene una: se le pide antes que la contraseña.
  // Una vez por intento (`key === undefined`); si no abre, se cae a la contraseña diciendo
  // por qué, o se para si la bóveda no tiene contraseña.
  const doors = hw.hardwareDoors(p)
  if (key === undefined && doors.length) {
    key = null
    st.busy = i.lookingForKey
    render(term, st)
    try {
      key = await hw.secretForDoors(doors, { onTouch: () => { st.busy = i.touchKey; render(term, st) } })
    } catch (e) { reason = i.keyFailed(humanErr(e, st)) } finally { st.busy = null }
    if (key && !key.withPassword) {
      const r = await guard(term, st, i.unlocking, () => api.unlockProfile(p.id, null, { door: key.door, secret: Buffer.from(key.secret).toString('base64') }))
      key.secret.fill(0)
      if (r.ok) {
        st.unlockedHere?.add(p.id)
        await refreshProfiles(term, st, api)
        return thenFn(fresh())
      }
      reason = humanErr(r.e, st)
      key = null
    }
    if (!key && !hasPassword) { flash(st, reason || i.plugKey, 'danger'); render(term, st); return }
  }
  setInput(st, {
    label: key ? i.passwordWithKey(p.name || p.id) : i.passwordOf(p.name || p.id),
    mask: true,
    // Si la anterior fue rechazada, el motivo se queda AQUÍ, pegado al campo, en vez de
    // irse en un aviso de cuatro segundos que se lleva el siguiente redibujado. Eso era lo
    // que hacía que un rechazo pareciera «me la vuelve a pedir porque sí».
    hint: reason || i.passwordToEdit,
    onSubmit: async (pwd) => {
      st.input = null
      const extra = key ? { door: key.door, secret: Buffer.from(key.secret).toString('base64') } : null
      const r = await guard(term, st, i.unlocking, () => api.unlockProfile(p.id, pwd, extra))
      // Rechazada: se vuelve a pedir en el acto, diciendo por qué. Cerrar el campo obligaba
      // a adivinar qué había pasado y a empezar de nuevo.
      if (!r.ok) return ensureUnlocked(term, st, p, thenFn, humanErr(r.e, st), api, key)
      if (key) key.secret.fill(0)
      st.unlockedHere?.add(p.id)
      // Solo la contraseña sola se recuerda para reabrir en silencio: la que va con llave
      // necesita la llave otra vez, que es justo su gracia.
      if (!key) st.sessionPwd?.set(p.id, pwd) // vale para toda la sesión (ver reunlockSilently)
      await refreshProfiles(term, st, api)
      await thenFn(fresh())
    },
    onCancel: () => { st.input = null }
  })
}

// --------------------------------- teclas ----------------------------------

function moveSel (st, key, screen, count) {
  if (count <= 0) { st.sel[screen] = 0; return }
  // Clampa el índice guardado ANTES de apply el delta: si la lista encogió, la
  // primera flecha debe moverse desde la posición visible, no desde un índice viejo.
  st.sel[screen] = Math.max(0, Math.min(st.sel[screen], count - 1))
  if (key.name === 'up') st.sel[screen] = Math.max(0, st.sel[screen] - 1)
  else if (key.name === 'down') st.sel[screen] = Math.min(count - 1, st.sel[screen] + 1)
  else if (key.name === 'pageup') st.sel[screen] = Math.max(0, st.sel[screen] - 5)
  else if (key.name === 'pagedown') st.sel[screen] = Math.min(count - 1, st.sel[screen] + 5)
  else if (key.name === 'home') st.sel[screen] = 0
  else if (key.name === 'end') st.sel[screen] = count - 1
}

/** Conmuta es⇄en, lo recuerda y lo dice en el idioma NUEVO. */
function toggleLang (st) {
  st.lang = otherLang(st.lang)
  saveLang(st.lang)
  flash(st, L(st).langChanged)
}

async function onKeyProfiles (term, st, key) {
  const i = L(st)
  const rows = profileRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'profiles', sels.length)
  const pick = sels[Math.min(st.sel.profiles, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  // En la pantalla sin cuentas las filas son ACCIONES (crear / unirse), no perfiles: nada
  // de lo que va sobre un perfil (entrar, renombrar, borrar…) puede recibir una.
  const cur = pick?.action ? null : pick

  if (key.name === 'enter' && pick?.action === 'new') {
    promptNewVault(term, st)
  } else if (key.name === 'enter' && pick?.action === 'join') {
    promptJoin(term, st)
  } else if (key.name === 'enter' && cur) {
    // Entrar a la bóveda: la activa (si no lo estaba ya) y pasa a sus pestañas
    // (Dispositivos/Scopes) — así siempre es explícito de qué bóveda son los ítems.
    //
    // Y si tiene candado, se pide la contraseña AQUÍ, antes de enseñar nada: dentro se ven
    // los aparatos, las variables y tus datos, que es justo lo que la contraseña tapa.
    await ensureUnlocked(term, st, cur, async (p = cur) => {
      if (!p.current) {
        const r = await guard(term, st, i.switchingVault, () => vc.useProfile(p.id))
        if (!r.ok) return
        flash(st, i.vaultNowActive(p.name || p.id))
      }
      // ENTRAR RECARGA TODO, SIEMPRE. Antes solo se recargaba al CAMBIAR de bóveda, y lo
      // que traía era `refreshDevices`: aparatos y acta, no las variables. Así que entrar a
      // la bóveda que ya estaba activa —el caso normal cuando estaba cerrada y acabas de
      // teclear la contraseña, que es cuando la memoria está vacía a propósito— dejaba
      // Scopes en blanco hasta que alguien pulsara F5. Un volcado trae las tres cosas.
      await refreshAll(term, st)
      st.screen = 'devices'
    })
  } else if (ch === 'p' && cur) {
    // Emparejar SIN tener que entrar antes: `p` significa lo mismo aquí que en la
    // pestaña Dispositivos. Se activa la bóveda elegida (el QR sale de UNA, y las
    // acciones siguientes —aprobar, revocar— miran a la activa) y se abre la
    // pregunta de a qué cuenta entra el dispositivo.
    await ensureUnlocked(term, st, cur, async (p = cur) => {
      if (!p.current) {
        const r = await guard(term, st, i.switchingVault, () => vc.useProfile(p.id))
        if (!r.ok) return
        await refreshAll(term, st)
      }
      st.sel.pairmode = 0
      st.scroll.pairmode = { value: 0 }
      st.screen = 'pairmode'
    })
  } else if (ch === 'j') {
    promptJoin(term, st)
  } else if (ch === 'n') {
    promptNewVault(term, st)
  } else if (ch === 'r' && cur) {
    await ensureUnlocked(term, st, cur, (p = cur) => setInput(st, {
      label: i.renameLabel(p.name || p.id),
      value: p.name || '',
      onSubmit: async (name) => {
        st.input = null
        if (!name.trim()) { flash(st, i.nameEmpty, 'danger'); return }
        const r = await guard(term, st, i.renaming, () => vc.renameProfile(p.id, name.trim()))
        if (r.ok) { flash(st, i.vaultRenamed); await refreshProfiles(term, st) }
      },
      onCancel: () => { st.input = null }
    }))
  } else if ((key.name === 'delete' || ch === 'd') && cur) {
    if ((st.profiles.profiles || []).length <= 1) { flash(st, i.cantDeleteLast, 'danger'); return true }
    await ensureUnlocked(term, st, cur, (p = cur) => setInput(st, {
      label: i.deleteLabel(p.name || p.id),
      hint: i.deleteHint,
      onSubmit: async (typed) => {
        st.input = null
        if (typed.trim() !== (p.name || p.id)) { flash(st, i.deleteMismatch, 'warn'); return }
        const r = await guard(term, st, i.deletingVault, () => vc.removeProfile(p.id))
        if (r.ok) { flash(st, i.vaultDeleted); st.sel.profiles = 0; await refreshAll(term, st) }
      },
      onCancel: () => { st.input = null }
    }))
  } else if (ch === 'c' && cur) { // change password (la `p` es emparejar, igual que en Dispositivos)
    await ensureUnlocked(term, st, cur, (p = cur) => setInput(st, {
      label: i.newPasswordLabel(p.name || p.id),
      mask: true,
      onSubmit: async (pwd) => {
        st.input = null
        if (pwd.length < 12) { flash(st, i.passwordTooShort, 'danger'); return }
        setInput(st, {
          label: i.repeatPassword,
          mask: true,
          onSubmit: async (again) => {
            st.input = null
            if (again !== pwd) { flash(st, i.passwordMismatch, 'danger'); return }
            const r = await guard(term, st, i.savingPassword, () => vc.setProfilePassword(p.id, pwd, st.sessionPwd?.get(p.id)))
            // La nueva es la que vale para el resto de la sesión: guardar la vieja dejaría
            // a la TUI reabriendo con una contraseña que ya no existe.
            if (r.ok) { st.sessionPwd?.set(p.id, pwd); flash(st, i.passwordSaved); await refreshProfiles(term, st) }
          },
          onCancel: () => { st.input = null }
        })
      },
      onCancel: () => { st.input = null }
    }))
  } else if (ch === 's') { // ajustes de la bóveda (no de un perfil: no hace falta elegir uno)
    loadSettings(st)
    await loadAutostart(st)
    st.sel.settings = 0
    st.scroll.settings = { value: 0 }
    st.screen = 'settings'
  } else if (ch === 'o' && cur) { // el respaldo: exportar e importar, con la bóveda abierta
    await ensureUnlocked(term, st, cur, async (p = cur) => {
      if (!p.current) {
        const r = await guard(term, st, i.switchingVault, () => vc.useProfile(p.id))
        if (!r.ok) return
        await refreshAll(term, st)
      }
      await openBackup(term, st)
    })
  } else if (ch === 'y' && cur) { // las llaves: con qué se abre la bóveda
    await ensureUnlocked(term, st, cur, async (p = cur) => {
      st.doorsFor = p.id
      st.sel.doors = 0
      st.scroll.doors = { value: 0 }
      st.screen = 'doors'
    })
  } else if (ch === 'x' && cur) { // quitar contraseña
    if (!(cur.doors || []).some((d) => d.kind === 'password')) { flash(st, i.noPasswordSet, 'warn'); return true }
    await ensureUnlocked(term, st, cur, async (p = cur) => {
      const r = await guard(term, st, i.removingPassword, () => vc.removeProfilePassword(p.id, st.sessionPwd?.get(p.id)))
      if (r.ok) { st.sessionPwd?.delete(p.id); flash(st, i.passwordRemoved); await refreshProfiles(term, st) }
    })
  } else if (ch === 'u' && cur) {
    if (!cur.protected) { flash(st, i.noPasswordSet, 'warn'); return true }
    if (!cur.locked) { flash(st, i.alreadyUnlocked, 'warn'); return true }
    await ensureUnlocked(term, st, cur, async () => { flash(st, i.vaultUnlocked); await refreshProfiles(term, st) })
  } else if (ch === 'k' && cur) { // locK (antes `l`, que ahora es el idioma)
    if (!cur.protected) { flash(st, i.noPasswordSet, 'warn'); return true }
    const r = await guard(term, st, i.lockingVault, () => vc.lockProfile(cur.id))
    // Echar el candado a mano es DECIR que vuelva a hacer falta la contraseña: si la TUI
    // se quedara con ella, la siguiente tecla la reabriría sola y el candado no cerraría
    // nada.
    if (r.ok) { st.sessionPwd?.delete(cur.id); st.unlockedHere?.delete(cur.id); flash(st, i.vaultLocked); await refreshProfiles(term, st) }
  }
  return true
}

async function onKeyDevices (term, st, key) {
  const i = L(st)
  // Sondea el dispositivo pendiente en cada tick (uno puede conectarse mientras
  // estás en esta pantalla, no solo en la de emparejamiento).
  if (key.name === 'tick') { st.pending = vc.pendingEnroll(); return true }

  const rows = deviceRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'devices', sels.length)
  const cur = sels[Math.min(st.sel.devices, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null

  if (ch === 'p') { // pair → primero LA PREGUNTA (a qué cuenta entra), luego el QR
    st.sel.pairmode = 0
    st.scroll.pairmode = { value: 0 }
    st.screen = 'pairmode'
  } else if (ch === 'a') { // aprobar el pendiente
    if (!st.pending) { flash(st, i.noPending, 'warn'); return true }
    promptApprove(term, st)
  } else if (ch === 'x') { // rechazar el pendiente
    if (!st.pending) { flash(st, i.noPendingToReject, 'warn'); return true }
    const r = await guard(term, st, i.rejecting, () => vc.rejectPending(st.pending.deviceId, activeId(st)))
    if (r.ok) { flash(st, i.deviceRejected); st.pending = null }
  } else if ((ch === 'v' || key.name === 'delete') && cur?.isMaster) {
    // La bóveda no se echa a sí misma: el acta la necesita para poder sellarse. Se dice
    // en vez de mandar la orden y enseñar el error del daemon, que no explica nada.
    flash(st, i.cantRemoveMaster, 'warn')
  } else if ((ch === 'v' || key.name === 'delete') && (cur?.sub || cur?.nonce != null)) { // quitar el aparato seleccionado
    setConfirm(st, {
      text: i.revokeConfirm(cur.deviceId),
      onYes: async () => {
        st.confirm = null
        // Por `sub`: se le retiran TODOS los certificados, no solo el de esta fila.
        const r = await guard(term, st, i.revoking, () => vc.revokeDevice({ sub: cur.sub, nonce: cur.nonce }, activeId(st)))
        if (r.ok) { flash(st, i.deviceRevoked(cur.deviceId)); applyDump(st, r.v); st.sel.devices = 0 }
      },
      onNo: () => { st.confirm = null }
    })
  } else if (ch === 'b' && cur?.isMaster) {
    flash(st, i.cantBlockMaster, 'warn')
  } else if (ch === 'b' && cur?.sub) {
    // BLOQUEAR / DESBLOQUEAR (dueño, 2026-10-07). No toca el acta: el aparato sigue siendo
    // miembro, pero la bóveda y los agentes no le atienden hasta que se le quite. Lo normal
    // es que bloquee el aprobador desde el teléfono al recibir un incidente; desbloquear
    // SOLO se hace aquí o desde la consola de administración. `b` = bloquear en Bóvedas
    // también (k bloquea el perfil; esto es otro candado y otra tecla, para no confundir).
    const on = !blockedOf(st, cur.sub)
    const r = await guard(term, st, on ? i.blocking : i.unblocking, () => vc.setDeviceBlocked(cur.sub, on, activeId(st)))
    if (r.ok) {
      flash(st, on ? i.deviceBlockedMsg(cur.deviceId) : (r.v.was ? i.deviceUnblockedMsg(cur.deviceId) : i.deviceNotBlocked(cur.deviceId)))
      await refreshDevices(term, st)
    }
  } else if (ch === 'r' && cur) {
    // Renombrar: el nombre lo trae el aparato al emparejarse (y si no le diste uno, entra
    // con TU apodo de ese momento), así que a la semana ya no dice nada. `r` es renombrar
    // también en Bóvedas: una tecla, un significado.
    setInput(st, {
      label: i.renameDeviceLabel(cur.deviceId),
      hint: i.renameDeviceHint,
      value: cur.label || '',
      onSubmit: async (raw) => {
        const name = String(raw || '').trim()
        st.input = null
        if (!name) { flash(st, i.nameEmpty, 'danger'); return }
        const r = await guard(term, st, i.renaming, () => vc.setDeviceLabel(cur.sub, name, activeId(st)))
        if (r.ok) { applyDump(st, r.v); flash(st, i.deviceRenamed(name)) }
      }
    })
  } else if (ch === 'c' && cur?.sub) {
    st.capsFor = { pub: cur.sub, deviceId: cur.deviceId }
    st.sel.caps = 0
    // Con cambios a medias NO se recarga el acta: el borrador se compara contra ella y
    // traer otra por debajo cambiaría qué marca el `*` sin que lo vieras.
    if (!draftChanges(st).length) await refreshMembers(term, st)
    st.screen = 'caps'
  } else if (ch === 'e' && cur?.sub) {
    // Variables de ESTE aparato. Solo un servicio las lee (es el único que pide su
    // bundle), así que a un teléfono se le dice que no y por qué, en vez de dejarle
    // guardar configuración que no va a leer nadie.
    if (!cur.cn) { flash(st, i.devVarsOnlyServices, 'warn'); return true }
    st.varsFor = { pub: cur.sub, deviceId: cur.deviceId, label: cur.label || '', cn: cur.cn }
    st.sel.devvars = 0
    await refreshSecrets(term, st)
    st.screen = 'devvars'
  } else if (ch === 'g') {
    // Guarda los permisos que dejaste a medias en uno o varios aparatos, en UNA acta.
    await saveCapsDrafts(term, st)
  } else if (key.name === 'f5') {
    unlessDrafts(st, () => refreshDevices(term, st))
  }
  return true
}

/**
 * ENTRAR CON USUARIO Y CONTRASEÑA: las mismas acciones que el CLI, con las mismas teclas
 * que el resto de la TUI (`n` nuevo, `c` contraseña, `v` quitar, `x` cerrar, `u` desbloquear).
 *
 * `x` es CERRAR SESIONES y no «quitar», porque aquí «quitar» ya es `v` —revocar, como en
 * Dispositivos— y una tecla significa lo mismo en todas las pantallas.
 */
async function onKeyLogins (term, st, key, api = vc) {
  const i = L(st)
  const list = st.logins || []
  moveSel(st, key, 'logins', list.length)
  const cur = list[Math.min(st.sel.logins || 0, Math.max(0, list.length - 1))]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null

  if (ch === 'n') {
    // Tres preguntas encadenadas: usuario → de dónde entra → contraseña (dos veces). Van
    // en cadena y no en un formulario porque la TUI pregunta de a una, como en el resto.
    setInput(st, {
      label: i.loginUserLabel,
      hint: i.loginUserHint,
      onSubmit: async (raw) => {
        const user = String(raw || '').trim().toLowerCase()
        if (!user) return
        setInput(st, {
          label: i.loginLabelLabel(user),
          hint: i.loginLabelHint,
          value: 'equipo prestado',
          onSubmit: async (rawLabel) => {
            const label = String(rawLabel || '').trim() || 'equipo prestado'
            setInput(st, {
              label: i.loginPassLabel(user),
              hint: i.loginPassHint,
              mask: true,
              onSubmit: async (pw1) => {
                if (String(pw1 || '').length < MIN_LOGIN_PASSWORD) { flash(st, i.loginPassShort, 'warn'); return }
                setInput(st, {
                  label: i.loginPassAgain,
                  hint: i.loginPassHint,
                  mask: true,
                  onSubmit: async (pw2) => {
                    if (pw1 !== pw2) { flash(st, i.loginPassMismatch, 'warn'); return }
                    st.input = null
                    const r = await guard(term, st, i.loginCreating,
                      () => api.addLogin({ user, password: pw1, label }))
                    if (r.ok) {
                      await refreshLogins(term, st, api)
                      const newer = (st.logins || []).find((l) => l.user === user)
                      flash(st, i.loginCreatedOk(newer?.address || user))
                    }
                  }
                })
              }
            })
          }
        })
      }
    })
  } else if (ch === 'c' && cur) {
    setInput(st, {
      label: i.loginOldPass(cur.user),
      hint: i.loginPassHint,
      mask: true,
      onSubmit: async (oldOne) => {
        setInput(st, {
          label: i.loginNewPass,
          hint: i.loginPassHint,
          mask: true,
          onSubmit: async (newOne) => {
            if (String(newOne || '').length < MIN_LOGIN_PASSWORD) { flash(st, i.loginPassShort, 'warn'); return }
            st.input = null
            const r = await guard(term, st, i.loginChanging,
              () => api.passwdLogin({ user: cur.user, oldPassword: oldOne, newPassword: newOne }))
            if (r.ok) { flash(st, i.loginChanged); await refreshLogins(term, st, api) }
          }
        })
      }
    })
  } else if (ch === 'x' && cur) {
    if (!(cur.sessions || []).length) { flash(st, i.loginNoSessions, 'warn'); return true }
    const r = await guard(term, st, i.loginClosing, () => api.closeLoginSession(cur.user))
    if (r.ok) { flash(st, i.loginClosed(r.v?.closed ?? (cur.sessions || []).length)); await refreshLogins(term, st, api) }
  } else if (ch === 'u' && cur) {
    if (!(cur.blockedUntil > Date.now())) { flash(st, i.loginNotBlocked, 'warn'); return true }
    const r = await guard(term, st, i.loginUnblocking, () => api.unblockLogin(cur.user))
    if (r.ok) { flash(st, i.loginUnblocked); await refreshLogins(term, st, api) }
  } else if ((ch === 'v' || key.name === 'delete') && cur) {
    setConfirm(st, {
      text: i.loginRemoveConfirm(cur.user),
      onYes: async () => {
        st.confirm = null
        const r = await guard(term, st, i.loginRemoving, () => api.removeLogin(cur.user))
        if (r.ok) { flash(st, i.loginRemoved(cur.user)); st.sel.logins = 0; await refreshLogins(term, st, api) }
      },
      onNo: () => { st.confirm = null }
    })
  } else if (key.name === 'f5') {
    await refreshLogins(term, st, api)
  }
  return true
}

/**
 * Tira la cuenta que NACIÓ para un emparejamiento que no llegó a término y vuelve a la que
 * estabas usando. Es una cuenta recién creada y vacía —el aparato nunca entró—, así que no
 * hay nada dentro que perder; lo que sí molesta es que se queden acumulando.
 */
async function discardAccount (term, st, id, backTo) {
  const i = L(st)
  const r = await guard(term, st, i.discardingAccount, () => vc.removeProfile(id))
  if (backTo) await guard(term, st, i.switchingVault, () => vc.useProfile(backTo))
  await refreshAll(term, st)
  if (r.ok) flash(st, i.accountDiscarded)
}

/**
 * PRIMERO EL NOMBRE, y luego el QR.
 *
 * Sin preguntarlo, el nombre lo pone el propio aparato al enrolarse, y por defecto usa el
 * apodo del PERFIL: te quedaban tres dispositivos llamados igual que tú y ninguna forma de
 * saber cuál era cuál sin renombrarlos después —cuando ya no te acordabas—. Se pregunta
 * ANTES porque después ya estás mirando un QR con el teléfono en la mano.
 *
 * Enter en blanco sigue valiendo: deja que lo diga el aparato, que es el comportamiento de
 * siempre para quien no quiera decidirlo.
 */
function beginPairingNamed (term, st, profile, service = null, after = null) {
  const i = L(st)
  setInput(st, {
    label: i.nameDeviceLabel,
    hint: i.nameDeviceHint,
    onSubmit: async (name) => {
      st.input = null
      // Después del nombre, LOS PERMISOS: el aparato entra al acta ya con ellos. `after` es
      // para quien tenga que limpiar si el emparejamiento no llega a abrirse (la cuenta
      // que nació para él); lo llama la pantalla de permisos, al generar o al cancelar.
      choosePairCaps(st, { profile, service, label: (name || '').trim().slice(0, 60) || null, after })
    },
    onCancel: async () => { st.input = null; if (after) await after(false) }
  })
  return true
}

/**
 * Abre el emparejamiento contra `profile` y salta a la pantalla del QR. Con `service`,
 * el QR es el de un SERVICIO de ese namespace (cert limitado a sus variables).
 */
async function beginPairing (term, st, profile, service = null, label = null, caps = null) {
  const r = await guard(term, st, L(st).startingPairing, () => vc.startPairing({ profile, ...(service ? { service } : {}), ...(label ? { label } : {}), ...(caps ? { caps } : {}) }))
  // `service` se pega al estado porque el daemon no lo devuelve: la pantalla del QR
  // tiene que poder decir qué se está entregando, que no es lo mismo un aparato tuyo
  // que una máquina que solo va a leer la configuración del proxy.
  if (r.ok) { st.pairing = { ...r.v, ...(service ? { service } : {}) }; st.pending = null; st.scroll.pairing = { value: 0 }; st.screen = 'pairing' }
  return r.ok
}

/**
 * UN BORRADOR QUE SE GUARDA O SE DESCARTA (dueño, 2026-09-01), y que abarca VARIOS
 * APARATOS (dueño, 2026-09-26).
 *
 * Antes cada Enter sellaba un acta. Cambiar cuatro permisos eran cuatro actas, cuatro
 * avisos a todos los aparatos y cuatro renovaciones de certificado — absurdo, y encima
 * dejaba la cuenta pasando por estados intermedios que nadie quiso (un aparato con
 * `admin` pero todavía sin `read`, por ejemplo). Y lo mismo pasaba entre aparatos: cada
 * uno que tocabas era otra acta.
 *
 * Ahora Enter mueve un borrador LOCAL —nada firmado, nada avisado—, Esc vuelve a la lista
 * SIN tirarlo (para seguir con otro aparato) y `G` lo aplica de golpe, todos los aparatos
 * en UNA acta. Lo que se cambia va marcado con `*` y contado: un borrador que no se
 * distingue del acta es peor que no tenerlo, porque firmas sin saber qué.
 */
async function onKeyCaps (term, st, key) {
  const rows = capsRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'caps', sels.length)
  const cur = sels[Math.min(st.sel.caps || 0, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null

  const goBack = () => { st.screen = 'devices'; st.capsFor = null }
  const member = (st.members || []).find((m) => m.pub === st.capsFor?.pub)
  if (!member) {
    if (key.name === 'escape' || ch === 'b') goBack()
    return true
  }
  // Volver a la lista NO tira el borrador: es como se pasa al siguiente aparato.
  if (key.name === 'escape' || ch === 'b') { goBack(); return true }
  if (key.name === 'f5') {
    // F5 trae el acta de nuevo y el borrador deja de tener con qué compararse: se pregunta
    // antes de tirarlo, igual que al salir de la bóveda.
    unlessDrafts(st, async () => { st.capsDrafts = {}; st.cnDrafts = {}; await refreshMembers(term, st) })
    return true
  }
  if (ch === 'g') { await saveCapsDrafts(term, st); return true }

  if ((key.name !== 'enter' && ch !== ' ') || !cur) return true
  if (cur.drawer) {
    // El cajón se ESCRIBE: vacío lo deja como dispositivo. Solo mueve el borrador.
    const i = L(st)
    setInput(st, {
      label: i.cnLabel,
      hint: i.cnHint,
      value: draftCnOf(st, member) || '',
      onSubmit: async (v) => {
        const cn = v.trim().toLowerCase() || null
        if (cn && (!/^[a-z0-9-]{1,32}$/.test(cn) || cn === 'vault')) { flash(st, i.cnInvalid, 'danger'); return }
        st.input = null
        setCnDraft(st, member, cn)
      },
      onCancel: () => { st.input = null }
    })
    return true
  }
  // Enter solo mueve el BORRADOR: no firma, no avisa, no se puede equivocar caro.
  const draft = new Set(draftCapsOf(st, member))
  if (draft.has(cur.cap)) draft.delete(cur.cap); else draft.add(cur.cap)
  setCapsDraft(st, member, [...draft])
  return true
}

/**
 * Elegir los permisos del aparato que se va a emparejar. Enter marca, G genera el QR con
 * ellos, Esc cancela (y quien abrió esto limpia lo suyo con `after(false)`).
 */
async function onKeyPairCaps (term, st, key) {
  const i = L(st)
  const pc = st.pairCaps
  const rows = pairCapsRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'paircaps', sels.length)
  const cur = sels[Math.min(st.sel.paircaps || 0, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  if (!pc) { st.screen = 'devices'; return true }

  if (key.name === 'escape' || ch === 'b') {
    st.pairCaps = null; st.screen = 'devices'
    if (pc.after) await pc.after(false)
    return true
  }
  if (ch === 'g') {
    // Un servicio puede entrar sin ningún permiso: su cajón lo abre el nombre.
    if (!pc.caps.length && !pc.service) { flash(st, i.pairCapsNone, 'warn'); return true }
    const go = async () => {
      st.pairCaps = null
      const ok = await beginPairing(term, st, pc.profile, pc.service, pc.label, pc.caps)
      if (!ok) st.screen = 'devices'
      if (pc.after) await pc.after(ok)
    }
    // Administrar se pregunta también aquí: es el mismo permiso, dado de otra manera.
    if (pc.caps.includes('admin')) { setConfirm(st, { text: i.confirmAdmin(i.pairCapsNewDevice), onYes: go }); return true }
    await go()
    return true
  }
  if ((key.name !== 'enter' && ch !== ' ') || !cur) return true
  const set = new Set(pc.caps)
  if (set.has(cur.cap)) set.delete(cur.cap); else set.add(cur.cap)
  st.pairCaps = { ...pc, caps: [...set] }
  return true
}

/** Abre la pantalla de permisos del emparejamiento; el QR sale al pulsar G. */
function choosePairCaps (st, { profile, service = null, label = null, after = null }) {
  st.pairCaps = { profile, service, label, after, caps: service ? [] : [...PAIR_DEFAULT_CAPS] }
  st.sel.paircaps = 0
  st.scroll.paircaps = { value: 0 }
  st.screen = 'paircaps'
  return true
}

async function onKeyDoors (term, st, key) {
  const i = L(st)
  const rows = doorRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'doors', sels.length)
  const cur = sels[Math.min(st.sel.doors, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  const p = (st.profiles?.profiles || []).find((x) => x.id === st.doorsFor)
  if (key.name === 'escape' || ch === 'b' || !p) { st.screen = 'profiles'; st.doorsFor = null; return true }

  if ((key.name === 'delete' || ch === 'd') && cur?.door) {
    const d = cur.door
    const latest = (p.doors || []).length <= 1
    const what = d.label ? `${doorLabel(i, d)} · ${d.label}` : doorLabel(i, d)
    setConfirm(st, {
      text: latest ? i.removeLastDoorConfirm(what) : i.removeDoorConfirm(what),
      onYes: () => ensureUnlocked(term, st, p, async (q = p) => {
        const r = await guard(term, st, i.removingDoor, () => vc.removeProfileDoor(q.id, d.kind === 'password' ? 'password' : d.id))
        if (r.ok) {
          if (d.kind === 'password') st.sessionPwd?.delete(q.id)
          flash(st, i.doorRemoved)
          st.sel.doors = 0
          await refreshProfiles(term, st)
        }
      }),
      onNo: () => { st.confirm = null }
    })
    return true
  }
  if (key.name === 'enter' && cur?.add) await ensureUnlocked(term, st, p, (q = p) => addKeyDoor(term, st, q, cur.add))
  return true
}

/**
 * Da de alta la llave como puerta, avisando en la barra de estado de cada toque ANTES de que
 * la llave parpadee: si no se ve a tiempo, la llave rechaza la operación al medio minuto.
 */
async function addKeyDoor (term, st, p, mode) {
  const i = L(st)
  const busy = (msg) => { st.busy = msg; render(term, st) }
  const fail = (e) => { st.busy = null; flash(st, i.keyFailed(humanErr(e, st)), 'danger') }
  const send = async (spec) => {
    const r = await guard(term, st, i.savingDoor, () => vc.addProfileDoor(p.id, { ...spec, secret: Buffer.from(spec.secret).toString('base64') }))
    spec.secret.fill(0)
    if (r.ok) { flash(st, spec.kind === 'chalresp' ? i.doorAddedNoTouch : i.doorAdded); await refreshProfiles(term, st) }
  }
  // Llave + contraseña: se pide dos veces, y con el mínimo dicho antes de mandar nada.
  const withPassword = (spec) => setInput(st, {
    label: i.keyPasswordLabel,
    hint: i.keyPasswordHint,
    mask: true,
    onSubmit: (pwd) => {
      st.input = null
      if (pwd.length < 12) { spec.secret.fill(0); flash(st, i.passwordTooShort, 'danger'); return }
      setInput(st, {
        label: i.repeatPassword,
        mask: true,
        onSubmit: async (again) => {
          st.input = null
          if (again !== pwd) { spec.secret.fill(0); flash(st, i.passwordMismatch, 'danger'); return }
          await send({ ...spec, password: pwd })
        },
        onCancel: () => { st.input = null; spec.secret.fill(0) }
      })
    },
    onCancel: () => { st.input = null; spec.secret.fill(0) }
  })

  if (mode === 'notouch') {
    let serial
    try {
      busy(i.lookingForKey)
      serial = await hw.ykSerial()
      if (!serial) throw Object.assign(new Error('no key'), { code: 'HWKEY_NO_DEVICE' })
      const slotBusy = await hw.ykSlot2Busy()
      st.busy = null
      const schedule = async (overwrite) => {
        try {
          busy(i.programmingSlot)
          await hw.ykProgramSlot2({ overwrite })
          const challenge = hw.newChallenge()
          const secret = await hw.ykChallenge({ challenge })
          st.busy = null
          await send({ kind: 'chalresp', challenge, serial, secret, label: `YubiKey ${serial}` })
        } catch (e) { fail(e) }
      }
      // Sobrescribir la ranura borra lo que tenga: eso lo decide la persona, aquí y en voz alta.
      if (slotBusy) { setConfirm(st, { text: i.slotBusyConfirm(serial), onYes: () => schedule(true), onNo: () => { st.confirm = null } }); return }
      await schedule(false)
    } catch (e) { fail(e) }
    return
  }

  let spec
  try {
    busy(i.touchKeyStep(1))
    const { credId, device } = await hw.fido2MakeCredential({ label: 'dotrino-vault' })
    const hsalt = hw.newHsalt()
    busy(i.touchKeyStep(2))
    const secret = await hw.fido2Secret({ credId, hsalt })
    st.busy = null
    spec = { kind: 'fido2', credId, hsalt, secret, label: device || 'YubiKey' }
  } catch (e) { return fail(e) }
  if (mode === 'touchpwd') return withPassword(spec)
  await send(spec)
}

async function onKeyPairMode (term, st, key) {
  const i = L(st)
  const rows = pairModeRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'pairmode', sels.length)
  const cur = sels[Math.min(st.sel.pairmode, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null

  if (key.name === 'escape' || ch === 'b') { st.screen = 'devices'; return true }
  if (key.name !== 'enter' || !cur) return true

  if (cur.mode === 'here') { return beginPairingNamed(term, st, activeId(st)) }

  // SERVICIO: entra a la cuenta activa, pero con un certificado que solo sirve para
  // pedir las variables de SU namespace. El nombre del ns es el que luego pide el
  // servicio al arrancar, así que se valida aquí con la misma regla que la CLI: un
  // ns con mayúsculas o espacios se enrola igual y falla el día del despliegue.
  if (cur.mode === 'service') {
    setInput(st, {
      label: i.serviceNsLabel,
      hint: i.serviceNsHint,
      onSubmit: async (raw) => {
        st.input = null
        const ns = String(raw || '').trim().toLowerCase()
        if (!/^[a-z0-9-]{1,32}$/.test(ns)) { flash(st, i.serviceNsBad, 'danger'); return }
        choosePairCaps(st, { profile: activeId(st), service: ns })
      },
      onCancel: () => { st.input = null }
    })
    return true
  }

  // Cuenta nueva: se crea aquí, se ACTIVA (así aprobar/rechazar y las listas miran
  // a la misma que el QR) y recién entonces se abre el emparejamiento contra ella.
  setInput(st, {
    label: i.newAccountLabel,
    hint: i.newAccountHint,
    onSubmit: async (raw) => {
      st.input = null
      const name = raw.trim()
      if (!name) { flash(st, i.nameEmpty, 'danger'); return }
      const previous = activeId(st)
      const r = await guard(term, st, i.creatingVault, () => vc.addProfile(name))
      if (!r.ok) return
      const created = r.v?.id || (r.v?.profiles || []).find((p) => p.name === name)?.id
      if (!created) { flash(st, i.errNoReply, 'danger'); return }
      const u = await guard(term, st, i.switchingVault, () => vc.useProfile(created))
      if (!u.ok) return
      await refreshAll(term, st)
      flash(st, i.accountCreated(name))
      // Si el emparejamiento no llega a abrirse, la cuenta que se creó PARA él se va con
      // él: si no, cada intento fallido dejaba una cuenta vacía —y encima activa— que
      // luego había que ir a borrar a mano adivinando cuál era.
      beginPairingNamed(term, st, created, null, async (ok) => {
        if (!ok) await discardAccount(term, st, created, previous)
        else st.pairing.born = { id: created, from: previous }
      })
    },
    onCancel: () => { st.input = null }
  })
  return true
}

function promptApprove (term, st) {
  const i = L(st)
  setInput(st, {
    label: i.approveLabel(st.pending?.deviceId || ''),
    hint: i.approveHint,
    onSubmit: async (code) => {
      st.input = null
      if (!code.trim()) { flash(st, i.codeMissing, 'danger'); return }
      const r = await guard(term, st, i.approving, () => vc.approvePending(code.trim(), activeId(st)))
      if (r.ok) {
        flash(st, i.deviceApproved)
        st.pending = null
        // El aparato entró: la cuenta que se creó para esto ya es de alguien, así que deja
        // de estar en la lista de las que se descartan al salir.
        st.pairing = null
        st.screen = 'devices'
        // Sin lista (el volcado se perdió): se pide otra vez. El aparato ya está dentro;
        // lo único que falta es la foto, y esa se vuelve a pedir sin drama.
        if (r.v) applyDump(st, r.v)
        else await refreshDevices(term, st)
      }
    },
    onCancel: () => { st.input = null }
  })
}

/**
 * `j`: ESTA bóveda entra en la cuenta de otra (multivault). Es el papel contrario a `p`:
 * aquí no se invita a nadie, se acepta la invitación que enseña la otra bóveda.
 */
function promptJoin (term, st, api = vc) {
  const i = L(st)
  setInput(st, {
    label: i.joinInviteLabel,
    hint: i.joinInviteHint,
    onSubmit: (text) => {
      st.input = null
      const invite = text.trim()
      // Se mira ANTES de preguntar el nombre: pedirte cómo llamar a la cuenta y decir
      // después que la invitación no vale es hacerte teclear para nada.
      if (!api.joinInvite(invite)) { flash(st, i.errInviteInvalid, 'danger'); return }
      setInput(st, {
        label: i.joinNameLabel,
        hint: i.joinNameHint,
        onSubmit: async (name) => {
          st.input = null
          const r = await guard(term, st, i.startingJoin, () => api.startJoin({ invite, name: name.trim().slice(0, 60) || null }))
          if (!r.ok) return
          st.join = { id: r.v, startedAt: Date.now(), state: 'waiting', code: null }
          st.scroll.join = { value: 0 }
          st.screen = 'join'
        },
        onCancel: () => { st.input = null }
      })
    },
    onCancel: () => { st.input = null }
  })
}

/** Lo que la bóveda espera a que la otra apruebe (`approveTimeoutMs` de @dotrino/identity). */
const JOIN_APPROVE_MS = 180_000
/** Y lo que espera la pantalla antes de darlo por perdido: el daemon contesta antes. */
const JOIN_GIVE_UP_MS = JOIN_APPROVE_MS + 20_000

async function onKeyJoin (term, st, key, api = vc) {
  const j = st.join
  if (!j) { st.screen = 'profiles'; return true }
  if (key.name === 'tick') {
    if (j.state !== 'waiting') return true
    const d = api.joinStatus(j.id)
    if (d?.state === 'waiting' && d.code) j.code = d.code
    else if (d?.state === 'done') {
      Object.assign(j, { state: 'done', seq: d.seq, profile: d.profile })
      // La cuenta nueva es ya la activa (lo decide el daemon): la lista tiene que decirlo,
      // y la selección se pone encima para que Enter entre en ELLA.
      await refreshAll(term, st, api)
      const idx = (st.profiles?.profiles || []).findIndex((p) => p.id === d.profile)
      if (idx >= 0) st.sel.profiles = idx
    } else if (d?.state === 'error') {
      Object.assign(j, { state: 'error', error: d.errorCode ? humanErr({ code: d.errorCode }, st) : d.error })
    } else if (Date.now() - j.startedAt > JOIN_GIVE_UP_MS) {
      Object.assign(j, { state: 'error', error: L(st).joinNoReply })
    }
    return true
  }
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  if (key.name === 'escape' || ch === 'b' || (key.name === 'enter' && j.state !== 'waiting')) {
    // Salir no cancela: la bóveda sigue esperando el código en segundo plano (no hay forma
    // de abortar un enrolamiento a medias). Se dice, para que nadie crea que lo paró.
    if (j.state === 'waiting') flash(st, L(st).joinInBackground, 'warn')
    st.join = null
    st.screen = 'profiles'
    await refreshProfiles(term, st, api)
  }
  return true
}

function joinBody (st, t, cols) {
  const i = L(st)
  const j = st.join
  if (!j) return []
  const width = Math.max(10, cols - 2)
  const lines = []
  if (j.state === 'done') {
    for (const l of wrapWords(i.joinDone(j.seq ?? '?'), width)) lines.push(t.ok(l))
    lines.push('')
    for (const l of wrapWords(i.joinNextPassword, width)) lines.push(t.warn(l))
  } else if (j.state === 'error') {
    for (const l of wrapWords(i.joinFailed(j.error || '?'), width)) lines.push(t.danger(l))
  } else if (!j.code) {
    lines.push(t.muted(i.joinWaiting))
  } else {
    lines.push(t.bold(i.joinCodeIntro))
    lines.push('')
    lines.push('    ' + t.accent(t.bold(j.code)))
    lines.push('')
    for (const l of wrapWords(i.joinCodeWhere(j.code), width)) lines.push(t.muted(l))
    lines.push('')
    const left = Math.max(0, Math.round((j.startedAt + JOIN_APPROVE_MS - Date.now()) / 1000))
    lines.push(t.muted(i.joinLeft(left)))
  }
  return lines
}

async function onKeyPairing (term, st, key) {
  const i = L(st)
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  if (key.name === 'tick') {
    const pend = vc.pendingEnroll()
    if (pend) st.pending = pend
    return true
  }
  // Scroll vertical para ver el QR completo cuando no cabe en la pantalla.
  if (['up', 'down', 'pageup', 'pagedown', 'home', 'end'].includes(key.name)) {
    const { cols, rows } = term.size()
    const contentH = contentHeight(st, cols, rows)
    const pb = pairingBody(st, term.t, cols, contentH)
    const maxScroll = Math.max(0, pb.length - contentH)
    const scroll = st.scroll.pairing || (st.scroll.pairing = { value: 0 })
    if (key.name === 'up') scroll.value = Math.max(0, scroll.value - 1)
    else if (key.name === 'down') scroll.value = Math.min(maxScroll, scroll.value + 1)
    else if (key.name === 'pageup') scroll.value = Math.max(0, scroll.value - 5)
    else if (key.name === 'pagedown') scroll.value = Math.min(maxScroll, scroll.value + 5)
    else if (key.name === 'home') scroll.value = 0
    else if (key.name === 'end') scroll.value = maxScroll
    return true
  }
  if (ch === 'a' && st.pending) { promptApprove(term, st); return true }
  if (ch === 'x' && st.pending) {
    const r = await guard(term, st, i.rejecting, () => vc.rejectPending(st.pending.deviceId, activeId(st)))
    if (r.ok) { flash(st, i.deviceRejected); st.pending = null }
    return true
  }
  if (ch === 'r') { // restart: reiniciar el emparejamiento
    const born = st.pairing?.born
    const r = await guard(term, st, i.restartingPairing, () => vc.startPairing({ profile: activeId(st) }))
    if (r.ok) { st.pairing = { ...r.v, ...(born ? { born } : {}) }; st.pending = null; st.scroll.pairing = { value: 0 } }
    return true
  }
  if (key.name === 'escape' || ch === 'b') {
    // Te vas sin que nadie haya entrado, y la cuenta se creó PARA esto: se pregunta antes
    // de dejarla ahí. Es la otra mitad del mismo descuido — con «cuenta nueva» era fácil
    // acabar con tres cuentas vacías y ninguna forma de saber cuál era cuál.
    const born = st.pairing?.born
    if (born) {
      setConfirm(st, {
        text: i.confirmDiscardAccount,
        onYes: async () => { st.confirm = null; st.pairing = null; st.screen = 'devices'; await discardAccount(term, st, born.id, born.from) },
        onNo: async () => { st.confirm = null; st.pairing = null; st.screen = 'devices'; await refreshDevices(term, st) }
      })
      return true
    }
    st.screen = 'devices'; st.pairing = null; await refreshDevices(term, st)
  }
  return true
}

/**
 * Teclas del PERFIL: solo refrescar. Nada de editar — el perfil se edita en el dispositivo
 * que usas, no en la máquina donde vive la bóveda.
 */
async function onKeyMe (term, st, key) {
  if (key.name === 'f5') await refreshMe(term, st)
  return true
}

async function onKeySecrets (term, st, key) {
  const i = L(st)
  const rows = secretRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'secrets', sels.length)
  const cur = sels[Math.min(st.sel.secrets, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null

  if (ch === 'n') {
    promptNewVariable(term, st)
  } else if (ch === 'i') {
    promptLoadScopeVars(term, st)
  } else if (await onVarKey(term, st, key.name === 'delete' ? 'x' : ch, cur, 'secrets')) {
    // ver / pública-privada / renombrar / quitar una variable: lo mismo en Transporte
  } else if ((ch === 'x' || key.name === 'delete') && cur) {
    // Lo que queda es la fila del scope: la de una variable ya la atendió `onVarKey`.
    const count = (st.secrets?.ns?.[cur.ns] || []).length
    setConfirm(st, {
      text: i.removeScopeConfirm(cur.ns, count),
      onYes: async () => {
        st.confirm = null
        const r = await guard(term, st, i.removingScope, () => vc.deleteScope(cur.ns, activeId(st)))
        if (r.ok) { flash(st, i.scopeRemoved(cur.ns)); st.secrets = r.v; st.sel.secrets = 0 }
      },
      onNo: () => { st.confirm = null }
    })
  } else if (key.name === 'f5') {
    await refreshSecrets(term, st)
  }
  return true
}

/**
 * LO QUE SE LE HACE A UNA VARIABLE YA GUARDADA, igual en Secretos y en Transporte (que es el
 * mismo cajón visto de otra forma): ver el valor, pública/privada, renombrar y quitar.
 * `selKey` es el índice de selección que corrige al quitar. Devuelve si la tecla era suya.
 */
async function onVarKey (term, st, ch, cur, selKey) {
  if (!cur?.key || cur.missing) return false
  const i = L(st)
  if (ch === 'v') {
    await revealValue(term, st, `ns:${cur.ns}`, cur.key, cur.public)
  } else if (ch === 't') {
    await toggleVisibility(term, st, cur.public, () => vc.setSecretVisibility(cur.ns, cur.key, !cur.public, activeId(st), activePwd(st)))
  } else if (ch === 'r') {
    // SIN `await`: el prompt solo ABRE el cuadro de entrada y vuelve. Esperarlo aquí
    // congelaba la TUI entera — ver `promptRenameVariable`.
    promptRenameVariable(term, st, cur)
  } else if (ch === 'x') {
    setConfirm(st, {
      text: i.removeVarConfirm(cur.ns, cur.key),
      onYes: async () => {
        st.confirm = null
        const r = await guard(term, st, i.removingVar, () => vc.deleteSecret(cur.ns, cur.key, activeId(st)))
        if (r.ok) { flash(st, i.varRemoved); st.secrets = r.v; st.sel[selKey] = Math.max(0, st.sel[selKey] - 1) }
      },
      onNo: () => { st.confirm = null }
    })
  } else return false
  return true
}

/**
 * EL TRANSPORTE DEL PERFIL (`dotrino-proxy-client/docs/transporte-del-perfil.md`): el TURN y el
 * buzón de esta cuenta. Es el cajón `transport`, un cajón como cualquier otro; esta pestaña
 * existe para que se encuentre sin saber cómo se llama y diga qué falta. Sin TURN ni buzón los
 * aparatos se hablan directo o por el proxio, que no lleva más de 768 KB.
 */
const TRANSPORT_NS = 'transport'
const TRANSPORT_SETS = {
  cloudflare: ['TURN_PROVIDER', 'TURN_KEY_ID', 'TURN_KEY_API_TOKEN'],
  coturn: ['TURN_PROVIDER', 'TURN_URLS', 'TURN_SECRET'],
  mailbox: ['MAILBOX_BUCKET', 'MAILBOX_ACCESS_KEY_ID', 'MAILBOX_SECRET_ACCESS_KEY', 'MAILBOX_REGION', 'MAILBOX_ENDPOINT', 'MAILBOX_TTL_HOURS']
}
const MAILBOX_REQUIRED = ['MAILBOX_BUCKET', 'MAILBOX_ACCESS_KEY_ID', 'MAILBOX_SECRET_ACCESS_KEY']

/** Qué hay en el cajón, sin abrir ningún valor: solo por los nombres. */
function transportState (keys) {
  const has = (k) => keys.includes(k)
  const turnKeys = ['TURN_KEY_ID', 'TURN_KEY_API_TOKEN', 'TURN_URLS', 'TURN_SECRET']
  const cf = TRANSPORT_SETS.cloudflare.every(has)
  const co = TRANSPORT_SETS.coturn.every(has)
  const turn = cf || co ? 'ok' : (has('TURN_PROVIDER') || turnKeys.some(has) ? 'partial' : 'none')
  const mb = MAILBOX_REQUIRED.every(has) ? 'ok' : (TRANSPORT_SETS.mailbox.some(has) ? 'partial' : 'none')
  // EL SERVIDOR PROPIO (remote-agent, ephemeral.js): TUNNEL_PROVIDER dice qué túnel va primero
  // (cloudflare o ngrok); si no abre se prueba el otro. ngrok necesita además su token, que aquí
  // no se puede comprobar sin abrir el valor.
  const tunnel = has('TUNNEL_PROVIDER') ? 'ok' : (has('NGROK_AUTHTOKEN') ? 'partial' : 'none')
  return { turn, mailbox: mb, tunnel }
}

function transportRows (st, t) {
  const i = L(st)
  const vars = sortByKey(st.secrets?.ns?.[TRANSPORT_NS] || [])
  const keys = vars.map((v) => v.key)
  const state = transportState(keys)
  const line = (label, s) => t[s === 'ok' ? 'ok' : s === 'partial' ? 'warn' : 'muted'](' ' + label + ': ' + i.trState[s])
  const rows = [
    { text: t.muted(' ' + i.trIntro), sel: false },
    { text: '', sel: false },
    { text: line(i.trTurn, state.turn), sel: false },
    { text: line(i.trMailbox, state.mailbox), sel: false },
    { text: line(i.trTunnel, state.tunnel), sel: false },
    { text: t.muted(' ' + i.trTunnelNote), sel: false }
  ]
  // QUIÉN LO RECIBE: todo aparato de la cuenta, sin permiso aparte (dueño, 2026-12-07).
  rows.push({ text: t.muted(' ' + i.trWho), sel: false })
  rows.push({ text: '', sel: false })
  if (vars.length) {
    rows.push({ text: t.accent(' ▸ ' + TRANSPORT_NS) + t.muted(i.scopeOf(TRANSPORT_NS)), sel: false })
    for (const k of vars) rows.push({ text: varLine(k, t, i), sel: true, meta: { ns: TRANSPORT_NS, key: k.key, public: k.public } })
    rows.push({ text: '', sel: false })
  }
  // LO QUE FALTA, como filas que se rellenan con Enter: TURN (Cloudflare o coturn, el que se
  // haya empezado; si ninguno, los dos) y el buzón.
  const missing = []
  const add = (k, hint) => { if (!keys.includes(k) && !missing.some((m) => m.key === k)) missing.push({ key: k, hint }) }
  const started = keys.includes('TURN_URLS') || keys.includes('TURN_SECRET') ? ['coturn'] : keys.includes('TURN_KEY_ID') || keys.includes('TURN_KEY_API_TOKEN') ? ['cloudflare'] : ['cloudflare', 'coturn']
  if (state.turn !== 'ok') for (const set of started) for (const k of TRANSPORT_SETS[set]) add(k, i.trHint[k] || set)
  if (state.mailbox !== 'ok') for (const k of TRANSPORT_SETS.mailbox) add(k, i.trHint[k] || '')
  for (const k of ['TUNNEL_PROVIDER', 'NGROK_AUTHTOKEN']) add(k, i.trHint[k] || '')
  if (missing.length) {
    rows.push({ text: t.muted(' ' + i.trMissing), sel: false })
    for (const m of missing) rows.push({ text: '      ' + t.warn('+ ' + m.key) + t.muted('   ' + m.hint), sel: true, meta: { ns: TRANSPORT_NS, key: m.key, missing: true } })
  }
  return rows
}

/** Un valor para una variable del cajón `transport` que todavía no existe. */
function promptTransportValue (term, st, key) {
  const i = L(st)
  setInput(st, {
    label: i.valueLabel(TRANSPORT_NS, key),
    mask: !/^(TURN_PROVIDER|TUNNEL_PROVIDER|TURN_URLS|MAILBOX_(BUCKET|REGION|ENDPOINT|TTL_HOURS))$/.test(key),
    hint: i.trHint[key] || i.valueHint,
    onSubmit: async (value) => {
      st.input = null
      if (!value) { flash(st, i.valueEmpty, 'danger'); return }
      // Privadas todas: el cajón se le sirve a quien tiene el permiso, sin aprobación aparte.
      const r = await guard(term, st, i.savingVar, () => vc.setSecret(TRANSPORT_NS, key, value.trim(), activeId(st), false))
      if (r.ok) { flash(st, i.varSaved(TRANSPORT_NS, key)); st.secrets = r.v }
    },
    onCancel: () => { st.input = null }
  })
}

async function onKeyTransport (term, st, key) {
  const rows = transportRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'transport', sels.length)
  const cur = sels[Math.min(st.sel.transport, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  if (cur?.missing && (key.name === 'enter' || ch === 'n')) promptTransportValue(term, st, cur.key)
  else if (await onVarKey(term, st, key.name === 'delete' ? 'x' : ch, cur, 'transport')) { /* hecho */ }
  else if (key.name === 'f5') { await refreshSecrets(term, st); await refreshMembers(term, st) }
  return true
}

/**
 * RENOMBRAR: el mismo sobre con otro nombre. No pide la frase, porque lo único que hay que
 * rehacer es la firma —el nombre va DENTRO de lo firmado— y de eso se encarga la llave de
 * sellado, que trabaja con la bóveda cerrada.
 *
 * Se avisa de lo que de verdad importa y no se ve: para el servicio que la lee esto es un
 * cambio de configuración, así que se va a reiniciar. Si su código busca el nombre viejo,
 * dejará de encontrarlo — y eso no lo puede saber la bóveda.
 */
/**
 * ABRE EL CUADRO Y VUELVE. No devuelve una promesa que espere a que el usuario escriba, y
 * eso no es estilo: era un INTERBLOQUEO que congelaba la TUI entera.
 *
 * Quien escribe es `onInputKey`, y a `onInputKey` solo se llega desde el bucle de teclas.
 * Devolver aquí una promesa que solo resuelve en `onSubmit` dejaba al bucle esperándola —
 * o sea, esperando a una tecla que no iba a leer nunca, porque el que lee es él. A partir
 * de ahí no respondía a nada: ni Enter, ni Esc, ni Ctrl-C, que también se atienden ahí. La
 * única salida era cerrar la terminal, y es lo que le tocó hacer al dueño el 2026-09-05.
 *
 * Los otros veinte prompts de esta TUI ya eran así; este era el único que no.
 */
function promptRenameVariable (term, st, cur) {
  const i = L(st)
  setInput(st, {
    label: i.renameVarLabel(cur.key),
    hint: i.renameHint,
    value: cur.key,
    onSubmit: async (newer) => {
      const nv = newer.trim()
      st.input = null
      if (!nv || nv === cur.key) return
      if (!KEY_RE.test(nv)) { flash(st, i.keyInvalid, 'danger'); return }
      const r = await guard(term, st, i.renaming, () => vc.renameSecret(cur.ns, cur.key, nv, activeId(st)))
      if (r.ok) { flash(st, i.renamed(cur.key, nv)); st.secrets = r.v }
    },
    onCancel: () => { st.input = null }
  })
}

/**
 * Hacer pública una variable es dejar que su valor SALGA de esta máquina, así que se
 * pregunta; volverla privada no expone nada y se aplica directo.
 */
/**
 * VER el valor de una variable. Es lo único que la contraseña guarda desde v5, y en la
 * máquina de la bóveda no hay otro camino: la llave de este aparato vive en este mismo
 * disco, así que si abriera sin frase una copia del disco abriría todo.
 *
 * Si el perfil no tiene contraseña se abre con la llave de la máquina y no se pregunta
 * nada — pero se dice, para que no parezca una protección que no está puesta.
 */
async function revealValue (term, st, owner, key, isPublic) {
  const i = L(st)
  const p = activeProfile(st)
  const show = async (pwd) => {
    const r = await guard(term, st, i.revealing, () => vc.revealSecret(owner, key, activeId(st), pwd))
    if (r.ok) flash(st, i.revealed(key, r.v), 'ok')
  }
  if (isPublic) return show(undefined)             // una pública no está cerrada
  if (!p?.protected) { flash(st, i.revealNoPwd, 'warn'); return show(undefined) }
  const saved = activePwd(st)
  if (saved) return show(saved)
  setInput(st, {
    label: i.revealAsk,
    hint: i.revealHint,
    mask: true,
    onSubmit: async (pwd) => {
      st.input = null
      if (!pwd) return
      await show(pwd)
    },
    onCancel: () => { st.input = null }
  })
}

async function toggleVisibility (term, st, wasPublic, apply) {
  const i = L(st)
  const run = async () => {
    const r = await guard(term, st, i.changingVisibility, apply)
    if (r.ok) { flash(st, wasPublic ? i.nowPrivate : i.nowPublic); st.secrets = r.v }
  }
  if (wasPublic) return run()
  // Solo se pregunta al ABRIRLA. Volverla privada es la dirección segura y se hace sin
  // confirmar: pedir permiso para cerrar algo solo entrena a decir que sí.
  setConfirm(st, { text: i.makePublicConfirm, onYes: run, onNo: () => { st.confirm = null } })
}

/**
 * Teclas de las variables de UN aparato: agregar y quitar. Nada más — el aparato ya se
 * eligió en Dispositivos, y de ahí se vuelve con Esc.
 */
async function onKeyDevVars (term, st, key) {
  const i = L(st)
  const rows = devVarRows(st, term.t)
  const sels = rows.filter((r) => r.sel).map((r) => r.meta)
  moveSel(st, key, 'devvars', sels.length)
  const cur = sels[Math.min(st.sel.devvars || 0, sels.length - 1)]
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  const target = st.varsFor

  if (key.name === 'escape' || ch === 'b') {
    st.screen = 'devices'; st.varsFor = null
    await refreshDevices(term, st)
    return true
  }
  if (key.name === 'f5') { await refreshSecrets(term, st); return true }
  if (ch === 'n') { promptNewDeviceVariable(term, st); return true }
  if (ch === 'i' && target) { promptLoadVars(term, st, { pub: target.pub, where: target.deviceId }); return true }
  if (ch === 't' && cur && target) {
    await toggleVisibility(term, st, cur.public, () => vc.setDeviceSecretVisibility(target.pub, cur.key, !cur.public, activeId(st), activePwd(st)))
  } else if (ch === 'v' && cur?.key) {
    await revealValue(term, st, `dev:${target.pub}`, cur.key, cur.public)
    return true
  }
  if ((ch === 'x' || key.name === 'delete') && cur && target) {
    setConfirm(st, {
      text: i.removeDevVarConfirm(target.deviceId, cur.key),
      onYes: async () => {
        st.confirm = null
        const r = await guard(term, st, i.removingVar, () => vc.deleteDeviceSecret(target.pub, cur.key, activeId(st)))
        if (r.ok) { flash(st, i.varRemoved); st.secrets = r.v; st.sel.devvars = Math.max(0, st.sel.devvars - 1) }
      },
      onNo: () => { st.confirm = null }
    })
  }
  return true
}

/**
 * Al crear una variable se pregunta SI ES PRIVADA. Se pregunta al crearla, y no después,
 * porque es cuando quien la escribe sabe qué es: un puerto se puede enseñar, una llave de
 * producción no.
 *
 * OJO AL SENTIDO. Antes se preguntaba lo contrario («¿que se pueda ver?») y el defecto
 * —Enter o Esc— caía en `onNo`, que era la privada, o sea la segura. Al dar la vuelta a la
 * pregunta, ese mismo defecto pasaría a ser la PÚBLICA sin que nadie lo notara: cada
 * variable nueva se entregaría sin pedir permiso. Por eso el defecto se declara aquí
 * (`defaultYes`) en vez de heredarse del manejador de teclas.
 */
function askVisibility (term, st, done) {
  const i = L(st)
  // SE DEVUELVE LA PROMESA. `onConfirmKey` hace `await f?.()` para SERIALIZAR las
  // operaciones contra el daemon —lo dice el comentario de `onInputKey`—, y soltarla aquí
  // dejaba la escritura corriendo por fuera de esa serialización: se solapaba con el
  // refresco periódico, los dos usan el mismo archivo de respuesta, el refresco lo borraba
  // antes de que la escritura lo leyera y la pantalla se quedaba en «Guardando…» para
  // siempre. El valor SÍ se había guardado, que es lo que lo hacía tan confuso.
  setConfirm(st, {
    text: i.newVarPrivateAsk,
    defaultYes: true,
    onYes: () => { st.confirm = null; return done(false) },   // privada
    onNo: () => { st.confirm = null; return done(true) }      // pública
  })
}

function promptNewDeviceVariable (term, st) {
  const i = L(st)
  const target = st.varsFor
  if (!target) return
  setInput(st, {
    label: i.keyLabel(target.deviceId),
    hint: i.keyHint,
    onSubmit: (key) => {
      const kv = key.trim()
      if (!KEY_RE.test(kv)) { flash(st, i.keyInvalid, 'danger'); return }
      st.input = null
      setInput(st, {
        label: i.valueLabel(target.deviceId, kv),
        mask: true,
        hint: i.valueHint,
        onSubmit: async (value) => {
          st.input = null
          if (!value) { flash(st, i.valueEmpty, 'danger'); return }
          askVisibility(term, st, async (isPublic) => {
            const r = await guard(term, st, i.savingVar, () => vc.setDeviceSecret(target.pub, kv, value, activeId(st), isPublic))
            if (r.ok) { flash(st, i.varSaved(target.deviceId, kv)); st.secrets = r.v }
          })
        },
        onCancel: () => { st.input = null }
      })
    },
    onCancel: () => { st.input = null }
  })
}

/**
 * CARGAR VARIAS DE UNA VEZ (tecla `i`, de *import*, la misma palabra que en el CLI).
 *
 * Guardar las variables de un servicio una por una es, para la bóveda, un cambio de
 * configuración por variable: el servicio obedece el primero —sale y lo levanta su
 * supervisor— y arranca con media configuración mientras se teclea el resto. Cargarlas
 * juntas hace que se reinicie UNA vez, con todo puesto.
 *
 * Se acepta lo que se pueda escribir en una línea (`CLAVE=valor CLAVE2=valor2`) o la
 * RUTA de un `.env`, que es como suele llegar la configuración de un servicio.
 */
function promptLoadVars (term, st, { ns = null, pub = null, where }) {
  const i = L(st)
  setInput(st, {
    label: i.loadLabel(where),
    hint: i.loadHint,
    // La ventana ofrece además elegir el `.env` con el diálogo del sistema.
    file: true,
    onSubmit: async (raw) => {
      const text = raw.trim()
      st.input = null
      if (!text) return
      let content = text
      // Sin un `=` no es una lista de variables: es la ruta de un archivo.
      if (!text.includes('=')) {
        try { content = fs.readFileSync(text, 'utf8') } catch (_) { flash(st, i.loadNoFile(text), 'danger'); return }
      }
      const { items, errors } = parseEnvInput(content)
      // Un archivo con un problema no se carga a medias: se dice qué línea y no se
      // escribe nada. Media configuración aplicada es peor que ninguna.
      if (errors.length) { flash(st, i.loadNothing + ' ' + i.envErr[errors[0].code](errors[0]), 'danger'); return }
      askVisibility(term, st, async (isPublic) => {
        const withVisibility = items.map((it) => ({ ...it, public: isPublic }))
        const r = await guard(term, st, i.loadingVars, () => (pub
          ? vc.applyDeviceSecrets(pub, withVisibility, activeId(st))
          : vc.applySecrets(ns, withVisibility, activeId(st))))
        if (r.ok) { flash(st, i.loadedVars(items.length, where)); st.secrets = r.v }
      })
    },
    onCancel: () => { st.input = null }
  })
}

/** Cargar varias en un SCOPE: primero cuál, luego el bloque. */
function promptLoadScopeVars (term, st) {
  const i = L(st)
  const existing = Object.keys(st.secrets?.ns || {})
  setInput(st, {
    label: i.nsLabel,
    hint: existing.length ? i.nsHintExisting(existing.join(', ')) : i.nsHint,
    onSubmit: (ns) => {
      const nsName = ns.trim()
      if (!NS_RE.test(nsName)) { flash(st, i.nsInvalid, 'danger'); return }
      st.input = null
      promptLoadVars(term, st, { ns: nsName, where: nsName })
    },
    onCancel: () => { st.input = null }
  })
}

function promptNewVariable (term, st) {
  const i = L(st)
  const existing = Object.keys(st.secrets?.ns || {})
  setInput(st, {
    label: i.nsLabel,
    hint: existing.length ? i.nsHintExisting(existing.join(', ')) : i.nsHint,
    onSubmit: (ns) => {
      const nsName = ns.trim()
      if (!NS_RE.test(nsName)) { flash(st, i.nsInvalid, 'danger'); promptNewVariable(term, st); return }
      st.input = null
      setInput(st, {
        label: i.keyLabel(nsName),
        hint: i.keyHint,
        onSubmit: (key) => {
          const kv = key.trim()
          if (!KEY_RE.test(kv)) { flash(st, i.keyInvalid, 'danger'); return }
          st.input = null
          setInput(st, {
            label: i.valueLabel(nsName, kv),
            mask: true,
            hint: i.valueHint,
            onSubmit: async (value) => {
              st.input = null
              if (!value) { flash(st, i.valueEmpty, 'danger'); return }
              askVisibility(term, st, async (isPublic) => {
                const r = await guard(term, st, i.savingVar, () => vc.setSecret(nsName, kv, value, activeId(st), isPublic))
                if (r.ok) { flash(st, i.varSaved(nsName, kv)); st.secrets = r.v }
              })
            },
            onCancel: () => { st.input = null }
          })
        },
        onCancel: () => { st.input = null }
      })
    },
    onCancel: () => { st.input = null }
  })
}

// async + awaited desde el loop: así una operación contra el daemon (que puede
// tardar un round-trip) se SERIALIZA y no se solapa con la siguiente tecla —si no,
// dos ops corren a la vez y se pisan los archivos de respuesta compartidos.
async function onInputKey (st, key) {
  const inp = st.input
  if (key.name === 'escape' || key.name === 'ctrl-c') { const c = inp.onCancel; st.input = null; await c?.(); return }
  if (key.name === 'enter') { const f = inp.onSubmit; const v = inp.value; await f?.(v); return }
  if (key.name === 'backspace') { inp.value = inp.value.slice(0, -1); return }
  if (key.name === 'ctrl-u') { inp.value = ''; return }
  if (key.name === 'ctrl-w') { inp.value = inp.value.replace(/\s*\S+\s*$/, ''); return }
  if (key.name === 'char') inp.value += key.ch
}

async function onConfirmKey (st, key) {
  const cf = st.confirm
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  // La tecla es `y` (yes) en los dos idiomas —como el resto, mnemónico inglés—;
  // `s` (sí) se sigue aceptando por costumbre, pero no se anuncia en la ayuda.
  if (ch === 's' || ch === 'y') { const f = cf.onYes; st.confirm = null; await f?.() }
  else if (ch === 'n') { const f = cf.onNo; st.confirm = null; await f?.() }
  // Enter y Esc toman el CAMINO SEGURO, y cuál es lo dice quien pregunta. Sin esto el
  // defecto era siempre «no», y una pregunta formulada al revés lo volvía el peligroso.
  else if (key.name === 'escape' || key.name === 'enter' || key.name === 'ctrl-c') {
    const f = cf.defaultYes ? cf.onYes : cf.onNo
    st.confirm = null
    await f?.()
  }
}

// -------------------------------- respaldo ---------------------------------
//
// EL RESPALDO (`docs/respaldo.md`): un archivo cifrado con una contraseña propia, con los
// valores de los cajones elegidos (o de todos). Exportar e importar son de bóveda ABIERTA,
// así que se entra con `ensureUnlocked`. Importar pasa por un PLAN: se ve qué es nuevo, qué
// es igual y qué choca, y no se escribe nada hasta decidir cada choque.

const BACKUP_PWD_MIN = 12
const drawerTitle = (i, owner, device) => owner === 'passwords'
  ? i.bkPasswords
  : owner === 'ns:@me' ? i.bkProfile
    : owner.startsWith('ns:') ? owner.slice(3)
      : i.bkDevice(device?.id || owner.slice(4, 12), device?.label || null)

/** El nombre por defecto del archivo: en la carpeta personal, con la fecha. */
const defaultBackupPath = () => path.join(os.homedir(), `dotrino-vault-backup-${new Date().toISOString().slice(0, 10)}.json`)

function backupRows (st, t) {
  const i = L(st)
  const b = st.backup
  if (!b) return [{ text: t.muted(' —'), sel: false }]
  const rows = [{ text: ' ' + t.bold(i.bkExportTitle), sel: false }]
  if (!b.drawers.length) rows.push({ text: t.muted('   ' + i.bkNothing), sel: false })
  for (const d of b.drawers) {
    const on = b.chosen.has(d.owner)
    rows.push({
      text: `   ${on ? t.accent('[x]') : '[ ]'} ${drawerTitle(i, d.owner, d.device)}   ${t.muted(i.bkCount(d.count, d.owner === 'passwords'))}`,
      sel: true,
      meta: { owner: d.owner }
    })
  }
  rows.push({ text: '', sel: false })
  rows.push({ text: t.muted('   ' + (b.chosen.size ? i.bkSomeChosen(b.chosen.size) : i.bkAllChosen)), sel: false })
  rows.push({ text: t.muted('   ' + i.bkNoKeys), sel: false })
  return rows
}

const conflictsOf = (plan) => plan.drawers.flatMap((d) => d.items.filter((it) => it.status === 'conflict').map((it) => `${d.to} ${it.key}`))

function backupPlanRows (st, t) {
  const i = L(st)
  const bp = st.backupPlan
  if (!bp) return [{ text: t.muted(' —'), sel: false }]
  const rows = [{ text: ' ' + t.bold(i.bkPlanFrom(path.basename(bp.path))), sel: false }]
  const conflicts = conflictsOf(bp.plan)
  if (conflicts.length) {
    const all = new Set(conflicts.map((r) => bp.decisions[r]))
    const label = all.size === 1 && all.has('keep') ? i.bkKeep : all.size === 1 && all.has('replace') ? i.bkReplace : i.bkMixed
    rows.push({ text: ` ${t.bold(i.bkAllConflicts)}: ${t.accent(label)}`, sel: true, meta: { all: true } })
  }
  for (const d of bp.plan.drawers) {
    const name = d.from === d.to ? drawerTitle(i, d.to, d.label) : `${drawerTitle(i, d.from, d.label)} → ${drawerTitle(i, d.to, null)}`
    rows.push({ text: '', sel: false })
    if (d.status !== 'ok') {
      rows.push({ text: ` ${t.bold(name)}  ${t.warn(i.bkNoDevice)}`, sel: true, meta: { drawer: d.from } })
      continue
    }
    rows.push({ text: ` ${t.bold(name)}`, sel: true, meta: { drawer: d.from } })
    for (const it of d.items) {
      const what = it.title ? `${it.title}${it.username ? ' · ' + it.username : ''}` : it.key
      if (it.status !== 'conflict') {
        rows.push({ text: `   ${t.muted((it.status === 'new' ? i.bkNew : i.bkSame).padEnd(10))} ${what}`, sel: false })
        continue
      }
      const ref = `${d.to} ${it.key}`
      const dec = bp.decisions[ref]
      const decTxt = dec === 'keep' ? i.bkKeep : dec === 'replace' ? i.bkReplace : t.warn(i.bkUndecided)
      rows.push({ text: `   ${t.warn(i.bkConflict.padEnd(10))} ${what}   → ${decTxt}`, sel: true, meta: { ref } })
    }
  }
  const c = bp.plan.counts
  rows.push({ text: '', sel: false })
  rows.push({ text: t.muted('   ' + i.bkCounts(c.new, c.same, c.conflict, c.skipped)), sel: false })
  return rows
}

/**
 * BUSCAR UNA CONTRASEÑA O PASSKEY POR SITIO (`dotrino-vault passwords find`). Solo lee: dice
 * si está, con qué usuario y qué aparatos la abren; ni enseña el valor ni cambia nada.
 */
function askPwFind (term, st) {
  const i = L(st)
  const p = activeProfile(st)
  if (!p) return
  // La huella del sitio sale de la llave del perfil, que solo abre la frase: bóveda abierta.
  return ensureUnlocked(term, st, p, () => setInput(st, {
    label: i.pwFindLabel,
    hint: i.pwFindHint,
    onSubmit: async (q) => {
      st.input = null
      const query = (q || '').trim()
      if (!query) return
      st.busy = i.pwFinding
      render(term, st)
      try {
        const result = await vc.passwordsFind(query, activeId(st))
        st.busy = null
        st.pwFind = { query, result }
        st.sel.passwords = 0
        st.scroll.passwords = { value: 0 }
      } catch (e) {
        st.busy = null
        const msg = e?.code === 'EMPTY_QUERY' ? i.pwFindEmptyQuery : e?.code === 'NO_RECOVERY' ? i.pwFindNoRecovery : backupErr(e, st)
        flash(st, msg, 'danger')
      }
    },
    onCancel: () => { st.input = null }
  }))
}

function pwFindRows (st, t) {
  const i = L(st)
  const f = st.pwFind
  if (!f) {
    return [
      { text: ' ' + t.bold(i.pwFindIntro), sel: false },
      { text: '', sel: false },
      { text: '   ' + t.muted(i.pwFindIntroHow), sel: false },
      { text: '   ' + t.muted(i.pwFindIntroSafe), sel: false }
    ]
  }
  const r = f.result
  const rows = [{ text: ' ' + t.bold(i.pwFindFor(f.query)), sel: false }, { text: '', sel: false }]
  if (!r.sealed) { rows.push({ text: '   ' + t.muted(r.entries ? i.pwFindOld : i.pwFindEmpty), sel: false }); return rows }
  if (!r.found.length) {
    rows.push({ text: '   ' + i.pwFindNone(f.query, r.entries), sel: false })
    rows.push({ text: '   ' + t.muted(i.pwFindParents), sel: false })
    return rows
  }
  const name = (d) => d ? `${d.id}${d.label ? ' ' + d.label : ''}` : '?'
  const when = (ms) => ms ? new Date(ms).toLocaleString(i.code) : '?'
  for (const e of r.found) {
    const kind = e.passkey ? (e.view?.hasSecret ? i.pwKindBoth : i.pwKindPasskey) : i.pwKindPassword
    const title = e.view ? (e.view.title || i.pwNoTitle) : i.pwNotOpenable
    rows.push({ text: ` ${t.bold(title)}  ${t.muted('· ' + kind)}`, sel: true })
    if (e.view?.user) rows.push({ text: `     ${t.muted(i.pwUser + ':')} ${e.view.user}`, sel: false })
    if (e.view?.sites?.length) rows.push({ text: `     ${t.muted(i.pwSites + ':')} ${e.view.sites.join(', ')}`, sel: false })
    if (e.view?.rpId) rows.push({ text: `     ${t.muted(i.pwPasskeyOf + ':')} ${e.view.rpId}`, sel: false })
    rows.push({ text: '     ' + t.muted(i.pwSaved(when(e.updatedAt), name(e.by))), sel: false })
    rows.push({ text: `     ${t.muted(i.pwHolders + ':')} ${e.holders.length ? e.holders.map(name).join(', ') : i.pwNobody}`, sel: false })
    if (e.missing.length) rows.push({ text: `     ${t.danger(i.pwMissing + ':')} ${e.missing.map(name).join(', ')}  ${t.muted('← ' + i.pwMissingFix)}`, sel: false })
    else rows.push({ text: '     ' + t.accent('✓ ' + i.pwSynced), sel: false })
    if (!e.recovery) rows.push({ text: '     ' + t.warn('! ' + i.pwNoRecovery), sel: false })
    if (e.broken) rows.push({ text: '     ' + t.danger('! ' + i.pwBroken), sel: false })
    rows.push({ text: '', sel: false })
  }
  return rows
}

async function onKeyPwFind (term, st, key) {
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  if (['up', 'down', 'pageup', 'pagedown', 'home', 'end'].includes(key.name)) {
    moveSel(st, key, 'passwords', pwFindRows(st, makeTheme()).filter((r) => r.sel).length)
    return true
  }
  if (ch === 'f' || key.name === 'enter') { await askPwFind(term, st); return true }
  return true
}

/** Abre la pantalla de respaldo de la bóveda activa: carga qué cajones hay. */
async function openBackup (term, st) {
  const i = L(st)
  const r = await guard(term, st, i.bkLoading, () => vc.backupDrawers(activeId(st)))
  if (!r.ok) return
  st.backup = { drawers: r.v, chosen: new Set() }
  st.sel.backup = 0
  st.scroll.backup = { value: 0 }
  st.screen = 'backup'
}

/** Pide la contraseña del respaldo (dos veces al exportar) y sigue con ella. */
function askBackupPassword (st, { twice }, done) {
  const i = L(st)
  setInput(st, {
    label: i.bkPassword,
    hint: twice ? i.bkPasswordHint : '',
    mask: true,
    onSubmit: async (pwd) => {
      st.input = null
      if (!pwd) return
      if (twice && pwd.length < BACKUP_PWD_MIN) { flash(st, i.bkPasswordShort, 'danger'); return }
      if (!twice) { await done(pwd); return }
      setInput(st, {
        label: i.repeatPassword,
        mask: true,
        onSubmit: async (again) => {
          st.input = null
          if (again !== pwd) { flash(st, i.passwordMismatch, 'danger'); return }
          await done(pwd)
        },
        onCancel: () => { st.input = null }
      })
    },
    onCancel: () => { st.input = null }
  })
}

function backupErr (e, st) {
  const i = L(st)
  return ({
    VAULT_LOCKED: i.errProfileLocked,
    NOT_A_BACKUP: i.bkNotABackup,
    BACKUP_CORRUPT: i.bkCorrupt,
    WRONG_PASSWORD: i.bkWrongPassword,
    BACKUP_CONFLICTS: i.bkConflictsAppeared
  })[e?.code] || humanErr(e, st)
}
/** `guard`, con los errores del respaldo dichos en su idioma. */
async function backupGuard (term, st, msg, fn) {
  st.busy = msg
  render(term, st)
  try { const v = await fn(); st.busy = null; return { ok: true, v } } catch (e) { st.busy = null; flash(st, backupErr(e, st), 'danger'); return { ok: false, e } }
}

async function onKeyBackup (term, st, key) {
  const i = L(st)
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  const b = st.backup
  if (key.name === 'escape' || ch === 'b' || !b) { st.screen = 'profiles'; st.backup = null; return true }
  const selectable = backupRows(st, makeTheme()).filter((r) => r.sel)
  if (['up', 'down', 'pageup', 'pagedown', 'home', 'end'].includes(key.name)) { moveSel(st, key, 'backup', selectable.length); return true }
  const cur = selectable[Math.min(st.sel.backup || 0, selectable.length - 1)]?.meta
  if ((key.name === 'enter' || (key.name === 'char' && key.ch === ' ')) && cur?.owner) {
    if (b.chosen.has(cur.owner)) b.chosen.delete(cur.owner)
    else b.chosen.add(cur.owner)
    return true
  }
  if (ch === 'g') {
    if (!b.drawers.length) { flash(st, i.bkNothing, 'warn'); return true }
    setInput(st, {
      label: i.bkSaveTo,
      hint: i.bkSaveToHint,
      value: defaultBackupPath(),
      file: true,
      save: true,
      onSubmit: async (raw) => {
        st.input = null
        const out = raw.trim()
        if (!out) return
        if (fs.existsSync(out)) { flash(st, i.bkExists(out), 'danger'); return }
        askBackupPassword(st, { twice: true }, async (pwd) => {
          const r = await backupGuard(term, st, i.bkExporting, () => vc.backupExport(b.chosen.size ? [...b.chosen] : null, pwd, activeId(st)))
          if (!r.ok) return
          try { fs.writeFileSync(out, JSON.stringify(r.v.file, null, 2) + '\n', { mode: 0o600 }) } catch (e) { flash(st, i.bkWriteFailed(e.message), 'danger'); return }
          const s = r.v.summary
          if (s.passwordsUnreadable) flash(st, i.bkSavedButMissing(out, s.passwordsUnreadable), 'warn')
          else flash(st, i.bkSaved(out, s.drawers.length))
        })
      },
      onCancel: () => { st.input = null }
    })
    return true
  }
  if (ch === 'i') {
    setInput(st, {
      label: i.bkOpenFile,
      hint: i.bkOpenFileHint,
      file: true,
      onSubmit: async (raw) => {
        st.input = null
        const where = raw.trim()
        if (!where) return
        let file
        try { file = JSON.parse(fs.readFileSync(where, 'utf8')) } catch (e) { flash(st, i.bkReadFailed(where), 'danger'); return }
        askBackupPassword(st, { twice: false }, async (pwd) => {
          const r = await backupGuard(term, st, i.bkPlanning, () => vc.backupPlan(file, pwd, {}, activeId(st)))
          if (!r.ok) return
          st.backupPlan = { path: where, file, pwd, plan: r.v, map: {}, decisions: {} }
          st.sel.backupplan = 0
          st.scroll.backupplan = { value: 0 }
          st.screen = 'backupplan'
        })
      },
      onCancel: () => { st.input = null }
    })
    return true
  }
  return true
}

/** Rehace el plan (tras mover un cajón), conservando lo que ya se había decidido. */
async function replanBackup (term, st) {
  const i = L(st)
  const bp = st.backupPlan
  const r = await backupGuard(term, st, i.bkPlanning, () => vc.backupPlan(bp.file, bp.pwd, { map: bp.map }, activeId(st)))
  if (!r.ok) return
  bp.plan = r.v
  const valid = new Set(conflictsOf(bp.plan))
  for (const k of Object.keys(bp.decisions)) if (!valid.has(k)) delete bp.decisions[k]
}

async function onKeyBackupPlan (term, st, key) {
  const i = L(st)
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  const bp = st.backupPlan
  const leave = () => { st.backupPlan = null; st.screen = st.backup ? 'backup' : 'profiles' }
  if (key.name === 'escape' || ch === 'b' || !bp) { leave(); return true }
  const selectable = backupPlanRows(st, makeTheme()).filter((r) => r.sel)
  if (['up', 'down', 'pageup', 'pagedown', 'home', 'end'].includes(key.name)) { moveSel(st, key, 'backupplan', selectable.length); return true }
  const cur = selectable[Math.min(st.sel.backupplan || 0, selectable.length - 1)]?.meta
  const next = (d) => (d === 'keep' ? 'replace' : 'keep')
  if (key.name === 'enter' || (key.name === 'char' && key.ch === ' ')) {
    if (cur?.ref) bp.decisions[cur.ref] = next(bp.decisions[cur.ref])
    else if (cur?.all) {
      const refs = conflictsOf(bp.plan)
      const to = refs.every((r) => bp.decisions[r] === 'keep') ? 'replace' : 'keep'
      for (const r of refs) bp.decisions[r] = to
    }
    return true
  }
  if (ch === 'm' && cur?.drawer) {
    const from = cur.drawer
    if (from === 'passwords') { flash(st, i.bkCantMovePasswords, 'warn'); return true }
    setInput(st, {
      label: i.bkMoveTo(drawerTitle(i, from, null)),
      hint: i.bkMoveToHint,
      onSubmit: async (raw) => {
        st.input = null
        const w = raw.trim()
        if (!w) return
        let to
        if (/^[0-9A-F]{4}-[0-9A-F]{4}$/i.test(w)) {
          const m = (st.members || []).find((x) => x.id === w.toUpperCase())
          if (!m) { flash(st, i.bkNoSuchDevice(w), 'danger'); return }
          to = 'dev:' + m.pub
        } else if (NS_RE.test(w)) to = 'ns:' + w
        else { flash(st, i.bkBadTarget, 'danger'); return }
        if (to === from) delete bp.map[from]
        else bp.map[from] = to
        await replanBackup(term, st)
      },
      onCancel: () => { st.input = null }
    })
    return true
  }
  if (ch === 'g') {
    const undecided = conflictsOf(bp.plan).filter((r) => !bp.decisions[r])
    if (undecided.length) { flash(st, i.bkStillUndecided(undecided.length), 'warn'); return true }
    const writes = bp.plan.counts.new + Object.values(bp.decisions).filter((d) => d === 'replace').length
    if (!writes) { flash(st, i.bkNothingToImport, 'warn'); return true }
    setConfirm(st, {
      text: i.bkConfirm(writes),
      onYes: async () => {
        const r = await backupGuard(term, st, i.bkImporting, () => vc.backupImport(bp.file, bp.pwd, { map: bp.map, decisions: bp.decisions }, activeId(st)))
        if (!r.ok) return
        flash(st, i.bkImported(r.v.written, r.v.kept, r.v.keptPrivate?.length || 0))
        leave()
        await refreshAll(term, st)
        if (st.backup) await openBackup(term, st)
      },
      onNo: () => {}
    })
    return true
  }
  return true
}

// --------------------------------- render ----------------------------------

// Pestañas INTERNAS de una bóveda ya elegida: se cambian con ←→. La lista de
// bóvedas (profiles) es el nivel de arriba (se entra con Enter, no es una pestaña).
const INNER_TABS = ['devices', 'secrets', 'transport', 'passwords', 'logins', 'me']
const tabLabel = (i, k) => ({ devices: i.tabDevices, secrets: i.tabSecrets, transport: i.tabTransport, passwords: i.tabPasswords, logins: i.tabLogins, me: i.tabMe })[k]

/**
 * Las teclas que se pueden usar AHORA, no el catálogo entero. Aprobar/rechazar sin nadie
 * esperando, o revocar sin un aparato seleccionado, no hacen nada: anunciarlas confunde
 * («¿por qué no pasa nada?») y además quema esas letras para otros usos en la pantalla.
 */
const helpSegs = (i, screen, st = {}) => {
  const segs = {
    profiles: st.profiles && !(st.profiles.profiles || []).length ? i.helpProfilesEmpty : i.helpProfiles,
    devices: i.helpDevices,
    secrets: i.helpSecrets,
    transport: i.helpTransport,
    logins: i.helpLogins,
    pairing: i.helpPairing,
    pairmode: i.helpPairMode,
    doors: i.helpDoors,
    settings: i.helpSettings,
    paircaps: i.helpPairCaps,
    join: i.helpJoin,
    me: i.helpMe,
    caps: i.helpCaps,
    devvars: i.helpDevVars,
    backup: i.helpBackup,
    backupplan: i.helpBackupPlan,
    passwords: i.helpPwFind
  }[screen] || []
  if (typeof segs !== 'function') return segs
  // El aparato señalado ahora mismo: `e variables` solo tiene sentido en un servicio (es
  // el único que las lee), y las filas seleccionables de la lista son justo los aparatos.
  const devs = mergeMembersAndCerts(st.members, st.devices?.issued || [])
  const cur = devs[Math.min(st.sel?.devices || 0, devs.length - 1)]
  // El inicio de sesión señalado: `x cerrar` solo tiene sentido si tiene alguna abierta, y
  // `u quitar espera` solo si está esperando.
  const lg = (st.logins || [])[Math.min(st.sel?.logins || 0, Math.max(0, (st.logins || []).length - 1))]
  return segs({
    pending: !!st.pending,
    drafts: draftChanges(st).length > 0,
    // Las filas salen del ACTA (miembros con o sin certificado), así que la ayuda mira
    // la lista fundida: un miembro sin papel también se renombra, bloquea o quita.
    hasDevices: devs.length > 0,
    isService: !!cur?.cn,
    curBlocked: !!blockedOf(st, cur?.sub),
    hasSecrets: Object.keys(st.secrets?.ns || {}).length > 0,
    hasVars: devVarsOf(st, st.varsFor?.pub).length > 0,
    hasLogins: (st.logins || []).length > 0,
    hasSessions: ((lg?.sessions) || []).length > 0,
    blocked: (lg?.blockedUntil || 0) > Date.now()
  })
}

const title = (i, screen) => ({
  profiles: i.titleProfiles,
  pairing: i.titlePairing,
  pairmode: i.titlePairMode,
  doors: i.titleDoors,
  settings: i.titleSettings,
  paircaps: i.titlePairCaps,
  join: i.titleJoin,
  caps: i.titleCaps,
  devvars: i.titleDevVars,
  backup: i.titleBackup,
  backupplan: i.titleBackupPlan,
  passwords: i.titlePwFind
})[screen] || ''

/** Barra de pestañas horizontal (Dispositivos | Scopes y variables) de la bóveda entrada. */
function renderTabs (st, t, cols = Infinity) {
  const i = L(st)
  // UN espacio entre pestañas, no tres. Y si aun así no cabe (con cinco pestañas, en 80
  // columnas), se aprieta: primero el relleno de las inactivas y al final un `│` entre ellas
  // en vez de espacios. Lo que no se puede perder es la pista de que se puede cambiar.
  const bar = (pad, sep, hint) => INNER_TABS.map((k) => {
    const active = st.screen === k
    return active ? t.bold(t.accent('▐ ' + tabLabel(i, k) + ' ▌')) : t.muted(pad + tabLabel(i, k) + pad)
  }).join(sep) + t.muted(hint)
  // Con seis pestañas no cabe todo en 80 columnas: lo último que se suelta es el «←→», que dice
  // cómo se cambia; la palabra del aviso se va antes.
  const tries = [['  ', ' ', i.tabsHint], [' ', ' ', i.tabsHint], ['', t.muted('│'), i.tabsHint], ['', t.muted('│'), '  ←→']]
  for (const [pad, sep, hint] of tries) {
    const out = bar(pad, sep, hint)
    if (widthOf(out) + 2 <= cols) return out
  }
  return bar('', t.muted('│'), i.tabsHint)
}

function pairingBody (st, t, cols, height, { qr: withQr = true } = {}) {
  const i = L(st)
  const info = st.pairing
  const lines = []
  // QUÉ CUENTA se está compartiendo: el vault puede tener varias y el QR sale de
  // UNA (la bóveda en la que entraste). Decirlo aquí evita enrolar un dispositivo
  // en la cuenta equivocada sin enterarse.
  const ap = activeProfile(st)
  const acct = info.profileName || ap?.name || info.profile || ap?.id || '—'
  const left = Math.max(0, Math.round((info.expiresAt - Date.now()) / 60000))
  lines.push(t.bold(i.pairAccount(acct, left)))
  // Y si lo que se entrega es un SERVICIO, se dice: el papel que sale de este QR no
  // firma ni ve el contenido, solo lee las variables de ese namespace.
  if (info.service) lines.push(t.warn(i.pairService(info.service)))
  // QR: se dibuja siempre que quepa de ancho; si es más alto que la pantalla se
  // puede hacer scroll hacia arriba/abajo para verlo completo.
  // La ventana dibuja el QR como imagen: aquí solo le hacen falta los textos.
  let qr = ''
  if (withQr) { try { qr = qrToString(info.url) } catch (_) {} }
  const qrLines = qr ? qr.replace(/\n$/, '').split('\n') : []
  const qrWidth = qrLines.length ? Math.max(...qrLines.map((l) => l.replace(/\x1b\[[0-9;]*m/g, '').length)) : 0
  if (qrLines.length && qrWidth <= cols) {
    for (const l of qrLines) lines.push(l)
    lines.push('')
  } else if (qrLines.length) {
    lines.push(t.warn(i.pairQrTooNarrow(cols, qrWidth)))
    lines.push('')
  }
  lines.push(t.muted(i.pairScan))
  lines.push(t.bold(i.pairUrl) + info.url)
  lines.push('')
  lines.push(t.muted(i.pairPaste))
  lines.push(info.b64 || info.payload)
  lines.push('')
  if (info.nearby) { lines.push(t.muted(i.pairNearby)); lines.push('') }
  lines.push(t.danger(i.pairWarning))
  lines.push('')
  if (st.pending) {
    lines.push(t.warn(i.pairConnected(st.pending.deviceId)))
    // Dónde dice que corre, para comprobar que es el aparato que tienes delante.
    if (machineLine(st.pending.machine)) lines.push(t.muted('  ' + machineLine(st.pending.machine)))
  }
  else lines.push(t.muted(i.pairWaiting))
  return lines
}

/** Filas fijas de arriba: cabecera, bóveda activa, aviso de versión, título y un hueco. */
const TOP = 5
/** Filas de contenido que deja libres como mínimo una ayuda larga. */
const MIN_CONTENT = 3

/** Las líneas de la barra de ayuda de la pantalla actual, ya repartidas al ancho. */
function helpLines (st, i, cols, rows) {
  if (st.input) return [i.helpInput]
  if (st.confirm) return [i.helpConfirm]
  const maxLines = Math.max(1, rows - TOP - 1 - MIN_CONTENT)
  return wrapHelp(helpSegs(i, st.screen, st), cols, maxLines)
}

/** Alto del contenido: lo que queda entre la cabecera, la línea de estado y la ayuda. */
function contentHeight (st, cols, rows, help = helpLines(st, L(st), cols, rows)) {
  return Math.max(1, rows - TOP - 1 - help.length)
}

function render (term, st) {
  // LA VENTANA dibuja el mismo estado con sus propios widgets (`gui.js`): aquí solo se le
  // avisa de que hay algo nuevo que pintar.
  if (term.gui) { term.gui(st); return }
  const t = term.t
  const i = L(st)
  const { cols, rows } = term.size()
  // La distribución necesita: header+contexto (5) + 1 de contenido + estado + ayuda.
  // En un terminal más chico, en vez de escribir en índices fuera de rango, avisamos.
  if (rows < 9 || cols < 24) {
    term.render([t.warn(i.tooSmall), i.tooSmallHint(cols, rows)])
    return
  }
  const lines = new Array(rows).fill('')

  const s = st.state
  const up = st.daemonUp
  const version = s?.version || 'dev'
  const daemonTxt = up ? i.daemonRunning : i.daemonStopped
  lines[0] = t.bar(`dotrino-vault ${version}   daemon: ${daemonTxt}   ${vc.vaultDir()}`, cols)

  const ap = activeProfile(st)
  const apTxt = ap ? `${t.accent('●')} ${t.bold(ap.name || i.noName)} ${lockGlyph(ap)} ${t.muted('· ' + (ap.fingerprint || '—'))}` : t.muted('—')
  lines[1] = ' ' + i.activeVault + apTxt
  // El .deb instala el binario pero NO reinicia el servicio (y si se reinicia ANTES de
  // instalar, peor: el daemon se queda con el binario viejo, ya borrado, y hay dos copias
  // en RAM). `status` ya lo avisa; aquí también, que es donde uno se queda mirando.
  lines[2] = (up && s?.version && VERSION !== 'dev' && s.version !== VERSION) ? ' ' + t.warn(i.daemonStale(s.version, VERSION)) : ''
  // Una actualización que pidió permiso (una vez por versión, dura un día): la bóveda parece
  // normal y simplemente no se actualiza, así que se dice aquí.
  if (!lines[2] && up && s?.updateAsk?.version) {
    const u = s.updateAsk
    const day = (ms) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ')
    // Esperando es un estado normal (gris); no aprobada es lo que hay que ver (aviso).
    lines[2] = ' ' + (u.result === 'pending'
      ? t.muted(i.updateWaiting(u.version, day(u.askedAt + 24 * 60 * 60 * 1000)))
      : t.warn(i.updateNotApproved(u.version, day(u.askedAt))))
  }
  // Hay versión nueva y se dijo que no (o todavía no se preguntó): se queda dicho aquí.
  if (!lines[2] && st.update?.release) lines[2] = ' ' + t.warn(i.updateAvailable(st.update.release.version))
  // Dispositivos/Scopes son pestañas de la bóveda activa (se entra desde Bóvedas);
  // el resto muestra su título simple.
  lines[3] = INNER_TABS.includes(st.screen) ? ' ' + renderTabs(st, t, cols) : ' ' + t.title('» ' + title(i, st.screen))
  lines[4] = ''

  const help = helpLines(st, i, cols, rows)
  const contentH = contentHeight(st, cols, rows, help)
  const top = TOP
  const scrollRef = st.scroll[st.screen] || (st.scroll[st.screen] = { value: 0 })

  let body = []
  if (st.screen === 'profiles') body = renderList(profileRows(st, t), st.sel.profiles, contentH, cols, t, scrollRef)
  else if (st.screen === 'devices') body = renderList(deviceRows(st, t), st.sel.devices, contentH, cols, t, scrollRef)
  else if (st.screen === 'secrets') body = renderList(secretRows(st, t), st.sel.secrets, contentH, cols, t, scrollRef)
  else if (st.screen === 'transport') body = renderList(transportRows(st, t), st.sel.transport, contentH, cols, t, scrollRef)
  else if (st.screen === 'logins') body = renderList(loginRows(st, t), st.sel.logins || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'me') body = renderList(meRows(st, t), -1, contentH, cols, t, scrollRef)
  else if (st.screen === 'caps') body = renderList(capsRows(st, t), st.sel.caps || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'devvars') body = renderList(devVarRows(st, t), st.sel.devvars || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'pairmode') body = renderList(pairModeRows(st, t), st.sel.pairmode, contentH, cols, t, scrollRef)
  else if (st.screen === 'doors') body = renderList(doorRows(st, t), st.sel.doors || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'settings') body = renderList(settingsRows(st, t), st.sel.settings || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'paircaps') body = renderList(pairCapsRows(st, t), st.sel.paircaps || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'backup') body = renderList(backupRows(st, t), st.sel.backup || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'backupplan') body = renderList(backupPlanRows(st, t), st.sel.backupplan || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'passwords') body = renderList(pwFindRows(st, t), st.sel.passwords || 0, contentH, cols, t, scrollRef)
  else if (st.screen === 'pairing') {
    const pb = pairingBody(st, t, cols, contentH)
    body = scrollBody(pb, contentH, scrollRef)
  } else if (st.screen === 'join') body = scrollBody(joinBody(st, t, cols), contentH, scrollRef)
  for (let n = 0; n < contentH; n++) lines[top + n] = body[n] ?? ''

  // línea de estado: input / confirm / flash / busy, justo encima de la ayuda
  const statusRow = rows - 1 - help.length
  if (st.busy) lines[statusRow] = ' ' + t.accent('⏳ ' + st.busy)
  else if (st.input) {
    const inp = st.input
    const shown = inp.mask ? '•'.repeat(inp.value.length) : inp.value
    const hint = inp.hint ? t.muted('  [' + inp.hint + ']') : ''
    lines[statusRow] = ' ' + t.bold(inp.label + ': ') + shown + t.accent('▏') + hint
  } else if (st.confirm) {
    lines[statusRow] = ' ' + t.warn(st.confirm.text) + t.muted(i.confirmKeys)
  } else if (st.flash) {
    const kind = st.flash.kind
    const style = kind === 'danger' ? t.danger : kind === 'warn' ? t.warn : t.ok
    lines[statusRow] = ' ' + style((kind === 'danger' ? '✗ ' : kind === 'warn' ? '! ' : '✓ ') + st.flash.text)
  } else lines[statusRow] = ''

  // barra de ayuda (una o varias líneas, pegadas abajo)
  help.forEach((h, n) => { lines[rows - help.length + n] = t.bar(h, cols) })

  term.render(lines)
}

// ------------------------- modelo para la ventana --------------------------

/** Las filas de cada pantalla de lista, y qué índice de selección usa. */
const LIST_SCREENS = {
  profiles: [profileRows, 'profiles'],
  devices: [deviceRows, 'devices'],
  secrets: [secretRows, 'secrets'],
  transport: [transportRows, 'transport'],
  logins: [loginRows, 'logins'],
  me: [meRows, null],
  caps: [capsRows, 'caps'],
  devvars: [devVarRows, 'devvars'],
  pairmode: [pairModeRows, 'pairmode'],
  doors: [doorRows, 'doors'],
  settings: [settingsRows, 'settings'],
  paircaps: [pairCapsRows, 'paircaps'],
  backup: [backupRows, 'backup'],
  backupplan: [backupPlanRows, 'backupplan'],
  passwords: [pwFindRows, 'passwords']
}

/**
 * LO MISMO QUE PINTA `render`, pero como datos: la ventana de escritorio (`gui.js` y la app
 * de `desktop/`) lo dibuja con sus propios controles. Las filas, los títulos, los avisos y
 * las acciones salen de las MISMAS funciones que usa la TUI, con sus estilos como escapes
 * que el puente convierte en tramos. Así no hay una segunda copia de ninguna pantalla.
 *
 * `t` es el tema con color forzado (`makeTheme({ color: true })`).
 */
export function viewModel (st, t) {
  const i = L(st)
  const s = st.state
  const up = st.daemonUp
  const ap = activeProfile(st)
  const vm = {
    lang: st.lang,
    version: s?.version || VERSION,
    uiVersion: VERSION,
    daemonUp: !!up,
    daemonText: up ? i.daemonRunning : i.daemonStopped,
    dir: vc.vaultDir(),
    screen: st.screen,
    active: ap ? { id: ap.id, name: ap.name || i.noName, protected: !!ap.protected, locked: !!ap.locked, fingerprint: ap.fingerprint || '' } : null,
    activeLabel: i.activeVault,
    notice: null,
    tabs: null,
    title: '',
    rows: null,
    selected: -1,
    body: null,
    qr: null,
    status: null,
    help: [],
    input: null,
    confirm: null
  }
  // El aviso de la segunda línea de la TUI, con el mismo orden de prioridad.
  if (up && s?.version && VERSION !== 'dev' && s.version !== VERSION) vm.notice = { text: i.daemonStale(s.version, VERSION), kind: 'warn' }
  else if (up && s?.updateAsk?.version) {
    const u = s.updateAsk
    const day = (ms) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ')
    vm.notice = u.result === 'pending'
      ? { text: i.updateWaiting(u.version, day(u.askedAt + 24 * 60 * 60 * 1000)), kind: 'muted' }
      : { text: i.updateNotApproved(u.version, day(u.askedAt)), kind: 'warn' }
  } else if (st.update?.release) vm.notice = { text: i.updateAvailable(st.update.release.version), kind: 'warn' }

  // UN CLIC YA ELIGE en la pantalla sin cuentas: sus dos filas son acciones (crear /
  // unirse), no algo que se señala para luego hacer otra cosa. La ventana lo lee de aquí.
  if (st.screen === 'profiles' && st.profiles && !(st.profiles.profiles || []).length) vm.clickActivates = true
  if (INNER_TABS.includes(st.screen)) vm.tabs = INNER_TABS.map((k) => ({ key: k, label: tabLabel(i, k), active: st.screen === k }))
  else vm.title = title(i, st.screen)

  const list = LIST_SCREENS[st.screen]
  if (list) {
    const [rowsOf, selKey] = list
    const rows = rowsOf(st, t)
    let n = 0
    vm.rows = rows.map((r) => ({ text: r.text, sel: !!r.sel, idx: r.sel ? n++ : -1 }))
    vm.selected = selKey ? Math.max(0, Math.min(st.sel[selKey] || 0, n - 1)) : -1
    if (!n) vm.selected = -1
  } else if (st.screen === 'pairing' && st.pairing) {
    vm.body = pairingBody(st, t, 999, 999, { qr: false })
    vm.qr = st.pairing.url
    vm.code = st.pairing.b64 || st.pairing.payload || ''
  } else if (st.screen === 'join') vm.body = joinBody(st, t, 999)

  if (st.busy) vm.status = { text: st.busy, kind: 'busy' }
  else if (st.flash) vm.status = { text: st.flash.text, kind: st.flash.kind || 'ok' }
  if (st.input) {
    const inp = st.input
    vm.input = { label: inp.label || '', hint: inp.hint || '', mask: !!inp.mask, value: inp.value || '', file: !!inp.file, save: !!inp.save }
  } else if (st.confirm) vm.confirm = { text: st.confirm.text, defaultYes: !!st.confirm.defaultYes }
  else vm.help = helpSegs(i, st.screen, st)
  return vm
}

/** La pantalla de «el servicio no está», como datos. */
export function downModel (st) {
  const i = L(st)
  return {
    lang: st.lang,
    down: true,
    uiVersion: VERSION,
    dir: vc.vaultDir(),
    title: i.downTitle,
    body: [i.downBody1 + ' ' + i.downBody2],
    help: i.downHelp,
    status: st.busy ? { text: st.busy, kind: 'busy' } : st.flash ? { text: st.flash.text, kind: st.flash.kind || 'warn' } : null
  }
}

/** Seleccionar la fila `idx` (entre las seleccionables) de la pantalla actual. */
export function selectRow (st, idx) {
  const list = LIST_SCREENS[st.screen]
  if (!list || !list[1]) return false
  st.sel[list[1]] = Math.max(0, idx | 0)
  return true
}

export { onKeyDown }

// --------------------------- pantalla daemon caído -------------------------

async function daemonDownScreen (term, st) {
  while (true) {
    const t = term.t
    const i = L(st)
    const { cols, rows } = term.size()
    const lines = new Array(Math.max(rows, 2)).fill('')
    // Contenido en orden; se coloca desde la fila 2 y se corta si no cabe (no se
    // escribe nunca en índices fijos que se salgan de un terminal pequeño).
    const content = [
      t.danger(i.downTitle),
      '',
      i.downBody1,
      i.downBody2,
      '',
      t.bold('S') + i.downStart + t.muted(process.platform === 'linux' ? 'systemctl --user start dotrino-vault' : ''),
      t.bold('R') + i.downRecheck,
      t.bold('l') + i.downLang,
      t.bold('Q') + i.downQuit,
      '',
      t.muted(i.downDev)
    ]
    if (st.flash) content.push('', (st.flash.kind === 'danger' ? t.danger : t.warn)(st.flash.text))
    lines[0] = t.bar(i.downHeader, cols)
    const help = wrapHelp(i.downHelp, cols, Math.max(1, rows - 4))
    for (let n = 0; n < content.length && 2 + n < rows - help.length; n++) lines[2 + n] = ' ' + content[n]
    help.forEach((h, n) => { lines[rows - help.length + n] = t.bar(h, cols) })
    term.render(lines)

    const key = await term.readKey()
    const r = await onKeyDown(st, key, () => term.render(lines))
    if (r !== null) return r
  }
}

/**
 * Una tecla en la pantalla de «el servicio no está». Devuelve `false` (salir), `true` (ya
 * está: seguir a la TUI) o `null` (seguir aquí). La comparten la TUI y la ventana.
 */
async function onKeyDown (st, key, redraw = () => {}) {
  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  if (ch === 'q' || key.name === 'ctrl-c') return false
  if (ch === 'l') { toggleLang(st); return null }
  if (ch === 'r') { if (vc.daemonAlive()) return true; flash(st, L(st).stillDown, 'warn') }
  if (ch === 's') {
    st.busy = L(st).starting
    flash(st, L(st).startingShort, 'warn'); redraw()
    const r = await startDaemonService()
    // Un daemon recién lanzado tarda en escribir su `state.json`: se le espera un poco, no
    // un tiempo fijo, para no dar por fallido uno que solo iba lento.
    for (let n = 0; n < 20 && !vc.daemonAlive(); n++) await sleep(250)
    st.busy = null
    if (vc.daemonAlive()) return true
    flash(st, r.ok ? L(st).startedNotReady : L(st).startFailed(r.err), 'danger')
  }
  return null
}

// ---------------------------------- loop -----------------------------------

/** El estado de una sesión de la pantalla de control (TUI o ventana). */
export function newSession () {
  return {
    screen: 'profiles', // se arranca en la lista de bóvedas: hay que ENTRAR a una
    lang: loadLang(), // es/en — se conmuta con `l` y se recuerda en prefs.json
    sel: { profiles: 0, devices: 0, secrets: 0, transport: 0, pairmode: 0, paircaps: 0, devvars: 0, logins: 0, doors: 0, settings: 0 },
    // Permisos tocados y sin guardar, por llave del aparato (ver `setCapsDraft`).
    capsDrafts: {},
    cnDrafts: {},
    // Las bóvedas que ha abierto ESTA sesión, para volver a cerrarlas al salir.
    unlockedHere: new Set(),
    // Su contraseña, SOLO en memoria y SOLO mientras la pantalla esté abierta: sirve para
    // reabrir sin volver a preguntar si el daemon pierde el estado (ver
    // `reunlockSilently`). Se olvida con `k`, al quitar la contraseña y al salir.
    sessionPwd: new Map(),
    scroll: {},
    profiles: null,
    devices: null,
    blocked: [],
    secrets: null,
    // Los inicios de sesión se piden al ENTRAR en su pestaña, no al arrancar.
    logins: null,
    pending: null,
    pairing: null,
    state: null,
    daemonUp: false,
    busy: null,
    flash: null,
    input: null,
    confirm: null
  }
}

/** Con el daemon ya vivo: la primera foto y la búsqueda de versión nueva. */
export async function startSession (term, st) {
  st.flash = null
  st.state = vc.readState()
  st.daemonUp = true
  await refreshAll(term, st)
  checkForUpdate(st)
}

/** Lo que se mira antes de cada pintado: estado del daemon, aviso de versión, candado, flash. */
export async function beforeRender (term, st) {
  st.state = vc.readState()
  st.daemonUp = vc.daemonAlive()
  // El aviso de versión nueva sale cuando no hay otra cosa preguntando.
  if (st.update?.offer && !st.input && !st.confirm) offerUpdate(term, st)
  // ¿Se cerró sola mientras nadie miraba? Olvida su contraseña y sal de su contenido.
  await forgetAutoLocked(term, st)
  // caducar el flash a los ~4 s
  if (st.flash && Date.now() - st.flash.at > 4000) st.flash = null
}

/** Cada cuánto despertar sin tecla (0 = solo con tecla). */
export function tickFor (st) {
  const base = (st.screen === 'pairing' || st.screen === 'join' || (st.screen === 'devices' && !st.input && !st.confirm)) ? 800 : 0
  // Despertar a tiempo del bloqueo automático, además del sondeo de la pantalla.
  const wake = autoLockWakeIn(st)
  let tick = base && wake ? Math.min(base, wake) : (base || wake)
  // Mientras se mira si hay versión nueva hay que despertar sin tecla, o el aviso no
  // saldría hasta que tocaras algo.
  if (st.update?.checking) tick = tick ? Math.min(tick, 500) : 500
  return tick
}

/**
 * UNA TECLA. Devuelve `false` si hay que salir. Es el corazón de la pantalla de control y
 * lo comparten la TUI y la ventana: una acción nueva aparece en las dos sin tocar la otra.
 */
export async function handleKey (term, st, key) {
  if (key.name === 'resize') return true
  // Un despertar del bloqueo automático no es una tecla: ya se atendió arriba, y las
  // pantallas que NO esperan `tick` (todas menos aparatos y emparejamiento) no tienen
  // por qué verlo.
  if (key.name === 'tick' && !['pairing', 'join', 'devices'].includes(st.screen)) return true
  // input/confirm se AWAITan: serializa las ops contra el daemon (ver onInputKey).
  // Ctrl-C dentro de un modal lo CANCELA (no sale); fuera de un modal, sale.
  if (st.input) { await onInputKey(st, key); return true }
  if (st.confirm) { await onConfirmKey(st, key); return !st.quit }
  if (key.name === 'ctrl-c') return false

  // TECLEAR ES USO. El candado se cierra a los 5 min de no usarse, y hasta ahora
  // «usar» solo contaba cuando algo pedía al daemon: podías estar media hora
  // navegando esta pantalla y se cerraba igual, que es lo contrario de lo que se
  // quería. Se avisa como mucho una vez por minuto —el plazo son cinco, así que
  // sobra— para no escribir un archivo por tecla.
  //
  // SOLO UNA TECLA DE VERDAD. Aparatos, emparejamiento y unirse se despiertan solos cada
  // 800 ms con un `tick` para sondear; contarlo como uso dejaba la bóveda abierta para
  // siempre con la pantalla quieta (dueño, 2026-11-11: «lo mantiene abierto solo mientras
  // haya acciones»).
  if (isUse(key)) stayHere(st)

  const ch = key.name === 'char' ? key.ch.toLowerCase() : null
  // 'q' global sale — preguntando antes si hay permisos sin guardar.
  if (ch === 'q') {
    if (draftChanges(st).length) { unlessDrafts(st, () => { st.quit = true }); return true }
    return false
  }
  // 'l' global: idioma es⇄en en cualquier pantalla (por eso el candado es 'c').
  if (ch === 'l') { toggleLang(st); return true }
  // ←→ cambia entre las pestañas de la bóveda entrada (Dispositivos/Scopes).
  if ((key.name === 'left' || key.name === 'right') && INNER_TABS.includes(st.screen)) {
    const n = INNER_TABS.indexOf(st.screen)
    await openTab(term, st, INNER_TABS[(n + (key.name === 'right' ? 1 : -1) + INNER_TABS.length) % INNER_TABS.length])
    return true
  }
  // Esc/'b' desde una pestaña vuelve a la lista de bóvedas (salir de la bóveda
  // entrada). La pantalla de emparejamiento maneja su propio Esc (va a Dispositivos).
  if ((key.name === 'escape' || ch === 'b') && INNER_TABS.includes(st.screen)) {
    // El borrador es de ESTA bóveda: al salir de ella se guarda o se tira.
    unlessDrafts(st, () => { st.capsDrafts = {}; st.cnDrafts = {}; st.pwFind = null; st.screen = 'profiles' })
    return true
  }

  if (st.screen === 'profiles') return onKeyProfiles(term, st, key)
  if (st.screen === 'devices') return onKeyDevices(term, st, key)
  if (st.screen === 'secrets') return onKeySecrets(term, st, key)
  if (st.screen === 'transport') return onKeyTransport(term, st, key)
  if (st.screen === 'logins') return onKeyLogins(term, st, key)
  if (st.screen === 'me') return onKeyMe(term, st, key)
  if (st.screen === 'caps') return onKeyCaps(term, st, key)
  if (st.screen === 'devvars') return onKeyDevVars(term, st, key)
  if (st.screen === 'pairmode') return onKeyPairMode(term, st, key)
  if (st.screen === 'doors') return onKeyDoors(term, st, key)
  if (st.screen === 'settings') return onKeySettings(term, st, key)
  if (st.screen === 'paircaps') return onKeyPairCaps(term, st, key)
  if (st.screen === 'backup') return onKeyBackup(term, st, key)
  if (st.screen === 'backupplan') return onKeyBackupPlan(term, st, key)
  if (st.screen === 'passwords') return onKeyPwFind(term, st, key)
  if (st.screen === 'pairing') return onKeyPairing(term, st, key)
  if (st.screen === 'join') return onKeyJoin(term, st, key)
  return true
}

/**
 * Ir a una pestaña de la bóveda entrada. El perfil y los inicios de sesión se piden al
 * ENTRAR en su pestaña, no al arrancar: es contenido del usuario y no hay por qué sacarlo
 * del cifrado si nadie lo está mirando.
 */
export async function openTab (term, st, tab) {
  if (!INNER_TABS.includes(tab) || !INNER_TABS.includes(st.screen)) return
  st.screen = tab
  if (st.screen === 'me' && st.me === undefined) await refreshMe(term, st)
  if (st.screen === 'logins' && st.logins === null) await refreshLogins(term, st)
}

/**
 * AL SALIR SE VUELVE A CERRAR lo que se abrió aquí. Sin esto, teclear la contraseña una
 * vez dejaba la bóveda abierta para todo el que pasara por esta máquina hasta el
 * siguiente reinicio del servicio — un candado que solo se cierra reiniciando no es un
 * candado. (Si la pantalla muere de un tirón —kill, ventana cerrada— no hay quien lo haga:
 * ahí el cierre lo pone el reinicio, como antes.)
 */
export async function endSession (st) {
  st.sessionPwd.clear()
  for (const id of st.unlockedHere) { try { await vc.lockProfile(id) } catch (_) {} }
}

export async function runTui () {
  const term = createTerm()
  const st = newSession()

  try {
    // Arranque: exige daemon vivo.
    if (!vc.daemonAlive()) {
      const cont = await daemonDownScreen(term, st)
      if (!cont) { term.close(); return }
    }
    await startSession(term, st)

    let running = true
    while (running) {
      await beforeRender(term, st)
      render(term, st)
      const key = await term.readKey(tickFor(st))
      running = await handleKey(term, st, key)
    }
  } finally {
    await endSession(st)
    term.close()
  }
  // TRAS ACTUALIZAR Y REINICIAR, esta pantalla también se vuelve a abrir: es el binario
  // anterior el que sigue en memoria. Se lanza el nuevo en esta misma terminal.
  if (st.relaunch) {
    const { cmd, args } = service.selfCommand()
    const r = spawnSync(cmd, args, { stdio: 'inherit' })
    process.exit(r.status ?? 0)
  }
}

// Solo para pruebas headless (render sin terminal real). No usar en runtime.
export const __test = { transportState, transportRows, onKeyTransport, checkForUpdate, offerUpdate, installUpdate, render, settingsRows, onKeySettings, doorRows, onKeyDoors, pairCapsRows, onKeyPairCaps, onKeyDevices, draftChanges, saveCapsDrafts, onKeySecrets, loginRows, onKeyLogins, refreshLogins, activeLocked, autoLockedIds, autoLockWakeIn, forgetAutoLocked, autoLockMin, refreshAll, ensureUnlocked, profileRows, deviceRows, secretRows, devVarRows, meRows, capsRows, onKeyCaps, pairModeRows, pairingBody, scrollBody, fitHelp, wrapHelp, wrapWords, joinBody, onKeyJoin, promptJoin, onKeyProfiles, onInputKey, toggleLang, mergeMembersAndCerts, seguirAqui: stayHere, isUse, backupRows, backupPlanRows, onKeyBackup, onKeyBackupPlan, pwFindRows, onKeyPwFind, resetToque: () => { lastTouch = 0 } }
