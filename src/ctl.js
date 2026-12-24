/**
 * ctl.js — CLI de control de dotrino-vault.
 *
 * NO abre la identidad ni el proxy: habla con el daemon (único custodio de la
 * maestra) por archivos del dir de datos + señales. Emparejamiento ENDURECIDO
 * (docs/pairing-protocol.md): la maestra solo firma el cert de un dispositivo
 * DESPUÉS de que el dueño compara un código (SAS) y corre `approve`.
 *
 *   status            estado + fingerprint
 *   pair              inicia un emparejamiento (muestra el QR y espera el dispositivo)
 *   pending           muestra el dispositivo pendiente de aprobar + su código
 *   approve <id>      aprueba un dispositivo (tras comparar el código)
 *   reject <id>       rechaza un dispositivo pendiente
 *   devices           lista dispositivos enrolados / revocados
 *   revoke <nonce>    revoca un dispositivo (y le ordena autoborrarse)
 *   logins …          aparatos que se abren con usuario y contraseña (equipo prestado)
 *   profile …         perfiles (varias identidades en el mismo PC) y su contraseña
 *   unlock / lock     candado del perfil (la contraseña solo hace falta para EDITAR)
 *   logs              últimos logs del servicio
 *
 * MULTI-PERFIL: todos los comandos aceptan `--profile <id|nombre>`; sin él van al
 * perfil ACTIVO (`profile use`).
 */
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import tty from 'node:tty'
import crypto from 'node:crypto'
import { pubkeyId, keyLabel } from '@dotrino/identity/capabilities'
import { dataDir } from './paths.js'
// EL CANAL LOCAL VA CIFRADO (ver `ipc.js`): por aquí salen la contraseña y los valores.
import { ipcRead, ipcWrite } from './ipc.js'
import { assertVar } from '../lib/src/core/secretsStore.js'
import { isValidSecretsNs } from './protocol.js'
import { parseEnvText, PAIR_RE } from '../lib/src/envtext.js'
import { qrToString } from './qr.js'
import { encodeInvite, inviteUrl, parseInvite } from '../lib/src/invite.js'
import { atRestFor, kekFor, readConfig as readKekConfig, probe as probeKek, rekeyDir, encryptedFilesIn, CONFIG_FILE as KEK_CONFIG_FILE } from '../lib/src/atrest.js'
import { rewrapMachineLayer } from './profiles.js'
import { VERSION } from './version.js'
import * as hw from './hwkeys.js'
import { isNewer } from './update.js'
import { COMM_CN } from '../lib/src/core/commKey.js'
import { machineLine } from '@dotrino/identity/machine'
import { deprecationFor, deprecationText, deprecationSummary } from '../lib/src/deprecation.js'
import * as vc from './vaultControl.js'

const dir = dataDir()
const stateFile = path.join(dir, 'state.json')
const pairFile = path.join(dir, 'pair.json')
const pendingFile = path.join(dir, 'pending-enroll.json')
const devFile = path.join(dir, 'devices.json')
const profilesFile = path.join(dir, 'profiles-list.json')

// `--profile <id|nombre>`: a qué perfil apunta el comando (sin él, el activo).
// Se extrae de los argumentos antes de interpretarlos, así vale para todos.
let PROFILE = null
function takeProfileFlag (args) {
  const i = args.findIndex((a) => a === '--profile' || a === '-p')
  if (i < 0) return args
  const val = args[i + 1]
  if (!val || val.startsWith('-')) { console.error('uso: --profile <id|nombre>'); process.exit(2) }
  PROFILE = val
  return [...args.slice(0, i), ...args.slice(i + 2)]
}
/** Campo `profile` de las peticiones al daemon (omitido = perfil activo). */
const withProfile = (obj) => (PROFILE ? { ...obj, profile: PROFILE } : obj)
/**
 * Deja una petición para el daemon. ATÓMICA (escribir aparte y renombrar): el daemon
 * vigila la carpeta con `fs.watch`, que avisa al CREAR el archivo y no al terminar de
 * escribirlo, así que escrito en el sitio se puede leer a medias — y una petición que no
 * parsea se pierde con todos sus datos.
 */
const writeReq = (name, obj) => ipcWrite(path.join(dir, name), withProfile({ ...obj, at: Date.now() }))

const R = '\x1b[31m', B = '\x1b[1m', Z = '\x1b[0m' // rojo / negrita / reset
const D = '\x1b[2m' // apagado: para el dato que acompaña sin competir con el nombre

/**
 * La fecha en que entró un aparato, corta y en local. Sin hora: lo que se busca al mirar
 * esta lista es «¿de cuándo es este?», no el minuto exacto — y una fecha larga en cada
 * línea convierte la lista en un muro.
 *
 * En español, como el resto de esta CLI: con el idioma del sistema salía «Jul 29, 2026»
 * en medio de una frase en español, que es peor que cualquiera de los dos por separado.
 */
function dateTime (ms) {
  try { return new Date(ms).toLocaleString('es', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) }
  catch (_) { return '' }
}
function shortDate (ms) {
  try { return new Date(ms).toLocaleDateString('es', { year: 'numeric', month: 'short', day: 'numeric' }) }
  catch (_) { return '' }
}
// La versión se inyecta en build (esbuild --define); en dev cae a 'dev'.

/**
 * Cómo se arranca el vault EN ESTA MÁQUINA. El CLI corre en Linux (servicio systemd),
 * en Windows/macOS (por npm, en primer plano o al inicio de sesión) y dentro de un
 * contenedor, así que decir siempre «systemctl» manda a la mitad de la gente a un
 * comando que no existe.
 */
const IN_DOCKER = !!process.env.DOTRINO_IN_DOCKER
const START_HINT = IN_DOCKER
  ? 'docker start dotrino-vault'
  : process.platform === 'linux'
    ? 'systemctl --user start dotrino-vault'
    : 'dotrino-vault service start   (o: npx -y @dotrino/vaultd)'
const RESTART_HINT = IN_DOCKER
  ? 'docker restart dotrino-vault'
  : process.platform === 'linux'
    ? 'systemctl --user restart dotrino-vault'
    : 'cierra el vault y vuelve a arrancarlo'

function readState () {
  const s = ipcRead(stateFile, null)
  if (!s) {
    console.error('El vault no parece haber arrancado todavía (no hay state.json en %s).', dir)
    console.error('Arráncalo:  %s', START_HINT)
    process.exit(2)
  }
  return s
}
function alive (pid) { try { return !!pid && (process.kill(pid, 0) || true) } catch { return false } }
/**
 * Campanita para que el daemon lea la petición YA. En Windows no existen SIGUSR1/SIGUSR2
 * y `process.kill` con ellas falla: no es un error, es que ahí no hay señales. El daemon
 * vigila la carpeta igualmente, así que la petición se atiende en cuanto se escribe el
 * archivo; la señal solo se ahorra la latencia del watcher.
 */
function sendSignal (pid, sig) { try { process.kill(pid, sig) } catch (_) { /* Windows, o el daemon ya se enteró */ } }
function sleep (ms) { return new Promise((r) => setTimeout(r, ms)) }
function requireDaemon () {
  const s = readState()
  if (!alive(s.pid)) { console.error('El daemon no está corriendo. Arráncalo: %s', START_HINT); process.exit(1) }
  return s
}
// mismo formato que el daemon: AB12-CD34
const deviceIdOf = keyLabel

/** Lo que dijo un aprobador sobre sus avisos, para enseñarlo. No decide nada. */
function noticesText (notifiedAt) {
  return notifiedAt ? `dijo que le llegan los avisos (${shortDate(notifiedAt)})` : 'no ha dicho que le lleguen los avisos'
}

function cmdStatus () {
  const s = readState()
  const up = alive(s.pid)
  console.log('dotrino-vault · %s', up ? 'corriendo' : 'DETENIDO (state.json viejo)')
  console.log('  versión     : %s', VERSION)
  // El .deb instala el binario pero NO reinicia el servicio: si el daemon
  // corriendo es más viejo que el CLI, avisar (nos mordió 3 veces).
  if (s.version && s.version !== VERSION) {
    console.log('  ⚠ el servicio corre la versión %s (binario instalado: %s).', s.version, VERSION)
    console.log('    Si acabas de actualizar, se pone al día solo en uno o dos minutos. Si no:  %s', RESTART_HINT)
  }
  // FUNCIONA Y CONVIENE SUBIRLA. Solo lo puede ver un programa más nuevo que el servicio, o quien
  // traiga un registro que ya lo diga: el registro viaja dentro de cada versión.
  const own = deprecationFor({ product: 'vaultd', version: s.version || VERSION }, { os: process.platform })
  if (own) console.log('    %s%s%s', D, deprecationText(own), Z)
  console.log('  fingerprint : %s', s.fingerprint || (s.profiles?.length ? '—' : 'sin cuenta todavía (créala con  dotrino-vault profile add <nombre>  o únete con  dotrino-vault join)'))
  console.log('  proxy       : %s', s.proxy)
  console.log('  pid         : %s%s', s.pid, up ? '' : ' (no responde)')
  console.log('  datos       : %s', dir)
  // HAY VERSIÓN NUEVA. Lo mira el daemon una vez al día y lo deja en `state.json`; aquí
  // solo se lee, para que `status` conteste al instante y también sin conexión. Es lo que
  // faltaba el 2026-09-19: el replicador llevaba quince días atrás y nada lo decía.
  if (s.latest?.version && isNewer(s.latest.version, VERSION)) {
    console.log('  %s⬆ hay %s publicada%s (esta es la %s) · tráela con:  dotrino-vault update',
      B, s.latest.version, Z, VERSION)
  }
  // …Y SE PIDIÓ PERMISO. El pedido se hace UNA vez por versión y dura un día: mientras
  // espera se dice hasta cuándo; si no se aprobó, que ya no se vuelve a pedir y cómo
  // instalarla. Es un freno que desde fuera no se ve: la bóveda parece normal.
  if (s.updateAsk?.version && isNewer(s.updateAsk.version, VERSION)) {
    const u = s.updateAsk
    if (u.result === 'pending') {
      console.log('    se pidió permiso para instalar la %s el %s y está esperando respuesta hasta el %s · mira Pedidos en tu teléfono',
        u.version, dateTime(u.askedAt), dateTime(u.askedAt + 24 * 60 * 60 * 1000))
    } else {
      console.log('    se pidió permiso para instalar la %s el %s y no se aprobó: no se vuelve a pedir · instálala con:  dotrino-vault update',
        u.version, dateTime(u.askedAt))
    }
    // A QUIÉN SE LE PIDIÓ, y si dijo que le llegan los avisos: el que no lo ha dicho es el
    // primer sitio donde mirar cuando nadie contesta.
    for (const a of s.updateAsk.approvers || []) {
      console.log('      %s  %s%s · %s', a.id, a.label || '(sin nombre)', a.profile ? ` [${a.profile}]` : '', noticesText(a.notifiedAt))
    }
  }
  // CÓMO SE ACTUALIZA. Va siempre, también al día: es un ajuste y se mira aquí.
  if (up && 'updateApproval' in s) {
    console.log('  actualizar  : %s', s.updateApproval === null
      ? `${R}no se pudo leer el ajuste: no se actualiza${Z} · ponlo de nuevo con:  dotrino-vault update --approval on|off`
      : s.updateApproval ? 'pide aprobación (dotrino-vault update --approval off para que lo haga sola)'
        : 'sola, sin pedir aprobación (dotrino-vault update --approval on para que pida)')
  }
  const profiles = s.profiles || []
  if (profiles.length) {
    console.log('  perfiles    : %d', profiles.length)
    for (const p of profiles) {
      console.log('    %s %s', p.current ? '*' : ' ', describeProfile(p))
      const behind = deprecationSummary((p.running || []).map((r) => deprecationFor(r, { os: r.os })))
      if (behind) console.log('      %s%s · míralos con:  dotrino-vault members%s%s', D, behind, p.current ? '' : ` --profile ${p.id}`, Z)
    }
    if (profiles.length > 1) console.log('    (el * es el perfil activo; los demás siguen atendiendo a sus dispositivos)')
  }
  if (!up) process.exitCode = 1
}

/** Una línea por perfil: nombre, id, huella y estado del candado. */
function describeProfile (p) {
  const lock = !p.protected ? 'sin contraseña' : `${p.locked ? `${B}🔒 bloqueado${Z}` : '🔓 desbloqueado'} · ${doorsSummary(p)}`
  // ALCANZABLE, Y SE DICE AQUÍ. Una bóveda puede estar corriendo y fuera de la red —si el
  // proxio le rechazó el `identify`, nadie la alcanza por su pubkey— y desde fuera eso se ve
  // igual que «no hay nada que aprobar»: el teléfono no timbra y no hay nada que mirar.
  // `online` no viaja en las fotos de un daemon anterior, así que solo se enseña cuando el
  // dato está y dice que no.
  const network = p.online === false ? `  ${B}⚠ sin proxio (nadie puede alcanzarla)${Z}` : ''
  return `${B}${p.name || '(sin nombre)'}${Z}  ${p.id}  ${p.fingerprint || '—'}  ${lock}${network}`
}

/** Con qué se abre un perfil, dicho corto: «contraseña o YubiKey (toque)». */
function doorsSummary (p) {
  const names = (p.doors || []).map(doorName)
  return names.length ? names.join(' o ') : 'contraseña'
}
function doorName (d) {
  const base = d.kind === 'password' ? 'contraseña' : d.kind === 'fido2' ? 'llave (toque)' : d.kind === 'chalresp' ? 'llave (sin toque)' : d.kind
  return d.withPassword ? `${base} + contraseña` : base
}

function showChallenge (pe) {
  console.log('\n%sUn dispositivo quiere conectarse a tu bóveda:%s', B, Z)
  console.log('  dispositivo : %s%s%s', B, pe.deviceId, Z)
  console.log('\n  Ingresa el código que MUESTRA el dispositivo (el vault no lo conoce):')
  console.log('    %sdotrino-vault approve <código>%s', B, Z)
  console.log('  Si no reconoces este dispositivo:  dotrino-vault reject %s\n', pe.deviceId)
}

/**
 * EL CANDADO. Un perfil con contraseña y bloqueado no se ve ni se toca desde esta consola:
 * el daemon contesta `locked` y sin contenido, y aquí se corta con un mensaje que dice qué
 * hacer. Los aparatos ya emparejados siguen atendidos — lo que está cerrado es esta
 * pantalla, no la bóveda.
 */
function assertOpen (d) {
  if (d?.noAccount) {
    console.error('Esta bóveda todavía no tiene ninguna cuenta. Crea una con:  dotrino-vault profile add <nombre>')
    console.error('o únete a la tuya con:  dotrino-vault join <invitación>')
    process.exit(1)
  }
  if (d?.locked) {
    console.error('Perfil bloqueado. Ábrelo con:  dotrino-vault unlock')
    process.exit(1)
  }
  return d
}

async function cmdPair (args = []) {
  const s = requireDaemon()
  try { fs.rmSync(pairFile, { force: true }) } catch (_) {}
  try { fs.rmSync(pendingFile, { force: true }) } catch (_) {}
  // --service <ns>: emparejar un SERVICIO (proxy, geo…) con cert limitado a
  // vault:secrets:<ns> (no puede firmar como tú ni leer tus datos).
  const svcIdx = args.indexOf('--service')
  let service = null
  if (svcIdx >= 0) {
    service = args[svcIdx + 1]
    if (!service || service.startsWith('-') || !/^[a-z0-9-]{1,32}$/.test(service)) {
      console.error('uso: dotrino-vault pair --service <ns>   (ns en minúsculas, p.ej. proxy)'); process.exit(2)
    }
  }
  // --name <n>: CÓMO SE VA A LLAMAR el aparato que entre, decidido aquí y antes de nada.
  // Sin esto el nombre lo ponía el propio aparato, que por defecto usa el apodo del
  // PERFIL: acababas con varios dispositivos llamados igual que tú, y para distinguirlos
  // había que renombrarlos después —cuando ya no sabías cuál era cuál—.
  // UNA BANDERA QUE NO EXISTE SE DICE, no se ignora. Escribir `--label` en vez de `--name`
  // emparejaba igual y en silencio, y el aparato entraba llamándose «cli»; el error se
  // veía media hora después mirando el acta, si es que se miraba. Una opción que tecleas
  // y no hace nada es un fallo mudo, que es justo lo que aquí no se acepta.
  const KNOWN = new Set(['--admin', '--adopt', '--kms', '--name', '--new-account', '--quiet', '--scope', '--service', '--save', '--profile'])
  const odd = args.find((a) => a.startsWith('--') && !KNOWN.has(a))
  if (odd) {
    console.error('no existe la opción %s', odd)
    console.error('las de `pair` son: %s', [...KNOWN].join(' '))
    process.exit(2)
  }
  const nIdx = args.indexOf('--name')
  let label = null
  if (nIdx >= 0) {
    const v = args[nIdx + 1]
    if (!v || v.startsWith('-')) { console.error('uso: dotrino-vault pair --name "teléfono de casa"'); process.exit(2) }
    label = v.slice(0, 60)
  }
  // --admin: el aparato que entre por esta invitación podrá ADMINISTRAR (la consola).
  // El QR no lleva nada: es una nota local de la bóveda y el permiso se aplica al aprobar
  // con el código que tecleas aquí. Ahorra el `caps <ID> +admin` de después, que en un
  // contenedor es otro `docker exec` y una vuelta a buscar el ID.
  const admin = args.includes('--admin')
  // --quiet: escupe SOLO la invitación (una línea) y termina. Sin QR y sin esperar.
  // Para desplegar: en un contenedor no hay quien mire un QR pintado en una terminal, y un
  // `pair` que se queda 2 minutos y medio esperando no se puede meter en un script.
  const quiet = args.includes('--quiet')
  // --kms <config.json>: el sitio que se va a crear (--new-account o --adopt) NACE con
  // su clave de disco en el KMS. Va aquí y no en un paso posterior porque es el único
  // momento que sirve: la llave de este aparato se genera al crear el perfil, y una
  // migración posterior no deshace que haya existido bajo la clave de la máquina.
  const kmsIdx = args.indexOf('--kms')
  let pairKek = null
  if (kmsIdx >= 0) {
    const f = args[kmsIdx + 1]
    if (!f || f.startsWith('-')) { console.error('uso: dotrino-vault pair --adopt --kms <config.json>'); process.exit(2) }
    try { pairKek = JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) {
      console.error('No se pudo leer %s: %s', f, e.message); process.exit(2)
    }
    try { probeKek(dataDir(), pairKek) } catch (e) {
      console.error('El KMS no respondió (%s): %s', e.code || 'error', e.message)
      console.error('No se creó ninguna cuenta.'); process.exit(1)
    }
  }
  // --scope <lista>: LOS PERMISOS con los que entra, cualquiera del acta (dueño,
  // 2026-09-26: al emparejar se eligen, para no tener que sellar otra acta después). Van
  // a la bóveda, no al QR: los concede quien teclea el código aquí. `secrets:<ns>` es el
  // cajón (lo mismo que `--service <ns>`).
  const scIdx = args.indexOf('--scope')
  let scope = null
  let pairCaps = null
  if (scIdx >= 0) {
    const raw = args[scIdx + 1]
    if (!raw || raw.startsWith('-')) { console.error('uso: dotrino-vault pair --scope %s,secrets:<ns>', CAP_WORDS.join(',')); process.exit(2) }
    scope = []
    pairCaps = []
    for (const tok of raw.split(',').map((t) => t.trim()).filter(Boolean)) {
      const m = /^secrets:([a-z0-9-]{1,32})$/.exec(tok)
      if (m) { scope.push('vault:secrets:' + m[1]); continue }
      const cap = CAP_BY_WORD[tok.toLowerCase()]
      if (!cap) { console.error('permiso desconocido: %s  (%s | secrets:<ns>)', tok, CAP_WORDS.join(' | ')); process.exit(2) }
      pairCaps.push(cap)
    }
    if (service) scope.push('vault:secrets:' + service)
    scope = [...new Set(scope)]
    pairCaps = [...new Set(pairCaps)]
  }
  // `--new-account [nombre]`: la otra respuesta a «¿a qué cuenta entra?». En vez de
  // meter el dispositivo en una cuenta que ya vive aquí, se ESTRENA una (vacía) y
  // entra a ella; las demás no se tocan. En la TUI esto es una pregunta con sus
  // opciones; en la CLI es una bandera, para que siga sirviendo en un script.
  // `--name` lleva su valor detrás: no puede confundirse con el nombre de la cuenta.
  const consumed = (i) => nIdx >= 0 && i === nIdx + 1
  const naIdx = args.findIndex((a) => a === '--new-account')
  if (naIdx >= 0) {
    const next = consumed(naIdx + 1) ? null : args[naIdx + 1]
    const name = (next && !next.startsWith('-')) ? next : `cuenta ${new Date().toISOString().slice(0, 10)}`
    const d = await profileRequest('add', { name, ...(pairKek ? { kek: pairKek } : {}) })
    if (d.error) { console.error('%s', d.error); process.exit(1) }
    if (!d.id) { console.error('El daemon no dijo qué cuenta creó.'); process.exit(1) }
    PROFILE = d.id // el emparejamiento y los comandos siguientes apuntan a ELLA
    console.log('Cuenta nueva%s: %s  (%s)', pairKek ? ' (clave del disco en el KMS)' : '', name, d.id)
  }
  // `--adopt [nombre]`: la TERCERA respuesta a «¿de qué cuenta hablamos?» — el camino A.
  // Aquí la cuenta NO sale de esta bóveda: la trae el aparato y esta bóveda pasa a
  // guardarla y a mandarla. Por eso se crea un perfil VACÍO, que nace a la espera de
  // adoptarla; sin ese sitio no habría dónde meterla.
  const adIdx = args.findIndex((a) => a === '--adopt')
  const adopt = adIdx >= 0
  if (adopt) {
    const next = consumed(adIdx + 1) ? null : args[adIdx + 1]
    const name = (next && !next.startsWith('-')) ? next : `cuenta del dispositivo`
    const d = await profileRequest('add', { name, adopt: true, ...(pairKek ? { kek: pairKek } : {}) })
    if (d.error) { console.error('%s', d.error); process.exit(1) }
    if (!d.id) { console.error('El daemon no dijo qué cuenta creó.'); process.exit(1) }
    PROFILE = d.id
    console.log('Cuenta a la espera de adoptar la del dispositivo%s: %s  (%s)', pairKek ? ' (clave del disco en el KMS)' : '', name, d.id)
  }
  // `--kms` sin un sitio que crear no hace NADA, y callárselo es lo peor que se puede
  // hacer aquí: el dueño se quedaría creyendo que su aparato nació en el KMS.
  if (pairKek && !adopt && naIdx < 0) {
    console.error('--kms solo sirve cuando se crea el sitio, porque la llave del aparato')
    console.error('se genera en ese momento. Úsalo con una de las dos:')
    console.error('  dotrino-vault pair --adopt      --kms <config.json>   (la cuenta la trae el aparato)')
    console.error('  dotrino-vault pair --new-account --kms <config.json>  (cuenta nueva, nacida aquí)')
    console.error('')
    console.error('Emparejar contra una cuenta que ya vive en esta bóveda no cambia su clave de')
    console.error('disco: esa ya se escribió cuando se creó. Ver docs/llaves-de-hardware.md.')
    process.exit(2)
  }

  // La petición se escribe SIEMPRE (aunque no haya --service): lleva a qué perfil
  // se empareja el dispositivo.
  writeReq('pair-request.json', { ...(service ? { service } : {}), ...(scope?.length ? { scope } : {}), ...(pairCaps?.length ? { caps: pairCaps } : {}), ...(adopt ? { mode: 'adopt' } : {}), ...(admin ? { admin: true } : {}), ...(label ? { label } : {}) })
  sendSignal(s.pid, 'SIGUSR1')

  let pair = null
  for (let i = 0; i < 50; i++) {
    await sleep(100)
    const p = ipcRead(pairFile, null)
    assertOpen(p) // el candado se contesta por el mismo archivo, para no dejar esperando
    if (p?.error) { console.error('No se abrió el emparejamiento: %s', p.error); process.exit(1) }
    if (p?.expiresAt > Date.now()) { pair = p; break }
  }
  if (!pair) { console.error('No se recibió respuesta del daemon para el emparejamiento.'); process.exit(1) }

  // Una sola forma para las dos cosas: la invitación compacta (base64url de ~100
  // caracteres) va igual de bien dentro del QR que pegada a mano. Ver `lib/src/invite.js`.
  const b64 = encodeInvite(pair.qr)
  const url = inviteUrl(pair.qr)
  const mins = Math.round((pair.expiresAt - Date.now()) / 60000)
  // QUÉ CUENTA se comparte: el vault puede tener varias bóvedas y este QR sale de
  // UNA (la activa, o la de --profile). Decirlo evita enrolar el dispositivo en la
  // equivocada; es la misma línea que muestra la TUI.
  const acct = pair.profileName || pair.profile
  // --quiet: la invitación y nada más, para poder capturarla desde un script.
  if (quiet) { console.log(url); return }
  if (acct) console.log('\nCuenta que se comparte: %s%s', acct, pair.profileName && pair.profile ? `  (${pair.profile})` : '')
  console.log('\nEscanea este QR con el dispositivo que quieres conectar (válido %d min):\n', mins)
  console.log(qrToString(url)) // el QR abre la consola de dispositivos y empareja solo
  if (admin) console.log(`${R}${B}⚠ Y además podrá ADMINISTRAR: admitir y quitar aparatos.${Z}`)
  console.log(`${R}${B}⚠ Este código deja LEER tus datos y FIRMAR con tu identidad.${Z}`)
  console.log(`${R}  NO lo compartas con nadie, ni con "soporte". Solo escanéalo en TU dispositivo.${Z}`)
  console.log('\nO abre esta dirección en el dispositivo:\n  ' + url)
  console.log('\nO pega este código en vault.dotrino.com/vault :\n  ' + b64)
  if (pair.nearby) console.log('\nO, en un teléfono cerca, pulsa «Descubrir»: esta invitación también se anuncia en tu red y por Bluetooth.')

  // --save [archivo]: escribe la invitación (.dpair) para transferirla y abrirla en profile.
  const saveIdx = args.indexOf('--save')
  if (saveIdx >= 0) {
    const next = args[saveIdx + 1]
    const file = (next && !next.startsWith('-')) ? next : 'dotrino-invite.dpair'
    try { fs.writeFileSync(file, url + '\n', { mode: 0o600 }); console.log('\nInvitación guardada en: %s\n  (ábrela en vault.dotrino.com/vault → «Abrir imagen o archivo». Es efímera y de un solo uso; no la compartas.)', file) }
    catch (e) { console.error('No se pudo guardar la invitación:', e.message) }
  }

  // Esperar a que el dispositivo se conecte y mostrar su código para comparar.
  console.log('\nEsperando a que el dispositivo se conecte…  (Ctrl+C para salir)')
  for (let i = 0; i < 1500; i++) { // ~2.5 min
    await sleep(100)
    const pe = ipcRead(pendingFile, null)
    if (pe?.deviceId) { showChallenge(pe); return }
  }
  console.log('\nNingún dispositivo se conectó aún. Cuando lo haga:  dotrino-vault pending')
}

function cmdPending () {
  requireDaemon()
  const pe = ipcRead(pendingFile, null)
  if (!pe?.deviceId) { console.log('No hay ningún dispositivo pendiente de aprobar.'); return }
  showChallenge(pe)
}

function cmdApprove (code) {
  if (!code) { console.error('uso: dotrino-vault approve <código>   (los dígitos que muestra el dispositivo)'); process.exit(2) }
  const s = requireDaemon()
  writeReq('approve-request.json', { code: String(code) })
  sendSignal(s.pid, 'SIGUSR2')
  console.log('Aprobando con el código %s… verifica con: dotrino-vault devices', code)
}

/**
 * `dotrino-vault join <invitación>` — ESTA bóveda entra en la cuenta de OTRA.
 *
 * Es el papel contrario a `pair`: aquí no se invita, se acepta. Y lo que entra en el acta
 * es la llave de ESTA bóveda, no una de aparato inventada — por eso después se le puede
 * dar `+sealer` y que sea el respaldo de verdad de la otra.
 *
 * El código que sale por pantalla hay que TIPEARLO en la otra bóveda (`approve`): una
 * invitación interceptada no basta para entrar.
 */
async function cmdJoin (rest) {
  const args = rest || []
  // `--name <n>`: cómo se va a llamar aquí la cuenta ajena. Es un perfil MÁS de esta
  // bóveda, y en una máquina que respalda a varias hace falta distinguirlas.
  const nIdx = args.indexOf('--name')
  const name = nIdx >= 0 && args[nIdx + 1] && !args[nIdx + 1].startsWith('-') ? args[nIdx + 1] : null
  // `--kms <config.json>`: el perfil que se cree para la cuenta ajena NACE con su clave de
  // disco en el KMS. Va aquí por la misma razón que en `pair`: es el único momento que
  // sirve, porque la llave de esta bóveda para esa cuenta se genera al crear el perfil.
  const kIdx = args.indexOf('--kms')
  let kek = null
  if (kIdx >= 0) {
    const f = args[kIdx + 1]
    if (!f || f.startsWith('-')) { console.error('uso: dotrino-vault join <invitación> --kms <config.json>'); process.exit(2) }
    try { kek = JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) {
      console.error('No se pudo leer %s: %s', f, e.message); process.exit(2)
    }
    try { probeKek(dataDir(), kek) } catch (e) {
      console.error('El KMS no respondió (%s): %s', e.code || 'error', e.message)
      console.error('No se creó ninguna cuenta.'); process.exit(1)
    }
  }
  // Lo que queda tras quitar las banderas Y SUS VALORES es la invitación.
  const consumedOnes = new Set()
  for (const [i, v] of [[nIdx, name], [kIdx, kek]]) if (i >= 0) { consumedOnes.add(i); if (v != null) consumedOnes.add(i + 1) }
  const text = args.filter((a, i) => !consumedOnes.has(i) && !a.startsWith('-')).join(' ').trim()
  if (!text) {
    console.error('uso: dotrino-vault join <invitación> [--name <n>] [--kms <config.json>]')
    console.error('     (la invitación es lo que imprime «pair» en la otra bóveda)')
    process.exit(2)
  }
  const qr = parseInvite(text)
  // QUÉ HACE FALTA DE VERDAD: el nonce de la sesión (`sn`) y una forma de alcanzar a la
  // otra bóveda — la CITA del proxio (`conn`) en la invitación corta, o su llave (`iss`)
  // en la larga. Quien la consume es `enrollDevice`, que sabe canjear la cita.
  //
  // Esto exigía `iss` SIEMPRE, y la invitación corta no lo lleva (la llave dejó de viajar
  // cuando el QR se acortó, `lib/src/invite.js`). O sea que `join` rechazaba todas las
  // invitaciones que emite `pair` hoy: el multivault entero no se podía montar.
  if (!qr?.sn || !(qr?.conn || qr?.iss)) {
    console.error('Esa invitación no se entiende. Pega la línea completa que imprime «dotrino-vault pair».')
    process.exit(2)
  }
  const s = requireDaemon()
  const res = path.join(dir, 'join.json')
  try { fs.rmSync(res, { force: true }) } catch (_) {}
  // El `id` vuelve en cada respuesta: el daemon ya no se bloquea mientras espera, así que
  // otra consola puede lanzar su propio `join` y su respuesta cae en el mismo archivo.
  const reqId = crypto.randomUUID()
  writeReq('join-request.json', { id: reqId, qr, label: 'bóveda', ...(name ? { name } : {}), ...(kek ? { kek } : {}) })
  sendSignal(s.pid, 'SIGUSR2')

  console.log('Entrando en la cuenta de la otra bóveda…')
  let seen = null
  for (let i = 0; i < 900; i++) {          // hasta 3 min: hay un humano tipeando al otro lado
    await sleep(200)
    const d = ipcRead(res, null)
    if (!d || ('req' in d && d.req !== reqId)) continue
    if (d.code && d.code !== seen) {
      seen = d.code
      console.log('\n  Tipea este código en la OTRA bóveda:   dotrino-vault approve %s\n', d.code)
    }
    if (d.state === 'done') {
      console.log('Listo: esta bóveda ya es miembro de esa cuenta (acta #%s).', d.seq ?? '?')
      if (d.profile) console.log('La cuenta vive aquí como el perfil %s  (dotrino-vault profile ls).', d.profile)
      console.log('Para que además pueda SELLAR, en la otra:  dotrino-vault caps <ID> +sealer')
      return
    }
    if (d.state === 'error') { console.error('No se pudo entrar: %s', d.error); process.exit(1) }
  }
  console.error('Se agotó la espera. ¿Se aprobó el código en la otra bóveda?')
  process.exit(1)
}

function cmdReject (deviceId) {
  if (!deviceId) { console.error('uso: dotrino-vault reject <deviceId>'); process.exit(2) }
  const s = requireDaemon()
  writeReq('reject-request.json', { deviceId })
  sendSignal(s.pid, 'SIGUSR2')
  console.log('Rechazado %s.', deviceId)
}

/**
 * `dotrino-vault me` — el PERFIL del usuario tal como lo tiene la bóveda: apodo, foto y
 * datos. Es lo que editas en cualquier dispositivo emparejado y se sincroniza aquí, así
 * que sirve para comprobar que lo que cambiaste en el aparato llegó de verdad.
 *
 * Distinto de `members` (quién es del perfil) y de `profile` (los perfiles del PC): esto
 * es el CONTENIDO, no la identidad.
 *
 * De la foto solo se dice que la hay, de qué tipo y cuánto pesa: es un data-URI de hasta
 * ~90 KB y una terminal no es sitio para volcarlo.
 */
async function cmdMe () {
  const s = requireDaemon()
  const meFile = path.join(dir, 'me.json')
  try { fs.rmSync(meFile, { force: true }) } catch (_) {}
  writeReq('me-request.json', {})
  sendSignal(s.pid, 'SIGUSR2')
  let dump = null
  for (let n = 0; n < 50; n++) { await sleep(100); const d = ipcRead(meFile, null); if (d?.at) { dump = d; break } }
  // El volcado es contenido del usuario: se lee y se BORRA, no se queda ahí suelto.
  try { fs.rmSync(meFile, { force: true }) } catch (_) {}
  if (!dump) { console.error('La bóveda no respondió. ¿Está corriendo?  dotrino-vault status'); process.exit(1) }
  // Con el perfil CERRADO se enseña igual lo público (la bóveda ya se lo da a cualquiera);
  // lo que no sale son ni los nombres de los datos privados. Se dice.
  if (dump.locked && !dump.me) assertOpen(dump)

  const me = dump.me
  if (!me) {
    console.log('\nTodavía no hay perfil en esta bóveda.')
    console.log('Edita tu nombre o tu foto en un dispositivo emparejado y vuelve a mirar.\n')
    return
  }

  const when = me.updatedAt ? new Date(me.updatedAt).toLocaleString() : '—'
  if (dump.locked) console.log('\n(perfil bloqueado: solo lo público; ábrelo con  dotrino-vault unlock  para ver qué datos privados hay)')
  console.log('\n%sPerfil%s · actualizado %s\n', B, Z, when)
  console.log('  nombre      : %s', me.nickname || '(sin nombre)')
  console.log('  foto        : %s', me.avatar
    ? `sí · ${me.avatar.type || 'desconocido'} · ${(me.avatar.bytes / 1024).toFixed(1)} KB`
    : 'no')

  // Los campos estándar. `visible` es del usuario: teléfono y dirección nacen ocultos.
  const STD = [['nombres', 'nombres'], ['apellidos', 'apellidos'], ['email', 'correo'],
    ['telefono', 'teléfono'], ['direccion', 'dirección']]
  const filled = STD.filter(([k]) => me[k])
  if (filled.length) {
    console.log('')
    for (const [k, label] of filled) {
      console.log('  %s: %s%s', label.padEnd(12), me[k], me[k + 'Visible'] === false ? '   (oculto)' : '')
    }
  }
  // Lo PRIVADO viaja sellado y la bóveda no lo abre para enseñarlo: se dice qué hay.
  if (Array.isArray(me.privateKeys) && me.privateKeys.length) {
    console.log('\n  privados   : %s  (sellados: se ven en tus aparatos, no aquí)', me.privateKeys.join(', '))
  }
  for (const [title, list] of [['Enlaces', me.links], ['Otros datos', me.fields]]) {
    if (!Array.isArray(list) || !list.length) continue
    console.log('\n  %s:', title)
    for (const x of list) console.log('    %s %s%s', (x.type || x.label || '').padEnd(12), x.value, x.visible === false ? '   (oculto)' : '')
  }

  console.log('')
}

/**
 * `dotrino-vault members` — el ACTA del perfil: qué llaves son tuyas y qué puede hacer cada
 * una. Es la misma información que muestra la consola de vault.dotrino.com.
 */
async function cmdMembers () {
  const s = requireDaemon()
  const recordFile = path.join(dataDir(), 'acta.json')
  try { fs.rmSync(recordFile, { force: true }) } catch (_) {}
  writeReq('dump-request.json', {})
  sendSignal(s.pid, 'SIGUSR2')
  let record = null
  for (let i = 0; i < 50; i++) { await sleep(100); const a = ipcRead(recordFile, null); if (a?.at) { record = a; break } }
  if (!record) { console.error('El daemon no respondió.'); process.exit(1) }
  assertOpen(record)
  if (!record.members?.length) { console.log('Este perfil todavía no tiene acta.'); return }

  // LOS PERMISOS POR SU NOMBRE, el mismo que se teclea en `caps` (dueño, 2026-10-27: «solo en
  // inglés»). Antes salía una descripción en español («sella el acta», «aprueba pedidos») y había
  // que traducirla para poder tocar el permiso. Se resaltan los que cambian lo que ese aparato
  // puede hacerle a la cuenta: se leen de un vistazo o no se leen.
  const STRONG = new Set(['admin', 'approve', 'sealer', 'passwords', 'unattended', 'replica', 'terminal', 'desktop'])
  const CAP = Object.fromEntries(CAP_WORDS.map((w) => [w, STRONG.has(w) ? `${B}${w}${Z}` : w]))
  // El nombre del perfil es una pubkey JWK. Recortarla no la hace legible: la deja
  // pareciendo un error (`{"key_ops":["verify"],"e…`). Se muestra su huella corta, la
  // misma que se enseña al emparejar y en la lista de miembros.
  const profileId = await deviceIdOf(record.profileId).catch(() => '????-????')
  console.log('\n%sPerfil%s %s · acta #%d\n', B, Z, profileId, record.seq)
  const deprecated = new Map(record.members.map((m) => [m.pub, deprecationFor(m.running, { os: m.machine?.os })]))
  const ownDeprecated = deprecationFor(record.vault, { os: process.platform })
  const behind = deprecationSummary([...deprecated.values(), ownDeprecated])
  if (behind) console.log('  %s%s%s\n', D, behind, Z)
  // Para decir de QUÉ bóveda es cada llave de comunicación.
  const idOf = new Map(record.members.map((x) => [x.pub, x.id]))
  for (const m of record.members) {
    const who = m.label || m.id
    const lockout = (record.blocked || []).find((b) => b.pub === m.pub)
    const marks = [
      // BLOQUEADO va primero y resaltado: es lo que hay que ver antes que ningún permiso,
      // porque mientras dure ningún permiso cuenta.
      lockout ? `${B}BLOQUEADO${Z} desde el ${shortDate(lockout.since)} (dotrino-vault unblock ${m.id})` : null,
      // Ya no hay UN master: la marca dice quién puede sellar, y pueden ser varios. El
      // permiso también sale abajo en la lista, pero aquí se ve de un vistazo — que es
      // justo lo que se busca al mirar quién es quién.
      m.isMaster ? `${B}Sella${Z}` : null,
      m.isMe ? 'esta bóveda' : null,
      // La llave de comunicación es parte de una bóveda, no un servicio (`cn: 'vault'`).
      m.cn === 'vault' ? `llave de comunicación${m.vault ? ' de ' + (idOf.get(m.vault) || 'otra bóveda') : ''}` : null,
      m.cn && m.cn !== 'vault' ? `servicio «${m.cn}»` : null
    ].filter(Boolean)
    // Un servicio sin permisos no está «sin nada»: su cajón lo abre el nombre, no un permiso.
    const caps = m.caps.length ? m.caps.map((c) => CAP[c] || c).join(', ') : (m.cn && m.cn !== COMM_CN ? '(solo su cajón)' : '(sin permisos)')
    // CUÁNDO ENTRÓ. El nombre lo pone el propio aparato al emparejarse y muchas veces no
    // distingue nada —dos teléfonos con el mismo apodo, o «cli» a secas—, así que la fecha
    // es lo que deja reconocer cuál es cuál y ver si hay uno que no recuerdas haber
    // conectado. El acta ya la guardaba (`addedAt`); solo no se enseñaba.
    console.log('  %s  %s%s%s\n      %s', m.id, who,
      m.addedAt ? `  ${D}· conectado el ${shortDate(m.addedAt)}${Z}` : '',
      marks.length ? '  [' + marks.join(' · ') + ']' : '', caps)
    // Un servicio SIN llave de cifrado no puede leer ninguna variable privada: van
    // selladas a esa llave. Se dice aquí, junto a él, porque es el único sitio donde
    // se mira quién es quién — y en la lista de variables ya seria tarde.
    //
    // Menos la llave de comunicación de la bóveda: entra con `cn: 'vault'` y solo `firma`,
    // y no tiene llave de cifrado a propósito: salía marcada en rojo «NO puede leer sus
    // variables» cuando no tiene ninguna que leer.
    // SI LE LLEGAN LOS AVISOS, en quien aprueba. No cambia a quién se le pide —se le pide a
    // todos—: es para ver a cuál no le suena el pedido.
    if (m.caps.includes('approve') && 'notifiedAt' in m) console.log('      %s%s%s', D, noticesText(m.notifiedAt), Z)
    if (m.cn && m.cn !== COMM_CN && !m.canSeal) console.log('      %ssin llave de cifrado: NO puede leer sus variables%s', R, Z)
    // QUÉ CORRE, y si cuadra con esta bóveda (CONVENCIONES §14). Sin esto una
    // incompatibilidad de versiones se ve como que ese aparato «no responde», que es el
    // fallo más caro que ha tenido el ecosistema. No bloquea nada: se enseña.
    // RENUNCIAS SIN SELLAR. Ya no los tiene —la bóveda no se los reconoce— pero el acta
    // que se lee arriba todavía los nombra, así que hay que decirlo aquí o la lista miente.
    if (m.renounced?.length) {
      console.log('      %s↓ renunció a %s (pendiente de sellar: abre la bóveda)%s', R, m.renounced.join(', '), Z)
    }
    // DÓNDE CORRE (`@dotrino/identity/machine`): con qué se reconoce cuál es cuál.
    if (machineLine(m.machine)) console.log('      %s%s%s', D, machineLine(m.machine), Z)
    if (m.running) {
      const v = `${m.running.product} ${m.running.version}`
      const old = deprecated.get(m.pub)
      if (old) console.log('      %s%s%s', D, deprecationText(old), Z)
      else if (m.running.compatible) console.log('      %scorre %s%s', D, v, Z)
      else console.log('      %s⚠ corre %s · %s%s', R, v, m.running.reason, Z)
    }
    // LO QUE NECESITA Y EL ACTA NO LE DA (`needs` de su anuncio, dueño 2026-10-27). Se dice
    // con el comando que lo arregla: decidirlo es del dueño, no de la bóveda.
    if (m.missing?.length) {
      const palabra = (c) => Object.keys(CAP_BY_WORD).find((w) => CAP_BY_WORD[w] === c) || c
      console.log('      %s⚠ necesita %s y el acta no se lo da · dotrino-vault caps %s %s%s',
        R, m.missing.map(palabra).join(', '), m.id || '<ID>', m.missing.map((c) => '+' + palabra(c)).join(' '), Z)
    }
  }
  if (record.vault) {
    console.log('\n  %sEsta bóveda corre %s %s (protocolo %d)%s',
      D, record.vault.product, record.vault.version, record.vault.protocol, Z)
    if (ownDeprecated) console.log('  %s%s%s', D, deprecationText(ownDeprecated), Z)
  }
  console.log('\n  Cambiar permisos:  dotrino-vault caps <ID> +sign | -sign | +store | -store | +read | -read | +admin | +approve | +passwords | +sealer | +unattended | +replica | +terminal | +desktop')
  console.log('  Dispositivo o servicio: dotrino-vault caps <ID> +secrets:<cajón>  (servicio)  ·  -secrets:<cajón>  (dispositivo)')
  console.log('  «Permiso»: ese aparato solo recibe claves privadas cuando lo apruebas desde un aparato con «approve» (en cada arranque).')
  console.log('  «Administra» deja conectar y quitar dispositivos desde ese aparato, sin venir aquí.')
  console.log('  No deja cambiar permisos ni traspasar el mando: eso solo se hace en esta máquina.')
  console.log('  Los servicios solo pueden abrir las claves de su propio nombre; eso no se cambia aquí.\n')
}

/**
 * `dotrino-vault label <ID> <nombre>` — renombra un dispositivo.
 *
 * El nombre lo pone el aparato al emparejarse (y si no le diste uno, entra con TU apodo de
 * ese momento), así que se queda desfasado en cuanto te renombras. Esto lo arregla sin
 * tener que revocar y volver a emparejar.
 */
async function cmdLabel (args = []) {
  const [id, ...rest] = args
  const name = rest.join(' ').trim()
  if (!id || !name) {
    console.error('uso: dotrino-vault label <ID> <nombre>   (p.ej. label AB12-CD34 "Teléfono de casa")')
    process.exit(2)
  }
  const m = await findMember(id)
  writeReq('label-request.json', { pub: m.pub, label: name })
  sendSignal(requireDaemon().pid, 'SIGUSR2')
  console.log('Listo: %s ahora se llama «%s». Compruébalo con: dotrino-vault members', m.id, name.slice(0, 60))
}

/**
 * BLOQUEAR / DESBLOQUEAR un aparato de la cuenta. Lo normal es que bloquee el aprobador desde
 * el teléfono, al recibir el incidente de un agente (la terminal: tres claves mal seguidas);
 * desbloquear SOLO se hace aquí o desde la consola de administración (dueño, 2026-10-07).
 * No toca el acta: el aparato sigue siendo miembro, pero la bóveda y los agentes no le
 * atienden hasta que se le quite el bloqueo.
 */
async function cmdBlock (on, args = []) {
  const [id] = args
  const verb = on ? 'block' : 'unblock'
  if (!id) { console.error(`uso: dotrino-vault ${verb} <ID>`); process.exit(2) }
  const s = requireDaemon()
  const m = await findMember(id)
  const resFile = path.join(dataDir(), 'block.json')
  try { fs.rmSync(resFile, { force: true }) } catch (_) {}
  const reqId = Math.random().toString(36).slice(2)
  writeReq('block-request.json', { id: reqId, pub: m.pub, on })
  sendSignal(s.pid, 'SIGUSR2')
  let r = null
  for (let i = 0; i < 50; i++) { await sleep(100); const a = ipcRead(resFile, null); if (a?.at && a.req === reqId) { r = a; break } }
  if (!r) { console.error('El daemon no respondió.'); process.exit(1) }
  if (!r.ok) { console.error('No se pudo %s: %s', on ? 'bloquear' : 'desbloquear', r.error); process.exit(1) }
  if (on) console.log('Bloqueado %s. La bóveda y tus agentes no le atienden hasta: dotrino-vault unblock %s', m.id, m.id)
  else if (r.was) console.log('Desbloqueado %s. Compruébalo con: dotrino-vault members', m.id)
  else console.log('%s no estaba bloqueado.', m.id)
}

/** Busca un miembro del acta por su identificador (AB12-CD34) o se rinde con un mensaje claro. */
async function findMember (id) {
  const s = requireDaemon()
  const recordFile = path.join(dataDir(), 'acta.json')
  try { fs.rmSync(recordFile, { force: true }) } catch (_) {}
  writeReq('dump-request.json', {})
  sendSignal(s.pid, 'SIGUSR2')
  let record = null
  for (let i = 0; i < 50; i++) { await sleep(100); const a = ipcRead(recordFile, null); if (a?.at) { record = a; break } }
  assertOpen(record)
  const m = record?.members?.find((x) => x.id === String(id).toUpperCase())
  if (!m) { console.error('No hay ningún dispositivo con ese identificador. Míralos con: dotrino-vault members'); process.exit(1) }
  return m
}

/*
 * Aquí vivía `dotrino-vault approval <ID> on|off`. Ya no existe: pedir aprobación para
 * recibir claves privadas dejó de ser una marca local de esta bóveda y pasó a ser un
 * PERMISO DEL ACTA (`unattended`, dueño 2026-09-01). Se concede y se quita como cualquier
 * otro, y por lo tanto viaja, se ve en la pantalla de permisos y lo respeta cualquier
 * bóveda de la cuenta:
 *
 *   dotrino-vault caps <ID> +unattended    ← se lleva las claves solo
 *   dotrino-vault caps <ID> -unattended    ← vuelve a pedir permiso (el defecto)
 */

/**
 * LAS PALABRAS DE LOS PERMISOS, en un solo sitio, y son LOS NOMBRES DEL ACTA, en inglés (dueño,
 * 2026-10-27: «solo en inglés»). Hubo alias en español (`firma`, `sella`, `desatendido`…) y la
 * misma cosa tenía dos nombres: el que se tecleaba aquí y el que enseñaba cualquier otra pieza.
 *
 * Las usa `caps <ID> ±permiso`, `pair --scope` y también `logins add`, que da de alta un aparato
 * que se abre con usuario y contraseña: los tres hablan de lo mismo, así que lo llaman igual.
 *
 * - `sealer`: SELLAR EL ACTA. Convierte a otra bóveda en respaldo de esta: podrá admitir aparatos
 *   y cambiar permisos si esta se pierde. No es un traspaso. Se concede con `caps` o al emparejar
 *   (`pair --scope sealer,…`, que es como entra la bóveda alojada de `dotrino-accounts`).
 * - `replica`: reparte los sobres que esta bóveda ya firmó, cuando ella no está. No tiene maestra
 *   y no puede abrir nada. A diferencia de `sealer`, SÍ se empareja.
 * - `passwords`: el gestor (la extensión, la app del teléfono) puede PEDIR credenciales de a una.
 *   Cubre también las passkeys: hubo un `passkeys` aparte y se fusionó (dueño, 2026-10-16), así que
 *   quien escriba la palabra vieja recibe lo que hoy significa.
 * - `unattended`: RECIBE CLAVES PRIVADAS SIN QUE NADIE APRUEBE. Sin él, la bóveda no entrega nada
 *   hasta que un aparato con `approve` lo firme (una vez por arranque).
 * - `terminal`: abre consolas en tus máquinas con el agente de Dotrino Terminal. `desktop`: usa el
 *   escritorio de las que corren el de Dotrino Remote Desktop. Los dos van ADEMÁS de `sign` (dueño,
 *   2026-11-16): antes bastaba firmar para tener una shell en todas las máquinas de la cuenta.
 */
const CAP_BY_WORD = {
  sign: 'sign', store: 'store', read: 'read', admin: 'admin', approve: 'approve',
  sealer: 'sealer', replica: 'replica', passwords: 'passwords', passkeys: 'passwords',
  unattended: 'unattended', terminal: 'terminal', desktop: 'desktop'
}
/** Para los mensajes de uso: los nombres que se aceptan, sin el alias viejo. */
const CAP_WORDS = Object.keys(CAP_BY_WORD).filter((w) => w !== 'passkeys')

/** `dotrino-vault caps <ID> ±permiso` — cambia lo que puede hacer un dispositivo. */
async function cmdCaps (args = []) {
  const [id, ...changes] = args
  if (!id || !changes.length) {
    console.error('uso: dotrino-vault caps <ID> +sign|-sign|+store|-store|+read|-read|+admin|-admin|+approve|-approve|+passwords|-passwords|+sealer|-sealer|+unattended|-unattended|+replica|-replica|+terminal|-terminal|+desktop|-desktop|+secrets:<ns>|-secrets:<ns>')
    process.exit(2)
  }
  const s = requireDaemon()
  const m = await findMember(id)

  // El desvío de `+permiso` a una marca local de la bóveda se fue: ahora TODO es un
  // permiso del acta y sigue el mismo camino, incluido `desatendido`.
  //
  // Y `permiso` se rechaza en voz alta en vez de ignorarse: significaba lo CONTRARIO
  // («este aparato pide aprobación»), así que quien lo teclee de memoria estaría pidiendo
  // justo lo opuesto a lo que cree.
  for (const c of changes) {
    const w = c.slice(1).toLowerCase()
    if (w === 'permiso' || w === 'approval') {
      console.error('`%s` ya no existe. Pedir aprobación es el DEFECTO; lo que se concede es lo contrario:', w)
      console.error('  dotrino-vault caps %s +unattended   ← se lleva las claves privadas sin aprobación', m.id)
      process.exit(2)
    }
  }
  const caps = new Set(m.caps)
  // DISPOSITIVO O SERVICIO (dueño, 2026-10-28). La única diferencia es el cajón (`cn`), y se
  // escribe con la misma palabra que en `pair --scope`: `+secrets:<ns>` lo hace servicio de
  // ese cajón (uno solo: el de antes se reemplaza), `-secrets:<ns>` lo devuelve a dispositivo.
  // Sin re-enrolar: es la misma llave, cambia lo que el acta dice de ella.
  let cn
  for (const c of changes) {
    const sign = c[0]
    const word = c.slice(1).toLowerCase()
    if (sign !== '+' && sign !== '-') { console.error('permiso no reconocido: %s  (±%s | ±secrets:<ns>)', c, CAP_WORDS.join(' | ')); process.exit(2) }
    const drawer = /^secrets:([a-z0-9-]{1,32})$/.exec(word)
    if (drawer) {
      if (sign === '+') { cn = drawer[1]; continue }
      if ((m.cn || null) !== drawer[1]) { console.error('%s no es el servicio «%s»%s', m.id, drawer[1], m.cn ? ` (es «${m.cn}»)` : ' (ya es un dispositivo)'); process.exit(2) }
      cn = null
      continue
    }
    const cap = CAP_BY_WORD[word]
    if (!cap) { console.error('permiso no reconocido: %s  (±%s | ±secrets:<ns>)', c, CAP_WORDS.join(' | ')); process.exit(2) }
    if (sign === '+') caps.add(cap); else caps.delete(cap)
  }
  const reqId = crypto.randomUUID()
  const resFile = path.join(dir, 'caps.json')
  const since = Date.now()
  writeReq('caps-request.json', { id: reqId, changes: [{ pub: m.pub, caps: [...caps], ...(cn !== undefined ? { cn } : {}) }] })
  sendSignal(s.pid, 'SIGUSR2')
  // SE ESPERA LA RESPUESTA: un «Listo» que no lo era deja creer que se firmó lo que no.
  let r = null
  for (let i = 0; i < 100; i++) { await sleep(100); const a = ipcRead(resFile, null); if (a?.req === reqId && a.at >= since) { r = a; break } }
  if (!r) { console.error('El daemon no respondió.'); process.exit(1) }
  assertOpen(r)
  if (r.ok === false) { console.error('No se pudo: %s', r.error); process.exit(1) }
  if (cn !== undefined) console.log(cn ? 'Ahora es el servicio «%s».' : 'Ahora es un dispositivo%s.', cn || '')
  console.log('Listo. Compruébalo con: dotrino-vault members')
}

async function cmdDevices () {
  const s = requireDaemon()
  try { fs.rmSync(devFile, { force: true }) } catch (_) {}
  writeReq('dump-request.json', {}) // de qué perfil queremos los dispositivos
  sendSignal(s.pid, 'SIGUSR2')
  let snap = null
  for (let i = 0; i < 50; i++) { await sleep(100); const d = ipcRead(devFile, null); if (d?.at) { snap = d; break } }
  if (!snap) { console.error('El daemon no respondió.'); process.exit(1) }
  assertOpen(snap)
  const revoked = snap.revoked || []
  const revokedSet = new Set(revoked.map((r) => r?.nonce || r))
  // UN APARATO, UNA LÍNEA. El daemon lleva la cuenta por CERTIFICADO —correcto para él,
  // porque revocar es revocar un papel—, pero renovar emite uno nuevo cada 30 días: un
  // aparato de un año salía doce veces, y los ya retirados seguían contando como
  // enrolados. Se agrupa por llave y se dice cuántos certificados tiene.
  const byKey = new Map()
  for (const d of (snap.issued || snap.active || snap.delegations || [])) {
    if (d.revokedAt || revokedSet.has(d.nonce)) continue
    const key = d.sub || d.nonce
    const y = byKey.get(key)
    if (!y) byKey.set(key, { ...d, certs: 1 })
    else { y.certs++; if ((d.exp || 0) > (y.exp || 0)) Object.assign(y, { ...d, certs: y.certs }) }
  }
  const active = [...byKey.values()]
  console.log('Dispositivos enrolados: %d', active.length)
  for (const d of active) {
    const did = d.sub ? await deviceIdOf(d.sub) : '????-????'
    console.log('  · %s  %s%s%s%s', did, d.label || '(sin etiqueta)',
      d.exp ? '  vence=' + new Date(d.exp).toISOString().slice(0, 10) : '',
      d.certs > 1 ? '  (' + d.certs + ' certificados)' : '',
      d.nonce ? '  nonce=' + d.nonce : '')
  }
  if (revoked.length) {
    console.log('Revocados: %d', revoked.length)
    for (const r of revoked) console.log('  · nonce=%s', r.nonce)
  }
  console.log('\nPara revocar uno (y ordenarle autoborrarse):  dotrino-vault revoke <nonce>')
}

/**
 * `dotrino-vault revoke <ID|nonce>` — quita un dispositivo.
 *
 * Con el IDENTIFICADOR del aparato (`AB12-CD34`) se le retiran TODOS sus certificados,
 * que es lo que la gente quiere decir con «quitar este dispositivo»: renovar emite uno
 * nuevo cada 30 días, así que quitar solo el último dejaba vivos los anteriores hasta que
 * caducaran — quitarlo sin quitarlo. Con un `nonce` suelto se retira ese y solo ese, que
 * sigue siendo útil para casos finos.
 */
async function cmdRevoke (arg) {
  if (!arg) { console.error('uso: dotrino-vault revoke <ID|nonce>   (el ID quita el aparato entero)'); process.exit(2) }
  const esId = /^[0-9a-f]{4}-?[0-9a-f]{4}$/i.test(arg)
  const s = requireDaemon()
  if (esId) {
    const m = await findMember(arg.toUpperCase().includes('-') ? arg.toUpperCase() : arg.toUpperCase().replace(/(.{4})(.{4})/, '$1-$2'))
    writeReq('revoke-request.json', { sub: m.pub })
    sendSignal(s.pid, 'SIGUSR2')
    console.log('Quitado %s (todos sus certificados). Se autoborrará al reconectar. Verifica: dotrino-vault devices', m.id)
    return
  }
  writeReq('revoke-request.json', { nonce: arg })
  sendSignal(s.pid, 'SIGUSR2')
  console.log('Revocación enviada para nonce=%s. El dispositivo se autoborrará al reconectar. Verifica: dotrino-vault devices', arg)
}

/**
 * Dir de datos de un perfil (o del activo). Cada perfil tiene el suyo, así que su
 * bitácora también es propia. Cae al dir raíz si el daemon aún es mono-perfil.
 */
function profileDir () {
  const s = readState()
  const list = s.profiles || []
  if (!list.length) return dir // vault anterior al multi-perfil
  const ref = PROFILE ? String(PROFILE).toLowerCase() : null
  const p = ref
    ? list.find((x) => x.id === PROFILE || (x.name || '').toLowerCase() === ref)
    : (list.find((x) => x.current) || list[0])
  if (!p) { console.error('el perfil no existe: %s', PROFILE); process.exit(1) }
  // El candado también aquí: esto es la única puerta que lee el directorio del perfil sin
  // pasar por el daemon (la bitácora), y sin esta línea `activity` seguía contando quién
  // firmó y cuándo con la bóveda cerrada.
  assertOpen(p)
  return path.join(dir, 'p', p.id)
}

// DE DÓNDE SALE la clave que cifra el disco (`lib/src/kek.js`). Por defecto se deriva de
// esta máquina; se puede pasar a un KMS, y entonces una copia del disco deja de servir.
/**
 * Archivos de un directorio que NO van cifrados y no tienen por qué estar ahí.
 *
 * La lista de excepciones es la misma que justifica el smoke `reposo.mjs` de
 * `dotrino-test`: el salt y la huella son material del propio cifrado, el candado se lee
 * antes de tener clave, `key.json` es una pública que dice de quién es la carpeta, y las
 * preferencias no son de nadie. Todo lo demás en claro es un hallazgo.
 */
function plaintextFilesIn (d) {
  const OK = new Set(['atrest.salt', 'atrest.machine', 'atrest.kek', 'atrest.json', 'vault.lock', 'prefs.json', 'key.json'])
  let names = []
  try { names = fs.readdirSync(d, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name) } catch (_) { return [] }
  return names.filter((n) => {
    if (OK.has(n) || n.endsWith('.tmp')) return false
    try {
      const text = fs.readFileSync(path.join(d, n), 'utf8')
      if (!text.trim()) return false
      // La bitácora va cifrada línea a línea: basta con mirar la primera.
      return !(n === 'activity.log' ? (text.split('\n')[0] || '') : text).startsWith('DOTRINO-ATREST-v1.')
    } catch (_) { return false }
  })
}

function cmdAtrest (rest) {
  // OJO: la clave es POR PERFIL. `dir` aquí dentro es el del perfil al que apunta el
  // comando (--profile, o el activo); la raíz de la bóveda es otra cosa y tiene la suya.
  const vaultRoot = dataDir()
  const dir = profileDir()
  const sub = rest[0] || 'status'

  if (sub === 'status') {
    const cfg = readKekConfig(dir)
    const files = encryptedFilesIn(dir)
    if (cfg.provider === 'machine') {
      console.log('Clave del disco: derivada de ESTA máquina (machine-id + salt).')
      console.log('  Aviso: el material vive en el mismo disco que los datos, así que una')
      console.log('  copia del disco entero la abre. Para cerrarlo: dotrino-vault atrest rekey <config.json>')
    } else {
      console.log('Clave del disco: envuelta por ' + (cfg.label || cfg.wrap?.cmd || 'un programa externo') + '.')
      console.log('  Una copia del disco NO basta: hace falta además poder desenvolverla.')
    }
    console.log('Archivos cifrados: ' + (files.length ? files.join(', ') : 'ninguno todavía'))

    // Y LO QUE NO LO ESTÁ, que es la mitad que faltaba: listar lo cifrado no dice nada de
    // lo que quedó fuera. Así apareció `profiles.json.pre041.bak` —un respaldo que una
    // versión vieja dejó en claro, con el verificador de la contraseña dentro— meses
    // después de que su migración terminara. Se mira el perfil Y la raíz, porque el canal
    // local con la CLI vive arriba.
    for (const [label, d] of [['este perfil', dir], ['la raíz de la bóveda', vaultRoot]]) {
      const loose = plaintextFilesIn(d)
      if (loose.length) {
        console.log('')
        console.log(`${R}En claro en ${label}:${Z} ` + loose.join(', '))
        console.log('  Si es un respaldo de una migración terminada, bórralo: no lo cifra nadie.')
      }
    }

    // ES POR PERFIL, y eso hay que verlo: en la misma bóveda un perfil puede ir con KMS
    // y el de al lado con la clave de la máquina. Sin esta lista, «lo puse en el KMS» es
    // una creencia y no un hecho comprobable.
    const others = (readState().profiles || [])
    if (others.length > 1) {
      console.log('')
      console.log('Los demás perfiles de esta bóveda (cada uno lleva su propia clave):')
      for (const q of others) {
        let pv = 'machine'
        try { pv = readKekConfig(path.join(vaultRoot, 'p', q.id)).provider } catch (_) { pv = '?' }
        const mark = q.current ? ' (activo)' : ''
        console.log('  ' + (q.name || q.id) + mark + ': ' + (pv === 'machine' ? 'esta máquina' : 'programa externo / KMS'))
      }
    }
    // El REGISTRO de perfiles vive en la raíz y tiene su propia clave: poner un perfil en
    // el KMS no lo cubre. Dentro está el verificador del candado y la lista de perfiles,
    // no el contenido de ninguno — pero conviene no creer que ya está protegido.
    let root = 'machine'
    try { root = readKekConfig(vaultRoot).provider } catch (_) {}
    if (root === 'machine' && cfg.provider !== 'machine') {
      console.log('')
      console.log('Ojo: el registro de perfiles (la raíz de la bóveda) sigue con la clave de')
      console.log('esta máquina. No guarda el contenido de ningún perfil, pero no está en el KMS.')
    }
    return
  }

  if (sub === 'test') {
    // Comprueba el ida y vuelta SIN tocar los datos: es lo que hay que correr ANTES de
    // un rekey, y lo que dice si el KMS sigue respondiendo.
    try {
      const r = probeKek(dir)
      if (r.provider === 'machine') console.log('OK — proveedor «machine»: no hay nada externo que probar.')
      else console.log('OK — ' + (r.label || 'el programa externo') + ' envuelve y desenvuelve (' + r.wrappedBytes + ' bytes).')
    } catch (e) {
      console.error('FALLA (' + (e.code || 'error') + '): ' + e.message)
      process.exitCode = 1
    }
    return
  }

  if (sub === 'rekey') {
    const file = rest[1]
    if (!file) {
      console.error('Falta el archivo de configuración: dotrino-vault atrest rekey <config.json>')
      console.error('Para volver a la clave de la máquina: dotrino-vault atrest rekey --machine')
      process.exitCode = 1; return
    }
    let cfg
    if (file === '--machine') cfg = { provider: 'machine' }
    else {
      try { cfg = JSON.parse(fs.readFileSync(file, 'utf8')) } catch (e) {
        console.error('No se pudo leer ' + file + ': ' + e.message); process.exitCode = 1; return
      }
    }
    // FRENO: recifrar un perfil que YA tiene identidad no le da raíz de hardware, y
    // dejar creer que sí es peor que no ofrecerlo. Su maestra se escribió bajo la clave
    // vieja; cualquier copia del disco anterior a este momento la sigue abriendo, y eso
    // no hay recifrado que lo deshaga. Lo que sí sirve está en el mensaje.
    const hasIdentity = fs.existsSync(path.join(dir, 'identity.json'))
    if (hasIdentity && cfg.provider !== 'machine' && !rest.includes('--anyway')) {
      console.error('Este perfil ya tiene identidad, así que recifrarlo NO le da raíz en el KMS.')
      console.error('')
      console.error('Su maestra se generó y se escribió bajo la clave de esta máquina. Una copia')
      console.error('del disco anterior a este momento la sigue abriendo, para siempre, y eso no')
      console.error('lo deshace ningún recifrado: solo protege de aquí en adelante.')
      console.error('')
      console.error('Para una identidad con raíz en el KMS, tiene que NACER así:')
      console.error('  1. dotrino-vault profile add <nombre> --kms <config.json>')
      console.error('  2. enrólalo al acta de la cuenta como un aparato más')
      console.error('  3. pásale el sellado y revoca el aparato viejo')
      console.error('  (el profileId no cambia: la génesis sigue siendo el nombre de la cuenta)')
      console.error('')
      console.error('Si aun así quieres recifrar —porque el disco nunca salió de tu control—:')
      console.error('  dotrino-vault atrest rekey %s --anyway', file)
      process.exitCode = 1; return
    }
    let oldKek
    try { oldKek = Buffer.from(kekFor(dir)) } catch (e) {
      console.error('NO se cambió nada (' + (e.code || 'error') + '): ' + e.message)
      process.exitCode = 1; return
    }
    try {
      const r = rekeyDir(dir, cfg)
      console.log('Listo: ' + r.from + ' → ' + r.to + '. Recifrados ' + r.files.length + ' archivos.')
      // La contraseña del perfil lleva por fuera la llave de la máquina: con la llave nueva,
      // esa capa también. Si esto falla, el perfil no abre hasta restaurar las copias.
      try {
        const n = rewrapMachineLayer(vaultRoot, path.basename(dir), oldKek, Buffer.from(kekFor(dir)))
        if (n) console.log('La contraseña del perfil quedó cerrada con la clave nueva (' + n + ' puerta' + (n === 1 ? '' : 's') + ').')
      } catch (e) {
        console.error('OJO: los datos ya están con la clave nueva, pero la contraseña del perfil no (' + e.message + ').')
        console.error('Restaura las copias .bak-rekey (también ' + path.join(vaultRoot, 'profiles.json.bak-rekey') + ' si existe) antes de reiniciar.')
        process.exitCode = 1
      }
      if (r.backups.length) {
        console.log('Copias de seguridad (bórralas cuando compruebes que todo abre):')
        for (const b of r.backups) console.log('  ' + b)
      }
      console.log('Reinicia el servicio para que tome la clave nueva.')
    } catch (e) {
      console.error('NO se cambió nada (' + (e.code || 'error') + '): ' + e.message)
      process.exitCode = 1
    }
    return
  }

  console.error('Uso: dotrino-vault atrest [status|test|rekey <config.json>|rekey --machine]')
  process.exitCode = 1
}

// Bitácora de actividad de seguridad (quién firmó/renovó/enroló y qué se rechazó).
/**
 * Toda la bitácora EN ORDEN, archivos rotados incluidos. Se leen del más viejo al más
 * nuevo (`.5` … `.1`, y al final el vivo) porque la cadena los cruza: verificarla mirando
 * solo el archivo actual diría «rota» en su primera línea, que es exactamente lo contrario
 * de lo que pasa.
 */
function readActivity (dir) {
  const atRest = atRestFor(dir)
  const out = []
  const files = []
  for (let i = 9; i >= 1; i--) { const f = path.join(dir, `activity.log.${i}`); if (fs.existsSync(f)) files.push(f) }
  files.push(path.join(dir, 'activity.log'))
  for (const f of files) {
    let raw = ''
    try { raw = fs.readFileSync(f, 'utf8') } catch { continue }
    for (const l of raw.trim().split('\n').filter(Boolean)) {
      // `decrypt` deja pasar el texto en claro, así que una bitácora anterior a 0.89 se
      // sigue leyendo entera.
      try { out.push(atRest.decrypt(l)) } catch { out.push(l) }
    }
  }
  return out
}

/**
 * ¿ESTÁ LA CADENA ENTERA? Cada entrada lleva el hash de la anterior, así que tocar o quitar
 * una rompe todo lo que va detrás. Esto lo recorre y dice dónde se rompió.
 *
 * Lo que NO comprueba, y se dice: que no le hayan cortado el FINAL. Un prefijo válido sigue
 * siendo válido; cerrarlo pide anclar el último hash fuera de esta máquina.
 */
function verifyActivity (lines) {
  const sha256 = (t) => crypto.createHash('sha256').update(t, 'utf8').digest('hex')
  let prev = null; let seq = null; let checked = 0; let unchained = 0
  for (const text of lines) {
    let e; try { e = JSON.parse(text) } catch { continue }
    // Sin `logSeq` es de antes de que la cadena existiera: no se puede verificar, y se
    // dice cuántas hay en vez de callarlo.
    if (typeof e.logSeq !== 'number') { unchained++; continue }
    if (seq !== null) {
      if (e.logSeq !== seq + 1) return { ok: false, at: e.logSeq, why: `salta del #${seq} al #${e.logSeq}` }
      if (e.logPrev !== prev) return { ok: false, at: e.logSeq, why: `el #${e.logSeq} no encadena con el #${seq}` }
    }
    seq = e.logSeq; prev = sha256(text); checked++
  }
  return { ok: true, checked, unchained, last: seq }
}

function cmdActivity (n = 30, { verify = false, exportar: doExport = false } = {}) {
  const dir = profileDir()
  const lines = readActivity(dir)
  if (!lines.length) {
    console.log('Sin actividad registrada todavía (o el servicio es anterior a 0.1.10).'); return
  }
  if (doExport) { for (const l of lines) console.log(l); return }
  if (verify) {
    const r = verifyActivity(lines)
    if (!r.ok) { console.error(`${R}CADENA ROTA${Z} en la entrada #${r.at}: ${r.why}`); process.exit(1) }
    console.log(`Cadena íntegra: ${r.checked} entrada(s) encadenada(s)${r.last ? ` hasta la #${r.last}` : ''}.`)
    if (r.unchained) console.log(`  ${r.unchained} entrada(s) anteriores a 0.94, sin encadenar: no se pueden verificar.`)
    return
  }
  const ICON = { sign: '🖊 firma', renew: '♻ renovación', enroll: '➕ enrolado', revoke: '⛔ revocado', rejected: '🚫 RECHAZADO', secrets: '🔑 secretos leídos', 'secret.set': '🔑 secreto guardado', 'secret.rm': '🔑 secreto borrado' }
  for (const line of lines.slice(-n)) {
    try {
      const e = JSON.parse(line)
      const when = new Date(e.ts).toLocaleString()
      const what = ICON[e.op] || e.op
      const extra = [e.device, e.label, e.what, e.ns, e.key, e.reason, e.nonce].filter(Boolean).join(' · ')
      console.log(`${when}  ${what}${extra ? '  ' + extra : ''}`)
    } catch {}
  }
}

// Variables de entorno de los servicios: se cargan aquí (el dueño, en el PC del vault) y
// las leen los SERVICIOS enrolados con `pair --service <ns>`. Nunca se listan valores.
//
// DOS CAJONES: las del SCOPE (`secret set <ns> …`) las comparten todos los aparatos que
// sirven ese namespace; las del APARATO (`secret device set <ID> …`) las lee solo ese
// aparato y PISAN a las del scope con el mismo nombre. Ahí va lo que cambia de máquina a
// máquina (el puerto, la URL pública) sin tener que partir el ns en uno por servidor.
/**
 * `KEY=valor KEY2=valor2` — la forma de CARGAR VARIAS de una vez. Devuelve `null` si no
 * son todos pares, para que la forma clásica de tres argumentos (`set ns CLAVE valor`,
 * donde el valor puede llevar espacios y hasta un `=`) siga funcionando igual.
 */
function asPairs (args) {
  if (!args.length) return null
  const out = []
  for (const a of args) {
    const m = PAIR_RE.exec(a)
    if (!m) return null
    out.push({ op: 'set', key: m[1], value: m[2] })
  }
  return out
}

/** Un `.env` con un problema no se carga A MEDIAS: se dice qué línea y no se escribe nada. */
function abortEnv (errors) {
  console.error('%sNo se cargó nada%s:', R, Z)
  for (const e of errors) console.error('  · %s', envErrorText(e))
  process.exit(2)
}

/** Los códigos del lector de `.env`, en la lengua del CLI. */
function envErrorText (e) {
  if (e.code === 'shape') return `línea ${e.line}: no tiene la forma CLAVE=valor`
  if (e.code === 'key') return `línea ${e.line}: «${e.key}» va en MAYÚSCULAS_CON_GUION_BAJO`
  if (e.code === 'novalue') return `línea ${e.line}: ${e.key} no tiene valor (para quitarla: secret rm)`
  if (e.code === 'dup') return `línea ${e.line}: ${e.key} ya venía en la línea ${e.first}`
  return 'no hay ninguna variable que cargar'
}

/** El problema de una variable, en español, o `null`. Las reglas son las del cajón. */
function problemWith (key, value) {
  try { assertVar(key, value); return null } catch (e) {
    if (/invalid key/.test(e.message)) return 'el nombre va en MAYÚSCULAS_CON_GUION_BAJO (p. ej. TURN_KEY_ID)'
    if (/non-empty/.test(e.message)) return 'no tiene valor (para quitarla: secret rm)'
    if (/too long/.test(e.message)) return 'el valor es demasiado largo'
    return e.message
  }
}

async function cmdSecret (rest) {
  // --public / --private: si al entregarla se pide APROBACIÓN. NO cambia cómo se guarda —
  // desde 2026-09-02 las dos van selladas igual (dueño: «la única diferencia es si se
  // despachan o no, son políticas; dales el mismo tratamiento de seguridad»).
  // Se sacan de la línea antes de partirla, para que puedan ir en cualquier posición y no
  // se cuelen dentro del valor (que es lo último y puede llevar espacios).
  let isPublic
  const rest2 = rest.filter((a) => {
    if (a === '--public') { isPublic = true; return false }
    if (a === '--private') { isPublic = false; return false }
    return true
  })
  const [sub, ...args] = rest2
  const s = requireDaemon()

  /**
   * La contraseña del perfil, y SOLO si el perfil la tiene.
   *
   * Desde v5 la piden únicamente las operaciones que **LEEN** un valor: verlo, cambiarle
   * la visibilidad (para enseñarlo hay que sacarlo), convertir el archivo y saldar lo que
   * quedó a deber. **Guardar no la pide**: sellar solo necesita las públicas de quien va
   * a leer (`docs/secretos-sellados.md` §8.1). Borrar tampoco, porque tirar un sobre no
   * obliga a abrirlo.
   */
  let cachedPwd
  const adminPassword = async () => {
    if (cachedPwd !== undefined) return cachedPwd
    const d = await profileRequest('list')
    const list = Array.isArray(d.profiles) ? d.profiles : []
    const p = PROFILE
      ? list.find((x) => x.id === PROFILE || x.name === PROFILE)
      : (list.find((x) => x.current) || list[0])
    if (!p?.protected) { cachedPwd = null; return null }
    // Nunca por argumento: quedaría en `ps` y en el historial de la shell. Si no hay
    // terminal se dice qué falta, en vez de fallar con «el daemon no aplicó el cambio».
    let pwd
    try { pwd = await askPassword('Contraseña del perfil: ') } catch (_) {
      console.error('Este perfil tiene contraseña y hace falta para guardar una variable.')
      console.error('Ejecútalo desde un terminal (por ssh, con -t).')
      process.exit(1)
    }
    if (!pwd) { console.error('Cancelado.'); process.exit(1) }
    cachedPwd = pwd
    return pwd
  }
  const secretsListFile = path.join(dir, 'secrets-list.json')
  const signalAndWaitList = async () => {
    try { fs.rmSync(secretsListFile, { force: true }) } catch (_) {}
    writeReq('dump-request.json', {}) // de qué perfil son los secretos
    sendSignal(s.pid, 'SIGUSR2')
    for (let i = 0; i < 50; i++) {
      await sleep(100)
      const d = ipcRead(secretsListFile, null)
      // El volcado lleva el valor de las públicas: se borra en cuanto se tiene, para que no
      // se quede esperando en el disco a que copien la carpeta (ver `daemon.js`).
      if (d?.at) { try { fs.rmSync(secretsListFile, { force: true }) } catch (_) {} ; return assertOpen(d) }
    }
    console.error('El daemon no respondió.'); process.exit(1)
  }
  /**
   * SELLA el almacén: pasa un `secrets.json` v3 (valores que esta bóveda puede leer) a
   * v4 (cada privada cifrada a la llave de su destinatario). Corre UNA vez.
   *
   * Es una operación con nombre propio y no un efecto de desbloquear, porque es el
   * punto de no retorno: a partir de aquí la contraseña es lo ÚNICO que puede
   * re-sellar, y perderla impide rotar una variable o sumar un aparato al namespace.
   * Deja `secrets.json.v3.bak` al lado para poder volver.
   */
  async function secretMigrate () {
    console.log('Esto SELLA las variables privadas a la llave de cada aparato.')
    console.log('A partir de aquí, esta contraseña es lo único que puede volver a sellarlas:')
    console.log('si la pierdes no podrás rotar una variable ni sumar un aparato al namespace.')
    console.log('Se deja una copia en secrets.json.v3.bak por si hay que volver.\n')
    const pwd = await askPassword('Contraseña del perfil: ')
    if (!pwd) { console.error('Cancelado.'); process.exit(1) }
    writeReq('secret-request.json', { op: 'migrate', password: pwd })
    console.log('\nPedido enviado. Mira el resultado con:  journalctl --user -u dotrino-vault -n 20')
  }

  const USAGE = [
    'uso: dotrino-vault secret set <ns> <CLAVE> <valor> [--public|--private]',
    '                                                  (la comparten todos los aparatos del ns)',
    '     dotrino-vault secret set <ns> CLAVE=valor [CLAVE2=valor2 …]   varias DE UNA VEZ',
    '     dotrino-vault secret import <ns> [archivo.env]               desde un .env (o stdin)',
    '     dotrino-vault secret rm  <ns> <CLAVE>',
    '     dotrino-vault secret device set <ID> <CLAVE> <valor> [--public|--private]',
    '                                                  (solo la lee ese aparato, y pisa a la del ns)',
    '     dotrino-vault secret device set <ID> CLAVE=valor [CLAVE2=valor2 …]',
    '     dotrino-vault secret device import <ID> [archivo.env]',
    '     dotrino-vault secret device rm  <ID> <CLAVE>',
    '     dotrino-vault secret list',
    '     dotrino-vault secret migrate                                 SELLA los secretos (una vez)',
    '',
    'CARGA LA CONFIGURACIÓN DE UN SERVICIO DE UNA VEZ (`set` con varios pares, o `import`):',
    'la bóveda la aplica entera y avisa UNA sola vez. De una en una, cada variable es un',
    'cambio de configuración y el servicio se reinicia a media carga.',
    '',
    'Pública o privada dice DOS cosas: si al entregarla se te pide APROBACIÓN, y si quien',
    'administra puede ver su valor. Las dos se guardan cifradas igual. Se nace privada.'
  ].join('\n')

  /**
   * Manda un grupo entero al daemon y comprueba que llegó completo.
   *
   * Se valida TODO aquí antes de escribir nada: si una variable del archivo está mal, no
   * se carga ninguna. Media configuración aplicada es peor que ninguna, porque el
   * servicio arranca con ella y parece que funcionó.
   */
  const sendBatch = async ({ ns = null, pub = null, items, where }) => {
    const bad = items.map((it) => [it.key, problemWith(it.key, it.value)]).filter(([, p]) => p)
    if (bad.length) {
      console.error('%sNo se cargó nada%s. Revisa:', R, Z)
      for (const [key, p] of bad) console.error('  · %s: %s', key, p)
      process.exit(2)
    }
    const withVisibility = items.map((it) => (isPublic === undefined ? it : { ...it, public: isPublic }))
    // Guardar NO pide la contraseña (§8.1).
    const base = pub ? { op: 'batch', pub, items: withVisibility } : { op: 'batch', ns, items: withVisibility }
    writeReq('secret-request.json', base)
    const d = await signalAndWaitList()
    const list = pub
      ? ((Array.isArray(d.dev) ? d.dev : []).find((x) => x.pub === pub)?.keys || [])
      : (d.ns?.[ns] || [])
    const missing = items.filter((it) => !has(list, it.key)).map((it) => it.key)
    if (missing.length) {
      if (d?.secretError) return notApplied(d)
      console.error('El daemon no guardó: %s (revisa: dotrino-vault logs)', missing.join(', '))
      process.exit(1)
    }
    console.log('%d variables guardadas en %s%s%s%s', items.length, B, where, Z,
      isPublic === undefined ? '' : isPublic ? '   (públicas)' : '   (privadas)')
    console.log('Un solo aviso de cambio: el servicio se reinicia una vez, con todo puesto.')
  }

  /** El texto del `.env`: de un archivo, o de la entrada estándar si no se da ninguno. */
  const readEnvText = (file) => {
    if (file) {
      try { return fs.readFileSync(file, 'utf8') } catch (e) {
        console.error('No se pudo leer %s: %s', file, e.message); process.exit(1)
      }
    }
    if (process.stdin.isTTY) {
      console.error('%s\n\nimport necesita un archivo, o el .env por la entrada estándar:', USAGE)
      console.error('  dotrino-vault secret import proxy .env')
      console.error('  cat .env | dotrino-vault secret import proxy')
      process.exit(2)
    }
    return fs.readFileSync(0, 'utf8')
  }

  /**
   * Una variable en la lista: su nombre, y que TIENE valor. Ninguna lo enseña.
   *
   * Las dos van selladas igual desde 2026-09-02. Lo que las separa es que a quien administra
   * se le hace la envoltura de las PÚBLICAS y la bóveda le manda su sobre, así que puede
   * abrirlas; de una privada de un cajón con dueño no tiene envoltura ni recibe sobre.
   */
  const printVar = (k) => console.log('  · %s   %s', k.key,
    k.public ? `${k.value ?? '••••••'}   (pública)` : '••••••')
  /**
   * Por qué no se aplicó. El daemon deja el motivo en el volcado siguiente; sin él lo
   * único que se podía decir era «revisa los logs», que no ayuda a quien acaba de
   * escribir mal la contraseña.
   */
  const notApplied = (d) => {
    if (d?.secretError?.code === 'WRONG_PASSWORD') console.error('Contraseña incorrecta.')
    else if (d?.secretError?.error) console.error('No se aplicó: %s', d.secretError.error)
    else console.error('El daemon no aplicó el cambio (revisa: dotrino-vault logs)')
    process.exit(1)
  }
  const has = (list, key) => (list || []).some((x) => x.key === key)
  /**
   * Los cajones que quedaron a deber un sellado. Sale ARRIBA del todo en rojo porque no
   * es un detalle: mientras esté ahí, los aparatos de ese cajón NO están leyendo sus
   * variables, y la bóveda no puede arreglarlo sola — necesita la contraseña.
   */
  /**
   * Un perfil SIN contraseña abre sus variables privadas con la llave de esta máquina,
   * cuyo material vive en este mismo disco: una copia del disco las abre. Es un default
   * deliberado —tiene que seguir funcionando— pero NO es lo mismo, y callarlo es
   * exactamente el error del comentario mentiroso de `atrest.js`.
   */
  const printNoPassword = async () => {
    const d = await profileRequest('list')
    const list = Array.isArray(d.profiles) ? d.profiles : []
    const p = PROFILE ? list.find((x) => x.id === PROFILE || x.name === PROFILE) : (list.find((x) => x.current) || list[0])
    if (!p || p.protected) return
    console.log('%sEste perfil no tiene contraseña%s: las privadas se abren con la llave de ESTA', B, Z)
    console.log('máquina, cuyo material vive en este mismo disco — o sea que una copia del disco')
    console.log('las abre. Ponle una con:  dotrino-vault profile password\n')
  }
  const printPending = (d) => {
    const pend = Object.entries(d?.pending || {})
    if (!pend.length) return
    console.error('%sHay %d cajón(es) sin sellar%s:', R, pend.length, Z)
    for (const [owner, info] of pend) {
      console.error('  · %s — %s', owner, info?.kind === 'rotate'
        ? 'se fue un miembro y no se pudo rotar su llave'
        : 'entró un aparato y no se le pudo entregar la llave')
    }
    console.error('Sus aparatos NO leen sus variables. Se arregla guardando una variable')
    console.error('de ese cajón con la contraseña:  dotrino-vault secret set <ns> <CLAVE> <valor>\n')
  }

  if (sub === 'migrate') return secretMigrate()
  if (sub === 'list') {
    const d = await signalAndWaitList()
    const names = d.ns || {}
    const nss = Object.keys(names)
    const dev = Array.isArray(d.dev) ? d.dev : []
    if (!nss.length && !dev.length) {
      console.log('No hay variables guardadas. Agrega una:  dotrino-vault secret set <ns> <CLAVE> <valor>')
      return
    }
    if (nss.length) console.log('\n%sPor scope%s (las comparten todos los aparatos del perfil)\n', B, Z)
    for (const n of nss) {
      console.log('%s%s%s  (scope vault:secrets:%s)', B, n, Z, n)
      for (const k of names[n]) printVar(k)
    }
    if (dev.length) console.log('\n%sPor aparato%s (solo las lee ese aparato; pisan a las del scope)\n', B, Z)
    for (const x of dev) {
      const who = [x.label, x.cn ? `servicio «${x.cn}»` : null, x.orphan ? 'YA NO ESTÁ EN EL ACTA' : null].filter(Boolean).join(' · ')
      console.log('%s%s%s%s', B, x.id, Z, who ? '  ' + who : '')
      for (const k of x.keys) printVar(k)
    }
    // QUÉ SIGNIFICA HOY (dueño, 2026-09-02): todas se guardan selladas igual, y `pública`
    // solo dice a quién se le entrega SIN APROBACIÓN. Decir «su valor se puede ver» era
    // verdad cuando se guardaba en claro; dejarlo ahí sería prometer algo que ya no pasa.
    console.log('\n(pública) = se entrega sin pedirte aprobación y quien administra puede leerla. Todas van cifradas.\n')
    printPending(d)
    await printNoPassword()
    return
  }

  // Por APARATO: `secret device set|rm|visibility <ID> <CLAVE> [valor|public|private]`.
  if (sub === 'device') {
    const [op, id, key, ...valueParts] = args
    const value = valueParts.join(' ')
    const ops = ['set', 'rm', 'visibility', 'import']
    const asGroup = op === 'import' || (op === 'set' && !!asPairs(args.slice(2)))
    if (!ops.includes(op) || !id || (!asGroup && (!key || (op === 'set' && !value)))) { console.error(USAGE); process.exit(2) }
    const m = await findMember(id)
    // Se avisa aquí, con nombre y apellido, en vez de dejar que el daemon lo rechace y la
    // CLI diga «no aplicó el cambio»: quien escribe esto quiere saber POR QUÉ no vale.
    if (!m.cn) {
      console.error('%s no es un servicio, y solo los servicios leen variables.', m.id)
      console.error('Empareja el servicio con:  dotrino-vault pair --service <ns>')
      process.exit(1)
    }
    if (op === 'import') {
      const { items, errors } = parseEnvText(readEnvText(args[2]))
      if (errors.length) return abortEnv(errors)
      return sendBatch({ pub: m.pub, items, where: m.id })
    }
    if (asGroup) return sendBatch({ pub: m.pub, items: asPairs(args.slice(2)), where: m.id })
    if (key && PAIR_RE.test(key) && args.length > 3) {
      console.error('%s\n\nO todos los argumentos son CLAVE=valor, o es una sola variable.', USAGE)
      process.exit(2)
    }
    const req = op === 'set'
      ? { op: 'dev-set', pub: m.pub, key, value, ...(isPublic === undefined ? {} : { public: isPublic }) }
      : op === 'rm'
        ? { op: 'dev-rm', pub: m.pub, key }
        : { op: 'dev-vis', pub: m.pub, key, public: wantsPublic(value, USAGE) }
    // Solo la visibilidad pide la frase: enseñar un valor obliga a sacarlo.
    const password = op === 'vis' ? await adminPassword() : null
    writeReq('secret-request.json', password ? { ...req, password } : req)
    const d = await signalAndWaitList()
    const keys = (Array.isArray(d.dev) ? d.dev : []).find((x) => x.pub === m.pub)?.keys || []
    const ok = op === 'rm' ? !has(keys, key) : has(keys, key)
    if (!ok) return notApplied(d)
    if (op === 'rm') console.log('Variable borrada: %s/%s', m.id, key)
    else console.log('Variable guardada: %s/%s%s', m.id, key, (keys.find((x) => x.key === key)?.public) ? '   (pública)' : '')
    return
  }

  // Desde un `.env`: el caso real de estrenar un servicio, y el que de una en una
  // reiniciaba al agente una vez por variable.
  if (sub === 'import') {
    const [ns, file] = args
    if (!ns) { console.error(USAGE); process.exit(2) }
    const { items, errors } = parseEnvText(readEnvText(file))
    if (errors.length) return abortEnv(errors)
    return sendBatch({ ns, items, where: ns })
  }

  if (sub === 'set' || sub === 'rm' || sub === 'visibility') {
    const [ns, key, ...valueParts] = args
    const value = valueParts.join(' ')
    // `set <ns> CLAVE=valor CLAVE2=valor2` — varias de una vez, un solo aviso.
    const pairs = sub === 'set' ? asPairs(args.slice(1)) : null
    if (ns && pairs) return sendBatch({ ns, items: pairs, where: ns })
    // Mezclar las dos formas (`K1=v1 CLAVE valor`) no es ninguna de las dos: mejor
    // decirlo que guardar una variable llamada «K1=v1».
    if (sub === 'set' && key && PAIR_RE.test(key) && args.length > 2) {
      console.error('%s\n\nO todos los argumentos son CLAVE=valor, o es una sola variable: set <ns> <CLAVE> <valor>.', USAGE)
      process.exit(2)
    }
    if (!ns || !key || (sub === 'set' && !value)) { console.error(USAGE); process.exit(2) }
    const req = sub === 'set'
      ? { op: 'set', ns, key, value, ...(isPublic === undefined ? {} : { public: isPublic }) }
      : sub === 'rm'
        ? { op: 'rm', ns, key }
        : { op: 'vis', ns, key, public: wantsPublic(value, USAGE) }
    // Solo la visibilidad pide la frase: enseñar un valor obliga a sacarlo.
    const password = sub === 'visibility' ? await adminPassword() : null
    writeReq('secret-request.json', password ? { ...req, password } : req)
    const d = await signalAndWaitList()
    const list = d.ns?.[ns] || []
    const ok = sub === 'rm' ? !has(list, key) : has(list, key)
    if (!ok) return notApplied(d)
    if (sub === 'rm') console.log('Secreto borrado: %s/%s', ns, key)
    else console.log('Secreto guardado: %s/%s%s', ns, key, (list.find((x) => x.key === key)?.public) ? '   (pública)' : '')
    return
  }
  console.error(USAGE); process.exit(2)
}

/** `visibility … public|private` — el único argumento que acepta, y sin adivinar. */
function wantsPublic (word, usage) {
  if (word === 'public') return true
  if (word === 'private') return false
  console.error('%s\n\nvisibility acepta «public» o «private».', usage); process.exit(2)
}

/**
 * Lee una contraseña del terminal SIN eco. Nunca se pasa como argumento: quedaría
 * en `ps` y en el historial de la shell.
 */
function askPassword (prompt) {
  return new Promise((resolve, reject) => {
    // Se lee del TERMINAL, no de la entrada estándar. `secret import` ya usa stdin para
    // el `.env` (`cat .env | dotrino-vault secret import proxy`) y aun así hay que poder
    // escribir la contraseña; lo mismo vale para cualquier tubería.
    // Un terminal: el propio stdin si lo es, o `/dev/tty` abierto aparte.
    /** @type {import('node:tty').ReadStream} */
    let stdin = process.stdin
    let own = null
    if (!stdin.isTTY) {
      try {
        own = fs.openSync('/dev/tty', 'r')
        stdin = new tty.ReadStream(own)
      } catch (_) { return reject(new Error('a terminal is required to type the password')) }
    }
    process.stdout.write(prompt)
    stdin.setRawMode(true); stdin.resume(); stdin.setEncoding('utf8')
    let buf = ''
    const done = (err, val) => {
      try { stdin.setRawMode(false) } catch (_) {}
      stdin.removeListener('data', onData)
      if (own !== null) { try { stdin.destroy() } catch (_) {} } else stdin.pause()
      process.stdout.write('\n')
      err ? reject(err) : resolve(val)
    }
    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\n' || c === '\r' || c === '\u0004') return done(null, buf) // Enter / Ctrl-D
        if (c === '\u0003') return done(new Error('cancelled')) // Ctrl-C
        if (c === '\u007f' || c === '\b') { buf = buf.slice(0, -1); continue } // borrar
        buf += c
      }
    }
    stdin.on('data', onData)
  })
}

/**
 * Manda una orden de perfil/candado al daemon y espera su volcado. La contraseña
 * (si la hay) viaja por un archivo 0600 dentro del dir 0700 del vault, que el
 * daemon borra al leerlo — mismo camino que ya usan los secretos.
 */
async function profileRequest (op, extra = {}) {
  const s = requireDaemon()
  try { fs.rmSync(profilesFile, { force: true }) } catch (_) {}
  writeReq('profile-request.json', { op, ...extra })
  sendSignal(s.pid, 'SIGUSR2')
  for (let i = 0; i < 100; i++) {
    await sleep(100)
    const d = ipcRead(profilesFile, null)
    if (d?.at) return d
  }
  console.error('El daemon no respondió.'); process.exit(1)
}

// ---------------------------------------------------------------------------
// ENTRAR CON USUARIO Y CONTRASEÑA (`docs/temporary-access.md`)
//
// LA CONTRASEÑA NO SALE DE ESTA TERMINAL. Aquí se hace la mitad del cliente de OPAQUE, se
// generan las llaves del aparato y se cierran con la llave que sale de la contraseña; al
// daemon solo le llegan mensajes del protocolo y un paquete que no puede abrir. Por eso el
// alta va en dos viajes y cambiar la contraseña en cuatro, y no en uno: si el daemon
// hiciera la parte del cliente, la contraseña tendría que cruzar hasta él.
// ---------------------------------------------------------------------------

const loginsFile = path.join(dir, 'logins-list.json')
let loginsSeq = 0

/**
 * Un viaje al daemon. La respuesta lleva el `id` de la petición, para no quedarse con la
 * del intento anterior, y se BORRA al leerla: puede traer el paquete de llaves del aparato.
 */
async function loginsRequest (op, extra = {}) {
  const s = requireDaemon()
  try { fs.rmSync(loginsFile, { force: true }) } catch (_) {}
  const id = `${process.pid}-${++loginsSeq}`
  writeReq('logins-request.json', { op, id, ...extra })
  sendSignal(s.pid, 'SIGUSR2')
  for (let i = 0; i < 100; i++) {
    await sleep(100)
    const d = ipcRead(loginsFile, null)
    if (!d?.at || (d.req && d.req !== id)) continue
    try { fs.rmSync(loginsFile, { force: true }) } catch (_) {}
    if (d.ok === false) {
      if (d.code === 'PROFILE_LOCKED') { console.error('Perfil bloqueado. Ábrelo con:  dotrino-vault unlock'); process.exit(1) }
      // `too-many-tries` trae cuánto falta: es el único dato que cambia lo que se hace.
      if (d.code === 'too-many-tries') console.error('Demasiados intentos. Espera %d s, o quita la espera con:  dotrino-vault logins unblock <usuario>', Math.ceil((d.waitMs || 0) / 1000))
      else console.error('%s', d.error)
      process.exit(1)
    }
    return d
  }
  console.error('El daemon no respondió.'); process.exit(1)
}

/**
 * Pide la contraseña dos veces y comprueba que coinciden.
 *
 * El mínimo no es una manía: quien tenga una COPIA DEL DISCO de la bóveda puede probar
 * contraseñas contra el registro de OPAQUE sin límite y sin que nadie se entere
 * (`temporary-access.md` §4). Contra eso lo único que aguanta es la contraseña.
 */
const MIN_PASSWORD = 12
async function askNewPassword (user) {
  const pw = await askPassword(`Contraseña para ${user} (mínimo ${MIN_PASSWORD} caracteres): `)
  if (pw.length < MIN_PASSWORD) {
    console.error('Demasiado corta. Con una copia del disco de esta bóveda se pueden probar contraseñas sin límite, así que lo único que aguanta es su largo.')
    process.exit(2)
  }
  if (await askPassword('Repítela: ') !== pw) { console.error('No coinciden.'); process.exit(2) }
  return pw
}

/**
 * Entrar de verdad, desde aquí: es la única forma de conseguir la llave que abre el paquete.
 *
 * Con la contraseña equivocada quien se entera es ESTA punta, al recibir la respuesta —así
 * funciona OPAQUE, y por eso los intentos se cuentan al empezar—. Se dice y se para: sin la
 * contraseña vieja no hay nada que volver a cerrar.
 */
async function loginHere (opaqueClient, user, password) {
  const start = opaqueClient.loginStart({ password })
  const begun = await loginsRequest('login-begin', { user, request: start.request })
  let fin
  try { fin = opaqueClient.loginFinish({ state: start.state, response: begun.response, password }) }
  catch (e) { console.error('Contraseña incorrecta (o ese usuario no existe).'); process.exit(1) }
  const done = await loginsRequest('login-end', { lid: begun.lid, finalization: fin.finalization, label: 'consola' })
  return { ...done, exportKey: fin.exportKey }
}

const LOGINS_USAGE = `uso: dotrino-vault logins <orden>

  logins [ls]                 los aparatos que se abren con usuario y contraseña
  logins add <usuario> [nombre del equipo] [±permiso …]
                              permisos como en «caps» (+approve, -store, +unattended…).
                              Sin decir nada: sign, read y store
  logins passwd <usuario>     cambia la contraseña (cierra lo que estuviera abierto)
  logins close <usuario> [sid]  cierra una sesión abierta (sin sid, todas)
  logins unblock <usuario>    quita la espera de los intentos fallidos
  logins rm <usuario>         lo quita y saca su llave del acta`

async function cmdLogins (rest) {
  const [sub, ...args] = rest
  const user = args[0]
  const needUser = () => { if (!user) { console.error(LOGINS_USAGE); process.exit(2) } return user }

  switch (sub || 'ls') {
    case 'ls': {
      const { logins, fingerprint } = await loginsRequest('list')
      if (!logins.length) {
        console.log('No hay ningún inicio de sesión con contraseña.')
        console.log('Crea uno con:  dotrino-vault logins add <usuario>')
        return
      }
      const { loginAddress } = await import('../lib/src/passwordLogins.js')
      console.log('Inicios de sesión con contraseña: %d', logins.length)
      for (const l of logins) {
        const wait = l.blockedUntil > Date.now() ? `  ${R}espera ${Math.ceil((l.blockedUntil - Date.now()) / 1000)} s${Z}` : ''
        console.log('  · %s%s%s  %s%s  creado %s%s', B, loginAddress(l.user, fingerprint), Z, l.deviceId || '????-????',
          l.label ? '  «' + l.label + '»' : '', shortDate(l.createdAt), wait)
        for (const s of l.sessions || []) {
          console.log('      %sabierto%s %s  %s  usado %s', D, Z, s.sid.slice(0, 8), s.label || '(sin nombre)', shortDate(s.lastUsedAt))
        }
      }
      console.log('\nCerrar una sesión:  dotrino-vault logins close <usuario> [sid]')
      return
    }
    case 'add': {
      needUser()
      // `±permiso` se lee con las MISMAS palabras que `caps <ID> ±permiso`, sobre los de
      // siempre (sign, read, store); lo demás es el nombre del equipo. Antes el texto de
      // ayuda lo anunciaba y aquí se juntaba todo como nombre.
      const caps = new Set(['sign', 'read', 'store'])
      const name = []
      for (const a of args.slice(1)) {
        if (a[0] !== '+' && a[0] !== '-') { name.push(a); continue }
        const cap = CAP_BY_WORD[a.slice(1).toLowerCase()]
        if (!cap) { console.error('permiso no reconocido: %s  (±%s)', a, CAP_WORDS.join(' | ')); process.exit(2) }
        if (a[0] === '+') caps.add(cap); else caps.delete(cap)
      }
      const label = name.join(' ').trim() || 'equipo prestado'
      const { createPasswordLogin } = await import('../lib/src/passwordLogins.js')
      const password = await askNewPassword(user)
      const r = await createPasswordLogin({
        user, password, label, caps: [...caps],
        begin: (req) => loginsRequest('register-begin', req),
        finish: (req) => loginsRequest('register-finish', req)
      })
      const { loginAddress } = await import('../lib/src/passwordLogins.js')
      console.log('\nListo. Se entra con esta dirección y esa contraseña:')
      console.log('  %s%s%s', B, loginAddress(user, r.fingerprint), Z)
      console.log('  aparato : %s  «%s»', r.deviceId, label)
      console.log('  permisos: %s', (r.caps || []).join(', ') || '(ninguno)')
      console.log('\nLa dirección no es secreta: dice DÓNDE está tu cuenta, no quién eres.')
      return
    }
    // CAMBIAR LA CONTRASEÑA ES ABRIR Y VOLVER A CERRAR. El aparato, su llave y su
    // certificado siguen siendo los mismos: lo único que cambia es con qué se abre el
    // paquete. Por eso hace falta la vieja — sin ella no hay nada que volver a cerrar.
    case 'passwd': {
      needUser()
      const { client: opaqueClient } = await import('@dotrino/opaque')
      const { sealDeviceKeys, openDeviceKeys } = await import('../lib/src/passwordLogins.js')
      const old = await askPassword(`Contraseña ACTUAL de ${user}: `)
      const entered = await loginHere(opaqueClient, user, old)
      const keys = await openDeviceKeys(entered.exportKey, entered.blob)

      const password = await askNewPassword(user)
      const start = opaqueClient.registrationStart({ password })
      const begun = await loginsRequest('register-begin', { user, request: start.request, replace: true })
      const fin = opaqueClient.registrationFinish({ state: start.state, response: begun.response, password })
      await loginsRequest('register-finish', {
        user, upload: fin.upload, blob: await sealDeviceKeys(fin.exportKey, keys), replace: true
      })
      console.log('Listo: %s entra con la contraseña nueva, y lo que estuviera abierto se cerró.', user)
      return
    }
    case 'close': {
      needUser()
      const sid = args[1]
      if (sid) {
        const r = await loginsRequest('close', { user, sid })
        console.log(r.ok ? `Sesión cerrada: ${sid}` : 'Esa sesión ya no estaba abierta.')
        return
      }
      const { logins } = await loginsRequest('list')
      const row = logins.find((x) => x.user === user)
      if (!row) { console.error('No hay ningún inicio de sesión con ese usuario. Míralos con: dotrino-vault logins'); process.exit(1) }
      const opened = row.sessions || []
      if (!opened.length) { console.log('No tiene ninguna sesión abierta.'); return }
      for (const s of opened) await loginsRequest('close', { user, sid: s.sid })
      console.log('Cerradas %d sesión(es) de %s. Para entrar otra vez hace falta la contraseña.', opened.length, user)
      return
    }
    case 'unblock': {
      needUser()
      await loginsRequest('unblock', { user })
      console.log('Listo: %s puede volver a intentarlo. La contraseña no cambió.', user)
      return
    }
    case 'rm': {
      needUser()
      const r = await loginsRequest('rm', { user })
      if (!r.ok) { console.error('No hay ningún inicio de sesión con ese usuario. Míralos con: dotrino-vault logins'); process.exit(1) }
      console.log('Quitado %s (aparato %s). Su llave sale del acta y se autoborrará al reconectar.', user, r.deviceId || '????-????')
      return
    }
    default:
      console.error(LOGINS_USAGE); process.exit(2)
  }
}

/**
 * `dotrino-vault update` — TRAER LA VERSIÓN NUEVA, cuando lo escribe una persona.
 *
 * Con la INSTALACIÓN DE USUARIO (`~/.local/share/dotrino/bin`) el daemon ya se actualiza
 * solo: pide permiso a un aparato con `aprueba` (el teléfono, un navegador…) si lo hay y,
 * si no hay ninguno, no hace falta
 * (dueño, 2026-09-24). Esto es lo mismo a mano, sin esperar al aviso del día. Con el
 * paquete del sistema (`.deb` o `.rpm`) el binario es de root y aquí solo se verifica y se dice el `sudo`.
 *
 * Lo que se baja SE VERIFICA contra la atestación de sigstore antes de tocar el disco, y
 * si no se puede verificar NO SE INSTALA. Que la URL sea la correcta no prueba nada.
 *
 * Instalar no reinicia nada a mano: el daemon vigila su propio binario y, al cambiar, se
 * va para que systemd lo levante con el nuevo (`src/selfupdate.js`).
 */
/**
 * ESPERA A QUE EL SERVICIO CORRA LA VERSIÓN INSTALADA, y lo dice. El servicio se reinicia
 * solo cuando ve el binario nuevo (`selfupdate.js`), pero espera a verlo quieto dos minutos
 * seguidos: decir «se reinicia solo, compruébalo con status» y que `status` contestara un
 * minuto después «reinicia para actualizarlo» era mandar a hacer a mano lo que ya iba a pasar.
 */
async function waitForService (version, { timeoutMs = 4 * 60_000 } = {}) {
  const s0 = ipcRead(stateFile, null)
  if (!s0 || !alive(s0.pid)) {
    console.log('El servicio no está corriendo: arráncalo y ya será la %s.  %s', version, START_HINT)
    return false
  }
  process.stdout.write('El servicio la arranca solo en uno o dos minutos. Esperando… ')
  const t0 = Date.now()
  while (Date.now() - t0 < timeoutMs) {
    const s = ipcRead(stateFile, null)
    if (s?.version === version && alive(s.pid)) { console.log('✓ ya corre la %s', version); return true }
    await sleep(3000)
  }
  console.log('')
  console.error('El servicio sigue sin correr la %s después de %d min. Reinícialo:  %s', version, Math.round(timeoutMs / 60000), RESTART_HINT)
  return false
}

/**
 * DEJA DICHO QUE SE INSTALÓ una versión nueva, para que el servicio se lo cuente a quien
 * aprueba cuando arranque con ella (`anunciarActualizacion` en daemon.js). Es el mismo
 * marcador que deja el servicio cuando se actualiza solo. Si no se puede escribir se dice:
 * la actualización está hecha, lo que se pierde es el aviso.
 */
async function noteUpdated (to) {
  try { (await import('./update.js')).noteUpdated(dir, { from: readState().version || VERSION, to }) } catch (e) {
    console.error('No se pudo dejar el aviso de actualización para tus aprobadores: %s', e.message)
  }
}

async function cmdUpdate (args = []) {
  // PEDIR PERMISO PARA ACTUALIZARSE es un ajuste, apagado por defecto. Se guarda aquí y el
  // servicio lo lee la próxima vez que mire si hay versión nueva: no hace falta reiniciarlo.
  const iAp = args.indexOf('--approval')
  if (iAp !== -1) {
    const { readSettings, writeSettings } = await import('./settings.js')
    const v = args[iAp + 1]
    if (v === 'on' || v === 'off') writeSettings(dir, { updateApproval: v === 'on' })
    else if (v !== undefined) { console.error('uso: dotrino-vault update --approval [on|off]'); process.exit(2) }
    console.log(readSettings(dir).updateApproval
      ? 'Esta bóveda pide aprobación antes de actualizarse (a los aparatos con «approve» de cualquiera de sus perfiles).'
      : 'Esta bóveda se actualiza sola, sin pedir aprobación.')
    return
  }
  const { latestRelease, assetFor, download, verifyArtifact, isNewer, isUserInstall, installUserRelease, installKind, installRelease } = await import('./update.js')
  const lookOnly = args.includes('--check')

  process.stdout.write('Mirando qué hay publicado… ')
  const r = await latestRelease()
  if (r.ok === false) {
    console.log('')
    console.error('No se pudo mirar (%s). No es que estés al día: es que no se sabe.', r.reason)
    process.exit(1)
  }
  console.log('%s', r.version)

  if (!isNewer(r.version, VERSION)) {
    console.log('Estás al día (%s).', VERSION)
    return
  }
  console.log('%sHay %s y esta es la %s.%s', B, r.version, VERSION, Z)
  if (lookOnly) { console.log('Tráela con:  dotrino-vault update'); return }

  // WINDOWS Y macOS: el instalador nuevo (Windows) o la app entera (macOS), verificados.
  const kind = installKind()
  if (kind === 'inno' || kind === 'app') {
    process.stdout.write('Bajando y comprobando la firma… ')
    const res = await installRelease(r, { kind })
    if (res.ok === false) {
      console.log('')
      console.error('%sNO se instala nada.%s %s', R, Z, res.reason)
      if (res.file) console.error('El archivo quedó en %s, sin tocar nada.', res.file)
      process.exit(1)
    }
    console.log('firmada por el release de %s ✓', 'imdotrino/dotrino-vault')
    await noteUpdated(res.version)
    if (kind === 'inno') {
      // El instalador cierra la bóveda (y este mismo comando: es el mismo .exe), la cambia y
      // la vuelve a arrancar. Aquí no queda nada que esperar.
      console.log('Instalando la %s: la bóveda se cierra un momento y vuelve sola.', res.version)
      return
    }
    // macOS: la app nueva ya está en su sitio; falta reiniciar la que corre.
    const s = ipcRead(stateFile, null)
    if (s && alive(s.pid)) {
      const { restartDaemonService } = await import('./service.js')
      try { await restartDaemonService({ pid: s.pid, alive: () => alive(s.pid) }) } catch (e) {
        console.error('Instalada, pero no se pudo reiniciar: %s', e.message)
        process.exit(1)
      }
      await waitForService(res.version)
    } else console.log('Instalada la %s.', res.version)
    return
  }

  // Instalación de usuario: se verifica y se instala aquí mismo, sin sudo.
  if (isUserInstall()) {
    process.stdout.write('Bajando y comprobando la firma… ')
    const res = await installUserRelease(r)
    if (res.ok === false) {
      console.log('')
      console.error('%sNO se instala nada.%s %s', R, Z, res.reason)
      if (res.file) console.error('El archivo quedó en %s, sin tocar nada.', res.file)
      process.exit(1)
    }
    console.log('firmada por el release de %s ✓', 'imdotrino/dotrino-vault')
    console.log('Instalada la %s.', res.version)
    await noteUpdated(res.version)
    if (args.includes('--no-wait')) return
    // AL TERMINAR SE OFRECE REINICIAR (dueño, 2026-10-13). El servicio se reinicia solo al
    // ver el binario nuevo, pero espera a verlo quieto dos minutos: quien está delante puede
    // no querer esperar. Solo se pregunta con alguien delante y con systemd; si no, se espera.
    const s = ipcRead(stateFile, null)
    if (s && alive(s.pid) && s.version !== res.version && process.stdin.isTTY && process.platform === 'linux' && !IN_DOCKER) {
      const resp = (await askText('¿Reiniciar la bóveda ahora para usarla? Cierra las bóvedas abiertas. [s/N] ')).trim().toLowerCase()
      if (resp === 's' || resp === 'y') {
        try { execFileSync('systemctl', ['--user', 'restart', 'dotrino-vault'], { stdio: 'inherit' }) } catch (e) {
          console.error('No se pudo reiniciar: %s', e.message)
          console.error('Hazlo a mano:  %s', RESTART_HINT)
          process.exit(1)
        }
      }
    }
    await waitForService(res.version)
    return
  }

  const pick = assetFor(r.assets)
  if (pick.ok === false) { console.error('%s', pick.reason); process.exit(1) }

  process.stdout.write(`Bajando ${pick.asset.name}… `)
  let file
  try { file = await download(pick.asset) } catch (e) { console.log(''); console.error('%s', e.message); process.exit(1) }
  console.log('listo')

  process.stdout.write('Comprobando la firma… ')
  const v = await verifyArtifact(file)
  if (v.ok === false) {
    console.log('')
    console.error('%sNO se instala nada.%s %s', R, Z, v.reason)
    console.error('El archivo quedó en %s, sin tocar el sistema.', file)
    process.exit(1)
  }
  console.log('firmada por el release de %s ✓', 'imdotrino/dotrino-vault')

  if (pick.kind === 'deb' || pick.kind === 'rpm') {
    const cmd = pick.kind === 'deb' ? ['dpkg', '-i'] : ['rpm', '-U']
    if (typeof process.getuid === 'function' && process.getuid() === 0) {
      execFileSync(cmd[0], [cmd[1], file], { stdio: 'inherit' })
    } else {
      // No se pide sudo por dentro: que la contraseña la escriba quien la escribe, en su
      // terminal y viendo qué comando la pide.
      console.log('\nYa verificada. Instálala con:')
      console.log('  %ssudo %s %s%s', B, cmd.join(' '), file, Z)
      console.log('\nEl servicio se reinicia solo al cambiar el binario.')
      return
    }
  } else {
    console.log('\nYa verificada. Descomprímela y reemplaza el binario:')
    console.log('  %star xzf %s -C /tmp && sudo install -m0755 /tmp/dotrino-vault-%s-linux-x64/dotrino-vault{,d} /usr/bin/%s',
      B, file, r.version, Z)
    return
  }
  await noteUpdated(r.version)
  console.log('Listo. El servicio se reinicia solo; compruébalo con:  dotrino-vault status')
}

function reportProfiles (d) {
  if (d.error) {
    // Los dos rechazos del candado se dicen con palabras y con el dato que hace falta; el
    // resto se reenvía tal cual (son diagnósticos del servicio).
    if (d.code === 'WRONG_PASSWORD') console.error('Contraseña incorrecta%s.', d.tries ? ` — van ${d.tries} intentos fallidos` : '')
    else if (d.code === 'TOO_MANY_TRIES') console.error('Demasiados intentos: espera %s s antes de volver a probar.', d.waitSec || '?')
    else if (d.code === 'NEEDS_SECURITY_KEY') console.error('Este perfil no se abre solo con contraseña: enchufa su llave de seguridad.')
    else if (d.code === 'NEEDS_PASSWORD') console.error('Esa llave pide también la contraseña.')
    else if (d.code === 'PASSWORD_TOO_SHORT') console.error('La contraseña necesita al menos %s caracteres: usa varias palabras al azar.', d.min || 12)
    else if (d.code === 'MASTER_SEALED_ELSEWHERE') {
      console.error('La llave maestra de este perfil quedó cerrada con una contraseña ANTERIOR (al quitarla, una versión vieja no la volvió a cerrar).')
      console.error('Pon esa misma contraseña para recuperarla:  dotrino-vault profile password')
    }
    else console.error('%s', d.error)
    process.exit(1)
  }
  if (d.done) console.log('%s', d.done)
  return d
}

async function cmdProfile (rest) {
  const [sub, ...rawArgs] = rest
  // `--kms <archivo>` se saca ANTES de armar el nombre: el nombre se compone juntando
  // los argumentos sueltos, así que si no se quita acabaría llamándose «midevault --kms
  // cfg.json».
  const kmsAt = rawArgs.indexOf('--kms')
  const kmsFile = kmsAt !== -1 ? rawArgs[kmsAt + 1] : null
  const args = kmsAt !== -1 ? rawArgs.filter((_, i) => i !== kmsAt && i !== kmsAt + 1) : rawArgs
  // Las banderas de la llave tampoco son parte del nombre (`profile add trabajo --key`).
  const KEY_FLAGS = ['--key', '--no-touch', '--with-password']
  const name = args.filter((a) => !KEY_FLAGS.includes(a)).join(' ').trim()
  switch (sub || 'ls') {
    case 'ls': {
      const d = await profileRequest('list')
      console.log('Perfiles del vault: %d', d.profiles.length)
      for (const p of d.profiles) console.log('  %s %s', p.current ? '*' : ' ', describeProfile(p))
      console.log('\nEl * es el perfil activo (el destino por defecto). Todos atienden a sus dispositivos a la vez.')
      console.log('Apunta un comando a otro:  dotrino-vault <comando> --profile <id|nombre>')
      return
    }
    case 'add': {
      if (!name) { console.error('uso: dotrino-vault profile add <nombre> [--kms <config.json>] [--key [--no-touch] [--with-password]]'); process.exit(2) }
      // NACER con el KMS es la única forma de que la maestra no haya existido nunca bajo
      // la clave de esta máquina. Migrar después no da lo mismo y no se ofrece como si
      // lo diera (ver el freno de `atrest rekey`).
      let kek = null
      if (kmsAt !== -1) {
        if (!kmsFile || kmsFile.startsWith('-')) { console.error('uso: --kms <config.json>'); process.exit(2) }
        try { kek = JSON.parse(fs.readFileSync(kmsFile, 'utf8')) } catch (e) {
          console.error('No se pudo leer %s: %s', kmsFile, e.message); process.exit(2)
        }
        // Probar aquí ANTES de mandar la orden: si el KMS no responde, mejor enterarse
        // sin haber creado nada.
        try { probeKek(dataDir(), kek) } catch (e) {
          console.error('El KMS no respondió (%s): %s', e.code || 'error', e.message)
          console.error('No se creó ningún perfil.'); process.exit(1)
        }
      }
      const created = reportProfiles(await profileRequest('add', { name, ...(kek ? { kek } : {}) }))
      // CON LA LLAVE DESDE EL PRINCIPIO: el perfil nace sin candado y se le pone la puerta en
      // el acto, así que su maestra solo pasa un instante bajo la llave de la máquina.
      if (args.includes('--key')) {
        PROFILE = created.id
        console.log('')
        await cmdProfileKey(['add', ...args.filter((a) => a === '--no-touch' || a === '--with-password')])
      }
      console.log('Conecta un dispositivo a este perfil:  dotrino-vault pair --profile "%s"', name)
      return
    }
    case 'rename': {
      if (!name) { console.error('uso: dotrino-vault profile rename <nombre nuevo>   (usa --profile para elegir cuál)'); process.exit(2) }
      reportProfiles(await profileRequest('rename', { name }))
      return
    }
    case 'use': {
      const ref = name || PROFILE
      if (!ref) { console.error('uso: dotrino-vault profile use <id|nombre>'); process.exit(2) }
      reportProfiles(await profileRequest('use', { profile: ref }))
      return
    }
    case 'rm': {
      const ref = name || PROFILE
      if (!ref) { console.error('uso: dotrino-vault profile rm <id|nombre>'); process.exit(2) }
      const d = await profileRequest('list')
      const p = d.profiles.find((x) => x.id === ref || (x.name || '').toLowerCase() === ref.toLowerCase())
      if (!p) { console.error('el perfil no existe: %s', ref); process.exit(1) }
      console.log('\n%s%sEsto BORRA la identidad del perfil "%s" y todos sus datos.%s', R, B, p.name || p.id, Z)
      console.log('%s  Es irreversible: se pierde su clave, y sus dispositivos dejan de funcionar.%s', R, Z)
      const typed = await askText(`\nEscribe el nombre del perfil para confirmar (${p.name || p.id}): `)
      if (typed.trim() !== (p.name || p.id)) { console.log('Cancelado (no coincide).'); return }
      reportProfiles(await profileRequest('rm', { profile: p.id }))
      return
    }
    case 'password': {
      const action = args[0]
      // QUITARLA pide la actual, y no por trámite: con ella se abre la copia maestra de
      // los secretos para volver a cerrarla con la llave de esta máquina. Sin ese paso,
      // quitar la contraseña dejaría las variables privadas ilegibles para siempre.
      if (action === 'rm') {
        console.log('Al quitarla, las variables privadas pasan a abrirse con la llave de ESTA')
        console.log('máquina: siguen cifradas en el disco, pero su material vive en ese mismo')
        console.log('disco, así que una copia del disco las abre. Los aparatos no se enteran.')
        const cur = await askPassword('\nContraseña actual: ')
        if (!cur) { console.error('Cancelado.'); process.exit(1) }
        reportProfiles(await profileRequest('password-rm', { password: cur }))
        return
      }
      if (action && action !== 'set') { console.error('uso: dotrino-vault profile password [set|rm]'); process.exit(2) }
      console.log('La contraseña se pide para EDITAR el perfil y para escribir variables')
      console.log('privadas. Tus dispositivos siguen funcionando (firmando, leyendo y')
      console.log('recibiendo su configuración) aunque el perfil esté bloqueado.')
      // Si ya hay una, hace falta para poder abrir la copia maestra y re-sellarla. El
      // camino recomendado para CAMBIARLA es quitarla y ponerla: así cada paso pide
      // solo lo que necesita.
      const actual = await askPassword('\nContraseña actual (vacío si no tiene): ')
      // Se pide una FRASE, y se dice cómo sacarla, porque lo que da fuerza es la
      // longitud y que no la elija un humano: un modismo tiene la entropía de un
      // modismo, no la de su longitud. Desde el sellado, esta frase es lo único que
      // separa una copia del disco de las variables privadas.
      console.log('\nUsa VARIAS PALABRAS AL AZAR (mínimo 12 caracteres). Para que las elija')
      console.log('la máquina y no tú:')
      console.log("  grep -x '[a-z]\\{4,8\\}' /usr/share/dict/words | shuf -n5 | paste -sd-")
      const pwd = await askPassword('\nContraseña nueva: ')
      const again = await askPassword('Repítela: ')
      if (pwd !== again) { console.error('Las contraseñas no coinciden.'); process.exit(1) }
      reportProfiles(await profileRequest('password-set', { password: pwd, current: actual || undefined }))
      return
    }
    case 'key': return cmdProfileKey(args)
    // LA CONTRASEÑA DEL ADMIN. Otra, distinta, que solo sirve desde el admin remoto — aquí
    // no abre nada. Pantalla administrativa: dice qué hace y qué no, y ya (§5.1).
    case 'admin-password': {
      const action = args[0]
      if (action === 'rm') {
        reportProfiles(await profileRequest('admin-password-rm', {}))
        return
      }
      if (action && action !== 'set') { console.error('uso: dotrino-vault profile admin-password [set|rm]'); process.exit(2) }
      // Ponerla exige la llave del perfil en memoria: se mira ANTES de pedirla, para no
      // hacer teclear dos veces una contraseña que luego no se puede guardar.
      const p = await targetProfile()
      if (!p) { console.error('el perfil no existe: %s', PROFILE); process.exit(1) }
      if (p.locked) { console.error('El perfil está bloqueado. Ábrelo primero:  dotrino-vault unlock'); process.exit(1) }
      console.log('Una contraseña APARTE, para abrir la bóveda desde el admin remoto.')
      console.log('Aquí no abre nada: tecleada en esta máquina no vale. Y para usarla hace')
      console.log('falta además un aparato tuyo que administre — la contraseña sola no basta.')
      const pwd = await askPassword('\nContraseña del admin: ')
      if (!pwd) { console.error('Cancelado.'); process.exit(1) }
      const again = await askPassword('Repítela: ')
      if (pwd !== again) { console.error('Las contraseñas no coinciden.'); process.exit(1) }
      reportProfiles(await profileRequest('admin-password-set', { password: pwd }))
      return
    }
    default:
      console.error('uso: dotrino-vault profile {ls|add|rename|use|rm|password|key|admin-password}'); process.exit(2)
  }
}

/** Lee una línea del terminal (con eco): confirmaciones. */
function askText (prompt) {
  return new Promise((resolve) => {
    process.stdout.write(prompt)
    process.stdin.resume(); process.stdin.setEncoding('utf8')
    process.stdin.once('data', (d) => { process.stdin.pause(); resolve(String(d).replace(/\n$/, '')) })
  })
}

/** La entrada del perfil al que apunta la orden: el de `--profile`, o el activo. */
async function targetProfile () {
  const d = await profileRequest('list')
  const all = d.profiles || []
  if (!PROFILE) return all.find((p) => p.current) || null
  const n = String(PROFILE).toLowerCase()
  return all.find((p) => p.id === PROFILE) || all.find((p) => (p.name || '').toLowerCase() === n) ||
    all.find((p) => p.id.toLowerCase().startsWith(n)) || null
}

const hwDoors = hw.hardwareDoors
const b64s = (u8) => Buffer.from(u8).toString('base64')

/** Los fallos de la llave, en palabras de quien la tiene en la mano. */
function hwReason (e) {
  switch (e.code) {
    case 'HWKEY_TOOLS_MISSING': return `falta ${e.tool} (instala el paquete ${e.pkg})`
    case 'HWKEY_NO_DEVICE': return 'no hay ninguna llave enchufada'
    case 'HWKEY_NOT_TOUCHED': return 'no se tocó la llave a tiempo'
    case 'HWKEY_WRONG_KEY': return 'esta llave no es la de este perfil'
    case 'HWKEY_WRONG_PIN': return 'el PIN de la llave no es ese'
    case 'HWKEY_PIN_BLOCKED': return 'el PIN de la llave está bloqueado'
    case 'HWKEY_SLOT_BUSY': return 'la ranura 2 de la llave ya está programada'
    default: return e.message
  }
}

async function cmdUnlock (args = []) {
  const p = await targetProfile()
  const doors = hwDoors(p)
  const hasPassword = (p?.doors || []).some((d) => d.kind === 'password')
  let creds = null
  // CON LA LLAVE si el perfil tiene una y está enchufada; `--password` se la salta.
  if (doors.length && !args.includes('--password')) {
    try { creds = await hw.secretForDoors(doors, { onTouch: () => console.log('Toca la llave de seguridad…') }) } catch (e) { console.error('La llave de seguridad no abrió el perfil: %s.', hwReason(e)) }
    if (!creds && !hasPassword) {
      console.error('Este perfil se abre con su llave de seguridad. Enchúfala y vuelve a intentarlo.')
      process.exit(1)
    }
  }
  const password = !creds || creds.withPassword
    ? await askPassword(creds ? 'Contraseña (esta llave pide también la contraseña): ' : 'Contraseña del perfil: ')
    : null
  // El daemon devuelve cuánto aguanta abierto: se dice AQUÍ, al abrirlo, que es cuando
  // sirve de algo. Encontrárselo cerrado sin haberlo leído nunca parece una avería.
  const out = await profileRequest('unlock', { password, ...(creds ? { door: creds.door, secret: b64s(creds.secret) } : {}) })
  if (creds) creds.secret.fill(0)
  reportProfiles(out)
  const min = Math.max(1, Math.round((out?.autoLockMs || 5 * 60 * 1000) / 60000))
  console.log(`Ya puedes editar el perfil. Se vuelve a bloquear solo tras ${min} min sin usarse` +
    ' (o al reiniciar el servicio, o con: dotrino-vault lock).')
}

/**
 * Da de alta la llave como puerta: la credencial FIDO2 (dos toques) o la ranura 2 programada
 * para reto-respuesta sin toque. Devuelve lo que el daemon necesita para sellar la puerta.
 */
async function enrollHwKey ({ noTouch = false, label = '', overwrite = false } = {}) {
  if (noTouch) {
    const serial = await hw.ykSerial()
    if (!serial) throw Object.assign(new Error('no key'), { code: 'HWKEY_NO_DEVICE' })
    if (!overwrite && await hw.ykSlot2Busy()) {
      console.error('La ranura 2 de la YubiKey %s ya está programada. Programarla otra vez BORRA lo que tenga.', serial)
      console.error('Si estás seguro:  dotrino-vault profile key add --no-touch --overwrite-slot')
      process.exit(1)
    }
    console.log('Programando la ranura 2 de la YubiKey %s: reto-respuesta, sin toque…', serial)
    await hw.ykProgramSlot2({ overwrite })
    const challenge = hw.newChallenge()
    const secret = await hw.ykChallenge({ challenge })
    return { kind: 'chalresp', challenge, serial, secret, label: label || `YubiKey ${serial}` }
  }
  console.log('Toca la llave de seguridad (1 de 2)…')
  const { credId, device } = await hw.fido2MakeCredential({ label: label || 'dotrino-vault' })
  const hsalt = hw.newHsalt()
  console.log('Toca la llave otra vez (2 de 2)…')
  const secret = await hw.fido2Secret({ credId, hsalt })
  return { kind: 'fido2', credId, hsalt, secret, label: label || device || 'llave de seguridad' }
}

/** `profile key add|ls|rm`: las llaves de seguridad con que se abre el perfil. */
async function cmdProfileKey (args) {
  const [action = 'ls', ...rest] = args
  const flag = (f) => rest.includes(f)
  const at = rest.indexOf('--label')
  const label = at !== -1 ? (rest[at + 1] || '') : ''
  const p = await targetProfile()
  if (!p) { console.error('el perfil no existe: %s', PROFILE); process.exit(1) }
  if (action === 'ls') {
    console.log('%s se abre con: %s', p.name || p.id, p.protected ? doorsSummary(p) : 'nada (sin contraseña)')
    for (const d of hwDoors(p)) {
      console.log('  %s  %s  %s%s', d.id, doorName(d), d.label || '', d.createdAt ? `  (${new Date(d.createdAt).toISOString().slice(0, 10)})` : '')
    }
    return
  }
  if (action === 'rm') {
    if (!rest[0]) { console.error('uso: dotrino-vault profile key rm <id>   (los ids salen en: profile key ls)'); process.exit(2) }
    reportProfiles(await profileRequest('door-rm', { door: rest[0] }))
    return
  }
  if (action !== 'add') { console.error('uso: dotrino-vault profile key {ls|add|rm}'); process.exit(2) }
  if (p.locked) { console.error('El perfil está bloqueado. Ábrelo primero:  dotrino-vault unlock'); process.exit(1) }
  let spec
  try { spec = await enrollHwKey({ noTouch: flag('--no-touch'), label, overwrite: flag('--overwrite-slot') }) } catch (e) {
    console.error('No se pudo dar de alta la llave: %s.', hwReason(e)); process.exit(1)
  }
  if (flag('--with-password')) {
    console.log('\nEsta llave abrirá el perfil SOLO junto con una contraseña (mínimo 12 caracteres).')
    const pwd = await askPassword('Contraseña para esta llave: ')
    if (pwd !== await askPassword('Repítela: ')) { console.error('Las contraseñas no coinciden.'); process.exit(1) }
    spec.password = pwd
  }
  const out = await profileRequest('door-add', { spec: { ...spec, secret: b64s(spec.secret) } })
  spec.secret.fill(0)
  reportProfiles(out)
  const has = (out.profiles || []).find((x) => x.id === p.id)
  if (has) console.log('Ahora se abre con: %s', doorsSummary(has))
  if (spec.kind === 'chalresp') console.log('Sin toque: con la llave enchufada, cualquier programa de esta máquina puede abrirlo. Desenchúfala cuando no la uses.')
  console.log('Registra una segunda llave de repuesto, o deja también una contraseña: perder la única puerta es perder el perfil.')
}

async function cmdLock () {
  reportProfiles(await profileRequest('lock'))
}

function cmdLogs () {
  try { process.stdout.write(execFileSync('journalctl', ['--user', '-u', 'dotrino-vault', '-n', '40', '--no-pager'], { encoding: 'utf8' })) }
  catch { console.error('No se pudieron leer los logs. Prueba:  journalctl --user -u dotrino-vault -f') }
}

// Import dinámico: así `dotrino-vault status` (el caso común) no carga la TUI.
/**
 * `service start | autostart [on|off]`: arrancar el daemon y dejarlo arrancando al iniciar
 * sesión, en los tres sistemas (`src/service.js`). En Linux es la unidad de systemd; en
 * Windows una entrada de inicio de sesión; en macOS un LaunchAgent.
 */
async function cmdService (rest) {
  const sv = await import('./service.js')
  const [sub, val] = rest
  if (sub === 'start') {
    // `readState()` sale si no hay state.json, y sin state.json es justo cuando hay que arrancar.
    const s = ipcRead(stateFile, null)
    if (s && alive(s.pid)) { console.log('ya está corriendo (pid ' + s.pid + ')'); return }
    const r = await sv.startDaemonService()
    if (!r.ok) { console.error('no se pudo arrancar: ' + r.err); process.exit(1) }
    console.log('arrancado · registro: ' + sv.daemonLogFile())
    return
  }
  if (sub === 'autostart') {
    if (val === 'on' || val === 'off') {
      const r = val === 'on' ? await sv.enableAutostart() : await sv.disableAutostart()
      if (!r.ok) { console.error('no se pudo: ' + r.err); process.exit(1) }
    } else if (val !== undefined) { console.error('uso: dotrino-vault service autostart [on|off]'); process.exit(2) }
    const st = await sv.autostartStatus()
    console.log('arranca al iniciar sesión: ' + (st.on === null ? 'no se sabe en este sistema' : st.on ? 'sí' : 'no') + (st.how !== 'none' ? ` (${st.how})` : ''))
    return
  }
  console.error('uso: dotrino-vault service start | autostart [on|off]')
  process.exit(2)
}

async function cmdTui () {
  if (!process.stdout.isTTY) { console.error('la TUI necesita un terminal interactivo (TTY).'); process.exit(2) }
  const { runTui } = await import('./tui/app.js')
  await runTui()
}

// ---------------------------------------------------------------------------
// EL RESPALDO (`docs/respaldo.md`): un archivo cifrado con una contraseña propia con los
// valores de los cajones y las contraseñas. Las llaves no van: son de cada aparato.
//
// Las dos puntas son de bóveda ABIERTA. El archivo lo cierra el daemon, así que lo que
// llega aquí ya va cifrado; y al importar, lo que se enseña son nombres y estados.
// ---------------------------------------------------------------------------

const DEVICE_ID_RE = /^[0-9A-F]{4}-[0-9A-F]{4}$/i

/** Cómo se llama un cajón para quien lee. */
function drawerName (owner, device) {
  if (owner === 'passwords') return 'contraseñas'
  if (owner === 'ns:@me') return '@me (tu perfil)'
  if (owner.startsWith('ns:')) return owner.slice(3)
  const d = device || {}
  return `aparato ${d.id || pubkeyId(owner.slice(4))}${d.label ? ' (' + d.label + ')' : ''}`
}

/**
 * De lo que escribe quien usa el comando al nombre del cajón. `devices`: `[{id, owner}]`
 * para traducir un ID de aparato. Lo que no se reconoce se queda como está y lo rechaza
 * la bóveda con su nombre (`NO_SUCH_DRAWER`), en vez de adivinar.
 */
function drawerArg (word, devices = []) {
  const w = String(word)
  if (/^(contrase(n|ñ)as|passwords)$/i.test(w)) return 'passwords'
  if (w === '@me' || w === 'perfil' || w === 'ns:@me') return 'ns:@me'
  if (w.startsWith('ns:') || w.startsWith('dev:')) return w
  if (DEVICE_ID_RE.test(w)) return devices.find((d) => d.id === w.toUpperCase())?.owner || `dev:?${w.toUpperCase()}`
  return 'ns:' + w
}

/** Una orden de respaldo al daemon: la misma pieza que usa la TUI (`vaultControl.js`). */
function backupRequest (req) {
  requireDaemon()
  return vc.backupOp(req, PROFILE || undefined)
}

function backupFail (e) {
  const msg = {
    VAULT_LOCKED: 'La bóveda está cerrada. Ábrela con:  dotrino-vault unlock',
    WRONG_PASSWORD: 'Esa contraseña no abre este respaldo.',
    NOT_A_BACKUP: 'Ese archivo no es un respaldo de la bóveda.',
    BACKUP_CORRUPT: 'El respaldo está dañado: no se puede leer.',
    WEAK_PASSWORD: 'La contraseña del respaldo tiene que tener al menos 12 caracteres.',
    NO_SUCH_DRAWER: `No existe ese cajón: ${(e.missing || []).join(', ')}. Míralos con:  dotrino-vault backup list`,
    NO_REPLY: 'El daemon no respondió.',
    DAEMON_DOWN: 'El servicio de la bóveda no está corriendo.',
    PROFILE_LOCKED: 'Perfil bloqueado. Ábrelo con:  dotrino-vault unlock'
  }[e.code]
  console.error(msg || `No se pudo: ${e.message}`)
  process.exit(1)
}

async function askBackupPassword ({ twice }) {
  let pwd
  try {
    pwd = await askPassword('Contraseña del respaldo: ')
    if (twice) {
      if (pwd.length < 12) { console.error('Tiene que tener al menos 12 caracteres. Varias palabras al azar funcionan bien.'); process.exit(1) }
      const again = await askPassword('Repítela: ')
      if (again !== pwd) { console.error('No coinciden.'); process.exit(1) }
    }
  } catch (_) {
    console.error('Hace falta un terminal para escribir la contraseña del respaldo.')
    process.exit(1)
  }
  if (!pwd) { console.error('Cancelado.'); process.exit(1) }
  return pwd
}

async function cmdBackup (rest) {
  const [sub, ...args] = rest
  const flag = (name) => { const i = args.indexOf(name); if (i < 0) return null; const v = args[i + 1]; args.splice(i, 2); return v }
  const has = (name) => { const i = args.indexOf(name); if (i < 0) return false; args.splice(i, 1); return true }

  if (sub === 'list') {
    const r = await backupRequest({ op: 'backup-drawers' }).catch(backupFail)
    if (!r.drawers.length) { console.log('No hay nada que respaldar todavía.'); return }
    console.log('\n%sCajones%s\n', B, Z)
    for (const d of r.drawers) console.log('  %s  %s', drawerName(d.owner, d.device).padEnd(36), `${d.count} ${d.owner === 'passwords' ? 'entrada(s)' : 'valor(es)'}`)
    console.log('\nTodo:          dotrino-vault backup export')
    console.log('Solo algunos:  dotrino-vault backup export proxy @me contrasenas <ID>\n')
    return
  }

  if (sub === 'export') {
    let out = flag('-o') || flag('--out')
    let selected = null
    if (args.length) {
      const known = (await backupRequest({ op: 'backup-drawers' }).catch(backupFail)).drawers
        .filter((d) => d.device).map((d) => ({ id: d.device.id, owner: d.owner }))
      selected = args.map((a) => drawerArg(a, known))
    }
    if (!out) out = `dotrino-vault-backup-${new Date().toISOString().slice(0, 10)}.json`
    if (fs.existsSync(out)) { console.error('%s ya existe. Elige otro nombre con:  -o <archivo>', out); process.exit(1) }
    const backupPassword = await askBackupPassword({ twice: true })
    const r = await backupRequest({ op: 'backup-export', drawers: selected, backupPassword }).catch(backupFail)
    fs.writeFileSync(out, JSON.stringify(r.file, null, 2) + '\n', { mode: 0o600 })
    console.log('\nRespaldo guardado en %s%s%s\n', B, out, Z)
    for (const d of r.summary.drawers) console.log('  %s  %d', drawerName(d.owner, d.device).padEnd(36), d.count)
    if (r.summary.passwordsUnreadable) {
      console.log('\n%s¡OJO!%s %d contraseña(s) NO entran en el respaldo: se guardaron antes de que existiera', B, Z, r.summary.passwordsUnreadable)
      console.log('la copia de recuperación. Ábrelas una vez desde un aparato con «contraseñas» y repite el respaldo.')
    }
    if (r.summary.passwordFieldsWithheld) {
      console.log('\n%s¡OJO!%s %d campo(s) de contraseñas no se pudieron abrir y faltan en el respaldo.', B, Z, r.summary.passwordFieldsWithheld)
    }
    console.log('\nLa contraseña del respaldo no se puede recuperar. Sin ella el archivo no se abre.\n')
    return
  }

  if (sub === 'import') {
    const onConflict = flag('--on-conflict')
    if (onConflict && onConflict !== 'keep' && onConflict !== 'replace') {
      console.error('--on-conflict es keep (conserva lo de aquí) o replace (gana el respaldo).'); process.exit(2)
    }
    const yes = has('--yes') || has('-y')
    const maps = []
    for (let a; (a = flag('--as'));) maps.push(a)
    const [file, ...wanted] = args
    if (!file) { console.error('Uso:  dotrino-vault backup import <archivo> [cajón…] [--as <de>=<a>] [--on-conflict keep|replace]'); process.exit(2) }
    let sealed
    try { sealed = JSON.parse(fs.readFileSync(file, 'utf8')) } catch (e) { console.error('No se pudo leer %s: %s', file, e.message); process.exit(1) }
    const backupPassword = await askBackupPassword({ twice: false })

    // Primero lo que trae el respaldo, para poder nombrar sus cajones (y sus aparatos).
    const all = (await backupRequest({ op: 'backup-plan', file: sealed, backupPassword }).catch(backupFail)).plan
    const fromDevices = all.drawers.filter((d) => d.label?.id).map((d) => ({ id: d.label.id, owner: d.from }))
    const drawers = wanted.length ? wanted.map((w) => drawerArg(w, fromDevices)) : null
    const map = {}
    for (const m of maps) {
      const [from, to] = m.split('=')
      if (!from || !to) { console.error('--as va así:  --as proxy=proxy-nuevo  (o --as <ID>=<ID> para un aparato)'); process.exit(2) }
      const target = DEVICE_ID_RE.test(to) ? `dev:${(await findMember(to)).pub}` : drawerArg(to)
      map[drawerArg(from, fromDevices)] = target
    }

    const plan = (await backupRequest({ op: 'backup-plan', file: sealed, backupPassword, drawers, map }).catch(backupFail)).plan
    const label = { new: 'nuevo', same: 'igual', conflict: 'CHOCA' }
    console.log('')
    for (const d of plan.drawers) {
      const dest = d.from === d.to ? drawerName(d.to, d.label) : `${drawerName(d.from, d.label)} → ${drawerName(d.to)}`
      if (d.status === 'no-device') { console.log('%s%s%s  no entra: ese aparato no está en esta cuenta (muévelo con --as <ID>=<ID>)', B, dest, Z); continue }
      console.log('%s%s%s', B, dest, Z)
      for (const it of d.items) console.log('  %s %s', (label[it.status] || it.status).padEnd(7), it.title ? `${it.title}${it.username ? ' · ' + it.username : ''}` : it.key)
    }
    const c = plan.counts
    console.log('\n%d nuevo(s) · %d igual(es) · %d choque(s)%s\n', c.new, c.same, c.conflict, c.skipped ? ` · ${c.skipped} sin destino` : '')

    // LOS CHOQUES: o los decide la bandera, o se preguntan uno a uno. Sin terminal y sin
    // bandera se para: decidir por defecto sería pisar (o perder) algo sin que nadie lo vea.
    const decisions = {}
    if (c.conflict && !onConflict) {
      if (!process.stdin.isTTY) {
        console.error('Hay choques y no dijiste qué hacer. Repite con  --on-conflict keep  (conserva lo de aquí)')
        console.error('o  --on-conflict replace  (gana el respaldo). No se importó nada.')
        process.exit(1)
      }
      let forAll = null
      for (const d of plan.drawers) {
        for (const it of d.items) {
          if (it.status !== 'conflict') continue
          if (!forAll) {
            const name = it.title ? `${it.title}${it.username ? ' · ' + it.username : ''}` : it.key
            const a = (await askText(`${drawerName(d.to, d.label)} · ${name}: [c]onservar lo de aquí, [r]eemplazar, [C]/[R] todos los demás: `)).trim()
            if (a === 'C') forAll = 'keep'
            else if (a === 'R') forAll = 'replace'
            else if (a === 'c' || a === 'r') { decisions[`${d.to} ${it.key}`] = a === 'c' ? 'keep' : 'replace'; continue }
            else { console.error('Cancelado. No se importó nada.'); process.exit(1) }
          }
          decisions[`${d.to} ${it.key}`] = forAll
        }
      }
    }
    if (!c.new && !Object.values(decisions).includes('replace') && onConflict !== 'replace') { console.log('No hay nada que importar.'); return }
    if (!yes) {
      const a = (await askText('¿Importar? [s/N] ')).trim().toLowerCase()
      if (a !== 's' && a !== 'si' && a !== 'sí') { console.log('No se importó nada.'); return }
    }
    let r
    try {
      r = await backupRequest({ op: 'backup-import', file: sealed, backupPassword, drawers, map, onConflict, decisions })
    } catch (e) {
      if (e.code === 'BACKUP_CONFLICTS') {
        // La bóveda cambió entre el plan y el sí: hay un choque que no estaba.
        console.error('Apareció un choque nuevo mientras decidías (la bóveda cambió). No se importó nada; repite la orden.')
        process.exit(1)
      }
      backupFail(e)
    }
    console.log('\nImportado: %d escrito(s), %d conservado(s), %d ya igual(es).', r.result.written, r.result.kept, r.result.same)
    for (const k of r.result.keptPrivate) console.log('  %s · %s se queda privada: aquí ya era privada.', drawerName(k.drawer), k.key)
    console.log('')
    return
  }

  console.error(`Uso:
  dotrino-vault backup list                          qué cajones hay
  dotrino-vault backup export [cajón…] [-o archivo]  todo, o solo esos cajones
  dotrino-vault backup import <archivo> [cajón…] [--as <de>=<a>] [--on-conflict keep|replace] [--yes]

  Un cajón es el nombre de un scope (proxy), @me (tu perfil), contrasenas, o el ID de un aparato.`)
  process.exit(2)
}

function help () {
  console.log(`dotrino-vault — control del certificador personal

  tui                 interfaz de terminal a pantalla completa (bóvedas, pares, secretos)
  service start       arranca el servicio en segundo plano (sin ventana)
  service autostart [on|off]
                     que arranque solo al iniciar sesión (systemd en Linux, una entrada
                     de inicio en Windows, un LaunchAgent en macOS) · sin valor, dice cómo está
  status | info       estado del servicio + fingerprint + el id de cada perfil
  update [--check]   trae la versión nueva (verificando la firma) y espera a que el
                     servicio la arranque · --check solo mira · --no-wait no espera
  update --approval [on|off]
                     el servicio se actualiza solo; con «on» antes pide aprobación a los
                     aparatos con «approve» de cualquier perfil (vale para todos) · sin
                     valor, dice cómo está
  pair [--save <f>]   inicia un emparejamiento (QR + espera); --save escribe la invitación (.dpair)
  pair --kms <config.json>
                      el sitio que se cree (--adopt o --new-account) NACE con su clave
                      de disco en el KMS. Es el único momento que sirve: la llave del
                      aparato se genera al crear el perfil
  pair --new-account [nombre]
                      estrena una cuenta VACÍA en este vault y mete ahí al dispositivo
                      (sin la bandera entra a la cuenta activa, o a la de --profile)
  pair --service <ns> empareja un SERVICIO (proxy, geo…) con acceso SOLO a sus secretos
  pair --name <nombre>  cómo se llamará el aparato que entre. Sin esto el nombre lo pone
                      ÉL, y por defecto usa el apodo del perfil: acabas con varios
                      dispositivos llamados igual que tú
  pair --admin          el aparato que entre podrá ADMINISTRAR (es lo que es una consola).
                      El QR no lleva nada: el permiso se aplica al aprobar el código aquí
  pair --quiet          escupe SOLO la invitación (una línea) y termina: sin QR y sin
                      esperar. Para desplegar (un contenedor no mira un QR en pantalla)
  pair --scope <lista>  los PERMISOS con los que entra, cualquiera de los de caps (sign,read,store,admin,
                      approve,passwords,sealer,unattended,replica,terminal,desktop) y secrets:<ns>.
                      Sin esto: sign,read,store.
                      Entra al acta ya con ellos. Se combina con --service: --service eco --scope sign
  secret set <ns> <CLAVE> <valor>   variable del scope <ns>: la comparten TODOS los
                                    aparatos del perfil que sirven ese namespace
  secret set <ns> CLAVE=valor CLAVE2=valor2 …
                                    carga VARIAS de una vez: se aplican juntas y el
                                    servicio recibe UN solo aviso (se reinicia una vez)
  secret import <ns> [archivo.env]  lo mismo desde un .env (o por la entrada estándar)
  secret rm <ns> <CLAVE>            borra una variable del scope
  secret device set <ID> <CLAVE> <valor>
                                    variable de UN aparato: solo la lee él, y pisa a la
                                    del scope que se llame igual (puerto, URL pública…)
  secret device set <ID> CLAVE=valor …
  secret device import <ID> [archivo.env]
  secret device rm <ID> <CLAVE>     borra una variable de ese aparato
  secret list                       lista los dos cajones: el valor de las públicas,
                                    tapadas las privadas
  secret show [device] <ns|ID> <CLAVE>
                                    VE el valor de una privada. Es lo único que pide la
                                    contraseña del perfil: en esta máquina es lo único
                                    que la separa de una copia del disco
  secret history [device] <ns|ID> [CLAVE]
                                    las versiones anteriores (quién y cuándo)
  secret revert [device] <ns|ID> <CLAVE> <marca>
                                    vuelve a una versión anterior
  secret settle                     salda lo pendiente: hereda lo ya guardado a un
                                    aparato nuevo y rota de verdad el cajón del que se fue
  --public | --private              (al hacer un set) si al entregarla se te pide
                                    APROBACIÓN. Las dos se guardan cifradas igual. Se nace
                                    privada, y una privada NO se vuelve pública.
  secret visibility <ns> <CLAVE> private               tapa una pública sin tocar el valor
  secret device visibility <ID> <CLAVE> private
  passwords find <texto>
                      busca por parte del sitio, del título o del usuario (npm
                      encuentra www.npmjs.com) y dice qué hay, con su usuario, y qué aparatos la abren o todavía no. No enseña
                      la contraseña ni cambia nada. Bóveda abierta
  backup list         qué cajones hay para respaldar (nombres y cuántos valores)
  backup export [cajón…] [-o archivo]
                      un archivo cifrado con una contraseña propia, con los valores de
                      TODOS los cajones o solo de los que digas (proxy, @me, contrasenas,
                      el ID de un aparato). Las llaves no van: son de cada aparato.
                      Bóveda abierta
  backup import <archivo> [cajón…] [--as <de>=<a>] [--on-conflict keep|replace] [--yes]
                      lo trae a esta bóveda y lo vuelve a sellar con sus llaves. Primero
                      enseña qué es nuevo, qué es igual y qué choca; un choque se decide
                      (conservar o reemplazar) o no se importa nada. --as mueve un cajón a
                      otro nombre o a otro aparato. Bóveda abierta
  join <invitación> [--name <n>] [--kms <config.json>]
                      ESTA bóveda ENTRA en la cuenta de otra (el papel contrario a pair).
                      Entra con su propia llave, así que después se le puede dar +sealer
                      y ser el respaldo de esa cuenta. La cuenta ajena queda aquí como un
                      PERFIL más (--name la nombra; --kms le pone la clave de disco en el
                      KMS, y solo vale ahora: el perfil se está creando)
                      Al desplegar, esto mismo va por el entorno y sin entrar a nada:
                      DOTRINO_JOIN (o DOTRINO_JOIN_FILE) + DOTRINO_JOIN_NAME
  replica enroll <invitación>
                      esta máquina entra como REPLICADOR: reparte los sobres que la
                      bóveda ya firmó cuando ella no está, y no puede abrir ninguno ni
                      cambiar nada. No tiene maestra. Arráncalo con: replica run
  pending             muestra el dispositivo pendiente + su código a comparar
  approve <código>    aprueba el dispositivo tipeando el código que MUESTRA (el vault no lo sabe)
  reject <deviceId>   rechaza un dispositivo pendiente
  devices             lista dispositivos enrolados / revocados
  me                  tu perfil (nombre, foto, datos) tal como lo tiene la bóveda
  members             el acta del perfil: quién es tuyo y qué puede hacer
  label <ID> <nombre> renombra un dispositivo (el nombre con el que lo reconoces)
  caps <ID> ±permiso  cambia permisos (+sign -store +admin +passwords …)
                      +sealer = OTRA BÓVEDA que puede sellar el acta de esta cuenta, para
                      que perder una máquina no se la lleve. No es un traspaso
  revoke <ID|nonce>   quita un dispositivo (con el ID, todos sus certificados)
  block <ID>          bloquea un aparato sin quitarlo: la bóveda y tus agentes dejan de
                      atenderle. Lo normal es bloquear desde el teléfono al recibir el
                      incidente (la terminal: tres claves mal seguidas)
  unblock <ID>        le quita el bloqueo (solo desde aquí o desde la consola de admin)
  logins              los aparatos que se abren con usuario y contraseña (para un equipo
                      prestado, donde no puedes emparejar nada)
  logins add <usuario> [nombre del equipo] [±permiso …]
                              permisos como en «caps» (+approve, -store, +unattended…).
                              Sin decir nada: sign, read y store
                      crea uno. La contraseña se teclea aquí y no sale de esta terminal:
                      la bóveda guarda un paquete de llaves que solo ella abre
  logins passwd <usuario>       cambia la contraseña (cierra lo que estuviera abierto)
  logins close <usuario> [sid]  cierra una sesión abierta (sin sid, todas)
  logins unblock <usuario>      quita la espera de los intentos fallidos
  logins rm <usuario>           lo quita y saca su llave del acta
  atrest status       de dónde sale la clave que cifra el disco (esta máquina, o un KMS)
  atrest test         comprueba que el KMS envuelve y desenvuelve, SIN tocar los datos
  atrest rekey <f>    cambia de proveedor: descifra con la vieja y recifra con la nueva
                      (--machine para volver a la clave de esta máquina). Editar
                      atrest.json a mano NO vale: dejaría el perfil ilegible
  activity [n]        bitácora de seguridad: firmas, renovaciones, enrolados, rechazos
  activity --verify   comprueba que la cadena está entera (nadie tocó el pasado)
  activity --export   la vuelca entera en JSONL, para auditar o guardar fuera
  logs                últimos logs del servicio
  version             muestra la versión instalada

Perfiles (varias identidades tuyas en el mismo PC; todas atienden a la vez):
  profile ls                        lista los perfiles (* = el activo, el destino por defecto)
  profile add <nombre>              crea un perfil (identidad nueva, vacía)
  profile add <nombre> --kms <f>    ...y su clave de disco NACE en el KMS que diga <f>.
                                    Es la única forma de que la maestra no exista nunca
                                    bajo la clave de esta máquina: migrar después no da
                                    lo mismo (una copia vieja del disco la sigue abriendo)
  profile use <id|nombre>           elige el perfil activo
  profile rename <nombre>           renombra un perfil
  profile rm <id|nombre>            BORRA un perfil y su identidad (irreversible)
  --profile <id|nombre>             apunta CUALQUIER comando a otro perfil
                                    (p.ej. dotrino-vault pair --profile trabajo)

Contraseña del perfil (opcional; solo se pide para EDITAR el perfil — tus
dispositivos siguen firmando y leyendo aunque esté bloqueado):
  profile password [set]            pone o cambia la contraseña
  profile password rm               la quita
  unlock [--password]               desbloquea para poder editar (con la llave de
                                    seguridad si el perfil tiene una y está enchufada)

Llaves de seguridad (YubiKey). Cada una es otra forma de abrir el perfil, como la
contraseña; abre cualquiera. Necesitan fido2-tools y yubikey-personalization:
  profile key add                   con toque (FIDO2): pide tocar la llave dos veces
  profile key add --no-touch        sin toque: programa la ranura 2 de la YubiKey
  profile key add --with-password   esa llave abre SOLO junto con una contraseña
  profile key ls | rm <id>          las llaves del perfil
  profile add <nombre> --key        crea el perfil ya con su llave
  lock                              vuelve a bloquear (también solo, a los 5 min sin
                                    usarse, y al reiniciar el servicio)

Arrancar y parar, según dónde corra:
  Linux (servicio)  systemctl --user {start,stop,restart} dotrino-vault
                    journalctl --user -u dotrino-vault -f
  Windows / macOS   dotrino-vaultd     (o sin instalar nada: npx -y @dotrino/vaultd)
  Docker            docker {start,stop,restart} dotrino-vault · docker logs -f dotrino-vault
                    (el CLI, dentro:  docker exec -it dotrino-vault dotrino-vault status)`)
}

/**
 * `replica` — LA OTRA PIEZA, la que reparte sin decidir (`docs/replicas.md` §8.bis).
 *
 *   dotrino-vault replica enroll <invitación>   entra en la cuenta, UNA vez
 *   dotrino-vault replica run                  se queda repartiendo
 *   dotrino-vault replica status               qué acta tiene y cuántos sobres
 *
 * No corre dentro del daemon del vault y no es un perfil: un replicador NO TIENE MAESTRA,
 * y meterlo en el gestor de perfiles sería fabricarle una. Vive en su propio directorio
 * (`DOTRINO_REPLICA_DIR`, por defecto `~/.dotrino/replica`).
 */
async function cmdReplica (args) {
  const { replicaDir, openReplicaStore, runReplica, REPLICA_SCOPE } = await import('./replica.js')
  const sub = args[0]
  const dir = process.env.DOTRINO_REPLICA_DIR || replicaDir()

  if (sub === 'enroll') {
    const invitation = args.slice(1).filter((a) => !a.startsWith('-')).join(' ')
    if (!invitation) {
      console.error('uso: dotrino-vault replica enroll "<invitación>"')
      console.error('     la invitación sale de la bóveda:  dotrino-vault pair --scope replica --quiet')
      process.exit(2)
    }
    const { enrollWithVault } = await import('../lib/src/service.js')
    // `withEncKey: false` NO es una optimización: es la garantía. Sin llave de cifrado en
    // el acta no hay a dónde envolverle un sobre, así que repartir no puede convertirse en
    // leer. Regla del dueño: «recibirá todos los sobres que se generen, ningún sobre
    // firmado para él».
    const r = await enrollWithVault({
      qr: invitation,
      label: args.includes('--label') ? args[args.indexOf('--label') + 1] : 'replicador',
      expectedScope: REPLICA_SCOPE,
      withEncKey: false,
      onCode: ({ deviceId, code }) => {
        console.log('\n  Tipea ESTE código en la bóveda para aprobarlo:')
        console.log(`    código:  ${code}`)
        console.log(`    máquina: ${deviceId}`)
        console.log(`    (en la bóveda:  dotrino-vault approve ${code})\n`)
        console.log('  Esperando…')
      }
    })
    openReplicaStore(dir).setLink({ device: r.device, cert: r.cert, iss: r.iss, proxy: r.proxy, acta: r.acta })
    console.log('\n  Listo: este replicador ya está en la cuenta.')
    console.log('  Arráncalo con:  dotrino-vault replica run\n')
    return
  }

  if (sub === 'status') {
    const st = openReplicaStore(dir)
    if (!st.link) { console.log('Sin enrolar. Empieza por:  dotrino-vault replica enroll "<invitación>"'); return }
    console.log('Replicador · datos en %s', dir)
    console.log('  acta   : #%s%s', st.seq || 0, st.acta ? '' : '  (todavía ninguna: la manda la bóveda)')
    console.log('  sobres : %d', st.bundles)
    console.log('  bóveda : %s…', String(st.link.iss).slice(0, 32))
    return
  }

  if (sub === 'run' || sub === undefined) {
    try {
      await runReplica({ dir })
    } catch (e) {
      if (e?.code === 'replica-not-enrolled') {
        console.error('\n  Este replicador todavía no está en ninguna cuenta.\n')
        console.error('  En la bóveda:      dotrino-vault pair --scope replica --quiet')
        console.error('  Y aquí, con eso:   dotrino-vault replica enroll "<invitación>"\n')
        process.exit(2)
      }
      throw e
    }
    await new Promise(() => {})
    return
  }
  console.error('uso: dotrino-vault replica [enroll <invitación>|run|status]')
  process.exit(2)
}

/**
 * `dotrino-vault passwords find <texto>`: ¿hay contraseña o passkey que coincida (parte del
 * sitio, del título o del usuario), y la pueden abrir todos los aparatos con `passwords`? Solo lee: no cambia nada del almacén.
 * Enseña título, usuario y sitios; nunca un valor.
 */
async function cmdPasswords (rest) {
  const [sub, ...words] = rest
  const query = words.join(' ').trim()
  if (sub !== 'find' || !query) {
    console.error('uso: dotrino-vault passwords find <parte del sitio, del título o del usuario>')
    process.exit(2)
  }
  requireDaemon()
  const r = await vc.passwordsFind(query, PROFILE || undefined).catch((e) => {
    if (e.code === 'EMPTY_QUERY') { console.error('Escribe algo que buscar: parte del sitio, del título o del usuario.'); process.exit(2) }
    if (e.code === 'NO_RECOVERY') { console.error('La llave de las contraseñas todavía no tiene la copia de la frase. Abre la bóveda (dotrino-vault unlock) para que la reciba.'); process.exit(1) }
    return backupFail(e)
  })
  if (!r.sealed) {
    console.log(r.entries ? 'Las contraseñas están en el formato viejo: abre la bóveda para convertirlas.' : 'Esta bóveda todavía no tiene contraseñas guardadas.')
    return
  }
  if (!r.found.length) {
    console.log('\nNada coincide con %s%s%s (%d entrada(s) en total).\n', B, query, Z, r.entries)
    console.log('Se busca un trozo del sitio, el título o el usuario: npm encuentra www.npmjs.com.\n')
    return
  }
  const name = (d) => d ? `${d.id}${d.label ? ' ' + d.label : ''}` : '?'
  const when = (ms) => ms ? new Date(ms).toLocaleString() : '?'
  console.log('\n%d resultado(s) para %s%s%s\n', r.found.length, B, query, Z)
  for (const f of r.found) {
    const kind = f.passkey ? (f.view?.hasSecret ? 'contraseña + passkey' : 'passkey') : 'contraseña'
    const title = f.view ? (f.view.title || '(sin título)') : '(no se puede abrir con la frase)'
    console.log('  %s%s%s  ·  %s', B, title, Z, kind)
    if (f.view?.user) console.log('    usuario:      %s', f.view.user)
    if (f.view?.sites?.length) console.log('    sitios:       %s', f.view.sites.join(', '))
    if (f.view?.rpId) console.log('    passkey de:   %s', f.view.rpId)
    console.log('    guardada:     %s, por %s', when(f.updatedAt), name(f.by))
    console.log('    la abren:     %s', f.holders.length ? f.holders.map(name).join(', ') : 'ningún aparato')
    if (f.missing.length) console.log('    %sFALTA en:%s     %s  ← se le reparte al abrir la bóveda: dotrino-vault lock && dotrino-vault unlock', R, Z, f.missing.map(name).join(', '))
    else console.log('    sincronizada: sí, la abren todos los aparatos con permiso de contraseñas')
    if (!f.recovery) console.log('    %s¡OJO!%s la frase del perfil no la abre: no entra en el respaldo', R, Z)
    if (f.broken) console.log('    %s¡OJO!%s le falta una llave en el llavero: está dañada', R, Z)
    console.log('')
  }
}

/** «hace 3 días», «hace 5 horas»: para decir desde cuándo espera algo. */
function ago (ms) {
  const h = Math.max(0, Math.floor((Date.now() - ms) / 3600000))
  if (h < 1) return 'hace menos de una hora'
  if (h < 48) return `hace ${h} ${h === 1 ? 'hora' : 'horas'}`
  return `hace ${Math.floor(h / 24)} días`
}

export async function runCtl (argv) {
  const [cmd, ...rest] = takeProfileFlag(argv)
  // `--help` EN CUALQUIER COMANDO ENSEÑA LA AYUDA Y NO HACE NADA. Ningún subcomando lo miraba,
  // así que se ejecutaban igual: `pair --help` lanzaba una invitación real y `update --help`
  // instalaba la versión nueva (2026-10-05). Mirar cómo se usa algo no puede cambiar nada.
  if (rest.includes('--help') || rest.includes('-h')) return help()
  switch (cmd) {
    case 'tui': return cmdTui()
    // El canal de la ventana de escritorio (`desktop/`). No es para personas: habla JSON por
    // stdin/stdout. Ver `src/tui/gui.js`.
    case 'gui-bridge': { await (await import('./tui/gui.js')).runGuiBridge(); process.exit(0) }
    case 'service': return cmdService(rest)
    case 'profile': return cmdProfile(rest)
    case 'unlock': return cmdUnlock(rest)
    case 'lock': return cmdLock()
    // `info` es el comando común de todo el ecosistema para «qué aparato soy» (regla del
    // dueño, 2026-09-29); en la bóveda eso es su estado, que ya enseña el id de cada perfil.
    case 'status':
    case 'info': return cmdStatus()
    case 'pair': return cmdPair(rest)
    case 'join': return cmdJoin(rest)
    case 'pending': return cmdPending()
    case 'approve': return cmdApprove(rest[0])
    case 'reject': return cmdReject(rest[0])
    case 'devices': return cmdDevices()
    case 'me': return cmdMe()
    case 'members': return cmdMembers()
    case 'label': return cmdLabel(rest)
    case 'caps': return cmdCaps(rest)
    case 'revoke': return cmdRevoke(rest[0])
    case 'block': return cmdBlock(true, rest)
    case 'unblock': return cmdBlock(false, rest)
    case 'logins': return cmdLogins(rest)
    case 'update': return cmdUpdate(rest)
    case 'secret': return cmdSecret(rest)
    case 'backup': return cmdBackup(rest)
    case 'passwords': return cmdPasswords(rest)
    // `approval` se quitó el 2026-09-01 (ahora es el permiso `unattended`), pero la ruta se
    // quedó apuntando a una función que ya no existía: reventaba con un ReferenceError. Se
    // rechaza en voz alta, igual que `caps +approval`.
    case 'approval':
      console.error('`dotrino-vault approval` ya no existe. Pedir aprobación es el DEFECTO; lo que se concede es lo contrario:')
      console.error('  dotrino-vault caps <ID> +unattended   ← se lleva las claves privadas sin aprobación')
      console.error('  dotrino-vault caps <ID> -unattended   ← vuelve a pedir aprobación')
      process.exit(2)
    case 'atrest': return cmdAtrest(rest)
    case 'activity': return cmdActivity(Number(rest.find((a) => /^\d+$/.test(a))) || 30, {
      verify: rest.includes('--verify'), exportar: rest.includes('--export')
    })
    case 'replica': return cmdReplica(rest)
    case 'logs': return cmdLogs()
    case 'version':
    case '--version':
    case '-v': console.log('dotrino-vault ' + VERSION); return
    case undefined:
    case 'help':
    case '--help':
    case '-h': return help()
    default:
      console.error('comando desconocido: %s', cmd); help(); process.exit(2)
  }
}
