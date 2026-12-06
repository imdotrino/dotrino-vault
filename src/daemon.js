/**
 * daemon.js — modo SERVICIO del vault. Arranca TODOS los perfiles del usuario
 * (`manager.js`) y expone control LOCAL por archivos + señales (sin socket/puerto:
 * nada escucha en red).
 *
 *   state.json          perfiles + fingerprint/iss de cada uno (lo lee el CLI/instalador)
 *   SIGUSR1 → pair.json  inicia un emparejamiento y vuelca el QR
 *   pending-enroll.json  cuando un dispositivo pide enrolarse: { deviceId } a
 *                        aprobar (emparejamiento ENDURECIDO, ver docs/)
 *   SIGUSR2 → consume approve/reject/revoke/secret/profile-request y vuelca
 *             devices.json / secrets-list.json / profiles-list.json
 *
 * MULTI-PERFIL: cada petición de la CLI trae a qué perfil apunta (`profile`); si
 * no lo trae, va al perfil activo. La maestra del perfil solo firma el cert de un
 * dispositivo DESPUÉS de `dotrino-vault approve`.
 */
import fs from 'node:fs'
import path from 'node:path'
import { takeLock } from '../lib/src/lock.js'
import { startVaultManager } from './manager.js'
import { dataDir } from './paths.js'
// EL CANAL LOCAL VA CIFRADO: por aquí pasan la contraseña, los valores y las invitaciones.
import { ipcRead, ipcWrite, migrateIpcDir } from './ipc.js'
import { parseInvite } from '../lib/src/invite.js'
import { scopeToCaps, scopeToCn } from '../lib/src/enroll.js'
import { capScope } from '@dotrino/identity/acta'
import { watchBinary } from './selfupdate.js'
import { latestRelease, isNewer, CHECK_EVERY_MS, installKind, installRelease, installUserRelease, userBinDir } from './update.js'
import { VERSION } from './version.js'
import { readSettings } from './settings.js'
import { startTray, findGui, guiSupportsTray } from './tray.js'
import { approversOfAll, firstYes, readAsked, writeAsked, clearAsked, shouldAsk, resultOfNo, readRootTold, writeRootTold, shouldTellRoot } from './updateApproval.js'
import { UPDATE_TTL_MS } from '../lib/src/core/approvals.js'
import crypto from 'node:crypto'
import { sealBackup, openBackup } from '../lib/src/core/backup.js'

const readJsonSafe = (f) => ipcRead(f, null)
const rm = (f) => { try { fs.rmSync(f, { force: true }) } catch (_) {} }
/** Cada cuánto se reintenta contar la actualización, y cuántas veces (≈10 min). */
const ANNOUNCE_EVERY_MS = 5000
const ANNOUNCE_TRIES = 120

/**
 * UNA sola bóveda por directorio de datos.
 *
 * El dir NO depende de la carpeta desde la que lances el comando: es fijo por usuario
 * (`%LOCALAPPDATA%\\Dotrino\\vault` o `~/.local/share/dotrino/vault`). Así que lanzar el
 * comando dos veces —en dos ventanas, sin darse cuenta— daba DOS daemons sobre los mismos
 * datos, los dos con tu identidad y los dos conectados al proxy; el segundo pisaba el pid
 * de `state.json`, así que el CLI solo le hablaba a uno y el otro quedaba de fantasma.
 *
 * El candado vive en `vault.lock` (ver `lib/src/lock.js`) y funciona TAMBIÉN entre
 * máquinas: `O_EXCL` para la exclusión y un latido para que un corte de luz no deje el
 * directorio bloqueado para siempre. Antes era un pid, y un pid no cruza contenedores ni
 * hosts — dos contenedores sobre el mismo volumen arrancaban los dos.
 *
 * Con `DOTRINO_VAULT_DIR` distintos conviven cuantas quieras, y es así como se ponen
 * varias bóvedas en un mismo disco: cada una con su directorio entero, sin nada
 * compartido. Lo que colisiona es el directorio, no el programa.
 */
function assertSingleInstance (dir) {
  try {
    const { release } = takeLock(dir)
    // Se suelta al salir por las buenas. Si el proceso muere de golpe el candado se queda,
    // y por eso caduca por latido: uno inmortal sería peor que ninguno.
    const releaseLock = () => { try { release() } catch (_) {} }
    process.once('exit', releaseLock)
    for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => { releaseLock(); process.exit(0) })
  } catch (e) {
    if (e?.code !== 'vault-locked') throw e
    console.error('A vault is already running on this data.')
    console.error('  %s', e.message)
    console.error('  data: %s', dir)
    console.error('Two vaults on the same directory are not two vaults: they are the SAME one')
    console.error('running twice — same master key, both sealing records as the same sealer.')
    console.error('Stop the other one, or use DOTRINO_VAULT_DIR to give this one its own.')
    process.exit(3)
  }
}

/** Los argumentos de la línea de órdenes no se usan: todo sale del entorno y del dir de datos. */
export async function runDaemon () {
  const dir = dataDir()
  const proxyUrl = process.env.PROXY_URL || 'wss://proxy.dotrino.com'
  assertSingleInstance(dir)
  // Lo que dejó escrito una versión anterior al canal cifrado. Se agota sola.
  const sealedLeftovers = migrateIpcDir(dir)
  if (sealedLeftovers) console.log('[vault] control channel: %d leftover file(s) sealed at rest', sealedLeftovers)

  const pendingEnrollFile = path.join(dir, 'pending-enroll.json')
  // Cuando un dispositivo pide enrolarse, exponemos su deviceId (y a QUÉ perfil
  // quiere entrar) para que el dueño lo compare con el del dispositivo y apruebe.
  const onEnrollChallenge = ({ deviceId, scope, profile, profileName, machine }) => {
    ipcWrite(pendingEnrollFile, { v: 2, at: Date.now(), deviceId, scope, profile, profileName, machine: machine || null })
  }

  const mgr = await startVaultManager({ root: dir, proxyUrl, onEnrollChallenge })

  // --- state.json ---
  const stateFile = path.join(dir, 'state.json')
  // Lo que deja quien instala una versión nueva, para que la nueva lo cuente al arrancar.
  const updatedFile = path.join(dir, 'updated.json')
  /** Los perfiles que están atendiendo ahora mismo, con su nombre para los mensajes. */
  const runningProfiles = () => [...mgr.running.entries()].map(([id, vault]) => ({ id, vault, name: mgr.profiles.get(id)?.name || id }))
  const daemonVersion = VERSION
  /** `{ version, checkedAt }` de la última consulta que salió bien, o null si aún ninguna. */
  let latestPublished = null
  /**
   * EL PEDIDO DE ACTUALIZACIÓN: `{ version, askedAt, result, approvers }`, o null. `result`
   * es `pending` mientras espera (un día) y `denied`/`expired` cuando no se aprobó — y
   * entonces no se vuelve a pedir por esa versión. Va en la foto para que `status` y la TUI
   * lo DIGAN: una bóveda que no se actualiza por esto se vería igual que una al día.
   */
  let unansweredRequest = null
  // Los campos de la raíz (fingerprint/iss) son los del perfil ACTIVO: los leen el
  // instalador y la web, que son anteriores al multi-perfil. La lista completa va
  // en `profiles`.
  const updateSetting = () => { try { return readSettings(dir).updateApproval } catch (_) { return null } }
  const writeState = () => {
    const cur = mgr.summary().find((p) => p.current) || {}
    ipcWrite(stateFile, {
      v: 2, version: daemonVersion, fingerprint: cur.fingerprint || null, iss: cur.iss || null,
      proxy: proxyUrl, pid: process.pid, startedAt: new Date().toISOString(),
      // Cuánto aguanta abierto el candado sin usarse. Va en la foto para que la consola
      // pueda DECIRLO en vez de llevar su propio número (que se desincronizaría).
      autoLockMs: mgr.profiles.autoLockMs,
      // LO QUE HAY PUBLICADO, si se pudo mirar. Va en la foto para que `status` lo enseñe
      // sin salir a la red: una pantalla de estado tiene que contestar al instante y
      // también sin conexión.
      ...(latestPublished ? { latest: latestPublished } : {}),
      ...(unansweredRequest ? { updateAsk: unansweredRequest } : {}),
      // Si para actualizarse pide permiso (`src/settings.js`). `null` = el ajuste no se
      // pudo leer, que `status` dice distinto de «no».
      updateApproval: updateSetting(),
      current: mgr.currentId(), profiles: mgr.summary()
    })
  }
  writeState()
  const profilesFile = path.join(dir, 'profiles-list.json')
  // `req: null` VA SIEMPRE, aunque nadie haya pedido nada: el daemon vuelca esta lista
  // también por su cuenta (cada repaso, y al atender cualquier otra cosa), y quien espera
  // respuesta tiene que poder distinguir «este volcado no contesta a nadie» de «este
  // contesta a lo mío». Sin esa marca, un repaso que caía en medio pasaba por respuesta:
  // el `unlock` se daba por hecho con la foto de cuando aún estaba cerrada, y un
  // «contraseña incorrecta» se perdía por el camino sin que nadie lo llegara a ver.
  const dumpProfiles = (extra = {}) => { writeState(); ipcWrite(profilesFile, { v: 1, at: Date.now(), req: null, current: mgr.currentId(), profiles: mgr.summary(), ...extra }) }

  console.log(`dotrino-vault · datos en ${dir} · proxy ${proxyUrl}`)
  for (const p of mgr.summary()) {
    console.log(`perfil ${p.current ? '*' : ' '} ${p.name || '(sin nombre)'} · ${p.id} · ${p.fingerprint}${p.protected ? (p.locked ? ' · 🔒 bloqueado' : ' · 🔓 desbloqueado') : ''}`)
  }

  /**
   * Perfil destino de una petición de la CLI (o el activo si no lo dice), con su CANDADO.
   *
   * EL CANDADO ES DE ESTA CONSOLA. Un perfil con contraseña y bloqueado no se puede ver ni
   * tocar desde la máquina de la bóveda —ni la lista de aparatos, ni las variables, ni tus
   * datos, ni emparejar o quitar nada— hasta que alguien teclee la contraseña
   * (`dotrino-vault unlock`). Lo que NO cambia es el servicio: los aparatos ya emparejados
   * siguen firmando, leyendo y guardando, porque la bóveda es de ellos tanto como de esta
   * pantalla. Lo que se protege es la consola, que es donde se administra y donde se mira.
   */
  const NO_ACCOUNT = 'this vault has no account yet: create one or join one (dotrino-vault profile add <name>)'
  const resolveTarget = (req) => {
    try {
      const id = req?.profile ? mgr.resolve(req.profile) : mgr.currentId()
      // SIN CUENTAS TODAVÍA: una instalación nueva nace vacía (`profiles.js`, `migrate`) y
      // el dueño crea o trae la suya. Se marca para que cada petición CONTESTE que no hay
      // cuenta en vez de quedarse callada, que para quien espera es lo mismo que colgarse.
      if (!id) return { id: null, vault: null, locked: false, noAccount: true }
      const locked = mgr.profiles.isLocked(id)
      // ESTO CUENTA COMO USO: el candado se cierra solo a los 5 min de no usarse
      // (`profiles.js`), y quien lo usa es esta consola. Va aquí y no en cada `case`
      // porque toda petición de la CLI/TUI pasa por este punto, y así ninguna se olvida.
      // Lo que un aparato pida por el proxy NO pasa por aquí, que es justo lo que se
      // quiere: el candado no es suyo y no debe alargarlo.
      if (!locked) mgr.profiles.touch(id)
      return { id, vault: mgr.get(id), locked }
    } catch (e) { console.error('[vault] invalid profile in the request:', e.message); return null }
  }
  /** La bóveda destino, o `null` si el perfil está bloqueado (la petición no se atiende). */
  const targetOf = (req) => {
    const t = resolveTarget(req)
    if (!t) return null
    if (t.noAccount) { console.error('[vault] this vault has no account yet: request refused (create one or join one)'); return null }
    if (t.locked) { console.error('[vault] profile %s is locked: request refused (unlock it to use this console)', t.id); return null }
    return t.vault
  }

  // --- SIGUSR1: iniciar emparejamiento ---
  const pairFile = path.join(dir, 'pair.json')
  const pairReqFile = path.join(dir, 'pair-request.json')
  async function handlePairingRequest () {
    try {
      rm(pendingEnrollFile)
      // Pairing manual por CLI = gesto explícito del dueño → cert de identidad completo.
      // ttlMs: 30 días (MAX_DELEGATION_MS). Sin esto caía al default de 24 h, pensado
      // para delegaciones efímeras: los dispositivos emparejados morían al día
      // siguiente en silencio ("no autorizado" en todas las apps). La renovación
      // automática la maneja `handleRenew`.
      const DEVICE_TTL_MS = 30 * 24 * 60 * 60 * 1000
      // `pair --service <ns>` (vía pair-request.json): cert SOLO con
      // vault:secrets:<ns> — para enrolar un SERVICIO (proxy, geo…) que lee sus
      // secretos, sin poder firmar como el usuario ni leer sus datos.
      const pairReq = readJsonSafe(pairReqFile); rm(pairReqFile)
      const locked = resolveTarget(pairReq)
      if (locked?.noAccount) {
        ipcWrite(pairFile, { v: 2, at: Date.now(), noAccount: true, error: NO_ACCOUNT })
        return console.error('[vault] pairing refused: %s', NO_ACCOUNT)
      }
      if (locked?.locked) {
        // Se responde por el MISMO archivo que espera quien pidió el QR: si no, se queda
        // mirando una pantalla vacía hasta que se agote el tiempo, sin saber por qué.
        ipcWrite(pairFile, { v: 2, at: Date.now(), profile: locked.id, locked: true })
        return console.error('[vault] profile %s is locked: pairing refused', locked.id)
      }
      const vault = targetOf(pairReq)
      if (!vault) return
      const profileId = pairReq?.profile ? mgr.resolve(pairReq.profile) : mgr.currentId()
      const isService = typeof pairReq?.service === 'string' && pairReq.service
      // PERMISOS, no tipos (2026-08-22): el cert lleva lo que pidió `pair --scope`, y si
      // no pidió nada, el juego de siempre. `--service <ns>` sigue siendo el atajo de
      // `vault:secrets:<ns>`. Se valida aquí porque es la maestra la que firma: nada
      // que no esté en esta lista entra en un cert, y `vault:admin` / `vault:approve` nunca
      // por este camino (se conceden a mano con `caps`).
      //
      // LA LISTA VA EXPLÍCITA A PROPÓSITO, y es la única del ecosistema que debe estarlo:
      // aquí no se dibuja una pantalla, se decide qué firma la maestra. Derivarla del
      // pilar significaría que un permiso nuevo se pudiera emparejar el día que alguien lo
      // añade, sin que nadie lo haya pensado. `vault:admin` y `vault:approve` no están, y
      // esa ausencia ES la regla.
      //
      // `vault:passwords` faltaba y el CLI sí lo ofrecía: emparejar el gestor de
      // contraseñas con su permiso se rechazaba aquí. `vault:replica` entra el 2026-09-02:
      // un replicador reparte sobres que no puede abrir, así que se puede emparejar —al
      // revés que sellar o administrar— y se despliega donde no hay teclado.
      const ALLOWED = (x) => x === 'vault:sign' || x === 'vault:read' || x === 'vault:store' ||
        x === 'vault:passwords' || x === 'vault:replica' || /^vault:secrets:[a-z0-9-]{1,32}$/.test(x)
      const asked = Array.isArray(pairReq?.scope) ? pairReq.scope.filter((x) => typeof x === 'string') : null
      if (asked && asked.some((x) => !ALLOWED(x))) {
        ipcWrite(pairFile, { v: 2, at: Date.now(), error: 'scope not allowed: ' + asked.filter((x) => !ALLOWED(x)).join(',') })
        return console.error('[vault] pairing refused: scope not allowed (%s)', asked.join(','))
      }
      const base = asked?.length
        ? [...new Set(asked)]
        : isService ? ['vault:secrets:' + pairReq.service] : ['vault:sign', 'vault:read', 'vault:store']
      // LOS PERMISOS DEL ACTA se eligen al emparejar (dueño, 2026-09-26: «caso contrario
      // estoy obligado a hacer dos actas»). Entran TODOS en el acta con la que el aparato
      // entra —`admin` y `approve` incluidos: los concede quien teclea el código, igual
      // que `caps` después, y el QR no lleva nada—, y el certificado lleva solo los que
      // `ALLOWED` deja firmar. Decide el acta, no el papel (0.131.6).
      //
      // `pair --admin` es el mismo gesto: antes emparejaba y sellaba OTRA acta para sumar
      // `admin`; ahora se suma aquí.
      let caps = Array.isArray(pairReq?.caps) ? pairReq.caps.filter((x) => typeof x === 'string') : null
      if (pairReq?.admin) caps = [...(caps || scopeToCaps(base)), 'admin']
      let scope = base
      if (caps) {
        caps = [...new Set(caps)]
        const cn = scopeToCn(base)
        const fromCaps = caps.map((c) => capScope(c)).filter((x) => x && ALLOWED(x))
        // Sin `--scope` el papel sale de los permisos; con él, se suman.
        scope = [...new Set([...(asked?.length || isService ? base : []), ...fromCaps])]
        if (!scope.length) {
          ipcWrite(pairFile, { v: 2, at: Date.now(), error: 'pick at least one of: sign, read, store, passwords, replica', code: 'empty-scope' })
          return console.error('[vault] pairing refused: no permission the certificate can carry (%s)', caps.join(','))
        }
      }
      // La etiqueta por defecto de un servicio es su ns a secas: la lista ya marca [servicio «ns»],
      // y el prefijo «service:» confundía (el cajón se llama claude, no service:claude).
      const label = pairReq?.label || (isService ? pairReq.service : 'cli')
      // `profile`/`profileName`: la CUENTA del vault a la que entra el dispositivo.
      // Con varias bóvedas en el mismo daemon, el QR sale de UNA y quien empareja
      // tiene que verlo (lo muestran la TUI y `dotrino-vault pair`). El nombre viaja
      // TAMBIÉN dentro del QR (`acct`) para que el dispositivo pueda anunciar qué va
      // a pasar antes de hacerlo (V9 de docs/vinculacion-de-cuentas.md).
      const profileName = mgr.profiles.get(profileId)?.name || ''
      // MODO (V9): lo decide la bóveda y viaja en el QR para que el aparato pueda decir
      // qué va a pasar antes de hacerlo.
      //   · `join`  → el dispositivo entra a esta cuenta de la bóveda.
      //   · `adopt` → la bóveda se queda con la cuenta que trae el aparato (camino A). El
      //               perfil de esta bóveda tiene que haber nacido para eso (`--adopt`
      //               crea uno vacío), o no habría dónde meterla.
      const mode = pairReq?.mode === 'adopt' ? 'adopt' : 'join'
      const { qr, expiresInMs, nearby } = await vault.startPairing({ scope, label, ttlMs: DEVICE_TTL_MS, mode, account: profileName, ...(caps ? { caps } : {}) })
      ipcWrite(pairFile, { v: 2, at: Date.now(), qr, expiresAt: Date.now() + expiresInMs, profile: profileId, profileName, nearby: !!nearby })
      // El token es un secreto efímero: no debe quedar en disco más allá de su
      // vida. Se borra al VENCER (aquí) y al APROBARSE (abajo, consumido).
      const tok = qr.token
      setTimeout(() => {
        const cur = readJsonSafe(pairFile)
        if (cur?.qr?.token === tok) rm(pairFile)
      }, expiresInMs + 1000).unref?.()
      console.log('[vault] pairing started (valid for %d min)', expiresInMs / 60000)
    } catch (e) {
      // Se contesta por el archivo que espera quien lo pidió: si no, se queda mirando una
      // pantalla vacía hasta que se agota el tiempo (p. ej. un permiso que no existe).
      ipcWrite(pairFile, { v: 2, at: Date.now(), error: e.message, code: e.code || 'PAIR_FAILED' })
      console.error('[vault] could not start pairing:', e.message)
    }
  }

  // --- SIGUSR2: approve / reject / revoke / secretos / perfiles + volcados ---
  const devFile = path.join(dir, 'devices.json')
  const approveReqFile = path.join(dir, 'approve-request.json')
  const approveFile = path.join(dir, 'approve.json')
  const rejectReqFile = path.join(dir, 'reject-request.json')
  const revokeReqFile = path.join(dir, 'revoke-request.json')
  const secretReqFile = path.join(dir, 'secret-request.json')
  // MULTIVAULT: esta bóveda se UNE a la cuenta de otra. Va por aquí y no por `pair` porque
  // es el papel contrario — aquí no se invita a nadie, se acepta una invitación ajena.
  const joinReqFile = path.join(dir, 'join-request.json')
  const joinResFile = path.join(dir, 'join.json')
  /** Hay un `join` esperando su código. Uno a la vez: el perfil que nace es para ESE intento. */
  let joining = false

  async function runJoin (join, answer) {
    // LA CUENTA AJENA VA EN UN PERFIL DEL GESTOR, no en una cuenta interna de la
    // identidad. Antes esto usaba `enrollDevice(…, { join: 'new' })`, que crea una
    // cuenta más DENTRO de la identidad de un perfil que ya existía —y el gestor no se
    // enteraba—: no había instancia de bóveda para ella, nadie se identificaba en el
    // proxio con esa llave, y el aviso de la otra bóveda —con el acta donde acababa de
    // conceder `sella`— no llegaba a ninguna parte. Se unía y no servía para nada.
    //
    // Un perfil nace vacío y `adopt: true`, que es la marca que deja a `joinProfile`
    // cambiar su acta recién nacida por la que traiga la otra bóveda; sin ella, unirse
    // sería pisar una cuenta con datos y se rechaza, que es lo correcto por defecto.
    let born = null
    try {
      const p = await mgr.add(join.name || 'cuenta de la otra bóveda', { adopt: true, kek: join.kek || null })
      born = p.id
      const id = mgr.get(p.id)?.identity
      if (!id) throw new Error('no identity for the new profile')
      const off = id.onVault?.((e) => {
        if (e?.phase === 'challenge' && e.code) {
          console.log('[vault] type this code in the other vault:  %s', e.code)
          answer({ code: e.code, state: 'waiting', profile: p.id })
        }
      })
      // `'current'` y no `'new'`: el perfil que se acaba de crear ES el sitio, y su
      // llave recién hecha es la que entra en el acta de la otra bóveda. Crear ahí
      // dentro otra cuenta más sería el bug de arriba otra vez, un nivel más abajo.
      // `seq` es el del acta con la que la otra bóveda emitió el papel (`pairWithVault`
      // de @dotrino/identity). Antes se leía `r.acta.seq`, que no existe: el aviso decía
      // siempre «acta #?».
      let r
      try { r = await id.enrollDevice(join.qr, { label: join.label || 'bóveda', join: 'current' }) } finally { off?.() }
      // LA CUENTA RECIÉN ADOPTADA PASA A SER LA ACTIVA, y no es un capricho: es la
      // razón por la que se hizo el `join`. Sin esto, el `Perfil 1` vacío que nace en
      // el primer arranque sigue siendo el destino por defecto y todo lo que hagas
      // después —emparejar un aparato, aprobarlo— entra en la cuenta equivocada sin
      // decir nada. En un contenedor que arranca para respaldar una cuenta, ese perfil
      // vacío no es más que un accidente del primer arranque.
      try { mgr.profiles.setCurrent(p.id) } catch (_) {}
      console.log('[vault] joined the account of the other vault (record #%s) as profile %s (now the active one)', r.seq, p.id)
      answer({ state: 'done', seq: r.seq, profile: p.id })
      writeState()
    } catch (e) {
      console.error('[vault] could not join:', e.message)
      // El perfil nació para esto y está vacío: si el intento no llegó a término se va
      // con él. Si no, cada reintento dejaba una cuenta fantasma en el conmutador.
      if (born) { try { await mgr.remove(born) } catch (_) {} }
      answer({ state: 'error', error: e.message })
    }
  }
  const secretsListFile = path.join(dir, 'secrets-list.json')
  /**
   * Por qué falló la última orden de variables. La consola pide el cambio y el volcado
   * por señales distintas, así que el motivo no cabe en la respuesta: se guarda aquí y
   * viaja en el volcado siguiente. Sin esto, una contraseña equivocada se leía como
   * «El daemon no aplicó el cambio», que no dice qué hacer.
   */
  let lastSecretError = null
  /**
   * El VALOR que se acaba de destapar, esperando al volcado siguiente (mismo camino que
   * `lastSecretError`: la orden y el volcado son señales distintas). Vive en memoria un
   * instante y se va con el volcado — quien lo lee borra el archivo enseguida.
   */
  let lastSecretValue = null
  /** Y las versiones anteriores que se acaban de pedir. Mismo camino, mismo volcado. */
  let lastSecretHistory = null
  /**
   * Lo que contestó la última orden de RESPALDO (`dotrino-vault backup`). Mismo camino que
   * `lastSecretValue`. Lo que viaja nunca es un valor en claro: el respaldo sale YA CIFRADO
   * con su contraseña, y el plan de importar lleva nombres y estados, no valores.
   */
  let lastBackup = null
  // ENTRAR CON USUARIO Y CONTRASEÑA, desde esta máquina (`dotrino-vault logins`).
  //
  // La respuesta NO se llama `logins.json`: ese nombre ya es el almacén del escritorio en
  // el dir del perfil, y pisarlo sería borrar los inicios de sesión al listarlos.
  const loginsReqFile = path.join(dir, 'logins-request.json')
  const loginsFile = path.join(dir, 'logins-list.json')
  const profileReqFile = path.join(dir, 'profile-request.json')
  const dumpReqFile = path.join(dir, 'dump-request.json')
  const meReqFile = path.join(dir, 'me-request.json')
  const meFile = path.join(dir, 'me.json')

  /**
   * EL PERFIL PARA `dotrino-vault me` Y LA TUI, desde el cajón `@me` (donde escribe el aparato,
   * dato a dato). Leía el `profileGet` del almacén viejo, al que ya no escribe nadie: un perfil
   * nuevo salía SIEMPRE vacío aunque el aparato lo hubiera mandado (dueño, 2026-09-24).
   *
   * `conPrivados`: con el perfil CERRADO no se dicen ni los nombres de los datos privados —el
   * candado esconde nombres igual que con las variables—. Lo público sí: la bóveda ya se lo
   * da a cualquiera por el proxio (`profilePublic`), así que no revela nada.
   */
  function profileToShow (vault, { conPrivados: withPrivate }) {
    const v = vault.profileView()
    const list = (s) => { if (typeof s !== 'string') return undefined; try { const a = JSON.parse(s); return Array.isArray(a) ? a : undefined } catch (_) { return undefined } }
    const { avatar, links, fields, ...rest } = v.public
    if (!Object.keys(v.public).length && !(withPrivate && v.private.length)) return null
    return {
      ...rest, avatar: avatarInfo(avatar), links: list(links), fields: list(fields),
      ...(withPrivate ? { privateKeys: v.private } : {}), updatedAt: v.updatedAt
    }
  }

  /** Resumen de la foto de perfil: qué es y cuánto pesa, nunca los bytes. */
  function avatarInfo (avatar) {
    if (typeof avatar !== 'string' || !avatar) return null
    const m = /^data:([^;,]+)?(?:;base64)?,(.*)$/s.exec(avatar)
    if (!m) return { type: null, bytes: avatar.length }
    return { type: m[1] || null, bytes: Math.floor(m[2].length * 3 / 4) }
  }

  /**
   * Órdenes de perfil (crear/renombrar/borrar/activar) y del candado
   * (unlock/lock/password). La contraseña llega en un archivo 0600 dentro del dir
   * 0700 del vault y se BORRA al consumirla — mismo camino que ya usan los
   * secretos, y así nunca pasa por `ps` ni por el historial de la shell.
   */

  /**
   * BORRA la llave derivada en cuanto se usó. Es lo único de la contraseña que se puede
   * borrar de verdad: un `string` de JS no se puede pisar (lo copia y lo mueve el motor
   * hasta que pase el recolector), pero un `Uint8Array` sí, y es el que lleva el material
   * con el que se abre la copia maestra. Vale lo que vale — no hace milagros con un
   * volcado de memoria tomado en el instante justo —, pero acorta la ventana de horas a
   * milisegundos, que es la diferencia entre «estaba ahí» y «estuvo».
   */
  const wipe = (k) => { try { if (k instanceof Uint8Array) k.fill(0) } catch (_) {} }

  /**
   * Los inicios de sesión con contraseña de ESTA máquina (`dotrino-vault logins`).
   *
   * LA CONTRASEÑA NO PASA POR AQUÍ, y esa es la razón de que el alta vaya en dos viajes en
   * vez de uno: quien la teclea es la CLI, que hace su mitad de OPAQUE, genera las llaves
   * del aparato y las cierra con la llave que sale de la contraseña. Aquí solo entran
   * mensajes del protocolo y un paquete que esta máquina no puede abrir.
   */
  async function handleLoginsRequest (req) {
    const vault = targetOf(req)
    if (!vault) throw Object.assign(new Error('profile locked'), { code: 'PROFILE_LOCKED' })
    // La huella de la CUENTA viaja en cada respuesta: es la mitad de después de la `@` de
    // la dirección, y quien pregunta no puede sacarla por su cuenta sin adivinar a qué
    // perfil apuntaba la petición.
    return { fingerprint: vault.fingerprint || null, ...(await loginsOp(vault, req)) }
  }

  async function loginsOp (vault, req) {
    switch (req.op) {
      case 'list': return { logins: vault.listLogins() }
      case 'register-begin': return vault.loginRegisterBegin({ user: req.user, request: req.request, replace: !!req.replace })
      case 'register-finish': return vault.loginRegisterFinish({
        user: req.user, upload: req.upload, pub: req.pub, encPub: req.encPub || null,
        label: req.label || '', blob: req.blob, ...(req.caps ? { caps: req.caps } : {}), replace: !!req.replace
      })
      // Entrar desde la propia máquina de la bóveda. Lo usa `logins passwd`: para volver a
      // cerrar el paquete de llaves hay que ABRIRLO antes, y eso solo puede hacerlo quien
      // sabe la contraseña vieja. Pasa por el mismo freno que cualquier otro intento.
      case 'login-begin': return vault.loginBegin({ user: req.user, request: req.request })
      case 'login-end': return vault.loginEnd({ lid: req.lid, finalization: req.finalization, label: req.label || '' })
      case 'close': return vault.closeLogin({ user: req.user, sid: req.sid })
      case 'unblock': return vault.clearLoginBlock({ user: req.user })
      // QUITARLO ES QUITARLO: el usuario se va y su llave sale del acta. Borrar solo el
      // inicio de sesión dejaba un miembro que ya no puede entrar pero sigue siendo de la
      // cuenta — media baja, que es peor que ninguna.
      case 'rm': {
        const r = await vault.removeLogin({ user: req.user })
        if (r.ok && r.pub) {
          try { await vault.revokeDevice({ sub: r.pub }) } catch (e) {
            throw Object.assign(new Error(`the login is gone but its key is still in the record: ${e.message}`), { code: 'REVOKE_FAILED' })
          }
        }
        return r
      }
      default: throw Object.assign(new Error(`unknown logins op: ${req.op}`), { code: 'BAD_OP' })
    }
  }

  async function handleProfileRequest (req) {
    // Resolver el destino de una orden de perfil CUENTA COMO USO: estira el plazo del
    // bloqueo automático igual que cualquier otra cosa que se haga desde la consola.
    const ref = () => {
      const id = mgr.resolve(req.profile || mgr.currentId())
      mgr.profiles.touch(id)
      return id
    }
    switch (req.op) {
      case 'list': return {} // el volcado de perfiles ya se hace abajo
      // `id`: quien la crea necesita saber CUÁL quedó, no adivinar por nombre (dos
      // cuentas pueden llamarse igual). Lo usa «emparejar en una cuenta nueva».
      case 'add': { const p = await mgr.add(req.name, { adopt: !!req.adopt, kek: req.kek || null }); return { done: `perfil creado: ${p.name || p.id}${req.kek ? ' (clave del disco en el KMS)' : ''}`, id: p.id, adopt: !!req.adopt } }
      case 'rm': { const r = await mgr.remove(req.profile); return { done: `perfil borrado: ${r.name || r.id}` } }
      case 'rename': { const p = mgr.profiles.rename(ref(), req.name); return { done: `perfil renombrado: ${p.name}` } }
      case 'use': { const p = mgr.profiles.setCurrent(ref()); return { done: `perfil activo: ${p.name || p.id}` } }
      // ABRIR LA BÓVEDA SALDA LO QUE SE DEBE. Un aparato que entró después de escrita
      // una variable no puede abrirla —envolverle su llave exige abrir la CEK, y eso
      // pide la frase—, así que se queda en deuda y se ve en la consola y en la TUI.
      // Este es el único momento en que la frase está delante, así que es aquí donde se
      // paga; el dueño no tiene que acordarse de un comando aparte.
      case 'unlock': {
        const id = ref()
        // Con cualquier puerta: la contraseña, los bytes que dio la YubiKey (`door` + `secret`,
        // en base64), o las dos cosas si la puerta pide ambas.
        await mgr.unlock(id, { password: req.password || null, door: req.door || null, secret: req.secret || null })
        let note = ''
        let ak = null
        try {
          // Una COPIA: `wipe` pisa lo que se le pase, y la de memoria tiene que quedarse.
          ak = new Uint8Array(mgr.profiles.openKey(id))
          // REHACER el llavero, no solo saldar: con la frase delante se puede dejar cada
          // cajón envuelto para exactamente quien dice el acta — creando lo que falta,
          // reemplazando lo que alguien metiera mal y quitando lo que sobre.
          const r = await mgr.get(id)?.resealAll?.(ak)
          if (r?.wrapped) console.log('[vault] keyring rebuilt on unlock: %d wrap(s) in %d drawer(s)%s%s',
            r.wrapped, r.drawers, r.dropped ? `, ${r.dropped} stale one(s) dropped` : '',
            r.sealed ? `, ${r.sealed} value(s) left in the clear now sealed` : '')
          if (r?.dropped) note = ` · llavero al día (${r.dropped} envoltura(s) de más retirada(s))`
          else if (r?.wrapped) note = ' · llavero al día'
          // Se SUMA, no pisa: es lo que el dueño necesita ver de esta apertura en concreto.
          if (r?.sealed) note += ` · ${r.sealed} valor(es) que estaban sin cifrar ya están sellados`
          // ABIERTA PERO SIN LLAVERO NO ES «ABIERTA». Si un cajón no se pudo reenvolver, sus
          // aparatos no van a poder leer nada y hay que decirlo AQUÍ: contestar
          // «desbloqueado» a secas dejaba la bóveda pareciendo sana, y el fallo aparecía
          // días después como un servicio pidiendo sus claves en bucle.
          if (r?.failed?.length) {
            for (const f of r.failed) console.error('[vault] %s: could not reseal (%s)', f.owner, f.error)
            note += ` · ⚠ ${r.failed.length} cajón(es) NO se pudieron reenvolver (${r.failed.map((f) => f.owner).join(', ')}): sus aparatos no podrán leerlos`
          }
          // Y LAS CONTRASEÑAS, por lo mismo y en el mismo momento: convertirlas al formato
          // sellado es un acto único que necesita la frase, y repasar sus envolturas hace
          // falta cada vez que cambia quién puede leer. Un aparato que entró después de
          // guardada una contraseña no puede abrirla hasta que alguien se la envuelva, y
          // con la bóveda cerrada nadie puede.
          const p = await mgr.get(id)?.sealPasswords?.(ak)
          if (p?.converted) note += ` · ${p.converted} contraseña(s) pasadas al formato sellado`
          if (p?.wrapped || p?.dropped) note += ` · contraseñas: llavero al día${p.dropped ? ` (${p.dropped} envoltura(s) retirada(s))` : ''}`
          if (p?.convertError) note += ` · ⚠ las contraseñas NO se pudieron convertir (${p.convertError})`
        } catch (e) {
          console.error('[vault] could not rebuild the keyring on unlock:', e.message)
          note += ` · ⚠ el llavero NO se pudo rehacer (${e.message}): los aparatos no podrán leer sus cajones`
        }
        finally { wipe(ak) }
        return { done: 'perfil desbloqueado' + note, autoLockMs: mgr.profiles.autoLockMs }
      }
      // TECLEAR EN LA PANTALLA DE CONTROL CUENTA COMO USO. Sin esto, navegar por ella no
      // tocaba el daemon —solo lo hacían las acciones—, así que el candado se cerraba a
      // los 5 minutos de ABRIRLO aunque estuvieras delante trabajando. `ref()` ya estira
      // el plazo; esta op no hace nada más, y por eso no devuelve ningún volcado.
      case 'touch': { ref(); return { done: 'ok' } }
      // Por el manager, no por `profiles`: cerrar tiene que SOLTAR la maestra, no solo
      // apuntar que está cerrada.
      case 'lock': { await mgr.lock(ref()); return { done: 'perfil bloqueado' } }
      // PONER contraseña: los secretos pasan de abrirse con la llave de la máquina a
      // abrirse con la frase. Hay que volver a cerrar la copia maestra con la nueva, o
      // quedarían ilegibles. Si el perfil YA tenía contraseña, hace falta la vieja para
      // poder abrirla: por eso el camino normal para cambiarla es quitarla y ponerla.
      // LA CONTRASEÑA ES UNA PUERTA (`profiles.js`). Ponerla o cambiarla no vuelve a sellar nada:
      // la llave del perfil es la misma, solo cambia el sobre. Si el perfil no tenía candado,
      // `addDoor` estrena la llave y sella con ella lo que estaba bajo la de la máquina.
      case 'password-set': {
        const id = ref()
        if (mgr.profiles.isLocked(id)) {
          if (!req.current) throw Object.assign(new Error('the profile is locked: unlock it first, or give the current password'), { code: 'PROFILE_LOCKED' })
          await mgr.unlock(id, { password: req.current })
        }
        await mgr.addDoor(id, { kind: 'password', password: req.password })
        return { done: 'contraseña guardada' }
      }
      // QUITARLA. Si era la última puerta, el perfil se queda sin candado: su llave pasa a
      // guardarse con la de esta máquina y se abre sola — lo sellado con ella sigue abriendo.
      case 'password-rm': {
        const id = ref()
        if (mgr.profiles.isLocked(id)) {
          if (!req.password) throw Object.assign(new Error('the profile is locked: unlock it first, or give the current password'), { code: 'PROFILE_LOCKED' })
          await mgr.unlock(id, { password: req.password })
        }
        const r = await mgr.removeDoor(id, 'password')
        return { done: r.protected ? 'contraseña quitada · el perfil sigue cerrándose con su llave de seguridad' : 'contraseña quitada · el perfil queda sin contraseña: se abre con la llave de esta máquina' }
      }
      // LLAVES DE SEGURIDAD (YubiKey). Quien habla con la llave es la CLI; aquí llegan la
      // credencial o el reto, y los bytes que devolvió — nunca un secreto que la abra sin ella.
      case 'door-add': {
        const id = ref()
        const spec = req.spec || {}
        if (spec.kind !== 'fido2' && spec.kind !== 'chalresp') throw Object.assign(new Error('door-add is for security keys; the password uses password-set'), { code: 'BAD_DOOR' })
        const door = await mgr.addDoor(id, {
          kind: spec.kind, label: spec.label || '', password: spec.password || null,
          credId: spec.credId, hsalt: spec.hsalt, challenge: spec.challenge, serial: spec.serial,
          secret: spec.secret ? Buffer.from(spec.secret, 'base64') : null
        })
        return { done: `llave de seguridad añadida (${door.id})`, door }
      }
      case 'door-rm': {
        const id = ref()
        if (!req.door) throw Object.assign(new Error('which door? (dotrino-vault profile key ls)'), { code: 'NO_SUCH_DOOR' })
        const r = await mgr.removeDoor(id, req.door)
        return { done: r.protected ? 'llave de seguridad quitada' : 'llave de seguridad quitada · el perfil queda sin contraseña: se abre con la llave de esta máquina' }
      }
      // ----- LA CONTRASEÑA DEL ADMIN (`docs/abrir-a-distancia.md`) -----
      //
      // Otra contraseña, distinta, que **solo sirve por el camino del admin**. Lo que se
      // guarda es una copia de la llave del perfil cifrada con lo que sale de ella; por eso
      // ponerla exige el perfil abierto: esa llave solo está en memoria con el candado
      // descorrido.
      //
      // El molino se hace AQUÍ porque quien la pone está delante de la máquina y ya tecleó
      // la principal. Cuando se USA a distancia lo hace el navegador, y por eso la bóveda
      // publica los parámetros (`secondaryParams`).
      case 'admin-password-set': {
        const id = ref()
        if (!req.password) throw new Error('an admin password is required')
        // El salt se acuña ANTES de derivar (`mint`), para derivar una sola vez con el
        // definitivo. El molino se hace aquí porque quien la pone está delante de la
        // máquina y acaba de teclear la principal; cuando se USA a distancia lo hace el
        // navegador, y por eso la bóveda publica estos mismos parámetros.
        const params = mgr.profiles.secondaryParams(id, { mint: true })
        const derived = new Uint8Array(crypto.scryptSync(
          String(req.password), Buffer.from(params.salt, 'base64'),
          params.len, { N: params.N, r: params.r, p: params.p }))
        try { mgr.profiles.setSecondary(id, derived) } finally { wipe(derived) }
        return { done: 'contraseña del admin guardada · solo sirve desde el admin, no aquí' }
      }
      case 'admin-password-rm': {
        const id = ref()
        const r = mgr.profiles.clearSecondary(id)
        return { done: r.had ? 'contraseña del admin quitada' : 'no había ninguna' }
      }
      default: throw new Error('unknown profile operation: ' + req.op)
    }
  }

  async function handleRequests () {
    try {
      const appr = readJsonSafe(approveReqFile)
      if (appr?.code) {
        rm(approveReqFile)
        // EL RESULTADO SE CONTESTA, no solo se anota en el log del servicio. Un código
        // equivocado NO emite certificado (lo corta `enroll.js`), pero eso se quedaba en
        // esta consola: quien aprobaba desde la TUI leía «Dispositivo aprobado», el
        // pendiente desaparecía de la pantalla y el aparato seguía esperando al otro lado
        // sin que nadie pudiera reintentar.
        const answer = (extra) => ipcWrite(approveFile, { v: 1, at: Date.now(), req: appr.id || null, ...extra })
        try {
          const vault = targetOf(appr)
          if (!vault) throw Object.assign(new Error('profile locked'), { code: 'PROFILE_LOCKED' })
          const r = await vault.approveDevice(appr.code); rm(pendingEnrollFile); rm(pairFile)
          console.log('[vault] approved %s', r.deviceId)
          answer({ ok: true, deviceId: r.deviceId || null })
        } catch (e) {
          console.error('[vault] approval failed:', e.message)
          answer({ ok: false, error: e.message, code: e.code || 'APPROVE_FAILED' })
        }
      }
      const rej = readJsonSafe(rejectReqFile)
      if (rej?.deviceId) {
        try { targetOf(rej)?.rejectDevice(rej.deviceId); rm(pendingEnrollFile) } catch (_) {}
        rm(rejectReqFile)
      }
      // Cambio de permisos de un miembro del acta (`dotrino-vault caps`).
      // Renombrar un dispositivo (`dotrino-vault label <ID> <nombre>`).
      const labelReq = readJsonSafe(path.join(dir, 'label-request.json'))
      if (labelReq?.pub && typeof labelReq.label === 'string') {
        rm(path.join(dir, 'label-request.json'))
        try {
          await targetOf(labelReq)?.setLabel(labelReq.pub, labelReq.label)
          console.log('[vault] device renamed: %s', labelReq.label || '(no name)')
        } catch (e) { console.error('[vault] could not rename the device:', e.message) }
      }
      // BLOQUEAR / DESBLOQUEAR un aparato (`dotrino-vault block|unblock <ID>`). No toca el
      // acta, así que funciona con el perfil cerrado; se contesta en `block.json`.
      const blockReq = readJsonSafe(path.join(dir, 'block-request.json'))
      if (blockReq?.pub && typeof blockReq.on === 'boolean') {
        rm(path.join(dir, 'block-request.json'))
        const answer = (extra) => ipcWrite(path.join(dir, 'block.json'), { v: 1, at: Date.now(), req: blockReq.id || null, ...extra })
        try {
          // Con el perfil CERRADO también: bloquear no sella nada, y un aparato que está
          // probando claves no espera a que el dueño abra la bóveda.
          const vault = resolveTarget(blockReq)?.vault
          if (!vault) throw Object.assign(new Error('no vault for that profile'), { code: 'NO_PROFILE' })
          const r = await vault.setBlocked(blockReq.pub, blockReq.on, { by: 'vault' })
          console.log('[vault] device %s', blockReq.on ? 'blocked' : (r ? 'unblocked' : 'was not blocked'))
          answer({ ok: true, on: blockReq.on, was: r })
        } catch (e) {
          console.error('[vault] could not %s the device: %s', blockReq.on ? 'block' : 'unblock', e.message)
          answer({ ok: false, error: e.message, code: e.code || 'BLOCK_FAILED' })
        }
      }
      const capsReq = readJsonSafe(path.join(dir, 'caps-request.json'))
      // VARIOS APARATOS, UNA ACTA (el borrador de la TUI). Se contesta con el `id` de la
      // petición, para que quien espera sepa si se firmó de verdad.
      if (Array.isArray(capsReq?.changes)) {
        rm(path.join(dir, 'caps-request.json'))
        const answer = (extra) => ipcWrite(path.join(dir, 'caps.json'), { v: 1, at: Date.now(), req: capsReq.id || null, ...extra })
        try {
          const vault = targetOf(capsReq)
          if (!vault) throw Object.assign(new Error('profile locked'), { code: 'PROFILE_LOCKED' })
          const changes = capsReq.changes.filter((c) => typeof c?.pub === 'string' && Array.isArray(c.caps))
          if (changes.length !== capsReq.changes.length) throw Object.assign(new Error('malformed change list'), { code: 'BAD_CHANGES' })
          await vault.setCapsMany(changes)
          console.log('[vault] permissions updated for %d device(s) in one record', changes.length)
          answer({ ok: true, count: changes.length })
        } catch (e) {
          console.error('[vault] could not change permissions:', e.message)
          answer({ ok: false, error: e.message, code: e.code || 'CAPS_FAILED' })
        }
      } else if (capsReq?.pub && Array.isArray(capsReq.caps)) {
        rm(path.join(dir, 'caps-request.json'))
        try {
          await targetOf(capsReq)?.setCaps(capsReq.pub, capsReq.caps)
          console.log('[vault] permissions updated: %s', capsReq.caps.join(', ') || '(none)')
        } catch (e) { console.error('[vault] could not change permissions:', e.message) }
      }
      // Quitar un dispositivo: se pide por `sub` (la llave del aparato). `nonce` sigue
      // aceptado para una consola vieja, pero retira UN certificado, no el aparato.
      const req = readJsonSafe(revokeReqFile)
      if (req?.sub || req?.nonce) {
        try {
          await targetOf(req)?.revokeDevice(req.sub ? { sub: req.sub } : { nonce: req.nonce })
          console.log(req.sub ? '[vault] device removed' : '[vault] revoked nonce=%s', req.nonce || '')
        } catch (e) { console.error('[vault] revocation failed:', e.message) }
        rm(revokeReqFile)
      }
      /**
       * UNIRSE A LA CUENTA DE OTRA BÓVEDA (multivault). La llave que entra como miembro es
       * la de ESTA bóveda —no una de aparato inventada—, que es lo que después permite
       * darle `+sealer` y que sea el respaldo de verdad de la otra.
       *
       * El código de confirmación lo genera esta bóveda y hay que TIPEARLO en la otra: la
       * misma defensa de siempre, para que una invitación interceptada no baste.
       */
      const join = readJsonSafe(joinReqFile)
      if (join?.qr) {
        rm(joinReqFile)
        // Cada respuesta lleva el `id` de la petición, para que quien espera no tome por
        // suya la de otro intento (la TUI y la CLI leen el mismo archivo).
        const answer = (extra) => ipcWrite(joinResFile, { at: Date.now(), req: join.id || null, ...extra })
        if (joining) {
          console.error('[vault] join rejected: another join is still waiting for its code')
          answer({ state: 'error', errorCode: 'JOIN_BUSY', error: 'another join is still waiting for its code' })
        } else {
          rm(joinResFile)
          joining = true
          // NO SE ESPERA AQUÍ. Unirse aguarda a que una persona teclee el código en la otra
          // bóveda —hasta 3 minutos—, y `serve()` atiende las peticiones de una en una: con
          // un `await` en este punto el daemon no contestaba NADA durante ese rato. La CLI
          // no lo notaba porque se quedaba quieta esperando; la TUI sí, porque sigue pidiendo
          // cosas (la lista de bóvedas, el «sigo aquí» del candado) y cada una acababa en
          // «el daemon no respondió».
          runJoin(join, answer).finally(() => { joining = false })
        }
      }
      // Secretos: `secret set/rm` (por SCOPE) y `secret device set/rm` (por APARATO),
      // del CLI o de la TUI. El archivo con el valor vive un instante en el mismo dir
      // 0700 del vault y se borra al consumir.
      const sec = readJsonSafe(secretReqFile)
      if (sec?.op) {
        rm(secretReqFile) // puede llevar la contraseña: fuera del disco cuanto antes
        lastSecretError = null
        let ak // fuera del try para poder BORRARLA pase lo que pase (ver `wipe`)
        try {
          const vault = targetOf(sec)
          // Carga en GRUPO (`secret set ns K=v K2=v2`, `secret import`): todas las
          // variables entran de una vez y sale UN solo aviso de cambio, para que el
          // servicio no se reinicie a media carga y arranque con la mitad puesta.
          // La CONTRASEÑA, si vino, se convierte en la llave que abre la copia de
          // RECUPERACIÓN, y no se guarda en ningún sitio: se usa y se suelta. Desde v5
          // solo la piden las operaciones que LEEN —ver un valor, cambiar su visibilidad,
          // convertir el archivo, rotar re-cifrando—: escribir no (§8.1). Sin ella se cae
          // a la llave de la máquina, que es la protección de antes de esto (y el vault lo
          // avisa al arrancar).
          ak = sec.password ? await mgr.profiles.adminKey(sec.profile ? mgr.resolve(sec.profile) : mgr.currentId(), sec.password) : undefined
          if (sec.op === 'migrate') {
            // Sin lista a mano: la pone el vault, y es la MISMA que usa cualquier
            // escritura (servicios del cajón + aparatos que administran). Con una lista
            // propia aquí, lo convertido quedaba sellado solo a los servicios y el dueño
            // no podía ver desde su consola nada de lo que ya tenía.
            const r = await vault.migrateSecrets(null, ak)
            if (!r.migrated) console.log('[vault] nothing to migrate: %s', r.reason)
            else {
              console.log('[vault] secrets SEALED (v%d -> v5). Backup left at secrets.json.v%d.bak', r.from, r.from)
              for (const [owner, without] of Object.entries(r.sinLlave || {})) {
                console.log('[vault] WARNING %s: %d member(s) without an encryption key will NOT read their variables', owner, without.length)
              }
            }
          } else if (sec.op === 'batch') {
            const changed = sec.pub
              ? await vault.applyDeviceSecrets(sec.pub, sec.items, { by: null })
              : await vault.applySecrets(sec.ns, sec.items, { by: null })
            console.log('[vault] %d secret(s) applied in one go: %s', changed.length, sec.pub ? 'device' : sec.ns)
          } else if (sec.op === 'set') { await vault.setSecret(sec.ns, sec.key, sec.value, sec.public); console.log('[vault] secret saved: %s/%s', sec.ns, sec.key) }
          else if (sec.op === 'rm') { await vault.deleteSecret(sec.ns, sec.key); console.log('[vault] secret deleted: %s/%s', sec.ns, sec.key) }
          // Renombrar NO pide la frase: solo hay que volver a firmar el sobre —el nombre va
          // dentro de lo firmado— y eso lo hace la llave de sellado con la bóveda cerrada.
          else if (sec.op === 'rename') { await vault.renameSecret(sec.ns, sec.key, sec.to); console.log('[vault] secret renamed: %s/%s → %s', sec.ns, sec.key, sec.to) }
          else if (sec.op === 'dev-rename') { await vault.renameDeviceSecret(sec.pub, sec.key, sec.to); console.log('[vault] device secret renamed: %s → %s', sec.key, sec.to) }
          else if (sec.op === 'dev-set') { await vault.setDeviceSecret(sec.pub, sec.key, sec.value, sec.public); console.log('[vault] device secret saved: %s', sec.key) }
          else if (sec.op === 'dev-rm') { await vault.deleteDeviceSecret(sec.pub, sec.key); console.log('[vault] device secret deleted: %s', sec.key) }
          // Saldar lo que quedó a deber: heredarle a un aparato nuevo lo ya guardado y
          // rotar de verdad el cajón del que salió alguien. Las dos cosas abren, así que
          // van con la frase — y por eso se hacen aquí y no al escribir.
          else if (sec.op === 'settle') {
            const r = await vault.settleSecretDebts(ak)
            const n = Object.keys(r).length
            console.log(n ? `[vault] ${n} pending drawer(s) settled` : '[vault] nothing pending')
          }
          // Ver el valor de una privada: lo único que la frase guarda (§8.3).
          else if (sec.op === 'reveal') {
            const value = await vault.revealSecret(sec.owner, sec.key, ak)
            lastSecretValue = { owner: sec.owner, key: sec.key, value }
          }
          // EL RESPALDO. Bóveda abierta (lo comprueba la bóveda) y la contraseña del RESPALDO,
          // que no es la del perfil: con ella se cierra el archivo aquí mismo, para que lo que
          // salga de este proceso ya vaya cifrado.
          // BUSCAR UNA CONTRASEÑA POR SITIO. Solo lee: dice si está y quién la abre. Va por el
          // canal del respaldo porque pide lo mismo (bóveda abierta) y contesta igual.
          else if (sec.op === 'passwords-find') {
            lastBackup = { op: sec.op, id: sec.id || null, result: await vault.findPasswords(sec.query, { adminKey: ak }) }
          } else if (sec.op === 'backup-drawers') {
            lastBackup = { op: sec.op, id: sec.id || null, drawers: await vault.backupDrawers() }
          } else if (sec.op === 'backup-export') {
            const { payload, summary } = await vault.exportBackup({ drawers: sec.drawers || null, adminKey: ak })
            lastBackup = { op: sec.op, id: sec.id || null, file: await sealBackup(payload, sec.backupPassword), summary }
            console.log('[vault] backup exported: %d drawer(s)', summary.drawers.length)
          } else if (sec.op === 'backup-plan' || sec.op === 'backup-import') {
            const payload = await openBackup(sec.file, sec.backupPassword)
            const opts = { drawers: sec.drawers || null, map: sec.map || {}, adminKey: ak }
            if (sec.op === 'backup-plan') {
              lastBackup = { op: sec.op, id: sec.id || null, plan: await vault.planBackupImport(payload, opts) }
            } else {
              const result = await vault.importBackup(payload, { ...opts, onConflict: sec.onConflict || null, decisions: sec.decisions || {} })
              lastBackup = { op: sec.op, id: sec.id || null, result }
              console.log('[vault] backup imported: %d value(s) written, %d kept', result.written, result.kept)
            }
          }
          // Qué versiones anteriores hay (sin valores: son sobres).
          else if (sec.op === 'history') {
            lastSecretHistory = { owner: sec.owner || null, key: sec.key || null, items: vault.secretHistory(sec.owner || null, sec.key || null) }
          }
          // REVERTIR: abrir la versión vieja (frase) y volver a guardarla (nada).
          else if (sec.op === 'revert') {
            const ok = await vault.revertSecret(sec.owner, sec.key, sec.ts, { adminKey: ak })
            if (!ok) throw new Error('that version is not in the history any more')
            console.log('[vault] secret reverted: %s/%s', sec.owner, sec.key)
          }
          // Visibilidad: si el valor puede salir hacia la consola remota. No toca el valor.
          else if (sec.op === 'vis') { await vault.setSecretVisibility(sec.ns, sec.key, sec.public, ak); console.log('[vault] secret visibility: %s/%s → %s', sec.ns, sec.key, sec.public ? 'public' : 'private') }
          else if (sec.op === 'dev-vis') { await vault.setDeviceSecretVisibility(sec.pub, sec.key, sec.public, ak); console.log('[vault] device secret visibility: %s → %s', sec.key, sec.public ? 'public' : 'private') }
        } catch (e) {
          lastSecretError = {
            error: e.message,
            code: e.code || (/wrong password/i.test(e.message) ? 'WRONG_PASSWORD' : 'SECRET_FAILED'),
            // Los choques de una importación viajan con el error: son lo que hay que decidir.
            ...(e.conflicts ? { conflicts: e.conflicts } : {}),
            ...(e.missing ? { missing: e.missing } : {}),
            ...((sec.op?.startsWith('backup-') || sec.op === 'passwords-find') ? { op: sec.op, id: sec.id || null } : {})
          }
          console.error('[vault] secret failed:', e.message)
        } finally { wipe(ak) }
      }
      // Inicios de sesión con contraseña (`dotrino-vault logins`). La respuesta lleva el
      // `id` de la petición, para que quien espera no lea la de la vuelta anterior.
      const lreq = readJsonSafe(loginsReqFile)
      if (lreq?.op) {
        rm(loginsReqFile)
        const answer = (extra) => ipcWrite(loginsFile, { at: Date.now(), req: lreq.id || null, ...extra })
        try { answer({ ok: true, ...(await handleLoginsRequest(lreq)) }) } catch (e) {
          console.error('[vault] logins: %s', e.message)
          // `waitMs` viaja con el error: cuánto falta es el único dato que cambia lo que
          // hace quien lo lee, y sin él «demasiados intentos» no dice nada accionable.
          answer({ ok: false, error: e.message, code: e.code || 'LOGINS_FAILED', ...(e.waitMs ? { waitMs: e.waitMs } : {}) })
        }
      }
      // Perfiles / candado.
      const preq = readJsonSafe(profileReqFile)
      if (preq?.op) {
        rm(profileReqFile) // lleva la contraseña: fuera del disco cuanto antes
        // `req`: el id de la petición viaja de vuelta en el volcado. Sin él, quien
        // espera podía quedarse con un volcado anterior —el daemon los escribe también
        // por su cuenta— y dar por contestado lo que aún no se había hecho.
        let extra = { req: preq.id || null }
        try { extra = { ...extra, ...(await handleProfileRequest(preq)) } }
        // `code`: la TUI es bilingüe y traduce por código (un freno como el D12 tiene
        // que leerse en el idioma de quien lo lee, no en el del daemon).
        catch (e) {
          // `waitSec`/`tries` viajan con el error: quien lo enseña necesita el dato, no
          // solo el motivo («espera 32 s» y «van 9 intentos» son lo que cambia la conducta).
          extra = { req: preq.id || null, error: e.message, ...(e.code ? { code: e.code } : {}), ...(e.waitSec ? { waitSec: e.waitSec } : {}), ...(e.tries ? { tries: e.tries } : {}) }
          console.error('[vault] profile: %s', e.message)
        }
        dumpProfiles(extra)
      } else {
        // NADIE PREGUNTÓ: se refresca el estado, pero NO se pisa `profiles-list.json`.
        // Ese archivo es la RESPUESTA a una petición, y el daemon repasa su carpeta cada
        // dos segundos: al volcarlo también sin que nadie lo pidiera, un repaso que caía
        // entre la respuesta y quien la esperaba se la llevaba por delante. Eso es lo que
        // hacía que un `unlock` correcto contestara «sigue cerrada» y que un «contraseña
        // incorrecta» se perdiera sin llegar a verse. Quien lee esta lista —la TUI y el
        // CLI— siempre pide antes, así que no se queda sin ella.
        writeState()
      }
      // Volcados que lee la CLI (`devices`, `members`, `secret list`) y la TUI. A QUÉ
      // perfil miran lo dice dump-request.json; sin él, al activo.
      //
      // SOLO SI ALGUIEN LOS PIDIÓ. Estos archivos son la RESPUESTA a una petición, igual
      // que `profiles-list.json` (ver arriba), y el daemon pasa por aquí cada dos segundos
      // —y otra vez, en el acto, si algo llegó mientras atendía—. Volcarlos también sin que
      // nadie preguntara se llevaba por delante la respuesta recién escrita: quien esperaba
      // veía un volcado con `req: null` en vez del suyo, seguía esperando y a los seis
      // segundos se rendía. Eso era la TUI colgada en «Cargando dispositivos…» y luego «el
      // daemon no responde» — con el daemon sano y contestando en milisegundos.
      // NO SE BORRA LO QUE NO SE PUDO LEER. `readJsonSafe` devuelve null tanto si el
      // archivo no está como si llegó a medias (`fs.watch` avisa al crearlo, no al
      // terminar de escribirlo), y borrarlo en ese segundo caso destruía la petición: el
      // que la había pedido esperaba seis segundos y leía «el daemon no respondió», con el
      // daemon sano y contestando lo demás. Si no parsea se deja donde está y lo recoge el
      // repaso de 2 s, que es la misma regla que ya tenía la petición de emparejamiento.
      const dumpReq = readJsonSafe(dumpReqFile)
      if (dumpReq || !fs.existsSync(dumpReqFile)) rm(dumpReqFile)
      const meReq = readJsonSafe(meReqFile)
      if (!dumpReq && !meReq) return
      const t = resolveTarget(dumpReq || meReq || appr || rej || req || sec || {}) || { id: mgr.currentId(), vault: mgr.current(), locked: false }
      // El id de la petición vuelve en cada volcado, para que quien espera sepa que le
      // contestan a ÉL y no lea el volcado de la vuelta anterior (ver `waitFor`).
      const reqId = dumpReq?.id || null
      if (t.locked || t.noAccount) {
        // BLOQUEADO (o SIN CUENTA): se contesta que lo está, y nada más. Los volcados se escriben igual
        // (quien pregunta espera una respuesta, no un plantón) pero VACÍOS: ni aparatos, ni
        // nombres de variables, ni acta. Antes el candado no tapaba ninguna de las tres.
        const closed = t.noAccount
          ? { v: 1, at: Date.now(), req: reqId, profile: null, noAccount: true }
          : { v: 1, at: Date.now(), req: reqId, profile: t.id, locked: true }
        if (dumpReq) {
          ipcWrite(secretsListFile, { ...closed, ns: {}, dev: [] })
          ipcWrite(devFile, { ...closed, issued: [], revoked: [] })
          ipcWrite(path.join(dir, 'acta.json'), { ...closed, members: [] })
        }
        rm(meReqFile)
        if (meReq) {
          let me = null
          try { if (t.vault) me = profileToShow(t.vault, { conPrivados: false }) } catch (e) { console.error('[vault] could not dump the profile:', e.message) }
          ipcWrite(meFile, { ...closed, req: meReq.id || null, me })
        }
        return
      }
      if (dumpReq) {
        // Los DOS cajones: `ns` (por scope, que comparten todos los aparatos del perfil) y
        // `dev` (las propias de cada aparato). Con el VALOR de las públicas —que es lo que
        // pública significa— y sin el de las privadas, que no salen del proceso.
        //
        // Ese valor queda escrito en claro en este archivo (0600, y quien lo lee lo borra
        // en cuanto lo tiene). Es material que su dueño marcó como mostrable, y aquí ya
        // viaja a un navegador; lo que NO puede pasar es que se quede en el disco esperando
        // a que alguien copie la carpeta, porque eso sí burlaría el cifrado en reposo.
        ipcWrite(secretsListFile, {
          v: 2, at: Date.now(), req: reqId, profile: t.id,
          ns: t.vault.listSecrets(),
          dev: await t.vault.listDeviceSecrets(),
          // Lo que quedó a deber un sellado. Va en el volcado porque si no se ve, no se
          // salda: son cajones cuyos miembros NO están leyendo sus variables.
          pending: await t.vault.secretDebts(),
          // Y quién NO puede abrir lo suyo. Es lo mismo visto desde el aparato, que es
          // como lo mira quien administra: «este servicio está en el acta y aun así no
          // arranca». Sin esto solo se veía en el log del propio servicio.
          incomplete: await t.vault.incompleteMembers(),
          ...(lastSecretError ? { secretError: lastSecretError } : {}),
          ...(lastSecretValue ? { revealed: lastSecretValue } : {}),
          ...(lastSecretHistory ? { history: lastSecretHistory } : {}),
          ...(lastBackup ? { backup: lastBackup } : {})
        })
        lastSecretError = null
        lastSecretValue = null
        lastSecretHistory = null
        lastBackup = null
        ipcWrite(devFile, { v: 1, at: Date.now(), req: reqId, profile: t.id, ...(await t.vault.listDevices()) })
        // Acta del perfil: quién es del perfil y qué puede hacer cada uno (`members`/`caps`).
        try { ipcWrite(path.join(dir, 'acta.json'), { v: 1, at: Date.now(), req: reqId, profile: t.id, ...(await t.vault.profileMembers()), blocked: t.vault.listBlocked?.() || [] }) } catch (_) {}
      }

      // PERFIL del usuario (apodo, foto, datos) tal como lo tiene la bóveda: `dotrino-vault me`.
      // Solo se vuelca cuando se PIDE, no en cada señal: es contenido del usuario y no tiene
      // por qué quedar escrito en un archivo suelto cada vez que alguien mira los miembros.
      // La FOTO no entra en el volcado (son hasta ~90 KB de data-URI que nadie va a leer en
      // una terminal): solo se dice que la hay, de qué tipo y cuánto pesa.
      if (meReq) {
        rm(meReqFile)
        try {
          const tm = resolveTarget(meReq) || { id: mgr.currentId(), vault: mgr.current() }
          const me = profileToShow(tm.vault, { conPrivados: true })
          ipcWrite(meFile, { v: 1, at: Date.now(), req: meReq.id || null, profile: tm.id, me })
        } catch (e) { console.error('[vault] could not dump the profile:', e.message) }
      }
    } catch (e) {
      console.error('[vault] error handling a control signal:', e.message)
    }
  }

  // --- CÓMO LLEGAN LAS ÓRDENES DEL CLI ---
  //
  // El CLI escribe un archivo de petición en el dir de datos y hay que despertar al
  // daemon para que lo lea. Durante mucho tiempo eso fue una SEÑAL (SIGUSR1/SIGUSR2), y
  // por eso el vault no servía de nada en Windows: ahí esas señales no existen, así que
  // `pair`, `approve`, `members` y la TUI no podían pedirle nada al daemon. El `status`
  // engañaba, porque solo lee un archivo.
  //
  // Ahora la campanita es VIGILAR LA CARPETA (`fs.watch`), que funciona en los tres
  // sistemas, más un repaso periódico por si el watcher se pierde un evento (pasa en
  // carpetas de red y en algunos montajes). Las señales se mantienen donde existen: no
  // estorban y hacen que la respuesta sea inmediata.
  const SWEEP_MS = 2000
  let serving = false
  let anotherRound = false
  async function serve () {
    // Una a la vez (las peticiones se consumen y se borran), pero lo que llegue mientras
    // tanto NO se pierde: se anota y se da otra vuelta al terminar. Antes se descartaba,
    // y la petición se quedaba esperando al repaso de 2 s — tiempo de sobra para que
    // quien pidió escribiera la siguiente encima.
    if (serving) { anotherRound = true; return }
    serving = true
    try {
      // OJO: `fs.watch` avisa al CREAR el archivo, antes de que el CLI termine de
      // escribirlo. Si se lee a medias, el JSON no parsea y la petición se pierde con
      // sus datos — y el emparejamiento salía como si fuera de un dispositivo normal,
      // sin el `--service`, emitiendo un cert con el scope equivocado. Así que solo se
      // atiende cuando el archivo YA parsea; si no, lo recoge el repaso de 2 s.
      if (readJsonSafe(pairReqFile)) await handlePairingRequest()
      await handleRequests()
    } catch (e) { console.error('[vault] error serving a request:', e.message) }
    finally { serving = false }
    if (anotherRound) { anotherRound = false; await serve() }
  }

  try {
    fs.watch(dir, (_ev, file) => { if (!file || /-request\.json$/.test(file)) serve() })
  } catch (e) {
    console.error('[vault] could not watch %s (%s); will be served by polling only', dir, e.message)
  }
  const sweep = setInterval(serve, SWEEP_MS)
  sweep.unref?.()

  // POSIX: la señal sigue valiendo como atajo inmediato. En Windows no existe y no pasa nada.
  // Van por `atender()` y NO llaman directo: si no, la señal y el vigilante corren a la
  // vez, la primera consume la petición y la segunda la lee vacía — y un `pair --service`
  // acababa emitiendo un cert de dispositivo normal, con el scope equivocado.
  if (process.platform !== 'win32') {
    process.on('SIGUSR1', () => { serve() })
    process.on('SIGUSR2', () => { serve() })
  }

  // --- apagado limpio ---
  const shutdown = (sig) => {
    console.log(`\n[vault] ${sig} → stopping…`)
    rm(pairFile); rm(pendingEnrollFile)
    try { mgr.close() } catch (_) {}
    process.exit(0)
  }
  process.on('SIGTERM', () => shutdown('SIGTERM'))
  process.on('SIGINT', () => shutdown('SIGINT'))

  /**
   * ARRANCAR YA UNIDO A UNA CUENTA — lo que hace desplegable un contenedor.
   *
   * El problema del contenedor no es la bóveda: es el PRIMER APARATO. Una bóveda recién
   * levantada tiene que **enseñar** una invitación y **recibir** de vuelta un código
   * tecleado, y un contenedor no tiene pantalla ni teclado. Con una sola bóveda no hay
   * salida: alguien tiene que entrar (`docker exec`, `kubectl exec`, ECS Exec).
   *
   * Con dos, sí la hay, y es este camino: **la invitación la hace la bóveda que TIENE un
   * humano delante** (tu PC) y el contenedor solo la acepta. Entonces todo lo interactivo
   * pasa del lado donde hay alguien —el código se teclea allí— y el contenedor no
   * necesita más que dos cosas que ya tiene: la invitación al arrancar, y su registro.
   *
   *     docker run -e DOTRINO_JOIN="$(dotrino-vault pair --quiet)" …
   *     docker logs -f dotrino-vault      → «type this code in the other vault: 123456»
   *     dotrino-vault approve 123456      (en tu PC)
   *
   * `DOTRINO_JOIN_FILE` es lo mismo apuntando a un archivo, y es lo que hay que usar en
   * serio: una variable de entorno la ve cualquiera con `docker inspect`, y aunque la
   * invitación caduque y sea de un solo uso, no tiene por qué quedar ahí escrita.
   *
   * SE HACE UNA VEZ. La invitación consumida se anota y no se vuelve a intentar aunque la
   * variable siga puesta: si no, cada reinicio del contenedor pediría entrar otra vez.
   */
  function bootstrapJoin () {
    const raw = process.env.DOTRINO_JOIN_FILE
      ? (() => { try { return fs.readFileSync(process.env.DOTRINO_JOIN_FILE, 'utf8') } catch (e) { console.error('[vault] could not read DOTRINO_JOIN_FILE: %s', e.message); return '' } })()
      : (process.env.DOTRINO_JOIN || '')
    const text = String(raw).trim()
    if (!text) return

    let qr = null
    try { qr = parseInvite(text) } catch (_) {}
    // Lo mismo que `dotrino-vault join` (ver `ctl.js`): basta `sn` + la cita del proxio o
    // la llave. Exigir `iss` dejaba fuera a la invitación corta, que es la única que emite
    // `pair` hoy — así que este camino de despliegue no había forma de que funcionara.
    if (!qr?.sn || !(qr?.conn || qr?.iss)) {
      console.error('[vault] the invitation in DOTRINO_JOIN is not valid; ignoring it')
      return
    }
    const mark = path.join(dir, 'bootstrap.json')
    const done = readJsonSafe(mark)
    if (done?.sn === qr.sn) return // ya se usó: un reinicio no vuelve a pedir entrar

    ipcWrite(mark, { at: Date.now(), sn: qr.sn, ...(qr.iss ? { iss: qr.iss } : {}) })
    ipcWrite(path.join(dir, 'join-request.json'), {
      qr,
      label: 'bóveda',
      ...(process.env.DOTRINO_JOIN_NAME ? { name: process.env.DOTRINO_JOIN_NAME } : {})
    })
    console.log('[vault] joining the account of another vault (invitation from the deployment)…')
    console.log('[vault] the code to type in the OTHER vault will appear below')
    serve()
  }
  bootstrapJoin()

  // ACTUALIZAR EL PAQUETE = ACTUALIZAR EL SERVICIO. El instalador no puede reiniciarnos
  // (somos un servicio de USUARIO y él corre como root), así que lo hacemos nosotros: si
  // el binario cambia en el disco, nos vamos y systemd nos levanta con el nuevo. Solo bajo
  // systemd; ver `src/selfupdate.js` para por qué eso no es negociable.
  const watchdog = watchBinary({
    log: console.log,
    exit: () => shutdown('new binary installed')
  })
  if (watchdog) console.log('[vault] watching for updates: a new binary restarts the service on its own')

  // El icono en la bandeja mientras la bóveda corre (Windows y Linux, con sesión gráfica).
  // Al irse el daemon se cierra la tubería y el icono se va solo: no hace falta pararlo.
  if (!startTray({ log: console.log })) ensureTrayWindow().catch((e) => console.log('[vault] tray icon: could not install the window next to the vault: %s', e.message))

  /**
   * ¿SALIÓ UNA VERSIÓN NUEVA? Una lectura al día, y nada más.
   *
   * Esto NO descarga ni instala: sería meter código en la máquina que guarda la maestra sin
   * que nadie diga que sí, y eso es justo el interruptor remoto que el proyecto no tiene
   * (`src/update.js` lo explica entero). Traerla la escribe una persona: `dotrino-vault
   * update`.
   *
   * Lo que arregla es lo que de verdad dolió el 2026-09-19: el replicador llevaba quince
   * días atrás y las bóvedas dos versiones, y NADA lo decía en ninguna pantalla.
   *
   * SI NO SE PUEDE MIRAR, SE DICE — una vez por motivo, no en cada intento. Antes se callaba
   * («no saber si hay versión nueva no es un problema del usuario»), y eso choca con §15:
   * «no se pudo mirar» NUNCA es «estás al día». El 2026-09-24 una bóveda se quedó en la
   * 0.130.0 con la 0.131.0 publicada y el log no decía nada: no había forma de saber si
   * estaba al día o si no había podido preguntar.
   */
  let lastFailure = null
  const checkRelease = async () => {
    let r
    try { r = await latestRelease() } catch (e) { r = { ok: /** @type {const} */ (false), reason: e?.message || String(e) } }
    if (r.ok === false) {
      if (r.reason !== lastFailure) console.log(`[vault] could not check for a new version: ${r.reason} · trying again in an hour`)
      lastFailure = r.reason
      // Un fallo al arrancar (la red todavía no está) no puede costar un día entero.
      setTimeout(checkRelease, 60 * 60_000).unref?.()
      return
    }
    lastFailure = null
    latestPublished = { version: r.version, checkedAt: Date.now() }
    writeState()
    if (!isNewer(r.version, daemonVersion)) return

    /**
     * SE ACTUALIZA SOLA. PEDIR PERMISO ES UN AJUSTE (dueño, 2026-10-08).
     *
     * Por defecto no se le pregunta a nadie: lo que se baja se verifica contra la
     * atestación del release antes de tocar el disco, y eso no depende de que alguien
     * conteste. Antes se pedía permiso según quién hubiera en el acta y según si decía que
     * le llegan los avisos; eran condiciones que explicar y que se desalineaban, y una
     * bóveda podía quedarse atrás sin que nadie lo viera.
     *
     * Quien quiera decidir cada actualización lo enciende: `dotrino-vault update --approval
     * on` (`src/settings.js`). Entonces se le pide a TODO el que tenga `aprueba`, reciba
     * avisos o no, y sin un sí no se instala. Si en el acta no aprueba nadie, se actualiza
     * igual: esperar un sí que nadie puede dar sería no actualizarse nunca.
     *
     * Lo que cada aprobador dijo de sus avisos (`notifiedAt`, `src/notifiable.js`) no
     * decide nada: se enseña junto al pedido sin respuesta, para ver a cuál no le suena.
     */
    // SI EL AJUSTE NO SE PUEDE LEER, NO SE ACTUALIZA: el valor por defecto es no preguntar,
    // así que suponerlo sería saltarse la aprobación que el dueño pidió.
    let askPermission
    try { askPermission = readSettings(dir).updateApproval } catch (e) {
      console.log(`[vault] version ${r.version} is out, but the settings could not be read (${e?.message || e}) · not updating`)
      return
    }
    // EN TODOS LOS PERFILES: el ajuste es de la bóveda, no de una cuenta (dueño, 2026-10-08).
    // Basta con que UNO tenga quien apruebe para que se pida, y se le pide a todos.
    //
    // Y si hay que pedir y no se puede saber a quién, tampoco se actualiza: una lista vacía
    // o a medias sería «nadie aprueba, adelante», el repliegue que abre la puerta justo
    // cuando algo se rompió.
    const inProgress = runningProfiles()
    let whoApproves = []
    if (askPermission) {
      try { whoApproves = await approversOfAll(inProgress) } catch (e) {
        console.log(`[vault] version ${r.version} is out, but the approvers could not be read (${e?.message || e}) · not updating`)
        return
      }
    }
    const withNotices = whoApproves.filter((a) => a.notifiedAt).length

    // CÓMO SE INSTALÓ decide si puede instalar ella misma (update.js, `installKind`): la de
    // usuario de Linux, el instalador de Windows y la app de macOS, sí. Por npm, Docker o un
    // checkout se actualiza por su propia vía: se dice en el log y nada más (no es «hace
    // falta root», y avisar eso al teléfono sería mentirle).
    const kind = installKind()
    if (kind === 'other') {
      if (warnedOther !== r.version) { warnedOther = r.version; console.log(`[vault] version ${r.version} is out (this one is ${daemonVersion}) · update it the way you installed it (npm, Docker, git)`) }
      return
    }
    // INSTALADA COMO PAQUETE DEL SISTEMA (.deb o .rpm en /usr/bin, o una app en una carpeta
    // que no es tuya): este proceso no puede tocarla. Se dice, con las salidas, y no se intenta nada.
    if (kind === 'system') {
      console.log(`[vault] version ${r.version} is out (this one is ${daemonVersion}) · installed as a system package, so it cannot update itself: \`dotrino-vault update\` (needs sudo), or move to a user install with the tarball's install.sh`)
      // …Y SE LE DICE A QUIEN APRUEBA, en todos los perfiles (dueño, 2026-10-08: «si se
      // requiere root por algún motivo, simplemente se notifica al aprobador que hay
      // actualización y necesita root»). El log no lo lee nadie; el teléfono sí. UNA vez por
      // versión, apuntado para que un reinicio no lo repita (`update-root-told.json`).
      let said
      try { said = readRootTold(dir) } catch (e) {
        console.log(`[vault] update: whether the approvers were already told could not be read (${e?.message || e}) · not telling them again`)
        return
      }
      if (shouldTellRoot(said, r.version, isNewer) && warningRoot !== r.version) {
        warningRoot = r.version
        tellEveryone({ ev: 'update-needs-root', version: r.version, from: daemonVersion }, ({ todos: all, alguno: anyOne }) => {
          warningRoot = null
          // Con que salió en algún perfil ya está dicho: repetirlo mañana a los que sí lo
          // oyeron por uno que no pudo sería timbrar de más.
          if (all || anyOne) { try { writeRootTold(dir, { version: r.version, at: Date.now() }) } catch (e) { console.log(`[vault] update: could not note that the approvers were told: ${e.message}`) } }
          else console.log(`[vault] update: the approvers could not be told that ${r.version} needs administrator rights · it will try again on the next check`)
        })
      }
      return
    }
    if (updating) return
    updating = true
    try {
      // (`aprobada`: ya dijeron que sí a esta versión y la instalación falló; no se vuelve a
      // preguntar por lo que ya se aprobó, se reintenta instalar.)
      if (whoApproves.length && approved !== r.version) {
        // UNA VEZ POR VERSIÓN (dueño, 2026-10-08): el pedido dura un día y no se repite. Si
        // se denegó o venció, esa versión queda sin aprobar y se vuelve a preguntar solo
        // cuando salga una MÁS NUEVA. Lo preguntado se apunta al pedir y sobrevive a un
        // reinicio (`update-asked.json`); si no se puede leer, no se actualiza y se dice.
        let asked
        try { asked = readAsked(dir) } catch (e) {
          console.log(`[vault] version ${r.version} is out, but what was already asked could not be read (${e?.message || e}) · not updating`)
          return
        }
        const whom = whoApproves.map((a) => ({ profile: a.profile, id: a.id, label: a.label, notifiedAt: a.notifiedAt }))
        if (!shouldAsk(asked, r.version, isNewer)) {
          // Un «pendiente» que no es de este proceso es de antes de un reinicio: el pedido
          // murió con él, y nadie puede contestarlo ya.
          if (asked.result === 'pending') { asked = { ...asked, result: 'expired' }; writeAsked(dir, asked) }
          const newer = unansweredRequest?.version !== asked.version || unansweredRequest?.result !== asked.result
          unansweredRequest = { ...asked, approvers: whom }
          writeState()
          if (newer) console.log(`[vault] version ${r.version} is out (this one is ${daemonVersion}) · approval for ${asked.version} was asked on ${new Date(asked.askedAt).toISOString()} and not given (${asked.result}) · not asking again until a newer version · install it with: dotrino-vault update`)
          return
        }
        const askedAt = Date.now()
        writeAsked(dir, { version: r.version, askedAt, result: 'pending' })
        unansweredRequest = { version: r.version, askedAt, result: 'pending', approvers: whom }
        writeState()
        console.log(`[vault] version ${r.version} is out (this one is ${daemonVersion}) · asking ${whoApproves.length} approver(s) across ${new Set(whoApproves.map((a) => a.profileId)).size} profile(s), once · ${withNotices} of them said notifications reach it`)
        // Un pedido por perfil que tenga quien apruebe, a la vez. El primer sí basta, y los
        // que queden vivos en los demás se retiran (`src/updateApproval.js`).
        const withApprover = new Set(whoApproves.map((a) => a.profileId))
        const si = await firstYes(inProgress.filter((p) => withApprover.has(p.id)).map((p) => p.vault.askUpdateApproval({ version: r.version })))
        if (!si) {
          const result = resultOfNo(askedAt, UPDATE_TTL_MS)
          writeAsked(dir, { version: r.version, askedAt, result })
          unansweredRequest = { version: r.version, askedAt, result, approvers: whom }
          writeState()
          console.log(`[vault] update to ${r.version}: not approved (${result}) · it will not ask again for this version · install it with: dotrino-vault update`)
          return
        }
        approved = r.version
      } else if (whoApproves.length) {
        console.log(`[vault] version ${r.version} is out (this one is ${daemonVersion}) · already approved: installing`)
      } else if (askPermission) {
        console.log(`[vault] version ${r.version} is out (this one is ${daemonVersion}) · approval is on but no profile has an approver: updating on its own`)
      } else {
        console.log(`[vault] version ${r.version} is out (this one is ${daemonVersion}) · updating on its own`)
      }
      clearAsked(dir)
      if (unansweredRequest) { unansweredRequest = null; writeState() }
      const res = await installRelease(r, { log: (m) => console.log(m), kind, pid: process.pid })
      if (res.ok === false) {
        // Lo que NO cuadra no se instala, y se dice por qué: el archivo queda a mano.
        console.log(`[vault] update to ${r.version} NOT installed: ${res.reason}${res.file ? ` (file left at ${res.file})` : ''}`)
        return
      }
      // SE REINICIA YA, no cuando lo note el vigilante: este proceso sabe que acaba de cambiar
      // el binario. Esperar al vigilante (mira cada minuto y exige verlo dos veces) dejaba ~2
      // minutos con el CLI y la TUI nuevos hablando con el daemon viejo; el dueño abrió la
      // TUI justo ahí y no arrancó (2026-09-24). Solo bajo systemd, que es quien nos levanta:
      // sin él, irnos sería quedarnos apagados.
      // DEJAR DICHO QUE SE INSTALÓ, para que la versión nueva se lo cuente a quien aprueba al
      // arrancar (`anunciarActualizacion`). Si no se puede escribir se dice: la actualización
      // está hecha igual, lo que se pierde es el aviso.
      try { ipcWrite(updatedFile, { v: 1, from: daemonVersion, to: r.version, at: Date.now() }) } catch (e) {
        console.log(`[vault] update: ${r.version} installed, but the note to tell the approvers could not be written: ${e.message}`)
      }
      // Windows y macOS: hay que irse YA. En Windows el instalador cierra la bóveda y la vuelve
      // a arrancar; en macOS la levanta launchd o el relanzador que dejó la instalación.
      if (res.then === 'exit') {
        console.log(`[vault] update: ${r.version} installed · leaving so the new one starts`)
        shutdown(`updated to ${r.version}`)
      } else if (watchdog) {
        console.log(`[vault] update: ${r.version} installed · restarting now to run it`)
        shutdown(`updated to ${r.version}`)
      } else {
        console.log(`[vault] update: ${r.version} installed · restart the vault to run it`)
      }
    } catch (e) {
      console.log(`[vault] update to ${r.version} failed: ${e.message}`)
    } finally { updating = false }
  }
  let updating = false
  let warnedOther = null
  let approved = null
  let warningRoot = null

  /**
   * «ME ACTUALICÉ»: se lo cuenta a quien aprueba la versión NUEVA, ya corriendo (dueño,
   * 2026-10-08). Quien instaló —este daemon o `dotrino-vault update`— dejó `updated.json`;
   * si dice la versión que corre ahora, cada perfil avisa a sus aprobadores en cuanto está
   * identificado en el proxio, y el marcador se borra cuando salió en todos.
   *
   * No se borra lo que no se pudo leer ni lo que no salió: se dice y se reintenta. Un
   * marcador de una versión ya superada sí se quita: esa noticia caducó.
   */
  const announceUpdate = () => {
    if (!fs.existsSync(updatedFile)) return
    const m = ipcRead(updatedFile, null)
    if (!m || typeof m.to !== 'string') { console.log('[vault] update: updated.json exists but cannot be read · the approvers were not told'); return }
    if (m.to !== daemonVersion) {
      if (isNewer(daemonVersion, m.to)) rm(updatedFile)
      return   // todavía no corre esa versión: se anuncia cuando arranque
    }
    tellEveryone({ version: m.to, from: typeof m.from === 'string' ? m.from : null }, ({ todos: all }) => {
      if (all) rm(updatedFile)
      else console.log('[vault] update: some approvers were not told · it will try again on the next start')
    })
  }

  /**
   * Cuenta algo a quien aprueba en TODOS los perfiles en marcha (`announceUpdate`), cada uno
   * en cuanto está identificado en el proxio: reintenta cada pocos segundos hasta que salió
   * en todos o se agotan los intentos. `alTerminar({ todos, alguno })`.
   */
  function tellEveryone (notice, onFinish) {
    const completed = new Set()
    let attempts = 0
    const attempt = async () => {
      attempts++
      let missing = false
      for (const p of runningProfiles()) {
        if (completed.has(p.id)) continue
        if (!p.vault.isIdentified?.()) { missing = true; continue }
        try { await p.vault.announceUpdate(notice); completed.add(p.id) } catch (e) {
          missing = true
          if (attempts === 1 || attempts === ANNOUNCE_TRIES) console.log(`[vault] update: profile ${p.name} could not tell its approvers yet: ${e?.message || e}`)
        }
      }
      if (!missing) return onFinish({ todos: true, alguno: completed.size > 0 })
      if (attempts >= ANNOUNCE_TRIES) return onFinish({ todos: false, alguno: completed.size > 0 })
      setTimeout(attempt, ANNOUNCE_EVERY_MS).unref?.()
    }
    setTimeout(attempt, ANNOUNCE_EVERY_MS).unref?.()
  }
  announceUpdate()
  checkRelease()
  const releaseClock = setInterval(checkRelease, CHECK_EVERY_MS)
  releaseClock.unref?.()

  console.log('[vault] servicio listo.')
  return mgr
}

/**
 * LA VENTANA AL LADO DE LA BÓVEDA, sola. En un Linux con el .deb viejo la ventana que se encuentra
 * es la de /usr/bin, que el actualizador no toca y que no entiende `--tray` (abría la interfaz
 * entera cada 30 s: PC de Seyacat, 2026-12-05). Con una instalación de usuario se baja la ventana
 * del release (verificada, como cualquier actualización) y se pone al lado; desde ahí la pone al
 * día cada actualización. Cada paso se dice.
 */
async function ensureTrayWindow () {
  if (process.platform !== 'linux' || installKind() !== 'user') return
  const gui = findGui()
  if (!gui || path.dirname(gui) === userBinDir()) return
  if (guiSupportsTray(gui)) return
  const rel = await latestRelease()
  if (!rel || rel.ok === false) { console.log('[vault] tray icon: could not read the release to get the window: %s', (rel && 'reason' in rel && rel.reason) || 'no reason given'); return }
  console.log('[vault] tray icon: %s is too old; installing the window of %s next to the vault', gui, rel.version)
  const r = await installUserRelease(rel, { log: console.log, onlyWindow: true })
  if (r.ok === false) { console.log('[vault] tray icon: could not install the window (%s): %s', r.code || 'error', r.reason); return }
  console.log('[vault] tray icon: window %s installed next to the vault', rel.version)
  startTray({ log: console.log })
}

