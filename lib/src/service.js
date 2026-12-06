/**
 * Cliente de SERVICIO del vault (Node ≥22). Para que un servicio del ecosistema
 * (proxy, geo, bots…) sea un CLIENTE IDENTIFICADO más y obtenga sus secretos
 * del vault en vez de llevarlos en el `.env`:
 *
 *   1. En el vault:  `dotrino-vault pair --service proxy`  (QR/código con scope
 *      SOLO `vault:secrets:proxy`) y `dotrino-vault secret set proxy TURN_KEY_ID …`
 *   2. En el servicio (una vez):  `enrollService({ qr, ns, dir })` — genera la
 *      llave del servicio, muestra el código de aprobación y persiste
 *      `service-identity.json` (device + cert + iss + proxy).
 *   3. En cada arranque:  `waitForSecrets({ dir, ns })` — pide los secretos y,
 *      si el vault no está, REINTENTA para siempre (regla del ecosistema: sin
 *      vault, el servicio espera; no arranca con secretos viejos ni vacíos).
 *
 * Seguridad: la petición va firmada por la llave del servicio + cert (cadena
 * D←maestra, scope `vault:secrets:<ns>`); la respuesta viene SELLADA (ECDH
 * efímero + AES-GCM → el proxy no ve los valores) y FIRMADA por la maestra
 * (verificada contra la `iss` pineada en el enrolamiento → un relay no puede
 * inyectar secretos falsos).
 */
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { declare as compatDeclare } from '@dotrino/compat'
import {
  makeDeviceKey, makeDeviceEncKey, importDeviceEncKey, signWithDevice,
  verifyDeviceSig, makePairingCode, commitCode, pubkeyId, keyLabel } from '@dotrino/identity/capabilities'
import { openWrap, wrapForMember, decryptWithCek } from '@dotrino/identity/content'
import { verifyActa, sealKeyAt, sealersOf, memberCan, checkVaultReply, accountMismatch, verifySealerChain, actaHash } from '@dotrino/identity/acta'
import { sendToVault, acceptReply } from '@dotrino/identity/vault-seal'
import { MSG, secretsScope, isValidSecretsNs, VAULT_PROTOCOL, VAULT_SPEAKS } from './protocol.js'
import { PKG_VERSION } from './version.js'
import { makeEphemeralKey, openSealed } from './sealed.js'
import { parseInvite } from './invite.js'
import { atRestFor } from './atrest.js'
import { connectLocal, hasLocalVault } from './localdesk.js'
import { selfContext, selfMachine } from './proc.js'

const IDENTITY_FILE = 'service-identity.json'
const FRESH_WINDOW_MS = 5 * 60 * 1000

/**
 * QUÉ SOMOS, dentro de lo que ya va firmado (CONVENCIONES §14).
 *
 * Va DENTRO de `data` y no en el envoltorio a propósito: `data` lo firma la llave del
 * aparato, así que lo que la bóveda apunta y enseña es lo que ese aparato dijo **con su
 * llave**. Un inventario de versiones que cualquiera puede escribir no es un inventario.
 *
 * `PRODUCT` es el cliente de la bóveda —el que se instala con `@dotrino/env`—, que es
 * justo la pieza que se quedaba atrás sin que nadie se enterara: pedía `^0.33.2` con la
 * librería en 0.60 y enrolar contestaba `invalid cert: no-record`, que es verdad y no es la
 * causa.
 */
const PRODUCT = 'vault'
export const MY_VERSION = {
  product: PRODUCT,
  version: PKG_VERSION,
  protocol: VAULT_PROTOCOL,
  speaks: VAULT_SPEAKS
}

/**
 * La llave de FIRMA de un aparato, como la da `makeDeviceKey` y se guarda: la pública es el
 * JWK serializado; la privada, el JWK.
 * @typedef {{ publickey: string, privateJwk: JsonWebKey, label?: string }} DeviceKey
 */
/**
 * La llave de CIFRADO de un aparato, como se guarda (`enc` de `service-identity.json`).
 * @typedef {{ publickey: string, privateJwk: JsonWebKey }} DeviceEncKey
 */
/**
 * El papel de delegación que firma la bóveda: `iss` autoriza a `sub` para `scope` mientras el
 * acta no lo deje atrás (`seq`). Los del modelo viejo traen `exp` y no `seq`.
 * @typedef {{ v: number, iss: string, sub: string, scope: string | string[], iat: number, seq?: number, exp?: number, nonce?: string, sig: string }} Cert
 */
/**
 * CON QUÉ IDENTIDAD HABLA un servicio a su bóveda: `dir` (lee `service-identity.json`) o, en
 * su lugar, la identidad por parámetros, que es como la trae un agente de remote-agent.
 * @typedef {object} ServiceConn
 * @property {string} [dir]
 * @property {string} [proxyUrl]
 * @property {string} [masterPubkey]
 * @property {DeviceKey} [device]
 * @property {Cert} [cert]
 * @property {number} [timeoutMs]
 */
/**
 * Quién dice ser el servicio que pide (ver `declarationOf`).
 * @typedef {object} ServiceDeclaration
 * @property {string} [product]
 * @property {string} [version]
 * @property {string[]} [needs]  permisos del acta que necesita
 */
/**
 * El cliente del proxio tal como lo deja `freshClient`: con la llave de un solo uso de la
 * conexión (`replyKey`), a la que la bóveda sella la respuesta.
 * @typedef {import('@dotrino/proxy-client').WebSocketProxyClient & { replyKey?: string, local?: undefined }} ProxyVaultClient
 */
/**
 * Por dónde se habla con la bóveda: el proxio o su socket en esta máquina (`connectLocal`).
 * @typedef {ProxyVaultClient | Awaited<ReturnType<typeof connectLocal>>} VaultClient
 */

/**
 * El anuncio de quien pide: el de esta librería, o el del SERVICIO que la usa si dice quién es
 * (`product`, `version`) y qué permisos del acta necesita (`needs`, `@dotrino/compat` ≥ 0.5.0).
 * La bóveda enseña lo que le falte en su fila (dueño, 2026-10-27).
 * @param {ServiceDeclaration} [d]
 */
function declarationOf ({ product, version, needs } = {}) {
  if (!product && !version && !needs) return MY_VERSION
  return compatDeclare({
    product: product || MY_VERSION.product, version: version || MY_VERSION.version,
    protocol: VAULT_PROTOCOL, speaks: VAULT_SPEAKS, ...(needs ? { needs } : {})
  })
}

let _globalsInstalled = false
function installNodeGlobals () {
  if (_globalsInstalled) return
  _globalsInstalled = true
  // localStorage en memoria: @dotrino/proxy-client lo usa solo para su keypair
  // de canales (que un servicio no necesita persistir). Se define SIN leer el
  // getter nativo: en Node ≥22 acceder a `globalThis.localStorage` sin
  // `--localstorage-file` es no-funcional y además emite un warning.
  const desc = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
  const isUsable = desc && 'value' in desc && typeof desc.value?.getItem === 'function'
  if (!isUsable) {
    const mem = new Map()
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: {
        getItem: (k) => (mem.has(k) ? mem.get(k) : null),
        setItem: (k, v) => mem.set(k, String(v)),
        removeItem: (k) => mem.delete(k),
        clear: () => mem.clear(),
        key: (i) => [...mem.keys()][i] ?? null,
        get length () { return mem.size }
      }
    })
  }
  if (typeof globalThis.WebSocket === 'undefined') {
    throw new Error('this runtime has no global WebSocket: use Node >=22')
  }
}


/**
 * La respuesta al `hello` va firmada y con el `sn` DENTRO de lo firmado. Comprobarlo
 * ata la respuesta a ESTA sesión: no vale la de otro emparejamiento ni la de otra
 * bóveda. Ojo con lo que NO prueba: cualquiera puede firmar con una llave suya, así
 * que esto no dice que sea TU bóveda — eso lo dice el código de 6 dígitos, que solo
 * aprende la bóveda donde tú lo tecleas.
 */
async function verifyHello (p, sn) {
  const b = p?.body
  if (!b?.iss || b.sn !== sn) throw new Error('the vault answered a different pairing')
  if (!(await verifyDeviceSig({ publickey: b.iss, data: b, signature: p.signature }))) {
    throw new Error('the vault reply is not properly signed')
  }
  // El modo también viene aquí, y aquí viene FIRMADO por la bóveda. Se comprueba
  // de nuevo aunque ya se haya mirado el del QR: en la forma corta el QR es un
  // código que pasó por manos ajenas, y esta es la primera vez que la bóveda
  // dice de su puño y letra qué se propone hacer.
  rejectAdoption(b.m)
  return b
}

/**
 * UN AGENTE NUNCA TRANSFIERE SU IDENTIDAD: el vault propone, el agente acepta.
 *
 * El emparejamiento tiene dos modos y los declara la bóveda en la invitación:
 * `join` (el que se enrola entra a la cuenta de la bóveda) y `adopt` (la bóveda
 * se queda con la cuenta que trae el aparato). El segundo existe para APARATOS,
 * que llegan con una cuenta propia y una historia que conservar.
 *
 * Un agente no tiene nada de eso: es un servicio, su identidad se la da el vault
 * y no hay caso en que quiera empujar la suya hacia arriba. Así que este camino
 * no se negocia, se rechaza — y se rechaza ACÁ, cuando el humano pega la
 * invitación, en vez de dejar que el viaje termine en un «intent-mismatch» del
 * otro lado que no le explica nada a nadie.
 */
function rejectAdoption (mode) {
  if (mode !== 'adopt') return
  throw new Error(
    'this invitation was opened to ADOPT the device account, and an agent does not transfer its identity: ' +
    'the vault grants it one. Open the pairing without `--adopt` (`dotrino-vault pair --service <ns>`).'
  )
}

/**
 * Canjea la cita del QR y devuelve la instancia a la que apunta.
 *
 * Una cita se quema al usarse y caduca en minutos, así que un error acá casi
 * siempre significa lo mismo para quien lo lee: el código ya se usó o venció, y
 * hay que pedir otro en la bóveda. Se dice así, no con el error crudo.
 */
async function resolveAppointment (client, code) {
  if (!code) throw new Error('the invitation carries no pairing code')
  if (typeof client.redeemPairingCode !== 'function') {
    throw new Error('this proxy does not support pairing codes (update @dotrino/proxy-client)')
  }
  const r = await client.redeemPairingCode(code)
  if (!r?.ok || !r.instance) {
    throw new Error(`that code is no good: ${r?.error || 'not valid'}. Ask the vault for a new one.`)
  }
  return r.instance
}

/**
 * EL MÁS CORTO PRIMERO: si la bóveda está en ESTA máquina, se le habla por su socket y no
 * se sale a internet (dueño, 2026-09-03: «estando en la misma máquina debería ser
 * inmediato»). Es el mismo protocolo y las mismas comprobaciones; lo único que cambia es
 * por dónde van los bytes.
 *
 * No es un repliegue que tape nada: el socket o está o no está, y no estar es el caso
 * normal —la bóveda suele vivir en otra máquina—. Lo que sí sería un repliegue es callar
 * un fallo del socket y salir por el proxio como si nada, así que se dice.
 */
/**
 * @param {string} proxyUrl
 * @param {number} [connectTimeoutMs]
 * @param {string|null} [master]  la llave de la bóveda; sin ella no se busca su socket
 * @returns {Promise<VaultClient>}
 */
async function freshClient (proxyUrl, connectTimeoutMs = 20000, master = null) {
  installNodeGlobals()
  // El id sale de la LLAVE de la bóveda, que es lo único que quien llama sabe seguro de
  // ella. Sin llave no se busca socket: no habría forma de saber cuál es el suyo.
  const masterId = master ? (await pubkeyId(master)).slice(0, 16) : null
  if (masterId && hasLocalVault(masterId)) {
    try { return await connectLocal({ masterId }) } catch (e) {
      console.error('[vault] the local desk is there but did not answer (%s): going out through the proxy', e.message)
    }
  }
  const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
  // WEBRTC SOLO DONDE EXISTE. En Node no hay `RTCPeerConnection`, así que encenderlo
  // reventaría al negociar; en un navegador es nativo y es el camino directo que hay que
  // preferir. Se mira si está, en vez de apagarlo a mano para siempre: el día que este
  // código corra en un navegador —o que Node lo traiga— se enciende solo.
  const hasWebRTC = typeof globalThis.RTCPeerConnection === 'function'
  // LA LLAVE DE UN SOLO USO de esta conexión (`docs/sealed-requests.md`): va dentro de cada
  // petición firmada (`rek`) y la bóveda le sella la respuesta. Sin `myEncPub`, para no
  // anunciarla: no es la llave de cifrado del servicio.
  const { makeEncKeypair } = await import('@dotrino/proxy-client')
  const replyKey = await makeEncKeypair()
  /** @type {ProxyVaultClient} */
  const client = new WebSocketProxyClient({ url: proxyUrl, enableWebRTC: hasWebRTC, autoReconnect: false, myEncPrivateKey: replyKey.privateKey })
  client.replyKey = replyKey.encPub
  // connect() del cliente solo se resuelve con 'connected' y solo rechaza en el
  // evento 'error' de transporte: si el socket cierra LIMPIO antes de 'connected'
  // (p.ej. el proxy banea la IP y envía close 1008), la promesa quedaría colgada
  // para siempre y waitForSecrets no reintentaría. Le ponemos un timeout propio.
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('timeout connecting to the proxy')), connectTimeoutMs)
  })
  try {
    await Promise.race([client.connect(), timeout])
  } catch (e) {
    try { client.close() } catch (_) {}
    // El 'error' de transporte del cliente puede llegar como un Event sin
    // `message` → sin esto el operador ve una línea de error vacía.
    const why = e?.message || e?.type || 'transport error'
    throw new Error(`could not connect to the proxy ${proxyUrl}: ${why}`)
  } finally {
    clearTimeout(timer)
  }
  return client
}

/** Identifica la conexión bajo la pubkey del servicio (para ser direccionable). */
async function identifyAsService (client, device) {
  // El sobre lo arma el pilar (`identifyAs`), que le pone el destinatario.
  await client.identifyAs({ publickey: device.publickey, sign: (d) => signWithDevice({ privateJwk: device.privateJwk, data: d }) })
}

/** `rek` dentro de lo firmado: a esa llave se sella la respuesta. El socket local no la lleva. */
const rekOf = (client) => (client?.replyKey ? { rek: client.replyKey } : {})

const toldOnce = new Set()
const warnOnce = (line) => { if (toldOnce.has(line)) return; toldOnce.add(line); console.error(line) }

/**
 * MANDA UNA PETICIÓN A LA BÓVEDA, SELLADA (`@dotrino/identity/vault-seal`): entera, a la llave
 * de transporte de cada bóveda de la cuenta (las de `acta`, la última que este servicio
 * verificó, o una más nueva que encadene con ella), y enrutada a `dest`. A un replicador
 * (`to`), solo a él.
 */
function sendVault (client, dest, payload, { acta = null, to = null } = {}) {
  return sendToVault(client, { dest, to, acta, payload, warn: warnOnce })
}

/** Cuánto espera un agente a que alguien apruebe (el pedido vive 5 min en la bóveda). */
export const APPROVAL_TIMEOUT_MS = 5 * 60 * 1000 + 10 * 1000

/**
 * Espera la respuesta de la bóveda. Con `guard` (las peticiones de SECRETOS), un `vault.error`
 * solo cuenta si viene firmado con la llave de sellado que nombra el acta y atado a ESTA
 * petición (`re`, la huella de su firma): lo que va a la cuenta lo reciben todas sus bóvedas,
 * y la que no puede servir contestaba con un error que se tomaba por la respuesta (accounts se
 * quedaba sin secretos, 2026-10-18). Un error que no se verifica no corta nada; si al acabar el
 * plazo nadie contestó otra cosa, se dice cuál fue, y que no se pudo comprobar.
 */
function waitForMsg (client, predicate, timeoutMs = 30000, guard = null) {
  return new Promise((resolve, reject) => {
    let unverified = null
    const off = client.on('message', async (_from, payload, meta) => {
      if (!payload || typeof payload !== 'object' || !predicate(payload)) return
      // Lo que no es un error tiene que volver SELLADO (salvo por el socket local, y durante la
      // migración, que se dice). Un error sin firma no decide nada de todos modos.
      if (payload.type !== MSG.ERROR && !acceptReply({ meta, local: !!client.local, type: payload.type, warn: warnOnce })) return
      if (guard && payload.type === MSG.ERROR && !await isMyVaultError(payload, guard)) { unverified = payload; return }
      cleanup(); resolve(payload)
    })
    const t = setTimeout(() => {
      cleanup()
      if (unverified) reject(Object.assign(new Error(`no verifiable reply from the vault; an unverified one said: ${unverified.error}`), { code: 'unverified-error' }))
      else reject(new Error('timeout waiting for the vault reply'))
    }, timeoutMs)
    const cleanup = () => { off(); clearTimeout(t) }
  })
}

/** La huella con la que la bóveda ata un error a la petición que lo causó (`re`). */
export const requestRef = (signature) => createHash('sha256').update(String(signature || '')).digest('hex')

/** ¿Este error lo firmó una llave de sellado del acta, y es para esta petición? */
export async function isMyVaultError (p, { re, masterPubkey, knownSeq = null, knownSealers = null, askSealerChain = null }) {
  if (!p?.signed || p.signed.re !== re || p.signed.op !== 'secrets.error' || p.signed.error !== p.error) return false
  try { await verifyResponder({ body: p.signed, seal: p.seal, acta: p.acta, masterPubkey, knownSeq, knownSealers, askSealerChain }); return true } catch (_) { return false }
}

const identityFileOf = (dir) => path.join(dir, IDENTITY_FILE)

/**
 * Lee la identidad persistida del servicio ({device, cert, iss, proxy, ns}) o null.
 *
 * CIFRADA EN REPOSO (`atrest.js`) con una clave ligada a ESTA máquina: el archivo
 * lleva la llave privada del dispositivo, así que copiarlo a otro equipo no sirve.
 * Un archivo de una versión anterior (en claro) se lee igual y queda cifrado en la
 * primera escritura.
 */
export function readServiceIdentity (dir) {
  try {
    const text = fs.readFileSync(identityFileOf(dir), 'utf8')
    return JSON.parse(atRestFor(dir).decrypt(text))
  } catch (_) { return null }
}

function writeServiceIdentity (dir, obj) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const f = identityFileOf(dir)
  const blob = atRestFor(dir).encrypt(JSON.stringify(obj, null, 2))
  fs.writeFileSync(f, blob, { mode: 0o600 })
}

/**
 * ¿LO DICE MI BÓVEDA, DE ESTA SESIÓN? Lo que va a la cuenta lo reciben todas sus bóvedas y
 * cualquiera que lo vea pasar puede contestar. Un reto o un error solo cuentan si vienen
 * firmados con la maestra de la invitación (`iss`) y con el `sn` de esta sesión; lo demás
 * se descarta, venga de quien venga. Sin esto, un `vault.error` de cualquiera tumbaba el alta.
 */
export async function fromMyVault (p, qr) {
  const b = p?.signed
  if (!p?.vsig || !b || typeof b !== 'object' || !qr?.iss) return false
  if (b.iss !== qr.iss || b.sn !== qr.sn || b.type !== p.type) return false
  try { return await verifyDeviceSig({ publickey: qr.iss, data: b, signature: p.vsig }) } catch (_) { return false }
}

/**
 * QR CORTO: se le pregunta a la bóveda QUIÉN ES, punto a punto, presentando el `sn`.
 *
 * Sale de dentro de `enrollWithVault` para poder preguntarlo ANTES de enrolar: quien
 * enrola necesita el nombre de la cuenta para saber dónde guardar (la etiqueta de bóveda
 * es una carpeta con ese nombre), y pedírselo al usuario cuando la bóveda ya lo sabe es
 * fricción sin nada a cambio.
 *
 * Devuelve el mismo `qr` con `iss`, `proxy` y `acct` puestos. Con un QR largo no pregunta
 * nada: ya los trae.
 */
export async function sayHello (client, qr) {
  if (qr.iss) return qr
  const target = await resolveAppointment(client, qr.conn)
  const hello = await new Promise((resolve, reject) => {
    // Un error aquí no se puede verificar (todavía no se sabe quién es la bóveda), así que no
    // se le hace caso: o llega el hello firmado, o se agota el plazo.
    const off = client.on('message', (_f, p) => {
      if (p?.type === MSG.HELLO_OK) { finish(); verifyHello(p, qr.sn).then(resolve, reject) }
    })
    const t = setTimeout(() => { finish(); reject(new Error('the vault did not answer: that code may have expired or be someone else\'s')) }, 15000)
    const finish = () => { off(); clearTimeout(t) }
    try { client.send(target, { type: MSG.HELLO, sn: qr.sn }) } catch (e) { finish(); reject(e) }
  })
  return { ...qr, iss: hello.iss, proxy: hello.proxy || qr.proxy, ...(hello.acct ? { acct: hello.acct } : {}) }
}

/**
 * El hello de esa invitación, sin enrolar nada: devuelve el `qr` ENRIQUECIDO con
 * `iss`, `proxy` y `acct`.
 *
 * Devuelve el qr y no solo el nombre PORQUE LA CITA SE QUEMA AL CANJEARLA. Quien
 * pregunta el nombre de la cuenta y después enrola estaría canjeando dos veces la
 * misma cita, y el segundo canje falla con «código no válido o ya usado» — un error
 * que señala a la invitación cuando el problema es haberla gastado uno mismo.
 * Con el qr enriquecido, `sayHello` corta por su `if (qr.iss) return qr` y el
 * enrolamiento no vuelve a salir a preguntar.
 */
export async function vaultHello (qr) {
  if (typeof qr === 'string') qr = parseInvite(qr)
  if (!qr?.sn) throw new Error('that does not look like a vault invitation')
  if (qr.iss) return qr
  const client = await freshClient(qr.proxy || 'wss://proxy.dotrino.com')
  try { return await sayHello(client, qr) } finally { try { client.close() } catch (_) {} }
}

/**
 * Cómo se llama la cuenta de esa invitación, sin enrolar nada.
 *
 * OJO: gasta la cita. Si además vas a enrolar, usá `vaultHello` y pasale al enroll el
 * qr que devuelve; si no, el enrolamiento se encuentra la cita quemada.
 */
export async function vaultAccountName (qr) {
  if (typeof qr === 'string') qr = parseInvite(qr)
  if (qr?.acct) return qr.acct
  return (await vaultHello(qr)).acct || ''
}

/**
 * EL ENROLAMIENTO, a secas: con una invitación de la bóveda (en cualquiera de sus
 * formas) crea las DOS llaves del aparato —firma y cifrado—, pide el cert y lo
 * verifica. **No persiste nada**: devuelve la identidad y quien llama decide dónde
 * vive (`enrollService` la guarda como servicio; `@dotrino/remote-agent` como
 * `link.json`). Es el único sitio del ecosistema donde se enrola un agente headless:
 * si falta algo al enrolar, se añade aquí y lo heredan todos.
 *
 * `withEncKey`: estrenar llave de CIFRADO y registrarla en el acta. Por defecto sí: sin ella
 * el aparato entra pero no le llega ningún secreto.
 *
 * Un REPLICADOR entra con `false`, y no es una optimización: es su garantía. Regla del
 * dueño (2026-09-02), *«recibirá todos los sobres que se generen, ningún sobre firmado
 * para él»*. Sin `encPub` en el acta no hay a dónde envolverle nada, así que repartir no
 * puede convertirse en leer ni por descuido ni por un cambio futuro. Es el mismo cerrojo
 * que tiene la llave de comunicación.
 *
 * `account`: si viene, el aparato SOLO entra en esa cuenta. Se comprueba al llegar el reto,
 * antes de enseñar el código: con otra cuenta no hay código que aprobar (`wrong-account`). La
 * regla es `accountMismatch` de `@dotrino/identity/acta`, la misma que usa el `join` de la
 * bóveda alojada.
 *
 * @param {object} [opts]
 * @param {object|string} [opts.qr]  La invitación: objeto, URL del QR o código pegado. Sin ella, lanza.
 * @param {string} [opts.label]
 * @param {string|null} [opts.expectedScope]  Scope que el cert DEBE traer (null = no se exige).
 * @param {(c:{deviceId:string, code:string})=>void} [opts.onCode]
 * @param {number} [opts.approveTimeoutMs]
 * @param {boolean} [opts.withEncKey]
 * @param {string|null} [opts.account]
 * @returns {Promise<{ device: DeviceKey, enc: DeviceEncKey|null, cert: Cert, iss: string, proxy: string, acta: object|null }>}
 */
export async function enrollWithVault ({ qr, label = 'agent', expectedScope = null, onCode, approveTimeoutMs = 180000, withEncKey = true, account = null } = {}) {
  // `parseInvite` y NO `JSON.parse`: el vault no imprime JSON desde hace rato.
  // `dotrino-vault pair` emite la URL del QR y el código compacto (`c…`/`t…`, ver
  // invite.js); `parseInvite` acepta todas las formas, incluida la vieja.
  if (typeof qr === 'string') {
    const o = parseInvite(qr)
    if (!o) throw new Error('that does not look like a vault invitation (paste the output of `dotrino-vault pair`)')
    qr = o
  }
  if (!qr?.sn || !(qr.iss || qr.conn)) throw new Error('invalid qr: missing the vault or the nonce')
  rejectAdoption(qr.m)

  const client = await freshClient(qr.proxy || 'wss://proxy.dotrino.com')
  qr = await sayHello(client, qr)
  try {
    const device = await makeDeviceKey({ label })
    // La llave de CIFRADO: es a la que la bóveda sella cada variable. Sin ella el
    // aparato entra al acta pero no le llega ningún secreto, y no da error. Un replicador
    // entra así A PROPÓSITO (ver `withEncKey`): reparte sobres cerrados y no abre ninguno.
    const enc = withEncKey ? await makeDeviceEncKey() : null
    const deviceId = await keyLabel(device.publickey)
    // Código de emparejamiento ALEATORIO: se muestra y NO se envía. La bóveda lo
    // aprende solo cuando un humano lo tipea → aprobar exige TENER esta máquina.
    const code = makePairingCode()
    const commit = await commitCode({ code, dpub: device.publickey, sn: qr.sn })
    const data = { op: 'enroll', intent: 'join', dpub: device.publickey, encPub: enc?.encPublickey || null, token: qr.token || qr.sn, sn: qr.sn, commit, label, machine: selfMachine(), ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })

    const enrolled = new Promise((resolve, reject) => {
      const off = client.on('message', async (_from, p) => {
        if (!p || typeof p !== 'object') return
        // El reto y los errores solo valen firmados por MI bóveda para ESTA sesión; el resto
        // (otra bóveda de la cuenta, o cualquiera que viera pasar el alta) se descarta.
        if ((p.type === MSG.ENROLL_CHALLENGE || p.type === MSG.ERROR) && !await fromMyVault(p, qr)) return
        if (p.type === MSG.ENROLL_CHALLENGE) {
          if (account) {
            const why = await accountMismatch(p.signed?.chain, qr.iss, account)
            if (why) { cleanup(); reject(Object.assign(new Error(why), { code: 'wrong-account' })); return }
          }
          const show = onCode || (({ deviceId, code }) => console.log(`[vault] device ${deviceId} · approve it on the vault:  dotrino-vault approve ${code}`))
          show({ deviceId, code })
        } else if (p.type === MSG.ENROLLED) { cleanup(); resolve(p) } else if (p.type === MSG.ERROR) { cleanup(); reject(vaultError(p)) }
      })
      const t = setTimeout(() => { cleanup(); reject(new Error('timeout waiting for approval on the vault')) }, approveTimeoutMs)
      const cleanup = () => { off(); clearTimeout(t) }
    })
    client.sendByPubkey(qr.iss, { type: MSG.ENROLL, data, signature })
    const res = await enrolled

    if (res.code !== code) throw new Error('the vault echoed a code other than the one shown (possible malicious relay)')
    // EL ACTA VIAJA CON EL PAPEL, y hace falta para juzgarlo: el certificado ya no vence
    // por reloj, dice el `seq` del acta con el que se emitió, y quien lo emitió tiene que
    // ser SELLADORA de ese acta. Sin acta no se puede comprobar nada de eso, y entrar a
    // ciegas en un perfil es justo lo que no se hace.
    //
    // Se juzga contra la llave de LA BÓVEDA del QR, con la regla del pilar. Antes se exigía
    // `acta.profileId === qr.iss`, que solo es verdad en una cuenta que nació en esa bóveda:
    // un servicio no podía emparejarse con una segunda bóveda ni con una que adoptó la cuenta.
    const chk = await checkVaultReply({
      acta: res.acta, cert: res.cert, vault: qr.iss, sub: device.publickey,
      scope: expectedScope || null, justSealed: true
    })
    if (chk.ok === false) throw new Error('the vault reply does not check out: ' + chk.reason)

    return { device, enc: enc ? { publickey: enc.encPublickey, privateJwk: enc.encPrivateJwk } : null, cert: res.cert, iss: qr.iss, proxy: qr.proxy || 'wss://proxy.dotrino.com', acta: res.acta || null }
  } finally { client.close() }
}

/**
 * Enrola ESTE servicio contra el vault y persiste su identidad.
 *
 * UN AGENTE TIENE UNA SOLA IDENTIDAD, Y SE LA DA EL VAULT. A diferencia de un
 * aparato —que puede llevar varios perfiles y hasta meter su cuenta al vault por
 * adopción—, un agente no acumula identidades ni transfiere la suya: se enrola,
 * el vault le cede una (llave propia + cert de la maestra) y **la anterior, si
 * había, se descarta**. No hay fusión ni convivencia, y no hace falta: un agente
 * es un servicio, no una persona; no tiene por qué "ser varios".
 *
 * Enrolar dos veces, entonces, no es un error a bloquear sino un REEMPLAZO — que
 * es además la forma de rotar la identidad de un agente comprometido. Lo que sí
 * hace falta es que se vea: se avisa por `onReplace` qué identidad se tira.
 *
 * En el vault se corre antes `dotrino-vault pair --service <ns>`; la invitación
 * que imprime ese comando es el `qr` de aquí (en cualquiera de sus formas).
 * Muestra un código por `onCode`: el dueño lo tipea en el vault
 * (`dotrino-vault approve <código>`).
 *
 * `qr`, `ns` y `dir` hacen falta: sin cualquiera de ellos, lanza.
 *
 * @param {object} [opts]
 * @param {object|string} [opts.qr]  La invitación: objeto, URL del QR o código pegado.
 * @param {string} [opts.ns]     Namespace de secretos del servicio (el mismo del pair).
 * @param {string} [opts.dir]    Dónde persistir `service-identity.json`.
 * @param {string} [opts.label]
 * @param {(c:{deviceId:string, code:string})=>void} [opts.onCode]
 * @param {(prev:{ns:string, enrolledAt:number, deviceId:string})=>void} [opts.onReplace]
 *   Se llama ANTES de enrolar si ya había una identidad: la que va a descartarse.
 * @param {number} [opts.approveTimeoutMs]
 * @returns {Promise<{ device: DeviceKey, enc: DeviceEncKey|null, cert: Cert, iss: string, replaced: {ns:string, enrolledAt:number, deviceId:string}|null }>}
 */
export async function enrollService ({ qr, ns, dir, label, onCode, onReplace, approveTimeoutMs = 180000 } = {}) {
  if (!isValidSecretsNs(ns)) throw new Error('invalid ns (use [a-z0-9-]{1,32}, e.g. "proxy")')
  if (!dir) throw new Error('dir required (where to persist the service identity)')
  label = label || ns

  // La identidad que va a quedar descartada. Se avisa antes de tocar nada: para
  // el proxy, por ejemplo, esta llave es además su identidad de red, así que
  // reemplazarla le cambia el id de nodo y sus peers dejan de reconocerlo hasta
  // que se re-pineen a mano.
  const previous = readServiceIdentity(dir)
  let replaced = null
  if (previous?.device?.publickey) {
    replaced = {
      ns: previous.ns,
      enrolledAt: previous.enrolledAt,
      deviceId: (await pubkeyId(previous.device.publickey)).slice(0, 8).toUpperCase()
    }
    try { onReplace?.(replaced) } catch (_) {}
  }

  const { device, enc, cert, iss, proxy, acta } = await enrollWithVault({ qr, label, expectedScope: secretsScope(ns), onCode, approveTimeoutMs })
  // v2: suma `enc`. El `device` (la llave de FIRMA) no se toca — de él sale el
  // id de nodo del proxio y la fila del acta. `acta` (ya verificada aquí dentro): a qué
  // bóvedas se le sella lo que pide; se pone al día con cada respuesta.
  writeServiceIdentity(dir, { v: 2, ns, iss, proxy, device, enc, cert, acta, enrolledAt: Date.now() })
  return { device, enc, cert, iss, replaced }
}

/**
 * Le da llave de CIFRADO al servicio guardado en `dir` si no la tiene.
 * @param {{ dir?: string }} [opts]
 * @returns {Promise<{ encPub: string, created: boolean }>}
 */
export async function ensureEncKey ({ dir } = {}) {
  const saved = readServiceIdentity(dir)
  if (!saved) throw new Error('service not enrolled: run enrollService() first')
  if (saved.enc?.publickey && saved.enc?.privateJwk) return { encPub: saved.enc.publickey, created: false }
  const enc = await makeDeviceEncKey()
  writeServiceIdentity(dir, { ...saved, v: 2, enc: { publickey: enc.encPublickey, privateJwk: enc.encPrivateJwk } })
  return { encPub: enc.encPublickey, created: true }
}

/**
 * Registra en la bóveda la llave de cifrado de ESTE servicio, para que pueda sellarle
 * sus variables. Genera la llave si falta.
 *
 * Va por `MSG.SECRETS` con `op:'enckey'` a propósito: no hace falta una constante nueva
 * del protocolo, y así el trío de archivos vendorizado en el iframe de identidad no se
 * mueve. Registrar una llave no da acceso a nada por sí solo —quien firma esta petición
 * ya tiene la llave de firma del servicio, o sea ya lee ese namespace—, así que no exige
 * la contraseña del perfil.
 * @param {ServiceConn & { ns?: string }} [opts]
 * @returns {Promise<{ encPub: string, created: boolean, ok: true }>}
 */
export async function registerEncKey ({ dir, ns, proxyUrl, masterPubkey, device, cert, timeoutMs = 30000 } = {}) {
  const saved = readServiceIdentity(dir)
  const { encPub, created } = await ensureEncKey({ dir })
  ns = ns || saved?.ns
  proxyUrl = proxyUrl || saved?.proxy
  masterPubkey = masterPubkey || saved?.iss
  device = device || saved?.device
  cert = cert || saved?.cert
  if (!proxyUrl || !masterPubkey || !device || !cert) throw new Error('service not enrolled')

  const client = await freshClient(proxyUrl, 20000, masterPubkey)
  const askSealerChain = sealerChainAsker({ client, masterPubkey, device, cert, acta: saved?.acta })
  try {
    await identifyAsService(client, device)
    const data = { op: 'enckey', ns, encPub, ...rekOf(client), publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitForMsg(client, (p) => p.type === MSG.SECRETS_RESULT || p.type === MSG.ERROR, timeoutMs, { re: requestRef(signature), masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
    await sendVault(client, masterPubkey, { type: MSG.SECRETS, data, signature, cert }, { acta: saved?.acta })
    const res = await pending
    if (res.type === MSG.ERROR) throw vaultError(res)
    return { encPub, created, ok: true }
  } finally { client.close() }
}

/**
 * GUARDA VARIABLES EN EL CAJÓN DE ESTE SERVICIO (dueño, 2026-09-29: «para facilitar la
 * migración de ENVs a Dotrino»). Es lo que hay detrás de `dotrino-env import`.
 *
 * Los valores se sellan AQUÍ, en la máquina del servicio, para quien diga el acta; la
 * bóveda recibe sobres que no abre. La lista de destinatarios la firma la bóveda y se
 * comprueba (`verifyResponder`): si el proxio pudiera cambiarla por sus llaves, abriría las
 * privadas al pasar.
 *
 * Lo que decide la bóveda, no este cliente:
 *   · AÑADIR una variable nueva es directo: se guarda en el acto;
 *   · EDITAR una que ya existe pide aprobación (la tanda entera queda en espera);
 *   · si nadie puede aprobar, una que ya exista falla con `exists`;
 *   · BORRAR no existe por aquí.
 *
 * @param {ServiceConn & { ns?: string, vars?: Array<{ key:string, value:string, public?:boolean }> }} [o]
 *   `vars`: lo que se guarda (sin ninguna, lanza). `dir`: identidad de `dotrino-env`
 *   (`service-identity.json`); o, en su lugar, la identidad por parámetros (`ns`, `proxyUrl`,
 *   `masterPubkey`, `device`, `cert`), que es como la trae un agente de remote-agent.
 * @returns {Promise<{ keys: string[], pending: string|null, approval: boolean }>}
 *   `pending`: el id del pedido de aprobación (se guarda al aprobar); `keys`: lo guardado ya.
 */
export async function storeVars ({ dir, ns, proxyUrl, masterPubkey, device, cert, vars, timeoutMs = 30000 } = {}) {
  const saved = dir ? readServiceIdentity(dir) : null
  ns = ns || saved?.ns
  proxyUrl = proxyUrl || saved?.proxy
  masterPubkey = masterPubkey || saved?.iss
  device = device || saved?.device
  cert = cert || saved?.cert
  if (!isValidSecretsNs(ns)) throw new Error('invalid ns')
  if (!proxyUrl || !masterPubkey || !device || !cert) throw new Error('service not enrolled')
  if (!Array.isArray(vars) || !vars.length) throw new Error('storeVars: no variables to store')
  for (const v of vars) {
    if (typeof v?.key !== 'string' || !v.key) throw new Error('storeVars: every variable needs a key')
    if (typeof v.value !== 'string' || !v.value) throw Object.assign(new Error(`storeVars: "${v.key}" has no value`), { code: 'novalue' })
  }

  const client = await freshClient(proxyUrl, 20000, masterPubkey)
  const askSealerChain = sealerChainAsker({ client, masterPubkey, device, cert, acta: saved?.acta })
  try {
    await identifyAsService(client, device)
    const ask = async (data) => {
      const signed = { ...data, ns, ...rekOf(client), publickey: device.publickey, ts: Date.now() }
      const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data: signed })
      const pending = waitForMsg(client, (p) => p.type === MSG.SECRETS_RESULT || p.type === MSG.ERROR, timeoutMs, { re: requestRef(signature), masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
      await sendVault(client, masterPubkey, { type: MSG.SECRETS, data: signed, signature, cert }, { acta: saved?.acta })
      const res = await pending
      if (res.type === MSG.ERROR) throw vaultError(res)
      await verifyResponder({ body: res.body, seal: res.seal, acta: res.acta, masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
      if (res.body?.op !== data.op.replace(/^store$/, 'store.result') || res.body?.ns !== ns) throw new Error('the vault answered something else')
      return res.body
    }

    const { recipients, approval } = await ask({ op: 'store.recipients' })
    const { buildSealedVar, authorFromDeviceKey } = await import('./admin.js')
    const author = authorFromDeviceKey(device)
    const items = []
    for (const v of vars) {
      const sealed = await buildSealedVar({
        recipients: v.public ? recipients.public : recipients.private,
        owner: `ns:${ns}`, key: v.key, value: v.value, author
      })
      items.push({ key: v.key, sealed, public: !!v.public })
    }
    const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((x) => x.toString(16).padStart(2, '0')).join('')
    const r = await ask({ op: 'store', items, nonce })
    return { keys: r.keys || [], pending: r.pending || null, approval: !!approval }
  } finally { client.close() }
}

/** La huella del último cajón recibido, por `ns` + aparato (ver `fetchDigest`). */
const lastDigests = new Map()
const digestKey = (ns, pub) => ns + String.fromCharCode(0) + pub
/** La huella del cajón que este proceso recibió por última vez, o `null`. */
export function lastDigestOf (ns, publickey) { return lastDigests.get(digestKey(ns, publickey)) ?? null }

/**
 * ¿CAMBIÓ LA CONFIGURACIÓN? Pregunta la HUELLA del cajón —nombres, visibilidad y generación,
 * ningún valor— y por eso no pide aprobación (dueño, 2026-09-30: «revisa que no se pidan
 * aprobaciones sin motivo»). Es lo que usa `watchSecretsChanges` al reconectarse; antes
 * pedía el cajón entero y a un servicio con aprobación le sonaba el teléfono al dueño en
 * cada despliegue del proxio.
 * @param {ServiceConn & { ns?: string }} [opts]
 * @returns {Promise<string>} la huella
 */
export async function fetchDigest ({ dir, ns, proxyUrl, masterPubkey, device, cert, timeoutMs = 20000 } = {}) {
  const saved = dir ? readServiceIdentity(dir) : null
  ns = ns || saved?.ns
  proxyUrl = proxyUrl || saved?.proxy
  masterPubkey = masterPubkey || saved?.iss
  device = device || saved?.device
  cert = cert || saved?.cert
  if (!isValidSecretsNs(ns)) throw new Error('invalid ns')
  if (!proxyUrl || !masterPubkey || !device || !cert) throw new Error('service not enrolled')
  const client = await freshClient(proxyUrl, 20000, masterPubkey)
  const askSealerChain = sealerChainAsker({ client, masterPubkey, device, cert, acta: saved?.acta })
  try {
    await identifyAsService(client, device)
    const data = { op: 'digest', ns, ...rekOf(client), publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitForMsg(client, (p) => p.type === MSG.ERROR || (p.type === MSG.SECRETS_RESULT && p.body?.op === 'secrets.digest'), timeoutMs, { re: requestRef(signature), masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
    await sendVault(client, masterPubkey, { type: MSG.SECRETS, data, signature, cert }, { acta: saved?.acta })
    const res = await pending
    if (res.type === MSG.ERROR) throw vaultError(res)
    await verifyResponder({ body: res.body, seal: res.seal, acta: res.acta, masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
    if (res.body.ns !== ns || typeof res.body.digest !== 'string') throw new Error('malformed digest reply')
    if (typeof res.body.ts !== 'number' || Math.abs(Date.now() - res.body.ts) > FRESH_WINDOW_MS) throw new Error('stale digest reply')
    return res.body.digest
  } finally { client.close() }
}

/**
 * Lo que necesita `fetchSecrets`: la identidad (`ServiceConn`, con `ns` y la llave de cifrado
 * `enc`), qué hacer mientras se aprueba y quién dice ser el servicio (`ServiceDeclaration`).
 * @typedef {ServiceConn & ServiceDeclaration & {
 *   ns?: string,
 *   enc?: DeviceEncKey,
 *   onPending?: (p: { id: string, ns: string, exp: number }) => void,
 *   onCert?: (cert: Cert) => void,
 *   approvalTimeoutMs?: number,
 *   publicOnly?: boolean }} FetchSecretsOpts
 */

/**
 * Lo que un aparato cuenta de una actualización, y con qué identidad (ver `ServiceConn`).
 * @typedef {ServiceConn & { product?: string, version?: string, from?: string|null }} UpdateReport
 */

/** Cuánto espera un aparato a que alguien apruebe su actualización (el pedido vive un día). */
export const UPDATE_APPROVAL_TIMEOUT_MS = 24 * 60 * 60 * 1000 + 10 * 1000

/**
 * ¿PUEDO ACTUALIZARME? Lo pregunta un aparato a su bóveda ANTES de instalar una versión
 * nueva, y SOLO si tiene encendido su propio interruptor de «pedir aprobación» (CONVENCIONES
 * §15, dueño 2026-10-08: todo se actualiza solo; pedir aprobación es un ajuste de cada pieza,
 * independiente del de la bóveda). Quien no lo tiene encendido no llama a esto.
 *
 *   · nadie aprueba en la cuenta → `{ ok: true, asked: false }`, ya.
 *   · hay aprobadores → la bóveda contesta «pendiente», timbra a quien aprueba y el resultado
 *     llega por esta misma conexión cuando alguien decide: `{ ok, asked: true }`. El pedido
 *     dura un día; vencido es no.
 *
 * LANZA si la bóveda no contesta (`code: 'vault-no-reply'`) o si quedó «pendiente» y el
 * resultado no llegó (`code: 'unanswered'`): quien llama decide qué hacer. Que nadie conteste
 * NUNCA es un sí. Preguntar otra vez por lo mismo mientras el pedido vive no vuelve a timbrar;
 * no repetir la pregunta por la misma versión es cosa de quien llama.
 *
 * `product` (nombre npm de lo que se actualiza, p. ej. `@dotrino/terminal-agent`) y `version`
 * (la que se quiere instalar) hacen falta: sin ellos, lanza. `from` es la que corre ahora. La
 * identidad: `dir` (guardada por `enrollService`) o, en su lugar, por parámetros (`proxyUrl`,
 * `masterPubkey`, `device`, `cert`), como en los demás.
 *
 * @param {UpdateReport & { approvalTimeoutMs?: number, onPending?: (p: { id: string, exp: number }) => void }} [o]
 * @returns {Promise<{ ok: boolean, asked: boolean }>}
 */
export async function askUpdateApproval ({ product, version, from = null, dir, proxyUrl, masterPubkey, device, cert, timeoutMs = 30000, approvalTimeoutMs = UPDATE_APPROVAL_TIMEOUT_MS, onPending } = {}) {
  const saved = dir ? readServiceIdentity(dir) : null
  proxyUrl = proxyUrl || saved?.proxy
  masterPubkey = masterPubkey || saved?.iss
  device = device || saved?.device
  cert = cert || saved?.cert
  if (typeof product !== 'string' || !product || typeof version !== 'string' || !version) throw new Error('askUpdateApproval: needs product and version')
  if (!proxyUrl || !masterPubkey || !device || !cert) throw new Error('service not enrolled')
  const client = await freshClient(proxyUrl, 20000, masterPubkey)
  const askSealerChain = sealerChainAsker({ client, masterPubkey, device, cert, acta: saved?.acta })
  try {
    await identifyAsService(client, device)
    const data = { op: 'update-ask', product, version, ...(typeof from === 'string' && from ? { from } : {}), ...rekOf(client), publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const mine = (p) => p.type === MSG.ERROR || (p.type === MSG.SECRETS_RESULT && p.body?.op === 'update-ask' && p.body.product === product && p.body.version === version)
    const check = async (res) => {
      if (res.type === MSG.ERROR) throw vaultError(res)
      await verifyResponder({ body: res.body, seal: res.seal, acta: res.acta, masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
      if (typeof res.body.ts !== 'number' || Math.abs(Date.now() - res.body.ts) > FRESH_WINDOW_MS) throw new Error('stale update-ask reply')
      return res.body
    }
    // UNA COLA, no dos esperas seguidas: el resultado puede llegar mientras todavía se
    // comprueba el «pendiente», y una escucha puesta después lo perdería (y se esperaría un
    // día por algo que ya se contestó).
    const queue = []
    let wake = null
    const off = client.on('message', (_from, p, meta) => {
      if (!p || typeof p !== 'object' || !mine(p)) return
      if (p.type !== MSG.ERROR && !acceptReply({ meta, local: !!client.local, type: p.type, warn: warnOnce })) return
      queue.push(p); wake?.()
    })
    const next = (ms, code, message) => new Promise((resolve, reject) => {
      if (queue.length) return resolve(queue.shift())
      const t = setTimeout(() => { wake = null; reject(Object.assign(new Error(message), { code })) }, ms)
      wake = () => { clearTimeout(t); wake = null; resolve(queue.shift()) }
    })
    let body
    try {
      await sendVault(client, masterPubkey, { type: MSG.SECRETS, data, signature, cert }, { acta: saved?.acta })
      body = await check(await next(timeoutMs, 'vault-no-reply', 'update-ask: the vault did not answer'))
      if (body.pending === true) {
        try { onPending?.({ id: body.id, exp: body.exp }) } catch (_) {}
        const until = typeof body.exp === 'number' ? Math.max(5000, body.exp - Date.now() + 5000) : approvalTimeoutMs
        do {
          body = await check(await next(Math.min(until, approvalTimeoutMs), 'unanswered', 'update-ask: nobody answered the request in time'))
        } while (body.pending === true)
      }
    } finally { off() }
    if (typeof body.ok !== 'boolean') throw new Error('malformed update-ask reply')
    return { ok: body.ok, asked: body.asked === true }
  } finally { client.close() }
}

/**
 * ME ACTUALICÉ: un aparato se lo dice a su bóveda DESPUÉS de instalar, y ella se lo cuenta a
 * quien aprueba en la cuenta (un aviso, y queda 24 h en la lista de avisos). Se llama solo
 * si el aparato tiene encendido su interruptor de avisos de actualización.
 *
 * Quién es el aparato lo pone la bóveda desde el acta, no lo que él diga.
 * LANZA si la bóveda no contesta (`code: 'vault-no-reply'`) o no pudo avisar.
 *
 * @param {UpdateReport} [o]  `product`, `version`, `from` y la conexión, como en `askUpdateApproval`
 * @returns {Promise<{ ok: true }>}
 */
export function reportUpdated (o = {}) { return reportToVault('update-done', o) }

/**
 * HAY VERSIÓN NUEVA Y NO PUEDO INSTALARLA SOLO: necesita permisos de administrador (el
 * servicio está instalado para todo el sistema, no como usuario). El aparato se lo dice a su
 * bóveda y ella avisa a quien aprueba, que es quien puede ir a esa máquina e instalarla a
 * mano (dueño, 2026-10-08). No instala nada ni pide permiso: solo avisa.
 *
 * Mismos parámetros y errores que `reportUpdated`. Avisar una sola vez por versión es cosa
 * de quien llama.
 * @param {UpdateReport} [o]
 * @returns {Promise<{ ok: true }>}
 */
export function reportUpdateNeedsRoot (o = {}) { return reportToVault('update-needs-root', o) }

/**
 * LOS TRES GANCHOS DE ACTUALIZACIÓN, YA ARMADOS para pasárselos a `watchSelfUpdateNpm` de
 * `@dotrino/update/npm`: una pieza, para que cada agente no lo escriba por su cuenta. No
 * depende de ese paquete: solo devuelve funciones con la forma que él espera.
 *
 *   · `mayUpdate({ version, from })` → pregunta a la bóveda y devuelve si se puede. Si la
 *     bóveda NO CONTESTA, lanza: para quien llama eso es «no pude preguntar» y se reintenta.
 *     Si el pedido VENCE sin respuesta devuelve `false`: vencido es no, y no se repite.
 *   · `onUpdated({ version, from })` → le dice a la bóveda que se actualizó. Deja pasar el
 *     error, para que quien llama conserve su marcador y lo reintente.
 *   · `onNeedsRoot({ version, from })` → le dice que hay versión nueva y necesita permisos de
 *     administrador. Igual.
 *
 * `product` (nombre npm de la pieza) hace falta: sin él, lanza. Y la conexión como en los
 * demás: `dir`, o `proxyUrl` + `masterPubkey` + `device` + `cert`. `_ask`, `_done` y `_root`
 * sustituyen a las llamadas de verdad en las pruebas.
 *
 * @param {Omit<ServiceConn, 'timeoutMs'> & { product?: string, log?: (m: string) => void,
 *   _ask?: typeof askUpdateApproval, _done?: typeof reportUpdated, _root?: typeof reportUpdateNeedsRoot }} [o]
 * @returns {{ mayUpdate: (u?: { version?: string, from?: string|null }) => Promise<boolean>,
 *   onUpdated: (u?: { version?: string, from?: string|null }) => Promise<void>,
 *   onNeedsRoot: (u?: { version?: string, from?: string|null }) => Promise<void> }}
 */
export function vaultUpdateHooks ({ product, log = () => {}, dir, proxyUrl, masterPubkey, device, cert, _ask = askUpdateApproval, _done = reportUpdated, _root = reportUpdateNeedsRoot } = {}) {
  if (typeof product !== 'string' || !product) throw new Error('vaultUpdateHooks: needs product')
  const conn = { dir, proxyUrl, masterPubkey, device, cert }
  return {
    async mayUpdate ({ version, from = null } = {}) {
      let r
      try { r = await _ask({ ...conn, product, version, from, onPending: () => log(`[update] ${product} ${version}: waiting for approval on your vault`) }) } catch (e) {
        if (e?.code === 'unanswered') { log(`[update] ${product} ${version}: nobody answered in time, so it is a no`); return false }
        throw e
      }
      log(`[update] ${product} ${version}: ${r.ok ? (r.asked ? 'approved' : 'no approval needed') : 'not approved'}`)
      return r.ok === true
    },
    async onUpdated ({ version, from = null } = {}) { await _done({ ...conn, product, version, from }) },
    async onNeedsRoot ({ version, from = null } = {}) { await _root({ ...conn, product, version, from }) }
  }
}

/**
 * Lo común de los dos avisos: firmar, mandar, y comprobar quién contesta.
 * @param {string} op
 * @param {UpdateReport} [o]
 * @returns {Promise<{ ok: true }>}
 */
async function reportToVault (op, { product, version, from = null, dir, proxyUrl, masterPubkey, device, cert, timeoutMs = 30000 } = {}) {
  const saved = dir ? readServiceIdentity(dir) : null
  proxyUrl = proxyUrl || saved?.proxy
  masterPubkey = masterPubkey || saved?.iss
  device = device || saved?.device
  cert = cert || saved?.cert
  if (typeof product !== 'string' || !product || typeof version !== 'string' || !version) throw new Error(`${op}: needs product and version`)
  if (!proxyUrl || !masterPubkey || !device || !cert) throw new Error('service not enrolled')
  const client = await freshClient(proxyUrl, 20000, masterPubkey)
  const askSealerChain = sealerChainAsker({ client, masterPubkey, device, cert, acta: saved?.acta })
  try {
    await identifyAsService(client, device)
    const data = { op, product, version, ...(typeof from === 'string' && from ? { from } : {}), ...rekOf(client), publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitForMsg(client, (p) => p.type === MSG.ERROR || (p.type === MSG.SECRETS_RESULT && p.body?.op === op && p.body.product === product && p.body.version === version), timeoutMs, { re: requestRef(signature), masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
    await sendVault(client, masterPubkey, { type: MSG.SECRETS, data, signature, cert }, { acta: saved?.acta })
    const res = await pending.catch((e) => {
      if (/timeout/.test(e.message)) throw Object.assign(new Error(`${op}: the vault did not answer`), { code: 'vault-no-reply' })
      throw e
    })
    if (res.type === MSG.ERROR) throw vaultError(res)
    await verifyResponder({ body: res.body, seal: res.seal, acta: res.acta, masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
    if (res.body.ok !== true) throw new Error(`malformed ${op} reply`)
    return { ok: true }
  } finally { client.close() }
}

/**
 * Pide los secretos del ns al vault (una petición puntual; lanza si falla).
 * Usa la identidad persistida por `enrollService` salvo que se pase explícita.
 * Renueva el cert automáticamente si está por vencer (best-effort).
 *
 * Sin `dir`, la identidad viene entera por parámetros, `enc` incluida (un agente de
 * remote-agent). `onCert` recibe el papel renovado, para quien guarda la identidad él.
 *
 * @param {FetchSecretsOpts} [opts]
 * @returns {Promise<Record<string,string>>}  secretos KEY→valor
 */
export async function fetchSecrets ({ dir, ns, proxyUrl, masterPubkey, device, cert, enc, timeoutMs = 30000, onPending, onCert, approvalTimeoutMs = APPROVAL_TIMEOUT_MS, publicOnly = false, product, version, needs } = {}) {
  let saved = null
  if (dir) saved = readServiceIdentity(dir)
  // Sin `dir`: la identidad viene entera por parámetros — es el caso de un agente
  // enrolado por `@dotrino/remote-agent` (su `link.json` trae `device`, `cert` y `enc`).
  // Un mismo enrolamiento sirve para el plano de control y para los secretos.
  if (!saved && enc) saved = { ns, iss: masterPubkey, proxy: proxyUrl, device, cert, enc }
  ns = ns || saved?.ns
  proxyUrl = proxyUrl || saved?.proxy
  masterPubkey = masterPubkey || saved?.iss
  device = device || saved?.device
  cert = cert || saved?.cert
  if (!isValidSecretsNs(ns)) throw new Error('invalid ns')
  if (!proxyUrl || !masterPubkey || !device || !cert) {
    throw new Error('service not enrolled: run enrollService() first (service-identity.json missing)')
  }

  const client = await freshClient(proxyUrl, 20000, masterPubkey)
  const askSealerChain = sealerChainAsker({ client, masterPubkey, device, cert, acta: saved?.acta })
  try {
    await identifyAsService(client, device)

    // ¿Nos quedamos atrás? Lo sabemos porque la bóveda manda su acta con cada respuesta y
    // apuntamos su `seq` al guardarla. Si esa acta es más nueva que el papel, puede que el
    // dueño nos haya cambiado los permisos: se pide uno al día siguiente de enterarnos, no
    // por calendario.
  /**
   * Guarda en disco lo que hemos aprendido, SIN pisar lo demás.
   *
   * `saved` se lee una vez al entrar, así que hay que actualizarlo en memoria además de
   * escribirlo: si no, la segunda escritura parte de la foto vieja y deshace la primera.
   * Eso pasó — renovar guardaba el papel nuevo y acto seguido apuntar el acta lo pisaba con
   * el viejo, que ya estaba revocado. Al siguiente arranque: «unauthorized: revoked».
   */
  const remember = (patch) => {
    if (!saved) return
    saved = { ...saved, ...patch }
    if (dir) { try { writeServiceIdentity(dir, saved) } catch (_) {} }
  }
  /**
   * Hasta qué acta hemos visto. Dispara la renovación la próxima vez, y desde que hay
   * replicadores es además el freno anti-rollback (`verifyResponder`).
   *
   * SOLO SUBE. Antes escribía cualquier `seq` que llegara, también uno MENOR: bastaba que
   * alguien contestara con un acta vieja para que el pin bajara y dejara de proteger de
   * ahí en adelante. Un pin que retrocede no es un pin — se llama `maxSeq` en el diseño
   * justo por esto (`acta-de-perfil.md` §2.3).
   */
  const recordActa = (acta) => {
    if (typeof acta?.seq !== 'number') return
    // Quién puede sellar según esta acta, que ya se aceptó: con eso se acepta la siguiente
    // aunque la selle otra bóveda de la cuenta (`verifyResponder`). La primera vez se guarda
    // también con el mismo `seq`, porque un agente de antes no lo tenía.
    if (typeof saved?.actaSeq === 'number' && acta.seq === saved.actaSeq && !Array.isArray(saved.sealers)) remember({ sealers: sealersOf(acta) })
    // A QUIÉN SE SELLA (`docs/sealed-requests.md`): las bóvedas de la cuenta salen de esta acta,
    // que ya se aceptó. Un agente de antes no la tenía guardada: se apunta también con el mismo `seq`.
    if (!saved?.acta || (typeof saved.acta.seq === 'number' && acta.seq > saved.acta.seq)) remember({ acta })
    if (typeof saved?.actaSeq === 'number' && acta.seq <= saved.actaSeq) return
    // Y QUIÉNES REPARTEN. Sale del acta, que llega firmada en cada respuesta, así que no
    // hay una lista que mantener a mano ni un `.env` que se olvide: darle `replica` a un
    // aparato basta para que sus servicios sepan preguntarle cuando la bóveda no esté.
    const replicas = (acta.members || []).filter((m) => memberCan(acta, m.pub, 'replica')).map((m) => m.pub)
    remember({ actaSeq: acta.seq, replicas, sealers: sealersOf(acta), acta })
  }

    // DOS MOTIVOS PARA PEDIR PAPEL NUEVO:
    //   · el nuestro es del MODELO VIEJO (lleva `exp` y no `seq`). Ese hay que cambiarlo sí
    //     o sí: se acepta por el repliegue de migración, pero muere en su fecha y con él el
    //     servicio. Sin esta rama la migración no terminaba nunca — el disparador comparaba
    //     `seq` contra `seq`, y un papel viejo no tiene ninguno, así que no saltaba jamás.
    //   · o el acta que hemos visto va por delante del papel: el dueño cambió permisos.
    const legacy = !!cert && typeof cert.seq !== 'number'
    const behind = typeof saved?.actaSeq === 'number' && typeof cert?.seq === 'number' && saved.actaSeq > cert.seq
    const renew = legacy || behind

    // RENOVAR YA NO ES UNA TAREA DE CALENDARIO. El papel no vence: lo único que obliga a
    // pedir otro es que la bóveda diga que el nuestro se quedó atrás respecto del acta, y
    // eso lo contesta ella cuando lo pide (`acta-vieja`). Aquí se intenta una vez y no se
    // insiste: si falla, se sigue con el papel que hay — que probablemente valga.
    const renewCert = async () => {
      try {
        const data = { op: 'renew', ...rekOf(client), publickey: device.publickey, ts: Date.now() }
        const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
        const pending = waitForMsg(client, (p) => p.type === MSG.RENEWED || p.type === MSG.ERROR, 15000)
        await sendVault(client, masterPubkey, { type: MSG.RENEW, data, signature, cert }, { acta: saved?.acta })
        const res = await pending
        // SE VERIFICA ANTES DE GUARDARLO. Aquí solo se miraba que fuera para esta llave: un
        // papel cualquiera, sin firma que valga, sustituía al bueno y el servicio se quedaba
        // fuera hasta el siguiente arranque. Misma regla que al enrolarse, sin `justSealed`:
        // la última acta pudo sellarla otra selladora de la cuenta.
        const ok = res.type === MSG.RENEWED &&
          (await checkVaultReply({ acta: res.acta, cert: res.cert, vault: masterPubkey, sub: device.publickey })).ok
        if (ok) {
          cert = res.cert
          remember({ cert })
          // QUIEN NO PASA `dir` GUARDA ÉL. Un servicio que lleva su identidad en su propio
          // archivo (`link.json`) y nos pasa el enlace a mano no tiene `saved`, así que
          // `recordar` no escribe nada: sin esto renovaba en cada arranque y volvía a
          // empezar, y su papel del modelo viejo no se cambiaba NUNCA.
          try { onCert?.(cert) } catch (_) {}
        }
        return ok
      } catch (_) { return false /* la renovación no bloquea el fetch */ }
    }
    if (renew) await renewCert()

    /** @type {Awaited<ReturnType<typeof makeEphemeralKey>>} */
    let eph
    /** @type {object} */
    let data
    /** @type {string} */
    let signature
    /** @type {any} La respuesta de la bóveda: JSON que llega por la red, se comprueba campo a campo. */
    let res
    const ask = async () => {
      eph = await makeEphemeralKey()
      /**
       * QUÉ COMANDO Y DESDE QUÉ CARPETA — pero SOLO por el mostrador local.
       *
       * Quien aprueba necesita saber qué está pidiendo las claves: «el aparato 904C-1002 pide
       * el cajón proxy» no alcanza para decidir nada (dueño, 2026-09-11). Así que el pedido
       * lleva el comando y el path, y la bóveda los comprueba contra `/proc`.
       *
       * POR EL PROXIO NO VA, y no es un olvido: el pedido de secretos viaja firmado pero EN
       * CLARO (CONVENCIONES §4.1 — el transporte no cifra), así que meter ahí el `argv` y el
       * `cwd` le enseñaría al proxio las rutas de tu disco y los argumentos de tus comandos,
       * que es justo lo que este ecosistema promete que no pasa. Sin contexto no hay huella,
       * y sin huella no hay ventana: un servicio que pide desde otra máquina sigue pidiendo
       * aprobación cada vez. Se abrirá cuando el pedido vaya sellado (la deuda del §4.1).
       */
      const ctx = client.local ? selfContext() : null
      // `publicOnly` VIAJA FIRMADO (va dentro de `data`), así que nadie lo puede quitar ni
      // poner por el camino. Quien decide qué se manda es la bóveda; esto solo es la petición.
      data = { op: 'secrets', ns, ek: eph.ek, ...rekOf(client), publickey: device.publickey, ts: Date.now(), v: declarationOf({ product, version, needs }), machine: selfMachine(), ...(ctx ? { ctx } : {}), ...(publicOnly ? { publicOnly: true } : {}) }
      ;({ signature } = await signWithDevice({ privateJwk: device.privateJwk, data }))
      // A QUIÉN SE LE PREGUNTA: primero a la bóveda, y si no contesta, a los REPLICADORES
      // que el acta nombraba la última vez que la vimos (`docs/replicas.md` §8: «el servicio
      // lleva una lista de bóvedas y las prueba en orden»).
      //
      // Sin esto, un replicador no servía absolutamente para nada: el mensaje se mandaba a
      // la llave de la bóveda y, con la bóveda apagada, no llegaba a ninguna parte. Lo
      // destapó el smoke con las dos máquinas encendidas y la bóveda muerta, que es
      // exactamente el caso que un replicador existe para cubrir.
      //
      // La bóveda va PRIMERO siempre: un replicador solo puede estar igual de al día o menos.
      const targets = [masterPubkey, ...(saved?.replicas || []).filter((k) => k !== masterPubkey)]
      // El plazo se reparte: no tiene sentido esperar el timeout entero a una bóveda apagada
      // y quedarse sin tiempo para preguntarle a quien sí está.
      const byTarget = Math.max(4000, Math.round(timeoutMs / targets.length))
      res = null
      let last = null
      for (const target of targets) {
        const pending = waitForMsg(client, (p) => p.type === MSG.SECRETS_RESULT || p.type === MSG.ERROR, byTarget, { re: requestRef(signature), masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
        try {
          await sendVault(client, target, { type: MSG.SECRETS, data, signature, cert }, target === masterPubkey ? { acta: saved?.acta } : { to: target })
          res = await pending; break
        } catch (e) { last = e }
      }
      if (!res) throw last || new Error('nobody answered: neither the vault nor any replica')
    }
    await ask()
    // EL PAPEL SE QUEDÓ ATRÁS DEL ACTA. Pasa al volver a ser servicio sin re-enrolar
    // (`caps <ID> +secrets:<ns>`): el papel es el de cuando era dispositivo y no lleva el
    // cajón, y este servicio no ha visto el acta nueva que se lo devuelve. Se pide otro
    // UNA vez y se vuelve a preguntar; si el acta tampoco lo concede, el error sale tal cual.
    if (res.type === MSG.ERROR && res.reason === 'scope' && await renewCert()) await ask()
    if (res.type === MSG.ERROR) throw vaultError(res)

    // CAJÓN CON APROBACIÓN: la bóveda contesta «pendiente» (firmado) y la respuesta de
    // verdad llega cuando el aparato que aprueba firme — por esta misma conexión, que
    // sigue identificada. Se espera lo que dura el pedido; denegado o vencido es error.
    if (res.body?.op === 'secrets.pending' && res.body.ns === ns) {
      await verifyResponder({ body: res.body, seal: res.seal, acta: res.acta, masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
      recordActa(res.acta)
      try { onPending?.({ id: res.body.id, ns, exp: res.body.exp }) } catch (_) {}
      const until = typeof res.body.exp === 'number' ? Math.max(5000, res.body.exp - Date.now() + 5000) : approvalTimeoutMs
      res = await waitForMsg(client, (p) => (p.type === MSG.SECRETS_RESULT && p.body?.op === 'secrets.result') || p.type === MSG.ERROR, Math.min(until, approvalTimeoutMs), { re: requestRef(signature), masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
        .catch((e) => {
          if (/timeout/.test(e.message)) throw Object.assign(new Error('approval: nobody approved the request in time'), { code: 'unanswered' })
          throw e
        })
      if (res.type === MSG.ERROR) throw vaultError(res)
    }

    // AUTENTICIDAD: la firma NO es de la maestra. El acta dice qué llave vale para esto
    // (`sealPub`, buscada por `seq`), que es la misma regla que ya gobierna los sobres.
    // La maestra solo sella el acta y reenvuelve; servir no es cosa suya, y por eso puede
    // quedarse cerrada.
    const body = res.body
    if (!body || body.op !== 'secrets.result' || body.ns !== ns) throw new Error('malformed secrets reply')
    if (typeof body.ts !== 'number' || Math.abs(Date.now() - body.ts) > FRESH_WINDOW_MS) throw new Error('stale secrets reply')

    // Se abre ANTES de comprobar la firma, y no es un descuido: el sobre de fuera va
    // sellado a la efímera que acabamos de estrenar, así que abrirlo no prueba nada ni
    // confía en nadie — solo saca el acta con la que SÍ se comprueba. Nada de lo que hay
    // dentro se usa hasta después de verificar.
    const payload = await openSealed({ privateKey: eph.privateKey, enc: body.enc })
    await verifyResponder({ body, seal: res.seal, acta: payload?.acta, masterPubkey, knownSeq: saved?.actaSeq ?? null, knownSealers: saved?.sealers ?? null, askSealerChain })
    recordActa(payload?.acta)
    // La huella de lo que se acaba de recibir: con ella se compara después (`fetchDigest`)
    // sin volver a pedir claves. Ya comprobada: va dentro del cuerpo firmado.
    if (typeof body.digest === 'string') lastDigests.set(digestKey(ns, device.publickey), body.digest)

    // DOS CAPAS DE SOBRE, y hacen cosas distintas:
    //   · la de fuera (`ek` efímera, recién abierta) tapa el TRAMO — el proxio no ve
    //     ni los nombres de tus variables;
    //   · la de dentro (`sealed`) tapa el REPOSO — la bóveda guarda lo que reparte
    //     sin poder abrirlo.
    // Se quedan las dos: quitar la de fuera dejaría los nombres al aire.
    if (payload?.sealed) return openSealedBundle(payload.sealed, saved, payload.acta, masterPubkey)

    // Bóveda todavía en v3: manda los valores tal cual, como siempre. Desaparece
    // cuando el último vault haya migrado (ver `docs/secretos-sellados.md`).
    if (!payload || typeof payload.secrets !== 'object') throw new Error('malformed secrets envelope')
    return payload.secrets
  } finally { client.close() }
}

/**
 * A QUIÉN LE PUEDE ENVOLVER UN SERVICIO LA LLAVE DE SU CAJÓN, cuando la bóveda se lo pide
 * (`rewrap`). Solo de SU cajón —eso lo mira quien llama—, y solo a dos tipos de miembro:
 *
 *   · los de ese cajón (`cn === ns`): un hermano del servicio;
 *   · las BÓVEDAS de la cuenta (las que el acta deja sellar). Son clones y tienen que tener
 *     todos los cajones (dueño, 2026-10-26: «el sellado delegado verificarás que un
 *     dispositivo sella para las bóvedas existentes» y «si sella de su propio cajón pero para
 *     todas las bóvedas, entendería»). Sin esto, una bóveda nueva se quedaba para siempre sin
 *     el cajón cuya llave solo tiene el servicio.
 *
 * Cualquier otro aparato, no: un servicio no amplía el acceso a lo suyo. Y la llave pública
 * sale del ACTA, nunca del mensaje.
 *
 * @returns {{ ok: true, member: object } | { ok: false, why: string }}
 */
export function rewrapTarget (acta, targetPub, ns) {
  const member = (acta?.members || []).find((m) => m.pub === targetPub)
  if (!member?.encPub) return { ok: false, why: 'is not in the record (or has no encryption key)' }
  if (member.cn === ns || memberCan(acta, member.pub, 'sealer')) return { ok: true, member }
  return { ok: false, why: `is neither part of «${ns}» nor a vault of the account` }
}

/**
 * ¿QUIÉN CONTESTÓ, Y PUEDE? La misma regla que gobierna los sobres, aplicada al
 * transporte: **el acta dice qué llave firma qué**.
 *
 * La maestra no entra aquí. Sus dos trabajos son sellar el acta y reenvolver los sobres
 * de todos los aparatos; servir una petición no es ninguno de los dos, así que exigir su
 * firma la obligaba a estar despierta todo el tiempo — y de paso hacía imposible que
 * sirviera nadie más.
 *
 * Lo que se comprueba, en orden:
 *   1. el acta que llega va firmada por la maestra que este agente lleva pineada desde
 *      que se enroló (o por la que aquella nombró al traspasar);
 *   2. la firma del cuerpo cuadra con la llave de sellado que ESA acta nombra para el
 *      `seq` con el que se firmó.
 *
 * Sin el paso 1 el paso 2 no vale nada: un acta cualquiera nombraría la llave que
 * quisiera.
 *
 * ¿QUIÉN PUEDE HABERME CONTESTADO ESTO? Hay dos respuestas legítimas y una condición.
 *
 *   · **La bóveda.** Firma con la llave de sellado que el acta nombra para ese `seq`. Es
 *     el camino de siempre y no cambia.
 *   · **Un REPLICADOR** (`seal.by`). No tiene esa llave —no tiene maestra— así que firma
 *     con la suya de aparato, y lo que la autoriza es que el acta le reconozca `replica`.
 *     Reparte lo que la bóveda ya selló: los sobres de dentro se siguen comprobando contra
 *     la llave de sellado (`makeSealCheck`), así que un replicador no puede inventarse
 *     contenido, solo entregarlo.
 *
 * LA CONDICIÓN, y es la que cierra el agujero que `replicas.md` §6.1 llama «construir el
 * ataque»: **un replicador solo le contesta a quien YA conoce la cuenta.** Un replicador
 * atrasado presenta un acta donde un aparato revocado sigue siendo miembro; contra eso, a
 * quien tiene `maxSeq` pineado lo protege el pin, pero a un aparato que llega nuevo no hay
 * con qué compararlo. Así que sin pin no se le cree: que conteste la bóveda.
 *
 * El precio, dicho en voz alta: un aparato nuevo necesita la bóveda encendida una vez. El
 * oráculo de frescura (§2.4.2 del acta) es lo que quitaría ese precio; mientras no exista,
 * esto es el freno, y es un freno de verdad y no un aviso.
 *
 * @param {object} args
 * @param {object} args.body  lo que firmó quien contesta
 * @param {{ sig?: string, seq?: number, vault?: string, by?: string }} [args.seal]
 * @param {any} [args.acta]  el acta que trae la respuesta: JSON de la red, se comprueba aquí
 * @param {number|null} [args.knownSeq] El `seq` más alto que este agente ya vio de esta cuenta.
 *   `null`/ausente = no conoce la cuenta, y entonces un replicador no vale.
 * @param {string} args.masterPubkey  la maestra pineada al enrolarse
 * @param {string[]|null} [args.knownSealers]  quién podía sellar según la última acta aceptada
 * @param {(() => Promise<any[]>)|null} [args.askSealerChain]  pide la cadena de selladoras (`sealerChainAsker`)
 */
export async function verifyResponder ({ body, seal, acta, masterPubkey, knownSeq = null, knownSealers = null, askSealerChain = null }) {
  if (!seal?.sig) {
    throw new Error('the reply carries no sealing signature: this vault is too old to serve (update it)')
  }
  if (!acta) throw new Error('the reply carries no record: cannot tell which key was allowed to sign it')
  // LAS DOS SON MAESTRA (`docs/replicas.md` §11.5): el acta la puede haber sellado cualquier
  // bóveda de la cuenta. Vale la maestra que este agente conoce, o una a la que el acta que YA
  // aceptó le dejaba sellar (`knownSealers`, ver `recordActa`): es la cadena de selladoras,
  // comprobada paso a paso.
  //
  // Y UNA QUE NO HA VISTO, SI LA CADENA LA LLEVA HASTA ELLA (2026-11-04). Un agente que se quedó
  // en una acta de antes de que la cuenta tuviera otra bóveda —o que nunca guardó selladoras—
  // rechazaba la primera acta que sellara la nueva, y como solo aprende de actas que acepta, se
  // quedaba trabado para siempre (aws-glassnote: conocía la #57, la #77 la selló NubeLambda).
  // Ahora pide la cadena de selladoras y la comprueba desde la maestra que conoce
  // (`sealedByChain`): si encadena, la selladora vale; si no, se rechaza como antes.
  const known = acta.sealedBy === masterPubkey || (Array.isArray(knownSealers) && knownSealers.includes(acta.sealedBy))
  if (!known) {
    if (!askSealerChain) {
      throw Object.assign(new Error('the record was not sealed by a vault this agent knows: refusing the reply'), { code: 'unknown-sealer' })
    }
    let chain
    try { chain = await askSealerChain() } catch (e) {
      throw Object.assign(new Error('the record was sealed by a vault this agent does not know, and the sealer chain could not be fetched: ' + e.message), { code: 'unknown-sealer' })
    }
    const r = await sealedByChain({ chain, acta, masterPubkey })
    if (!r.ok) {
      throw Object.assign(new Error('the record was sealed by a vault this agent does not know, and the sealer chain does not vouch for it: ' + r.reason), { code: 'unknown-sealer' })
    }
  }
  if (!(await verifyActa({ acta })).ok) throw new Error('the record does not verify')

  // NUNCA HACIA ATRÁS. Vale para los dos caminos: un acta con `seq` menor del que ya
  // vimos es un rollback, venga de donde venga.
  if (typeof knownSeq === 'number' && typeof acta.seq === 'number' && acta.seq < knownSeq) {
    throw Object.assign(
      new Error(`the record went backwards (#${acta.seq} after #${knownSeq}): refusing the reply`),
      { code: 'stale-record' })
  }

  if (seal.by) {
    if (typeof knownSeq !== 'number') {
      throw Object.assign(
        new Error('a replica answered, and this device has never seen the account: ask the vault itself the first time'),
        { code: 'replica-unknown-account' })
    }
    if (!memberCan(acta, seal.by, 'replica')) {
      throw new Error('the reply comes from a device the record does not allow to serve as a replica')
    }
    if (!(await verifyDeviceSig({ publickey: seal.by, data: body, signature: seal.sig }))) {
      throw new Error('the replica signature does not check out')
    }
    return
  }

  if (typeof seal.seq !== 'number') {
    throw new Error('the reply carries no sealing signature: this vault is too old to serve (update it)')
  }
  // `seal.vault`: la firmó la llave de sellado de UNA bóveda, la que el acta nombra para ella.
  const pub = sealKeyAt(acta, seal.seq, seal.vault ?? null)
  if (!pub) throw new Error(`the record names no sealing key for #${seal.seq}`)
  if (!(await verifyDeviceSig({ publickey: pub, data: body, signature: seal.sig }))) {
    throw new Error('the reply signature does not check out against the key the record names')
  }
}

/**
 * ¿LA CADENA DE SELLADORAS LLEVA, DESDE LA MAESTRA QUE CONOZCO, HASTA QUIEN SELLÓ ESTA ACTA?
 *
 * `chain` es la de `identity.sealerChain()` (génesis, cambios de sellador, la vigente), tal
 * como la manda la bóveda en `vault.devices`. Puede venir de cualquiera —el proxio, otra
 * bóveda—, así que no se le cree nada: se comprueba entera.
 *
 *   1. Encadena (`verifySealerChain`): cada eslabón lo selló alguien a quien el anterior
 *      dejaba sellar, desde una raíz firmada por la llave del perfil de ESTA acta.
 *   2. Es MI cuenta: algún eslabón lo firmó la maestra que este agente lleva pineada. Sin
 *      esto, cualquiera fabrica una cuenta suya que nombre a mi maestra como selladora.
 *   3. El acta cuelga de esa cadena: se pone detrás del último cambio de sellador anterior a
 *      ella y se vuelve a comprobar, así que quien la selló tenía permiso según ese eslabón
 *      (y su ancla, si la lleva, apunta a él). Si la cadena ya la trae, tiene que ser la misma.
 */
export async function sealedByChain ({ chain, acta, masterPubkey }) {
  if (!Array.isArray(chain) || !chain.length) return { ok: false, reason: 'empty-chain' }
  if (!acta || typeof acta.seq !== 'number') return { ok: false, reason: 'no-record' }
  const whole = await verifySealerChain(chain, { expectedProfileId: acta.profileId })
  if (whole.ok === false) return { ok: false, reason: whole.reason }
  if (!chain.some((a) => a.sealedBy === masterPubkey)) return { ok: false, reason: 'not-my-account' }
  const same = chain.find((a) => a.seq === acta.seq)
  let path
  if (same) {
    if (await actaHash(same) !== await actaHash(acta)) return { ok: false, reason: 'other-record' }
    path = chain.filter((a) => a.seq <= acta.seq)
  } else {
    const before = chain.filter((a) => a.seq < acta.seq)
    // Lo último de la cadena puede ser el acta vigente de entonces, que no cambió selladores:
    // el ancla del acta apunta al último CAMBIO, así que eso se quita (la raíz se queda).
    while (before.length > 1 && !before[before.length - 1].sealerChanged) before.pop()
    if (!before.length) return { ok: false, reason: 'record-before-chain' }
    path = [...before, acta]
  }
  if (!path.some((a) => a.sealedBy === masterPubkey)) return { ok: false, reason: 'not-my-account' }
  const v = await verifySealerChain(path, { expectedProfileId: acta.profileId })
  return v.ok === false ? { ok: false, reason: v.reason } : { ok: true }
}

/**
 * Pide la cadena de selladoras a la bóveda (`vault.devices`: la manda también a un servicio
 * sin `lee`). Una vez por operación: la segunda llamada reusa la primera respuesta.
 */
export function sealerChainAsker ({ client, masterPubkey, device, cert, acta = null, timeoutMs = 15000 }) {
  let pending = null
  return () => {
    pending = pending || (async () => {
      const data = { op: 'devices', ...rekOf(client), publickey: device.publickey, ts: Date.now() }
      const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
      const wait = waitForMsg(client, (p) => p.type === MSG.DEVICES_RESULT || (p.type === MSG.ERROR && !p.signed), timeoutMs)
      await sendVault(client, masterPubkey, { type: MSG.DEVICES, data, signature, cert }, { acta })
      const res = await wait
      if (res.type === MSG.ERROR) throw new Error('the vault refused: ' + res.error)
      if (!Array.isArray(res.sealerChain) || !res.sealerChain.length) throw new Error('the vault sent no sealer chain')
      return res.sealerChain
    })()
    return pending
  }
}

/**
 * ¿SALIÓ ESTE SOBRE DE MI BÓVEDA? (§8.8 de `dotrino-vault/docs/secretos-sellados.md`)
 *
 * Envolver una llave solo necesita públicas, así que **cualquiera puede fabricar un sobre
 * válido** para este servicio: abrirlo prueba que es para mí, no que lo escribió quien
 * debía. Lo que lo prueba es la firma, hecha con la llave de sellado que el acta nombra
 * para el `seq` con el que se firmó — y el acta la firma la maestra, que es la que este
 * agente lleva pineada desde que se enroló.
 *
 * Una firma que NO cuadra es un error duro: es exactamente el caso que esto viene a
 * cazar. Un sobre SIN firma se acepta y se avisa: los hay de antes de que esto existiera
 * y negarse a arrancar por eso apagaría servicios que llevan meses bien.
 */
export async function makeSealCheck (acta, masterPubkey, log = console.log, knownSealers = null) {
  if (!acta) return () => {}
  // El acta tiene que venir firmada por la maestra que este agente ya conoce. Si la
  // selló otro (un traspaso que este agente no ha visto), no se puede establecer
  // procedencia: se dice y se sigue, en vez de fingir que se comprobó.
  // O una bóveda que el acta ya aceptada dejaba sellar (`docs/replicas.md` §11.5).
  const known = acta.sealedBy === masterPubkey || (Array.isArray(knownSealers) && knownSealers.includes(acta.sealedBy))
  const ok = known && (await verifyActa({ acta })).ok
  if (!ok) {
    log('[vault] ⚠ the record does not come from the master this agent knows: envelope provenance NOT checked')
    return () => {}
  }
  let warned = false
  return async (owner, key, gen, e, seal) => {
    if (!seal?.sig) {
      if (!warned) { warned = true; log('[vault] ⚠ some envelopes carry no signature (sealed before this vault could sign)') }
      return
    }
    const pub = sealKeyAt(acta, seal.seq, seal.vault ?? null)
    if (!pub) throw new Error(`${key}: the record has no sealing key for #${seal.seq} (the envelope claims a record that does not exist)`)
    const good = await verifyDeviceSig({ publickey: pub, data: { owner, key, gen, iv: e.iv, ct: e.ct }, signature: seal.sig })
    if (!good) throw new Error(`${key}: the envelope signature does not check out — it did not come from this vault`)
  }
}

/**
 * Abre un bundle sellado: saca la CEK de la envoltura dirigida a este aparato y
 * descifra con ella las variables privadas. Las públicas vienen en claro.
 *
 * Un fallo al abrir es un ERROR DURO, nunca un salto a lo del scope ni un valor
 * omitido: silenciarlo convertiría una rotación mal sellada en «el servicio sigue
 * con el valor viejo y nadie se entera», que es el peor modo de fallo de todo esto.
 */
async function openSealedBundle (sealed, ident, acta = null, masterPubkey = null) {
  if (!ident?.enc?.privateJwk) {
    throw new Error('this service has no encryption key: update @dotrino/vault and re-enroll it')
  }
  const mine = await importDeviceEncKey(ident.enc.privateJwk)

  // UNA LLAVE POR GENERACIÓN, no una por cajón. Desde v5 cada escritura estrena
  // generación —la bóveda no puede reutilizar una llave que no puede abrir—, así que dos
  // variables del mismo cajón pueden venir de generaciones distintas. El bundle trae
  // TODAS las envolturas de este aparato; se abren perezosamente, solo las que hagan
  // falta. `sealed.ns`/`sealed.dev` (una sola, la vigente) siguen entrando: es el bundle
  // de v4 y sirve para lo que ese vault selló.
  const byGen = { ns: new Map(), dev: new Map() }
  const añade = (which, info) => { if (info?.wrap) byGen[which].set(info.gen ?? 0, info.wrap) }
  añade('ns', sealed.ns); añade('dev', sealed.dev)
  for (const which of ['ns', 'dev']) for (const info of sealed.wraps?.[which] || []) añade(which, info)

  const opened = { ns: new Map(), dev: new Map() }
  const cekFrom = async (which, gen) => {
    if (opened[which].has(gen)) return opened[which].get(gen)
    // Un bundle de v4 no traía `gen` en la envoltura: si solo hay una, es esa.
    const wrap = byGen[which].get(gen) ?? (byGen[which].size === 1 ? [...byGen[which].values()][0] : null)
    if (!wrap) return null
    const cek = await openWrap({ wrap, myEncPrivateKey: mine })
    opened[which].set(gen, cek)
    return cek
  }

  const checkSignature = await makeSealCheck(acta, masterPubkey, undefined, ident?.sealers ?? null)

  /** @type {Record<string, string>} */
  const out = {}
  for (const [key, e] of Object.entries(sealed.entries || {})) {
    // UNA PÚBLICA SE ABRE IGUAL QUE UNA PRIVADA (dueño, 2026-09-02). Aquí había un atajo
    // —`if (e.pub) out[key] = e.v`— porque una pública se guardaba en claro. Ya no: `pub`
    // solo dice si se despacha sin aprobación, y el sobre es el mismo. Dejar el atajo
    // sería aceptar un valor en claro dentro de un paquete que se supone todo sellado, o
    // sea la puerta para colar uno.
    if (typeof e.v === 'string' && !e.e) {
      // TAMPOCO SE ARREGLA ESPERANDO, igual que `no-wrapping`. El valor está guardado en
      // claro en la bóveda, de antes de que todo viajara sellado, y solo vuelve a
      // escribirlo quien puede abrirla. Reintentar no lo sella: solo vuelve a timbrar.
      throw Object.assign(
        new Error(`${key} arrived in the clear: since 2026-09-02 every variable travels sealed` +
          ` — rewrite it in the vault (dotrino-vault unlock, then secret set ${ident?.ns || '<ns>'} ${key} …) or remove it`),
        { code: 'plaintext-var' })
    }
    // `owner` dice de qué cajón salió, y `gen` con qué llave de ese cajón se abre.
    const which = String(e.owner || '').startsWith('dev:') ? 'dev' : 'ns'
    const gen = e.gen ?? e.e?.gen ?? 0
    await checkSignature(e.owner, key, gen, e.e, e.seal)
    const cek = await cekFrom(which, gen)
    if (!cek) {
      // NO ES UN TROPIEZO: ES UN ESTADO QUE HAY QUE ARREGLAR EN LA BÓVEDA.
      //
      // Un aparato que entra después de escrita una variable no tiene envoltura de ella, y
      // NO PUEDE tenerla: envolver exige abrir la llave del cajón, y eso solo pasa cuando
      // el dueño abre la bóveda. Reintentar no la crea. Lleva `code` porque el mensaje lo
      // empareja otra capa y una frase no es un contrato (ver `dotrino-error-strings`).
      throw Object.assign(
        new Error(`no key to open ${key}: this device has no wrapping in its drawer — open the vault (dotrino-vault unlock) so it hands it the key`),
        { code: 'no-wrapping' })
    }
    out[key] = await decryptWithCek({ cek, envelope: e.e })
  }
  return out
}

/**
 * Escucha los avisos de cambio de configuración de la bóveda.
 *
 * A diferencia de `fetchSecrets` —que abre, pide y cierra—, esto mantiene la
 * conexión ABIERTA e identificada con la llave del servicio: es la dirección a la
 * que la bóveda le habla. Por eso un agente que quiera enterarse de una rotación
 * deja de ser un cliente de paso y pasa a ser uno permanente.
 *
 * Lo que NO hace: recargar nada. El aviso no trae valores, y la reacción correcta
 * es que el proceso termine y lo levante su supervisor (ver `watchEnv`).
 *
 * NO SE CONFÍA SOLO EN EL AVISO: al (re)conectar, COMPARA. Un aviso es un mensaje y
 * los mensajes se pierden — el agente pudo estar vivo pero incomunicado, y entonces
 * el aviso se encola en el proxio (24 h), llega tarde y lo tira la ventana de
 * frescura (5 min), o caduca en la cola y no llega nunca. En los tres casos el
 * agente se quedaba con la configuración vieja PARA SIEMPRE, porque al reconectar
 * solo volvía a escuchar: nunca preguntaba. Ahora, cada vez que la conexión se
 * restablece, pide el bundle y compara su huella con la que tiene aplicada; si no
 * coincide, reacciona igual que si hubiera llegado el aviso. El aviso es el camino
 * rápido; esto es el que no se pierde.
 *
 * Y lo mismo salva al interruptor de emergencia: si el cert se revocó mientras
 * estaba incomunicado, el `REVOKED` se perdió igual, pero la comparación recibe
 * «unauthorized: revoked» y apaga al agente ahí mismo.
 *
 * Defensas, porque una señal que provoca reinicios es un arma si se descuida:
 * · **Firma de la maestra pineada** y `ns` que coincida. Sin esto, cualquiera
 *   reinicia la flota ajena cuando quiera.
 * · **Frescura y anti-replay**: `ts` dentro de la ventana y estrictamente mayor
 *   que el último obedecido. Un aviso viejo reproducido no vuelve a disparar.
 * · **Gracia de arranque y piso entre avisos**: no se obedece recién arrancado ni
 *   dos veces seguidas. Si la configuración nueva rompe el arranque, sin esto el
 *   servicio entra en un ciclo de reinicios.
 * · **Jitter**: diez agentes del mismo ns no pueden salir todos en el mismo
 *   segundo.
 *
 * @param {object} [opts]
 * @param {string} [opts.dir]          Identidad del servicio (`service-identity.json`). Sin ella, lanza.
 * @param {string} [opts.ns]
 * @param {(info:{ns:string, ts:number, via:'notice'|'reconcile'})=>void} [opts.onChange]
 *   `via` dice por dónde se enteró: `notice` (llegó el aviso) o `reconcile` (nadie
 *   avisó y la comparación al reconectar encontró otra configuración).
 * @param {(info:{nonce:string})=>void} [opts.onRevoked]  Cert revocado: apagar YA.
 * @param {string} [opts.digest]  La huella del cajón EN USO (`lastDigestOf(ns, pub)` tras
 *   pedirlo). Con ella se detecta ya en la primera conexión un cambio ocurrido entre que el
 *   agente pidió su configuración y logró ponerse a escuchar; sin ella la primera
 *   comparación solo toma la referencia.
 * @param {number} [opts.graceMs=30000]      No obedecer avisos durante los primeros N ms.
 *   La comparación también lo respeta, pero **aplazándose** (el aviso sí se descarta):
 *   es lo que impide que un fallo sistemático se convierta en un ciclo de reinicios,
 *   porque acota los reinicios por comparación a uno por ventana.
 * @param {number} [opts.minIntervalMs=60000] Mínimo entre dos avisos obedecidos.
 * @param {number} [opts.jitterMs=5000]      Espera aleatoria antes de avisar.
 * @param {number} [opts.reconcileMinMs=30000] Mínimo entre dos comparaciones. Sin él,
 *   una conexión que va y viene cada cinco segundos le pediría el bundle a la bóveda
 *   cada cinco segundos, y son N agentes.
 * @param {(m:string)=>void} [opts.log]
 * @returns {Promise<{stop:()=>void, reconcile:()=>Promise<boolean>}>}
 *   `reconcile()` fuerza la comparación (útil desde un chequeo de salud); devuelve si
 *   encontró un cambio.
 */
export async function watchSecretsChanges ({
  dir, ns, onChange, onRevoked, digest = null, graceMs = 30000, minIntervalMs = 60000, jitterMs = 5000,
  reconcileMinMs = 30000, log = () => {}
} = {}) {
  const saved = dir ? readServiceIdentity(dir) : null
  ns = ns || saved?.ns
  if (!saved?.device || !saved?.cert || !saved?.iss || !saved?.proxy) {
    throw new Error('service not enrolled: nobody to listen to')
  }
  const master = saved.iss
  const bornAt = Date.now()
  let lastTs = 0
  let lastObeyed = 0
  const inFlight = new Set()   // avisos cuya firma se está comprobando ahora mismo
  let stopped = false
  let client = null
  // La cadena de selladoras, pedida por la conexión viva. Una por aviso: se rehace cada vez
  // porque la conexión cambia al reconectar.
  const watchChainAsker = () => sealerChainAsker({ client, masterPubkey: master, device: saved.device, cert: readServiceIdentity(dir)?.cert || saved.cert, acta: readServiceIdentity(dir)?.acta || saved.acta })
  let retryTimer = null
  // Huella de la configuración EN USO. Comparar huellas y no valores es lo que permite
  // decir «esto no es lo que está corriendo» sin volver a manejar los secretos.
  // La referencia es la HUELLA del cajón que está EN USO (la bóveda la manda con cada entrega:
  // `lastDigestOf`). La pasa quien sabe qué aplicó; sin ella, la primera comparación solo la
  // toma. Antes era el bundle entero (`applied`), y compararlo obligaba a volver a pedirlo.
  let fingerprint = typeof digest === 'string' ? digest : null
  let firstConnection = true
  let lastReconcile = 0
  let reconciling = false
  let reconcileRetry = null

  /**
   * REVOCACIÓN = interruptor de emergencia. Hasta ahora revocar un cert no le
   * quitaba nada a un servicio YA CORRIENDO: seguía operando con los secretos en
   * memoria hasta que alguien se acordara de reiniciarlo (el README decía lo
   * contrario). Teniendo la conexión abierta, el aviso llega y el agente se apaga
   * en el acto — y no vuelve, porque al arrancar `fetchSecrets` recibe
   * «unauthorized: revoked», que no se arregla reintentando.
   *
   * Sin gracia, sin piso y sin jitter, al revés que un cambio de configuración:
   * apagar algo comprometido es justo lo que no debe esperar su turno.
   */
  const handleRevocation = async (payload) => {
    const body = payload.body
    if (!body || body.op !== 'revoke') return
    // Que sea MI revocación y no la de otro dispositivo del mismo dueño.
    if (body.sub !== saved.device.publickey) return
    if (saved.cert?.nonce && body.nonce !== saved.cert.nonce) return
    if (!(await verifyDeviceSig({ publickey: master, data: body, signature: payload.signature }))) {
      return log('[vault] revocation notice BADLY SIGNED: ignored')
    }
    log('[vault] ⚠ the vault REVOKED this agent cert: shutting down')
    try { onRevoked?.({ nonce: body.nonce }) } catch (e) { log('[vault] ' + e.message) }
  }

  /**
   * REPARTIR LA LLAVE DE MI CAJÓN a un miembro nuevo (§8.11 del diseño).
   *
   * Un aparato que entra después de escrita una variable no tiene envoltura de ella, y
   * la bóveda no se la puede hacer: envolver exige abrir la llave, y abrirla pide la
   * frase. Este agente SÍ la tiene abierta, así que la reparte él. No gana ningún poder
   * haciéndolo —ya podía leer eso— y por eso es el único que puede hacerlo sin que
   * nadie ceda nada.
   *
   * NO SE FÍA DE LO QUE LE MANDAN, y esto es lo que hace que sea seguro incluso si la
   * bóveda estuviera comprometida:
   *
   *  · la petición la firma la llave de SELLADO que nombra el acta (`verifyResponder`), no la
   *    maestra: esto tiene que funcionar con la bóveda cerrada;
   *  · el acta viaja dentro y la selló la maestra que este agente conoce;
   *  · **la llave pública del destinatario se saca del ACTA, nunca del mensaje** — si
   *    se cogiera del mensaje, quien lo mandara podría hacer que este agente envolviera
   *    la llave para una pública suya;
   *  · y el destinatario tiene que ser de ESTE cajón (`cn === ns`): un servicio no puede
   *    ampliar el acceso a nada que no sea lo suyo.
   */
  const handleRewrap = async (payload) => {
    const body = payload?.body
    if (!body || body.op !== 'rewrap') return
    const mineOwners = [`ns:${ns}`, `dev:${saved.device.publickey}`]
    if (!mineOwners.includes(body.owner)) return log('[vault] rewrap for a drawer that is not mine: ignored')
    try {
      await verifyResponder({ body, seal: payload.seal, acta: body.acta, masterPubkey: master, knownSeq: readServiceIdentity(dir)?.actaSeq ?? null, knownSealers: readServiceIdentity(dir)?.sealers ?? null, askSealerChain: watchChainAsker() })
    } catch (e) { return log(`[vault] rewrap request BADLY SIGNED: ignored (${e.message})`) }
    // Quién selló el acta ya lo comprobó `verifyResponder` (también con la cadena de
    // selladoras si era una bóveda que este agente no había visto).
    const acta = body.acta
    const allowed = rewrapTarget(acta, body.target, ns)
    if (allowed.ok === false) return log(`[vault] rewrap: ${String(body.target).slice(0, 12)}… ${allowed.why}: refused`)
    const target = allowed.member

    try {
      const ident = readServiceIdentity(dir)
      if (!ident?.enc?.privateJwk) return log('[vault] rewrap: this agent has no encryption key')
      const cek = await openWrap({ wrap: body.wrap, myEncPrivateKey: await importDeviceEncKey(ident.enc.privateJwk) })
      const wrap = await wrapForMember({ cek, memberEncPub: target.encPub })
      const data = { op: 'rewrap.ok', owner: body.owner, gen: body.gen, target: body.target, wrap, ...rekOf(client), ts: Date.now() }
      const { signature } = await signWithDevice({ privateJwk: saved.device.privateJwk, data })
      await sendVault(client, master, { type: MSG.REWRAP_OK, data, signature, cert: saved.cert }, { acta: readServiceIdentity(dir)?.acta || saved.acta })
      log(`[vault] key handed to ${String(body.target).slice(0, 12)}… for ${body.owner} (gen ${body.gen})`)
    } catch (e) {
      log('[vault] rewrap failed: ' + e.message)
    }
  }

  const handleMessage = async (payload) => {
    if (payload?.type === MSG.REVOKED) return handleRevocation(payload)
    if (payload?.type === MSG.REWRAP) return handleRewrap(payload)
    if (payload?.type !== MSG.SECRETS_CHANGED) return
    const body = payload.body
    if (!body || body.op !== 'secrets.changed' || body.ns !== ns) return
    if (typeof body.ts !== 'number' || Math.abs(Date.now() - body.ts) > FRESH_WINDOW_MS) {
      return log('[vault] change notice dated outside the window: ignored')
    }
    if (body.ts <= lastTs) return log('[vault] repeated change notice: ignored')
    // Dos copias del MISMO aviso pueden llegar a la vez, y comprobar la firma es
    // asíncrono: sin esta marca las dos pasarían el corte de `lastTs` antes de
    // que ninguna lo actualizara, y el agente se reiniciaría por partida doble.
    // La marca se pone antes del `await` y el `lastTs` DESPUÉS de verificar, para
    // que un aviso falso con fecha lejana no pueda dejar fuera a los de verdad.
    if (inFlight.has(body.ts)) return
    inFlight.add(body.ts)
    // FIRMADO COMO TODO LO QUE SIRVE LA BÓVEDA: la llave de sellado que nombra el acta, con
    // el acta al lado. Lo firmaba la maestra, y la bóveda vive CERRADA: el aviso reventaba
    // con «vault locked» antes de salir y el servicio no se enteraba de ningún cambio
    // (la maestra solo firma el acta y reenvuelve sobres, CLAUDE.md).
    let bad = null
    try {
      await verifyResponder({ body, seal: payload.seal, acta: payload.acta, masterPubkey: master, knownSeq: readServiceIdentity(dir)?.actaSeq ?? null, knownSealers: readServiceIdentity(dir)?.sealers ?? null, askSealerChain: watchChainAsker() })
    } catch (e) { bad = e } finally { inFlight.delete(body.ts) }
    if (bad) return log(`[vault] change notice BADLY SIGNED: ignored (${bad.message})`)
    if (body.ts <= lastTs) return
    lastTs = body.ts

    const now = Date.now()
    if (now - bornAt < graceMs) {
      return log('[vault] change notice right after start: ignored (avoids the restart loop)')
    }
    if (now - lastObeyed < minIntervalMs) {
      return log('[vault] change notice too close to the previous one: ignored')
    }
    lastObeyed = now

    const wait = Math.floor(Math.random() * jitterMs)
    log(`[vault] the vault reports config for "${ns}" changed (in ${wait} ms)`)
    setTimeout(() => { if (!stopped) { try { onChange?.({ ns, ts: body.ts, via: 'notice' }) } catch (e) { log('[vault] ' + e.message) } } }, wait)
  }

  /**
   * PREGUNTA en vez de esperar a que le cuenten: pide el bundle y lo compara con el
   * que está en uso. Es la red que recoge todo lo que el aviso deja caer — el que se
   * perdió mientras el agente estaba incomunicado, el que llegó fuera de la ventana de
   * frescura, el que caducó en la cola del proxio y el que el propio agente descartó.
   *
   * Lo que compara son DOS BUNDLES DE LA BÓVEDA, nunca el `.env` contra el bundle. Por
   * eso recibir la configuración por primera vez —tarde, que es como la recibe el
   * proxio— no es un cambio: la referencia es lo que el agente recibió, no lo que tenía
   * antes de recibir nada. Es la razón de fondo por la que esto no puede volverse un
   * ciclo de reinicios; el tope de frecuencia de abajo es el cinturón.
   *
   * No pasa por el piso entre avisos, y es a propósito: ese freno existe porque un aviso
   * es una señal que alguien podría repetir para provocar reinicios. Esto no es una
   * señal, es el estado real firmado por la maestra — si de verdad difiere, reiniciar es
   * siempre lo correcto, y al volver ya coincide.
   *
   * @returns {Promise<boolean>} si encontró (y anunció) un cambio.
   */
  const reconcile = async (trigger) => {
    if (stopped || reconciling) return false
    if (Date.now() - lastReconcile < reconcileMinMs) return false
    // TOPE DE FRECUENCIA, que es lo único que separa esto de un ciclo de reinicios.
    // Reiniciar por comparación no puede repetirse más de una vez por gracia de
    // arranque: si algo hiciera que la comparación fallara SIEMPRE, el proceso saldría
    // cada 30 s y no cada dos, que es la diferencia entre que el supervisor lo note y
    // que la máquina se pase el día arrancando.
    //
    // Y a diferencia del aviso, aquí no se DESCARTA: se APLAZA. Descartarlo era el
    // defecto que este cambio vino a cerrar, así que reintroducirlo por la puerta de
    // atrás sería el peor final posible.
    const sinceStart = Date.now() - bornAt
    if (sinceStart < graceMs) {
      clearTimeout(reconcileRetry)
      reconcileRetry = setTimeout(() => { reconcile(trigger).catch(() => {}) }, graceMs - sinceStart + 50)
      reconcileRetry.unref?.()
      return false
    }
    reconciling = true
    let current = null
    try {
      // LA HUELLA, NO EL CAJÓN: preguntar si cambió no es pedir las claves, y no puede
      // hacer sonar el teléfono de nadie.
      current = await fetchDigest({ dir, ns })
    } catch (e) {
      // El cert revocado mientras estaba incomunicado: el `REVOKED` firmado se perdió
      // igual que el aviso, y esta es la única otra forma de enterarse. Lo demás (la
      // bóveda apagada, el proxio a medio levantar) es transitorio y se reintenta en la
      // siguiente conexión: no se apaga nada por no haber podido preguntar.
      if (/unauthorized: revoked/.test(e.message)) {
        log('[vault] ⚠ the vault REVOKED this agent cert (noticed on ' + trigger + '): shutting down')
        try { onRevoked?.({ nonce: saved.cert?.nonce || null }) } catch (err) { log('[vault] ' + err.message) }
      } else {
        log('[vault] could not check the config on ' + trigger + ': ' + e.message)
      }
      return false
    } finally {
      reconciling = false
      lastReconcile = Date.now()
    }
    if (fingerprint === null) { fingerprint = current; return false }  // sin referencia: solo tomarla
    if (current === fingerprint) return false
    fingerprint = current
    lastObeyed = Date.now()
    log(`[vault] the config for "${ns}" is not the one running (noticed on ${trigger}): the notice never arrived`)
    if (!stopped) { try { onChange?.({ ns, ts: Date.now(), via: 'reconcile' }) } catch (e) { log('[vault] ' + e.message) } }
    return true
  }

  const connect = async () => {
    if (stopped) return
    try {
      // POR EL PROXIO, A PROPÓSITO, aunque la bóveda esté en esta misma máquina.
      //
      // El mostrador local es pregunta y respuesta. Los avisos que la bóveda manda POR SU
      // CUENTA —«tu configuración cambió», una revocación— salen por el proxio, así que un
      // oyente conectado solo en local no se enteraría de nada y se quedaría corriendo con
      // la configuración vieja para siempre. Lo cazaron los E2E de avisos.
      //
      // El atajo local es para el ARRANQUE, que es donde se nota la latencia: pedir las
      // claves una vez. Escuchar es otra cosa y necesita que la bóveda pueda alcanzarte.
      const c = await freshClient(saved.proxy)
      // `stop()` pudo llegar mientras se conectaba: este cliente ya no tiene dueño.
      if (stopped) { try { c.close() } catch (_) {} return }
      client = c
      await identifyAsService(c, saved.device)
      if (stopped) { client = null; try { c.close() } catch (_) {} return }
      c.on('message', (_from, p) => { handleMessage(p).catch(() => {}) })
      // Reconectar solo: si se cae el proxio, el agente deja de ser avisable, y
      // eso es exactamente el momento en que uno querría enterarse de una rotación.
      //
      // Con un cliente NUEVO, que se identifica, y no con el reconectar del pilar: ese vuelve
      // con otro token y sin identificarse, así que los avisos a esta llave se quedaban en la
      // cola del proxio. El evento es `'disconnect'`; se escuchaba `'disconnected'`, que no
      // existe, y el oyente se quedaba sordo tras la primera caída sin que nadie lo viera.
      c.on('disconnect', () => {
        if (stopped || client !== c) return
        client = null
        try { c.close() } catch (_) {}   // apaga su reconectar: dos sockets, uno sin identificar
        clearTimeout(retryTimer)
        retryTimer = setTimeout(connect, 5000)
      })
      log('[vault] listening for config changes')
      // Y COMPARAR, porque el rato sin conexión es justo cuando se pierde un aviso.
      // También en la PRIMERA conexión, aunque el agente venga de pedir el bundle hace
      // un instante: entre aquello y esto pudo pasar cualquier cosa —si el proxio estaba
      // caído, esta primera conexión llega minutos después— y ahí ya no hay quien avise.
      // Cuesta una consulta por arranque; el hueco que tapa no tiene límite.
      const trigger = firstConnection ? 'startup' : 'reconnect'
      firstConnection = false
      reconcile(trigger).catch(() => {})
    } catch (e) {
      // Si conectó pero no pudo identificarse, ese cliente sigue vivo y reconectándose: fuera.
      try { client?.close() } catch (_) {}
      client = null
      log('[vault] could not listen for config changes (retrying in 5 s): ' + e.message)
      if (!stopped) retryTimer = setTimeout(connect, 5000)
    }
  }
  await connect()

  return {
    stop () {
      stopped = true
      clearTimeout(retryTimer)
      clearTimeout(reconcileRetry)
      try { client?.close() } catch (_) {}
    },
    reconcile: () => reconcile('demand')
  }
}

/**
 * Bucle de arranque de un servicio: pide los secretos y, si el vault no está
 * disponible, REINTENTA para siempre (con backoff hasta `maxRetryMs`). El
 * servicio no opera hasta que esto resuelva — esa es la regla.
 * @returns {Promise<Record<string,string>>}
 */
/**
 * ¿ESTE FALLO SE ARREGLA SOLO ESPERANDO? Si no, reintentar es peor que rendirse.
 *
 * Lo NO transitorio exige que alguien haga algo: falta de enrolamiento, cert revocado o
 * vencido, scope equivocado → re-emparejar. Que te lo DENIEGUEN tampoco se reintenta: fue
 * una decisión, no un tropiezo.
 *
 * Y no tener ENVOLTURA en el cajón (`no-wrapping`) es el que costó una tarde. La bóveda
 * pedía aprobación, el teléfono timbraba, el dueño aprobaba, la bóveda contestaba un bundle
 * que este aparato no podía abrir, y el agente volvía a pedir — así que el teléfono
 * timbraba otra vez. «Sigo aprobando y aprobando», textual. Ninguna aprobación iba a crear
 * esa envoltura: envolver exige abrir la llave del cajón, o sea ABRIR la bóveda.
 *
 * Se decide por `e.code` donde lo hay: emparejar un mensaje por su texto se rompe en
 * silencio en cuanto alguien lo reescribe (ver `dotrino-error-strings`).
 */
const FINAL_CODES = new Set([
  'no-wrapping',   // falta la envoltura, y solo la fabrica el dueño abriendo la bóveda
  'plaintext-var', // el valor está en claro en la bóveda: hay que volver a escribirlo
  // NADIE EN EL ACTA PUEDE APROBAR: reintentar no lo arregla, y callarlo es lo peor. Pasó el
  // 2026-09-24: la limpieza de aparatos muertos se llevó al único teléfono con `aprueba`, y
  // `dotrino-env` se quedó reintentando cada minuto sin decir nada mientras la bóveda
  // contestaba exactamente qué había que hacer.
  'no-approver'
])

/**
 * Un `vault.error` como Error CON SU `code`. Antes se construía con el texto a secas, y el
 * código que la bóveda manda para distinguir los casos se perdía justo aquí — así que
 * `isFinal` no podía reconocer ninguno por `code` y todo se reintentaba.
 */
function vaultError (p) {
  return Object.assign(new Error(p?.error || 'vault error'), { code: p?.code || null })
}

export function isFinal (e) {
  if (FINAL_CODES.has(e?.code)) return true
  return /not enrolled|invalid ns|unauthorized: (revoked|expired|scope|cn|untrusted-issuer|cert-device-mismatch|denied)/.test(e?.message || '')
}

/** Cuánto esperar para volver a pedir tras `n` pedidos sin contestar: 0, 5, 10, 20… min, hasta 6 h. */
export function unansweredDelay (n) {
  if (!n) return 0
  return Math.min(6 * 60 * 60 * 1000, 5 * 60 * 1000 * 2 ** (n - 1))
}

/**
 * CUÁNTO ESPERAR ANTES DE VOLVER A PEDIR, y por qué no siempre es el backoff.
 *
 * Un cajón con aprobación hace sonar el teléfono en CADA petición. Con el reintento a
 * cinco segundos, un fallo posterior a la aprobación volvía a pedir enseguida y el dueño
 * veía dos avisos del mismo cajón: aprobaba el primero para nada. La regla es que un
 * reintento no llegue nunca antes de que venza el pedido que ya está sonando.
 *
 * La otra mitad importa igual: si el intento se pasó la ventana entera esperando a que
 * alguien aprobara, no se le suma otra ventana — ahí ya no hay nada sonando, y hacerle
 * esperar cinco minutos más sería un cuelgue.
 *
 * @param {number} backoffMs  lo que tocaría por el backoff normal
 * @param {number} rangAt     cuándo timbró este intento (0 si no timbró)
 * @param {number} [approvalTimeoutMs]  lo que dura un pedido de aprobación
 * @param {number} [now]
 */
export function retryDelay (backoffMs, rangAt, approvalTimeoutMs = APPROVAL_TIMEOUT_MS, now = Date.now()) {
  if (!rangAt) return backoffMs
  return Math.max(backoffMs, approvalTimeoutMs - (now - rangAt))
}

/**
 * Como `fetchSecrets`, pero si la bóveda no está REINTENTA para siempre (sin vault, el
 * servicio espera): con backoff desde `retryMs` hasta `maxRetryMs`, y `onRetry` por cada
 * intento fallido. Solo lanza con un error que esperar no arregla (`isFinal`).
 * @param {Omit<FetchSecretsOpts, 'timeoutMs'> & { retryMs?: number, maxRetryMs?: number, onRetry?: (e: Error, ms: number) => void }} [opts]
 * @returns {Promise<Record<string,string>>}
 */
export async function waitForSecrets ({ dir, ns, proxyUrl, masterPubkey, device, cert, enc, retryMs = 5000, maxRetryMs = 60000, approvalTimeoutMs = APPROVAL_TIMEOUT_MS, onRetry, onPending, onCert, publicOnly = false, product, version, needs } = {}) {
  let backoff = retryMs
  let rangAt = 0   // cuándo timbró ESTE intento; 0 = no hubo aprobación de por medio
  let unanswered = 0
  const notePending = (info) => { rangAt = Date.now(); onPending?.(info) }
  for (;;) {
    try {
      return await fetchSecrets({ dir, ns, proxyUrl, masterPubkey, device, cert, enc, approvalTimeoutMs, onPending: notePending, onCert, publicOnly, product, version, needs })
    } catch (e) {
      if (isFinal(e)) throw e
      // UN PEDIDO QUE NADIE CONTESTÓ NO SE REPITE CADA CINCO MINUTOS (dueño, 2026-09-30:
      // «que no se pidan aprobaciones sin motivo»). Volver a pedir en cuanto vence hacía sonar
      // el teléfono toda la noche por un servicio que arrancó de madrugada: el dueño ya lo vio
      // y no lo aprobó. Se espacia —5, 10, 20, 40 min… hasta 6 h— y se sigue esperando.
      if (e?.code === 'unanswered') unanswered++
      const wait = Math.max(retryDelay(backoff, rangAt, approvalTimeoutMs), unansweredDelay(unanswered))
      rangAt = 0
      try { onRetry?.(e, wait) } catch (_) {}
      await new Promise((r) => setTimeout(r, wait))
      backoff = Math.min(maxRetryMs, Math.round(backoff * 1.6))
    }
  }
}
