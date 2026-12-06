/**
 * Cliente de DISPOSITIVO (lado del que consulta el vault). Pensado para Node
 * (CLI/tests); en un dispositivo real (navegador/app) se usa el mismo flujo con
 * `@dotrino/identity/capabilities` + `@dotrino/proxy-client`.
 *
 * Emparejamiento ENDURECIDO (docs/pairing-protocol.md): el dispositivo genera su
 * sub-clave `D`, FIRMA el ENROLL con ella (prueba de posesión) y adjunta el COMPROMISO
 * de un código de 6 dígitos que MUESTRA en pantalla (el código nunca viaja). El dueño lo
 * tipea en la bóveda, que recompone el compromiso y solo entonces firma el cert; al
 * recibirlo, el dispositivo comprueba que le ECHAN su código y VALIDA el cert
 * estrictamente (firmado por la maestra que vio en el QR, y para SU clave) antes de
 * guardarlo. La maestra nunca sale del vault.
 */
import { makeDeviceKey, makeDeviceEncKey, importDeviceEncKey, signWithDevice, verifyDeviceSig, makePairingCode, commitCode, keyLabel } from '@dotrino/identity/capabilities'
import { myContentKey, encryptWithCek, decryptWithKeyring } from '@dotrino/identity/content'
// Con qué se juzga lo que devuelve la bóveda (papel + acta): la regla del pilar, una sola.
import { checkVaultReply } from '@dotrino/identity/acta'
import { installNodeGlobals } from './node-globals.js'
import { MSG } from './protocol.js'
// SELLADO (`docs/sealed-requests.md`): la petición entera a las bóvedas del acta, la respuesta a `rek`.
import { sendToVault, acceptReply } from '@dotrino/identity/vault-seal'

/**
 * La llave de FIRMA y la de CIFRADO del aparato, como las devuelve `enroll` y se guardan.
 * @typedef {{ publickey: string, privateJwk: JsonWebKey, label?: string, encPublickey?: string, encPrivateJwk?: JsonWebKey }} Device
 */
/**
 * Con qué habla un aparato a su bóveda: su llave, su papel y el acta que conoce (a cuyas
 * bóvedas se sella lo que pide). `dir`: dónde guarda lo suyo el cliente del proxio.
 * @typedef {{ masterPubkey: string, proxyUrl: string, device: Device, cert: object, acta?: any, dir?: string }} DeviceConn
 */

/**
 * @param {{ proxyUrl: string, dir?: string }} opts
 * @returns {Promise<import('@dotrino/proxy-client').WebSocketProxyClient & { replyKey?: string }>}
 *   con la llave de un solo uso de la respuesta (`replyKey`)
 */
async function freshClient ({ proxyUrl, dir = '.dotrino-vault-device' }) {
  installNodeGlobals(dir)
  const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
  // WEBRTC SOLO DONDE EXISTE (ver `lib/src/service.js`): en Node no hay
  // `RTCPeerConnection` y encenderlo reventaría al negociar; en un navegador es nativo y es
  // el camino directo que hay que preferir. Se mira, en vez de apagarlo para siempre.
  // La llave de un solo uso de la respuesta (`rek`): abre lo que la bóveda le sella, y no se anuncia.
  const { makeEncKeypair } = await import('@dotrino/proxy-client')
  const replyKey = await makeEncKeypair()
  /** @type {import('@dotrino/proxy-client').WebSocketProxyClient & { replyKey?: string }} */
  const client = new WebSocketProxyClient({ url: proxyUrl, enableWebRTC: typeof globalThis.RTCPeerConnection === 'function', autoReconnect: false, myEncPrivateKey: replyKey.privateKey })
  client.replyKey = replyKey.encPub
  await client.connect()
  return client
}

const warn = (line) => console.error(line)
/** Manda a la bóveda SELLADO a las bóvedas que nombra `acta`. */
const toVault = (client, masterPubkey, acta, payload) => sendToVault(client, { dest: masterPubkey, acta, payload, warn })

/** Identifica la conexión bajo la pubkey de dispositivo D (para ser direccionable). */
async function identifyAsDevice (client, device) {
  if (!client.token) return
  // El sobre lo arma el pilar (`identifyAs`), que le pone el destinatario.
  await client.identifyAs({ publickey: device.publickey, sign: (d) => signWithDevice({ privateJwk: device.privateJwk, data: d }) })
}

function waitFor (client, predicate, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const off = client.on('message', (_from, payload, meta) => {
      if (!payload || typeof payload !== 'object' || !predicate(payload)) return
      if (payload.type !== MSG.ERROR && !acceptReply({ meta, type: payload.type, warn })) return
      cleanup(); resolve(payload)
    })
    const t = setTimeout(() => { cleanup(); reject(new Error('timeout waiting for the vault response')) }, timeoutMs)
    const cleanup = () => { off(); clearTimeout(t) }
  })
}

/**
 * Enrola este dispositivo contra un vault (flujo endurecido).
 * @param {Object} [opts]
 * @param {{v:number, iss:string, proxy:string, token:string, sn:string}} [opts.qr]  QR v2 del vault. Sin él, lanza.
 * @param {string} [opts.label]
 * @param {string} [opts.dir]  dónde guarda lo suyo el cliente del proxio
 * @param {(c:{deviceId:string,code:string})=>void} [opts.onChallenge]  Para MOSTRAR el código que el usuario tipea en la bóveda.
 * @param {number} [opts.approveTimeoutMs]  Cuánto esperar la aprobación humana (def 3 min).
 * @returns {Promise<{ device, cert, iss:string, acta }>}  GUARDAR `device` (incluye las privadas de firma y de
 *   cifrado), `cert` y `acta` (trae la clave de contenido envuelta para este aparato: sin ella el
 *   almacén de la bóveda no se puede usar). `iss` = qr.iss verificado.
 */
export async function enroll ({ qr, label = '', dir, onChallenge, approveTimeoutMs = 180000 } = {}) {
  if (!qr?.iss || !qr?.proxy || !qr?.token || !qr?.sn) throw new Error('invalid qr (v2): missing iss/proxy/token/sn')
  const client = await freshClient({ proxyUrl: qr.proxy, dir })
  try {
    const device = await makeDeviceKey({ label })
    // La llave de CIFRADO del aparato: con su pública en el acta, la bóveda le envuelve la
    // clave de contenido al admitirlo. Sin ella no podría usar el almacén, que solo entra cifrado.
    const enc = await makeDeviceEncKey()
    const myDeviceId = await keyLabel(device.publickey)
    // ESTE dispositivo genera el código y lo MUESTRA; solo viaja su COMPROMISO. El vault
    // lo aprende cuando un humano lo tipea, y solo firma el cert si el compromiso coincide.
    const code = makePairingCode()
    const commit = await commitCode({ code, dpub: device.publickey, sn: qr.sn })
    // ENROLL firmado con D = prueba de posesión (un token robado ya no basta).
    const data = { op: 'enroll', dpub: device.publickey, encPub: enc.encPublickey, token: qr.token, sn: qr.sn, commit, label, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })

    const enrolled = new Promise((resolve, reject) => {
      const off = client.on('message', (_from, p) => {
        if (!p || typeof p !== 'object') return
        if (p.type === MSG.ENROLL_CHALLENGE) {
          onChallenge?.({ deviceId: myDeviceId, code }) // el código lo genera y muestra ESTE dispositivo
        } else if (p.type === MSG.ENROLLED) {
          // Aceptamos solo si la bóveda ECHA nuestro código: una que no lo conoce no nos enrola.
          if (String(p.code || '').trim() !== code) return
          cleanup(); resolve(p)
        } else if (p.type === MSG.ERROR) {
          cleanup(); reject(new Error(p.error))
        }
      })
      const t = setTimeout(() => { cleanup(); reject(new Error('timeout waiting for approval at the vault')) }, approveTimeoutMs)
      const cleanup = () => { off(); clearTimeout(t) }
    })
    client.sendByPubkey(qr.iss, { type: MSG.ENROLL, data, signature })
    const res = await enrolled

    // VALIDACIÓN ESTRICTA antes de persistir (cierra inyección de cert / sustitución de maestra),
    // contra la llave de la bóveda del QR y con la regla del pilar: vale también para una
    // segunda bóveda o una que adoptó la cuenta, donde esa llave no es el `profileId`.
    const chk = await checkVaultReply({ acta: res.acta, cert: res.cert, vault: qr.iss, sub: device.publickey, justSealed: true })
    if (chk.ok === false) throw new Error('the vault reply does not check out: ' + chk.reason)
    // OJO: devolvemos qr.iss (la maestra que el usuario VIO), NO res.iss.
    return { device: { ...device, encPublickey: enc.encPublickey, encPrivateJwk: enc.encPrivateJwk }, cert: res.cert, iss: qr.iss, acta: res.acta }
  } finally { client.close() }
}

/**
 * Verifica que un mensaje REVOKED es AUTÉNTICO (firmado por la maestra pineada y
 * para este dispositivo). SOLO si esto es true se debe ejecutar el self-wipe — un
 * `MSG.ERROR` plano o una firma de otra clave JAMÁS borra (cierra el wipe-DoS).
 */
export async function verifyRevoke ({ body, signature, master, devicePubkey }) {
  if (!body || body.op !== 'revoke' || body.sub !== devicePubkey) return false
  if (typeof body.exp === 'number' && Date.now() > body.exp) return false
  return verifyDeviceSig({ publickey: master, data: body, signature })
}

/**
 * Pide a la maestra que firme `payload` (scope vault:sign).
 * @param {DeviceConn & { payload: any }} opts
 */
export async function requestSign ({ masterPubkey, proxyUrl, device, cert, acta = null, payload, dir }) {
  const client = await freshClient({ proxyUrl, dir })
  try {
    const data = { op: 'sign', payload, rek: client.replyKey, publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitFor(client, (p) => p.type === MSG.SIGNED || p.type === MSG.ERROR)
    await toVault(client, masterPubkey, acta, { type: MSG.SIGN, data, signature, cert })
    const res = await pending
    if (res.type === MSG.ERROR) throw new Error(res.error)
    return { signature: res.signature, publickey: res.publickey }
  } finally { client.close() }
}

/**
 * Lee un nodo del árbol del vault (scope vault:read).
 * @param {DeviceConn & { id?: string }} opts
 */
export async function requestGet ({ masterPubkey, proxyUrl, device, cert, acta = null, id = 'root', dir }) {
  const client = await freshClient({ proxyUrl, dir })
  try {
    const data = { op: 'get', id, rek: client.replyKey, publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitFor(client, (p) => p.type === MSG.DATA || p.type === MSG.ERROR)
    await toVault(client, masterPubkey, acta, { type: MSG.GET, data, signature, cert })
    const res = await pending
    if (res.type === MSG.ERROR) throw new Error(res.error)
    return { id: res.id, node: res.node }
  } finally { client.close() }
}

/**
 * RENUEVA el cert de este dispositivo (sigue siendo el mismo: no hay QR ni aprobación).
 *
 * No es solo estirar la fecha: el scope del cert nuevo lo decide **el acta**, así que
 * renovar es también como llega a un dispositivo un permiso que el dueño le concedió
 * después de emparejarlo —y como se le cae uno que le quitaron—. Un cert vencido o
 * revocado no se renueva: ahí toca volver a emparejar.
 * @param {DeviceConn} opts
 */
export async function requestRenew ({ masterPubkey, proxyUrl, device, cert, acta = null, dir }) {
  const client = await freshClient({ proxyUrl, dir })
  try {
    const data = { op: 'renew', rek: client.replyKey, publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitFor(client, (p) => p.type === MSG.RENEWED || p.type === MSG.ERROR)
    await toVault(client, masterPubkey, acta, { type: MSG.RENEW, data, signature, cert })
    const res = await pending
    if (res.type === MSG.ERROR) throw new Error(res.error)
    // Se valida antes de devolverlo, igual que en el enrolamiento: un cert que no firmó la
    // bóveda que ya conocemos, o que no es para esta llave, no se guarda.
    const chk = await checkVaultReply({ acta: res.acta, cert: res.cert, vault: masterPubkey, sub: device.publickey })
    if (chk.ok === false) throw new Error('invalid renewed cert: ' + chk.reason)
    return { cert: res.cert }
  } finally { client.close() }
}

/**
 * Llama un método del almacén de la bóveda (scope vault:store), CIFRADO de punta a punta con
 * la clave de contenido del perfil: la bóveda no acepta el almacén en claro, porque el proxio
 * no cifra. `acta` es la que devolvió `enroll` (o una más nueva): de su `keyring` sale la
 * clave envuelta para este aparato.
 * @param {DeviceConn & { method: string, args?: any }} opts
 */
export async function requestStore ({ masterPubkey, proxyUrl, device, cert, acta, method, args, dir }) {
  if (!device?.encPrivateJwk) throw Object.assign(new Error('this device has no encryption key: enrol it again'), { code: 'no-enc-key' })
  const myEncPrivateKey = await importDeviceEncKey(device.encPrivateJwk)
  const mine = await myContentKey({ keyring: acta?.keyring, myPub: device.publickey, myEncPrivateKey })
  if (!mine) throw Object.assign(new Error('this device does not hold the profile content key yet'), { code: 'no-content-key' })
  const enc = await encryptWithCek({ cek: mine.cek, gen: mine.gen, plaintext: JSON.stringify(args ?? {}) })
  const client = await freshClient({ proxyUrl, dir })
  try {
    const data = { op: 'store', method, enc, rek: client.replyKey, publickey: device.publickey, ts: Date.now() }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitFor(client, (p) => p.type === MSG.STORE_RESULT || p.type === MSG.ERROR)
    await toVault(client, masterPubkey, acta, { type: MSG.STORE, data, signature, cert })
    const res = await pending
    if (res.type === MSG.ERROR) throw Object.assign(new Error(res.error), res.code ? { code: res.code } : {})
    if (!res.result?.__enc) throw Object.assign(new Error('the vault replied to the store without encrypting it'), { code: 'vault-reply-unsealed' })
    return JSON.parse(await decryptWithKeyring({ envelope: res.result.__enc, keyring: acta.keyring, myPub: device.publickey, myEncPrivateKey }))
  } finally { client.close() }
}

/**
 * CONSOLA REMOTA (scope `vault:admin`, docs/consola-remota.md): administrar el perfil
 * desde un dispositivo, sin venir al PC. `op`: pending · pair · approve · reject ·
 * revoke · audit.
 *
 * El `nonce` de un solo uso NO es decorativo: `approve` y `revoke` cambian estado, así
 * que la ventana de frescura de ±5 min no basta para descartar un replay.
 *
 * El resto de campos viaja tal cual dentro de lo firmado (lo propio de cada `op`).
 * @param {DeviceConn & { op: string, nonce?: string, [field: string]: any }} opts
 */
export async function requestAdmin ({ masterPubkey, proxyUrl, device, cert, acta = null, op, dir, nonce: dado, ...rest }) {
  const client = await freshClient({ proxyUrl, dir })
  try {
    // EL NONCE SE PUEDE DAR. Abrir la bóveda a distancia lo mete TAMBIÉN dentro del sobre
    // sellado —es lo que impide reenviar uno capturado con un nonce nuevo— y quien sella
    // tiene que conocerlo antes de llamar.
    const nonce = typeof dado === 'string' && dado.length >= 16
      ? dado
      : [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('')
    const data = { op, ...rest, rek: client.replyKey, publickey: device.publickey, ts: Date.now(), nonce }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, data })
    const pending = waitFor(client, (p) => p.type === MSG.ADMIN_RESULT || p.type === MSG.ERROR)
    await toVault(client, masterPubkey, acta, { type: MSG.ADMIN, data, signature, cert })
    const res = await pending
    if (res.type === MSG.ERROR) {
      // CON LO QUE TRAE: el `code` y —al abrir— el freno. Emparejar por el TEXTO es lo que
      // rompe en silencio en cuanto alguien lo traduce.
      /** @type {Error & { code?: string, tries?: number, waitSec?: number }} */
      const e = new Error(res.error)
      if (res.code) e.code = res.code
      if (res.tries != null) e.tries = res.tries
      if (res.waitSec != null) e.waitSec = res.waitSec
      throw e
    }
    return res.result
  } finally { client.close() }
}

/**
 * Verifica que un `vault.admin.event` (entró o salió alguien del perfil) viene
 * FIRMADO por la maestra pineada. Un aviso sin firma no se muestra: si no, cualquiera
 * podría llenar de alarmas falsas los dispositivos del usuario.
 */
export async function verifyAdminEvent ({ body, signature, master }) {
  if (!body || typeof body.ev !== 'string') return false
  return verifyDeviceSig({ publickey: master, data: body, signature })
}

export { identifyAsDevice }
