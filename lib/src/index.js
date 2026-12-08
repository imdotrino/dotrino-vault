/**
 * @dotrino/vault — "este dispositivo es una bóveda" (lado SERVIDOR, browser+node).
 *
 * Convierte la identidad de ESTE dispositivo (`@dotrino/identity`, la clave P) en una
 * bóveda/CA: atiende el MISMO protocolo de enrolamiento endurecido que el daemon
 * `dotrino-vault` (`vault.enroll` → `vault.enroll.challenge` → `vault.enrolled`) por el
 * proxy del ecosistema, firma certificados de delegación `D ← P` al aprobar, y responde
 * consultas de revocación (`vault.devices`). Así CUALQUIER app (no solo la terminal)
 * puede dejar que el usuario use su dispositivo como bóveda, sin un PC con el daemon.
 *
 * Modelo de aprobación SEGURO (idéntico al daemon `dotrino-vault#approveDevice`):
 *   - El DISPOSITIVO que se enrola (p. ej. `@dotrino/identity#enrollDevice`) genera un
 *     código ALEATORIO (`makePairingCode`) y lo MUESTRA; NO lo envía por la red.
 *   - Esta bóveda NO conoce el código: un humano lo LEE del dispositivo y lo TIPEA aquí.
 *   - Al aprobar, la bóveda firma el cert y ECHA el código tipeado de vuelta.
 *   - El dispositivo acepta el cert SOLO si el código echado coincide con el que generó.
 *     → una bóveda falsa (que nunca vio el código) no puede enrolar el dispositivo, y
 *     aprobar "a ciegas" (sin ir a leer el código del dispositivo) tampoco enrola nada.
 *
 * El flujo de enrolamiento en sí (incluida la comprobación del código antes de firmar) vive
 * en `./enroll.js`, COMPARTIDO con el daemon del PC y con la copia vendorizada del iframe:
 * un solo sitio donde se decide a quién se le emite un certificado.
 *
 * Cripto 100% de `@dotrino/identity/capabilities`; firma con la identidad P
 * (`identity.signDelegation`). Transporte: `@dotrino/proxy-client` (import perezoso).
 * No reimplementa nada del ecosistema.
 */
import { verifyChain, verifyDeviceSig } from '@dotrino/identity/capabilities'
import { samePubkey } from '@dotrino/proxy-client'
import { memberCanScope, sealersOf, memberScopes } from '@dotrino/identity/acta'
import { createEnrollDesk, deviceIdOf, DEVICE_TTL_MS, FRESH_WINDOW_MS } from './enroll.js'
// Las constantes del protocolo salen del MISMO módulo que usa el daemon: si la lista
// local se queda corta, el dispositivo deja de handle mensajes sin que nadie lo note.
import { MSG, SCOPE } from './protocol.js'
// El canal donde se anuncia esta cuenta y la huella que lo nombra: la MISMA pieza que usa
// el daemon y que lee quien entra con usuario y contraseña. Un canal que se escriba distinto
// en cada bóveda no es el mismo canal.
import { vaultChannel, accountFingerprint } from './passwordLogins.js'

const SIGN_SCOPE = SCOPE.SIGN
const RENEW_TTL_MS = DEVICE_TTL_MS             // la renovación extiende la misma ventana (30 días)

/** deviceId legible (p. ej. `C440-AC0E`) desde una pubkey JWK. */
export { deviceIdOf }

/**
 * Levanta la bóveda de este dispositivo: se conecta al proxy identificado como P y
 * atiende enrolamientos + consultas de revocación de los dispositivos que se enrolan.
 *
 * @param {object} identity  instancia de `@dotrino/identity` (P): expone
 *   `me.publickey`, `signData`, `signDelegation`, `listDelegations`, `revokeDelegation`.
 * @param {object} [opts]
 * @param {string} [opts.proxyUrl='wss://proxy.dotrino.com']
 * @param {import('@dotrino/proxy-client').WebSocketProxyClient} [opts.client]  solo para las pruebas: un
 *   transporte de mentira con la forma del cliente del proxio. Sin él, se abre el del ecosistema.
 * @param {object} [opts.logins]  escritorio de `createLoginDesk` (`./password-logins`) para
 *   ENTRAR CON USUARIO Y CONTRASEÑA. Lo monta quien levanta esta bóveda, porque en el
 *   navegador no hay archivos y el estado tiene que guardarlo él. Sin él, esta bóveda
 *   contesta `logins-unavailable` — no se inventa un almacén.
 * @returns {Promise<object>} handle: { iss, proxy, client, startPairing, stopPairing,
 *   approve, reject, listPending, listMachines, revoke, getSelfCert, listLogins,
 *   loginRegisterBegin, loginRegisterFinish, loginBegin, loginEnd, closeLogin,
 *   clearLoginBlock, removeLogin, onPendingChange, onAdopted, close }
 */
export async function startDeviceVault (identity, { proxyUrl, client: injectedClient, logins = null } = {}) {
  const iss = identity.me?.publickey
  if (!iss) throw new Error('no identity: create/unlock your identity before using this device as a vault')
  const proxy = proxyUrl || 'wss://proxy.dotrino.com'

  // ----- self-cert P ← P (para que este dispositivo pueda además actuar de cliente
  // de sus propias máquinas: lo firma la propia P y verifyChain lo acepta) -----
  /**
   * Con qué se juzga un papel: el acta que tiene esta bóveda. Sustituye a `trustedIssuer`,
   * que fijaba UNA llave y por eso los papeles de una segunda selladora no valían.
   * Sin acta van nulos y `verifyDelegation` contesta `no-record`: no hay con qué decidir, así
   * que no se decide que sí.
   */
  // Las llaves de los miembros del acta vista por última vez: con ellas decide quién puede
  // negociar un canal directo (`acceptDirectFrom`, más abajo).
  /** @type {string[]} */
  let memberPubs = []
  async function actaContext () {
    const acta = (await identity.profileActa?.().catch(() => null))?.acta || null
    if (!acta) { memberPubs = []; return { actaSeq: null, sealers: null } }
    memberPubs = (acta.members || []).map((/** @type {any} */ m) => m?.pub).filter(Boolean)
    return { actaSeq: acta.seq, sealers: sealersOf(acta) }
  }

  let _selfCert = null
  const getSelfCert = async () => {
    // Se rehace cuando el acta cambia, no cuando pasa el tiempo: el papel ya no caduca.
    const { actaSeq } = await actaContext()
    if (_selfCert && _selfCert.seq === actaSeq) return _selfCert
    const { cert } = await identity.signDelegation(iss, SIGN_SCOPE)
    _selfCert = cert
    return cert
  }

  // `client` inyectado: solo para las pruebas (transporte de mentira). En producción se
  // levanta el del ecosistema — no hay otro transporte.
  const client = injectedClient || await (async () => {
    const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
    // LA ESCALERA COMPLETA (CLAUDE.md, regla dura 2026-12-08): WebRTC siempre encendido (en Node
    // el pilar carga `@dotrino/webrtc` si está; si no, sigue sin él, y no poder negociar no es un
    // fallo), Bluetooth y red local. Solo negocia canal directo un MIEMBRO del acta: el token se
    // traduce a su llave con `pubkeyOfToken`, porque un token no es una llave.
    const c = new WebSocketProxyClient({
      url: proxy, autoReconnect: true,
      maxReconnectAttempts: 100000, reconnectDelay: 4000,
      bluetooth: true, lan: true,
      acceptDirectFrom: (/** @type {string} */ token) => {
        const pk = c.pubkeyOfToken(token)
        return !!pk && memberPubs.some((p) => samePubkey(p, pk))
      }
    })
    await c.connect()
    return c
  })()

  const selfCert = await getSelfCert()

  /**
   * ANUNCIARSE EN EL CANAL DE LA CUENTA, igual que el daemon del PC (`src/transport.js`).
   *
   * Sin esto, una bóveda-pestaña no existe para quien entra con usuario y contraseña: ese
   * equipo no tiene ninguna llave, solo el código de la dirección, y el canal es lo único
   * que puede convertirlo en «con quién hablo». Faltaba, así que quien tenía su bóveda solo
   * en una pestaña no era encontrable por dirección — y la pestaña sí sabe atender el
   * inicio de sesión desde que existe `logins`.
   *
   * Va DESPUÉS de identificarse y en cada token nuevo, porque el canal guarda el token y el
   * token cambia con cada reconexión. Y no bloquea el arranque: una bóveda que no consigue
   * anunciarse sigue sirviendo a sus aparatos, que es casi todo lo que hace.
   */
  const announce = async () => {
    if (!logins || !client.token || typeof client.publish !== 'function') return
    try {
      const canal = vaultChannel(await accountFingerprint(identity))
      await client.publish(canal)
    } catch (e) {
      console.warn('[device-vault] could not announce this account on the proxy:', e?.message || e)
    }
  }

  const identify = async () => {
    if (!client.token) return
    // El sobre lo arma el pilar (`identifyAs`), que le pone el destinatario.
    await client.identifyAs({ publickey: iss, sign: (d) => identity.signData(d), cert: selfCert })
    await announce()
  }
  await identify()
  client.on('token', () => identify().catch(() => {}))

  const send = (to, obj) => { try { client.send(to, obj) } catch (_) {} }

  let _onPendingChange = () => {}
  /** @type {(info: { deviceId: string, profileId: string, seq: number }) => void} */
  let _onAdopted = () => {}

  // ENROLL / aprobación / revocación: núcleo COMPARTIDO con el daemon del PC y con la
  // copia vendorizada del iframe (`lib/src/enroll.js`). Un solo sitio donde vive el
  // flujo → y por lo tanto un solo sitio donde se comprueba el código antes de firmar.
  const desk = createEnrollDesk({
    identity,
    iss,
    proxy,
    send,
    sendByPubkey: (pub, obj) => { try { client.sendByPubkey(pub, obj) } catch (_) {} },
    defaultScope: [SIGN_SCOPE],
    defaultTtlMs: DEVICE_TTL_MS,
    // Camino A (la cuenta del aparato pasa a vivir aquí): sin la llave de cifrado, esta
    // bóveda entraría mandando una cuenta cuyo contenido no puede abrir.
    encPub: identity.me?.encryptionPubkey || null,
    vaultLabel: 'bóveda',
    // Cita del proxio para la invitación corta (QR). Si el proxio es viejo y no las
    // conoce, el desk se cae solo a la invitación larga.
    connToken: async () => {
      try { return (await client.requestPairingCode())?.code || null }
      catch (_) { return null }
    },
    onAdopted: (info) => { try { _onAdopted(info) } catch (_) {} },
    onPendingChange: () => _onPendingChange()
  })

  /** Nonces revocados, para que un cert revocado no pase ningún `verifyChain`. */
  async function revocationSet () {
    const { revoked } = await identity.listDelegations()
    return new Set((revoked || []).map((r) => r.nonce || r))
  }

  /**
   * RENOVACIÓN automática (igual que `dotrino-vault#handleRenew`): un dispositivo con
   * cert VIGENTE y no revocado pide uno fresco —misma sub-clave y scope— sin QR ni
   * aprobación: sigue siendo el mismo dispositivo, solo extiende la ventana. Un cert
   * vencido o revocado NO se renueva (ahí toca re-emparejar con aprobación).
   *
   * Sin esto, toda máquina enrolada contra un dispositivo-bóveda caduca a los 30 días.
   */
  async function handleRenew (from, p) {
    const d = p?.data
    if (!d || !p.signature || !p.cert) return send(from, { type: MSG.ERROR, error: 'invalid request' })
    if (typeof d.ts !== 'number' || Math.abs(Date.now() - d.ts) > FRESH_WINDOW_MS) {
      return send(from, { type: MSG.ERROR, error: 'stale request: ts outside the ±5 min window (possible replay, or the device clock is off)' })
    }
    const chk = await verifyChain({ data: d, signature: p.signature, cert: p.cert, ...(await actaContext()), revoked: await revocationSet() })
    if (!chk.ok) return send(from, { type: MSG.ERROR, error: 'unauthorized: ' + chk.reason })
    // Reusar el label del cert original (si sigue registrado en delegations).
    const { issued } = await identity.listDelegations()
    const prev = (issued || []).find((x) => x.nonce === p.cert.nonce)
    // EL SCOPE SALE DEL ACTA, no del papel viejo: el papel dice a qué se comprometió esta
    // bóveda al conectar el aparato; el acta, lo que puede HOY.
    const acta = (await identity.profileActa?.().catch(() => null))?.acta || null
    if (!acta) return send(from, { type: MSG.ERROR, error: 'unauthorized: this vault has no record to decide with' })
    const scope = memberScopes(acta, p.cert.sub)
    if (!scope.length) return send(from, { type: MSG.ERROR, error: 'unauthorized: the record no longer lists this device' })
    const { cert } = await identity.signDelegation(p.cert.sub, scope, { label: prev?.label || '' })
    // El acta viaja con el papel: sin ella quien lo recibe no puede comprobar quién lo firmó.
    send(from, { type: MSG.RENEWED, cert, acta })
  }

  // Consulta de revocaciones (igual que `vault.devices` del daemon): responde la lista
  // de dispositivos enrolados + revocados para que el dispositivo refresque su set. Y si
  // QUIEN consulta es una máquina ya revocada (reapareció), le re-emite el REVOKED firmado.
  async function handleDevices (from, p) {
    const d = p?.data
    if (!d || !p.signature || !p.cert) return send(from, { type: MSG.ERROR, error: 'invalid request' })
    if (typeof d.ts !== 'number' || Math.abs(Date.now() - d.ts) > FRESH_WINDOW_MS) return
    const chk = await verifyChain({ data: d, signature: p.signature, cert: p.cert, ...(await actaContext()) })
    if (!chk.ok) return send(from, { type: MSG.ERROR, error: 'unauthorized: ' + chk.reason })
    if (closedLogin(from, chk, p)) return
    const { issued, revoked, revokedCerts } = await identity.listDelegations()
    const devices = await Promise.all((issued || []).map(async (x) => ({
      deviceId: x.sub ? await deviceIdOf(x.sub) : null, sub: x.sub || null,
      label: x.label || '', scope: x.scope, seq: x.seq, nonce: x.nonce
    })))
    // La cadena de selladores va con la lista (como en el daemon): es lo que un aparato de
    // Node necesita para firmar a nombre de la cuenta de forma que un extraño lo compruebe.
    const sealerChain = await identity.sealerChain?.().catch(() => null) || null
    send(from, { type: MSG.DEVICES_RESULT, devices, revoked: (revoked || []).map((r) => r.nonce || r), sealerChain })
    // ¿el que consulta es una máquina revocada que reapareció? → re-emite el REVOKED firmado.
    // Se busca en `revokedCerts`: desde que `issued` solo trae lo vigente, los retirados
    // ya no están ahí y este aviso dejaba de dispararse (se caía en silencio).
    const mine = (revokedCerts || issued || []).find((x) => x.sub === chk.device && x.revokedAt)
    if (mine) desk.emitRevoke(chk.device, mine.nonce)
  }

  /**
   * Lo que el daemon comprueba antes de cualquier operación firmada, en un solo sitio:
   * frescura (anti-replay), cadena de certs, scope esperado y revocaciones.
   *
   * Estaba repetido en `handleRenew` y `handleDevices` con matices distintos; al añadir
   * el resto de operaciones eso habría sido cuatro copias divergiendo.
   */
  /**
   * UN APARATO DE CONTRASEÑA SIN INICIO DE SESIÓN ABIERTO no pasa (como en el núcleo,
   * `core/vault.js`): sigue en el acta, pero hasta que vuelva a entrar no se le sirve nada.
   * Se le contesta y se le manda el aviso FIRMADO de irse, que es lo único que le borra la
   * cuenta de ese navegador. Una vez por minuto y llave.
   */
  const closedLoginTold = new Map()
  function closedLogin (from, chk, p) {
    if (!logins || !logins.isClosed({ pub: chk.device })) return false
    send(from, { type: MSG.ERROR, code: 'unauthorized', reason: 'login-closed', error: 'unauthorized: login-closed' })
    const t = Date.now()
    if (t - (closedLoginTold.get(chk.device) || 0) >= 60_000) {
      closedLoginTold.set(chk.device, t)
      desk.emitRevoke(chk.device, p?.cert?.nonce || null, 'login-closed')
        .catch((e) => console.warn('[device-vault] could not tell a closed login to leave: ' + e.message))
    }
    return true
  }

  async function authorise (from, p, expectedScope) {
    const d = p?.data
    if (!d || !p.signature || !p.cert) {
      send(from, { type: MSG.ERROR, error: 'invalid request' })
      return null
    }
    if (typeof d.ts !== 'number' || Math.abs(Date.now() - d.ts) > FRESH_WINDOW_MS) {
      send(from, { type: MSG.ERROR, error: 'stale request: ts outside the ±5 min window (possible replay, or a clock out of sync)' })
      return null
    }
    const chk = await verifyChain({
      data: d, signature: p.signature, cert: p.cert,
      ...(expectedScope ? { expectedScope } : {}),
      ...(await actaContext()), revoked: await revocationSet(),
    })
    if (!chk.ok) {
      send(from, { type: MSG.ERROR, error: 'unauthorized: ' + chk.reason })
      return null
    }
    if (closedLogin(from, chk, p)) return null
    // EL ACTA MANDA, EL PAPEL SOLO ACOMPAÑA. Aquí y no en cada mostrador: el certificado
    // dice a qué se comprometió esta bóveda al conectar el aparato, y el acta lo que puede
    // HOY. Quitarle un permiso sella el acta pero no le retira el papel, que vive hasta 30
    // días, así que sin esto seguiría entrando hasta que lo renovara.
    if (expectedScope) {
      const record = (await identity.profileActa?.().catch(() => null))?.acta || null
      if (record && !memberCanScope(record, chk.device, expectedScope)) {
        send(from, { type: MSG.ERROR, error: 'unauthorized: record — this member no longer has that permission' })
        return null
      }
    }
    return chk
  }

  /**
   * FIRMAR en name de la identidad. Es la razón de ser de una bóveda, y faltaba: un
   * aparato enrolado contra este dispositivo podía renovar su cert y listar aparatos,
   * pero no pedir la única cosa para la que se enroló.
   */
  async function handleSign (from, p) {
    const chk = await authorise(from, p, SCOPE.SIGN)
    if (!chk) return
    const toSign = p.data?.payload
    if (toSign == null) return send(from, { type: MSG.ERROR, error: 'data.payload required' })
    const { signature, publickey } = await identity.signData(toSign)
    send(from, { type: MSG.SIGNED, signature, publickey, device: chk.device })
  }

  /** Leer del almacén del perfil. Mismo scope que en el daemon: `read`. */
  async function handleGet (from, p) {
    const chk = await authorise(from, p, SCOPE.READ)
    if (!chk) return
    const id = p.data?.id || 'root'
    try {
      const node = await identity.getNode?.(id)
      send(from, { type: MSG.DATA, id, node: node ?? null })
    } catch (e) {
      send(from, { type: MSG.ERROR, error: 'get: ' + e.message })
    }
  }

  /**
   * Escribir en el almacén. Se pasa por `vaultStore`, que es el mismo camino que usa
   * un aparato contra el daemon — no se reimplementa el store aquí.
   */
  async function handleStore (from, p) {
    const d = p?.data
    if (!d || typeof d.method !== 'string') {
      return send(from, { type: MSG.ERROR, error: 'store: invalid method' })
    }
    const chk = await authorise(from, p, SCOPE.STORE)
    if (!chk) return
    try {
      const result = await identity.vaultStore?.(d.method, d.args || [])
      send(from, { type: MSG.DATA, id: d.method, node: result ?? null })
    } catch (e) {
      send(from, { type: MSG.ERROR, error: 'store: ' + e.message })
    }
  }

  /**
   * ¿Sigue este aparato dentro del acta? Lo pregunta un aparato al arrancar, y por eso
   * NO va firmado con cert: va firmado con su propia llave. Un aparato revocado tiene
   * que poder enterarse de que lo está.
   */
  async function handleCheck (from, p) {
    const d = p?.data
    if (!d || typeof d.ts !== 'number' || Math.abs(Date.now() - d.ts) > FRESH_WINDOW_MS) return
    const pub = d.publickey
    if (typeof pub !== 'string') return send(from, { type: MSG.ERROR, error: 'unauthorized: shape' })
    if (!(await verifyDeviceSig({ publickey: pub, data: d, signature: p.signature }))) {
      return send(from, { type: MSG.ERROR, error: 'unauthorized: bad-signature' })
    }
    const record = (await identity.profileActa?.().catch(() => null))?.acta || null
    const inside = (record?.members || []).some((m) => m?.pub === pub)
    if (inside) return send(from, { type: MSG.CHECKED, in: true })

    // Fuera del acta: se le dice, y además se le re-emite el aviso firmado si consta
    // revocado — para que se apague solo en vez de quedarse creyendo que sigue dentro.
    const { revokedCerts, issued } = await identity.listDelegations()
    const mine = (revokedCerts || issued || []).find((x) => x.sub === pub && x.revokedAt)
    if (mine) desk.emitRevoke(pub, mine.nonce)
    send(from, { type: MSG.CHECKED, in: false })
  }

  /**
   * Un fallo dentro de un handler NO se traga.
   *
   * El router llevaba `.catch(() => {})` en cada rama: si algo reventaba, el aparato del
   * otro lado se quedaba esperando para siempre y aquí no quedaba rastro. Ahora se
   * contesta el error — que es lo que permite depurarlo desde el lado que pregunta.
   */
  const handle = (name, promise, from) => Promise.resolve(promise).catch((e) => {
    send(from, { type: MSG.ERROR, error: `${name}: ${e?.message || e}` })
  })

  client.on('message', (_from, p) => {
    if (!p || typeof p !== 'object') return
    // El QR corto no lleva la llave: el aparato la pide con un HELLO presentando el `sn`.
    if (p.type === MSG.HELLO) handle('hello', desk.handleHello(_from, p), _from)
    else if (p.type === MSG.ENROLL) handle('enroll', desk.handleEnroll(_from, p), _from)
    // Camino A: el aparato devuelve su acta sellada admitiendo a esta bóveda.
    else if (p.type === MSG.ACTA_SEALED) handle('record-sealed', desk.handleActaSealed(_from, p), _from)
    else if (p.type === MSG.RENEW) handle('renew', handleRenew(_from, p), _from)
    else if (p.type === MSG.DEVICES) handle('devices', handleDevices(_from, p), _from)
    // Lo que faltaba para que un aparato enrolado aquí pueda hacer lo mismo que contra
    // el daemon del PC: firmar, leer, guardar y comprobar que sigue dentro.
    else if (p.type === MSG.SIGN) handle('sign', handleSign(_from, p), _from)
    else if (p.type === MSG.GET) handle('get', handleGet(_from, p), _from)
    else if (p.type === MSG.STORE) handle('store', handleStore(_from, p), _from)
    else if (p.type === MSG.CHECK) handle('check', handleCheck(_from, p), _from)
    // ENTRAR CON USUARIO Y CONTRASEÑA. La misma pieza que usa el binario
    // (`passwordLogins.js`), con el almacén que le ponga quien monta esta bóveda: en el
    // navegador no hay archivos, así que lo pone el iframe de identidad.
    else if (p.type === MSG.LOGIN_START) handle('login', handleLoginStart(_from, p), _from)
    else if (p.type === MSG.LOGIN_FINISH) handle('login', handleLoginFinish(_from, p), _from)
    else if (p.type === MSG.LOGIN_CLOSE) handle('login', handleLoginClose(_from, p), _from)
  })

  // --- ENTRAR CON USUARIO Y CONTRASEÑA ---------------------------------------------------
  //
  // Sin almacén no se inventa nada: se contesta que aquí no hay inicios de sesión. Es una
  // bóveda que no atiende esto, no una que dice que la contraseña está mal.
  const noLogins = (from) => send(from, { type: MSG.ERROR, error: 'this vault does not keep password logins', code: 'logins-unavailable' })

  /** Lo mismo desde la consola: sin almacén no se administra nada, y se dice. */
  function needLogins () {
    if (!logins) throw Object.assign(new Error('this vault does not keep password logins: no store was given to startDeviceVault'), { code: 'logins-unavailable' })
    return logins
  }

  function loginError (from, e) {
    const code = e?.code
    if (code === 'too-many-tries') return send(from, { type: MSG.ERROR, error: e.message, code, waitMs: e.waitMs || 0 })
    if (code === 'login-failed' || code === 'no-exchange' || code === 'bad-input' || code === 'bad-user') {
      return send(from, { type: MSG.ERROR, error: e.message, code })
    }
    send(from, { type: MSG.ERROR, error: 'login failed', code: 'login-error' })
  }

  async function handleLoginStart (from, p) {
    if (!logins) return noLogins(from)
    try {
      const { lid, response } = await logins.loginBegin({ user: p?.user, request: p?.request })
      send(from, { type: MSG.LOGIN_RESPONSE, lid, response })
    } catch (e) { loginError(from, e) }
  }

  async function handleLoginFinish (from, p) {
    if (!logins) return noLogins(from)
    try {
      const r = await logins.loginEnd({ lid: p?.lid, finalization: p?.finalization, label: p?.label })
      const acta = (await identity.profileActa?.().catch(() => null))?.acta || null
      send(from, { type: MSG.LOGIN_OK, sid: r.sid, blob: r.blob, cert: r.cert, iss: r.iss || iss, acta })
    } catch (e) { loginError(from, e) }
  }

  /** Salir va firmado con la llave que acaba de abrir: cerrar la de otro sería echarlo. */
  async function handleLoginClose (from, p) {
    if (!logins) return noLogins(from)
    const d = p?.data
    if (typeof d?.ts !== 'number' || Math.abs(Date.now() - d.ts) > FRESH_WINDOW_MS) {
      return send(from, { type: MSG.ERROR, error: 'stale request', code: 'stale' })
    }
    if (d?.op !== 'login.close' || typeof d.publickey !== 'string' || typeof d.user !== 'string' || typeof d.sid !== 'string') {
      return send(from, { type: MSG.ERROR, error: 'unauthorized: shape', code: 'bad-input' })
    }
    if (!(await verifyDeviceSig({ publickey: d.publickey, data: d, signature: p.signature }))) {
      return send(from, { type: MSG.ERROR, error: 'unauthorized: bad-signature', code: 'bad-signature' })
    }
    const mine = logins.list().find((x) => x.user === d.user)
    if (!mine || mine.pub !== d.publickey) {
      return send(from, { type: MSG.ERROR, error: 'unauthorized: that key does not own this login', code: 'not-yours' })
    }
    send(from, { type: MSG.LOGIN_CLOSED, ok: logins.closeSession({ user: d.user, sid: d.sid }).ok })
  }

  /**
   * Máquinas enroladas bajo esta identidad (P), vigentes, con scope de firma y label
   * propio (excluye navegadores enrolados con label 'cli', que no atienden peticiones).
   */
  async function listMachines () {
    const { issued } = await identity.listDelegations()
    const bySub = new Map()
    for (const x of (issued || [])) {
      if (!x.sub || x.revokedAt) continue                       // revocada = fuera de la lista
      if (!Array.isArray(x.scope) || !x.scope.includes(SIGN_SCOPE)) continue
      if (!x.label || x.label === 'cli') continue
      // Se queda el papel del acta MÁS NUEVA de esa llave: ya no hay «el que vence más
      // tarde», porque ninguno vence.
      if (!bySub.has(x.sub) || (x.seq || 0) > (bySub.get(x.sub).seq || 0)) bySub.set(x.sub, x)
    }
    return Promise.all([...bySub.values()].map(async (x) => ({ ...x, deviceId: await deviceIdOf(x.sub) })))
  }

  return {
    iss, proxy, client,
    startPairing: desk.startPairing,
    stopPairing: desk.stopPairing,
    // Aprueba TIPEANDO el código que muestra la máquina: el núcleo compartido recompone
    // el compromiso `SHA-256(code‖dpub‖sn)` y solo firma el cert si coincide.
    approve: (deviceId, code) => desk.approve(code, { deviceId }),
    reject: (deviceId) => desk.reject(deviceId),
    listPending: desk.listPending,
    listMachines,
    // QUITA LA MÁQUINA entera (por su llave): fuera del acta y sin ningún certificado
    // vigente, que son las dos caras del mismo acto. Y AVISA con un REVOKED firmado para
    // que se auto-borre (ahora si está online, o al reaparecer vía handleDevices).
    revokeDevice: (sub) => desk.revokeDevice(sub),
    // Retira UN certificado. No es quitar la máquina: sigue siendo miembro del acta, y
    // quien queda así ya no recibe el aviso de expulsión (mientras siga en el acta, un
    // papel retirado significa «renueva»). Usar `revokeDevice` salvo que quieras
    // exactamente esto.
    revoke: (nonce) => desk.revoke(nonce),
    getSelfCert,
    // ENTRAR CON USUARIO Y CONTRASEÑA, desde la consola de esta bóveda. Es la misma pieza
    // que el binario (`registerLogin`), para que el aparato que sale de aquí sea idéntico.
    // Sin almacén no hay nada que administrar, y se dice en vez de contestar una lista vacía.
    listLogins: () => needLogins().list(),
    loginRegisterBegin: (opts) => needLogins().registerBegin(opts),
    // El alta se trae cuando se usa: arrastra el OPAQUE en WASM (unos 260 KB) y la mayoría
    // de las apps que usan este módulo no crean ningún inicio de sesión.
    loginRegisterFinish: async (opts) => {
      const { registerLogin } = await import('./passwordLogins.js')
      return registerLogin({ ...opts, identity, logins: needLogins() })
    },
    // Entrar desde la propia consola, sin pasar por el proxio. Hace falta para cambiar la
    // contraseña: el paquete de llaves se abre con la vieja y se vuelve a cerrar con la nueva.
    loginBegin: ({ user, request }) => needLogins().loginBegin({ user, request }),
    loginEnd: ({ lid, finalization, label }) => needLogins().loginEnd({ lid, finalization, label }),
    closeLogin: ({ user, sid }) => needLogins().closeSession({ user, sid }),
    clearLoginBlock: ({ user }) => needLogins().clearBlock({ user }),
    removeLogin: ({ user }) => {
      const store = needLogins()
      const found = store.list().find((x) => x.user === user)
      if (!found) return { ok: false }
      store.remove({ user })
      // Quitarlo de aquí no lo saca del acta: lo suyo es revocar el aparato, y eso ya existe.
      return { ok: true, pub: found.pub, deviceId: found.deviceId }
    },
    onPendingChange (fn) { _onPendingChange = fn || (() => {}) },
    /** Camino A: la cuenta del aparato quedó adoptada por esta bóveda. */
    onAdopted (fn) { _onAdopted = fn || (() => {}) },
    close () { try { client.close() } catch (_) {} }
  }
}

export default { startDeviceVault, deviceIdOf }
