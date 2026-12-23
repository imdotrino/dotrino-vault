/**
 * replica.js — UNA BÓVEDA QUE REPARTE Y NO DECIDE.
 *
 * Diseño: `docs/replicas.md` §8.bis. Es la otra pieza del par, y NO sustituye al
 * multivault: una segunda bóveda tiene maestra y sella; un replicador no tiene maestra y
 * no sella nunca. Las dos se conservan.
 *
 * Qué guarda, y no hay una cuarta cosa:
 *
 *   · su LLAVE DE APARATO y su papel — para ser alcanzable y para firmar lo que contesta;
 *   · el ACTA vigente — pública y firmada, la verifica quien la recibe;
 *   · los SOBRES — que ya vienen cerrados a su destinatario.
 *
 * Por qué se puede poner en una máquina ajena, que es el punto entero: **no puede abrir
 * nada de lo que reparte**. Entra al acta SIN llave de cifrado (`withEncKey: false`), así
 * que no existe camino por el que le llegue un sobre dirigido a él — regla del dueño:
 * «recibirá todos los sobres que se generen, ningún sobre firmado para él». Que lo
 * comprometan cuesta disponibilidad, no confidencialidad.
 *
 * Y lo que NO hace, comprobado y no prometido: no sella actas, no emite certificados, no
 * admite aparatos, no cambia permisos. Si algo de eso le llega, contesta que no.
 */
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { WebSocketProxyClient, makeEncKeypair, exportEncPrivate, importEncPrivate, isEncPub } from '@dotrino/proxy-client'
import { signWithDevice, verifyDeviceSig, verifyChain, pubkeyId, keyLabel } from '@dotrino/identity/capabilities'
import { verifyActa, memberCan, memberCanReadSecrets, sealKeyAt, sealersOf } from '@dotrino/identity/acta'
import { MSG, drawerChainScope, isValidSecretsNs } from '../lib/src/protocol.js'
import { sendToVault } from '@dotrino/identity/vault-seal'
import { FRESH_WINDOW_MS } from '../lib/src/enroll.js'
import { seal } from '../lib/src/sealed.js'
import { atRestFor } from './atrest.js'
import { readJson, writeJson } from './paths.js'

export const REPLICA_SCOPE = 'vault:replica'

export const replicaDir = () =>
  process.env.DOTRINO_REPLICA_DIR || path.join(os.homedir(), '.dotrino', 'replica')

const LINK = 'link.json'
const STATE = 'state.json'

/**
 * MEZCLAR DOS VERSIONES DEL MISMO PAQUETE, DATO A DATO.
 *
 * Antes se reemplazaba el paquete entero, y eso pierde datos en un caso concreto: una
 * bóveda restaurada de un respaldo empuja un paquete donde un dato está más atrasado que
 * el que ya tenemos. El `seq` del acta no lo caza —el acta puede ir por delante mientras
 * un dato va por detrás—, así que la comparación tiene que ser POR DATO.
 *
 * Gana la GENERACIÓN más alta, que es la que sube en cada escritura. Un empate se rompe
 * igual en todas partes —gana el `ct` menor— y no es justicia, es determinismo: dos
 * replicadores que reciban lo mismo en distinto orden acaban idénticos.
 *
 * Las envolturas se SUMAN: son de aparatos distintos y ninguna estorba a otra.
 */
export function mergeBundle (old, newer) {
  if (!old) return newer
  if (!newer) return old
  const entries = { ...(old.entries || {}) }
  for (const [k, e] of Object.entries(newer.entries || {})) {
    const a = entries[k]
    if (!a) { entries[k] = e; continue }
    const ga = a.gen || 0
    const gb = e.gen || 0
    if (gb > ga) entries[k] = e
    else if (gb === ga && String(e.e?.ct ?? e.pubv ?? '') < String(a.e?.ct ?? a.pubv ?? '')) entries[k] = e
  }
  const wraps = mergeWraps(old.wraps, newer.wraps)
  // `ns`/`dev` son la envoltura VIGENTE de cada lado, y salen de la lista ya mezclada: con
  // `{...viejo, ...nuevo}` se quedaba la del empujón aunque su generación fuera menor, o
  // sea justo lo contrario de lo que decide la lista.
  return {
    ...old,
    ...newer,
    entries,
    wraps,
    ns: wraps.ns[wraps.ns.length - 1] || null,
    dev: wraps.dev[wraps.dev.length - 1] || null
  }
}

/**
 * `wraps` es `{ ns: [...], dev: [...] }`, NO una lista.
 *
 * Aquí se esparcía como si fuera una lista, así que cada empujón sobre un sobre que ya
 * existía moría con «(viejo.wraps || []) is not iterable» — y solo en producción: el
 * primer guardado sale por `if (!viejo) return nuevo` y nunca llega aquí. El replicador de
 * Cepi lleva así desde que se desplegó, guardando el primer sobre de cada cajón y
 * rechazando en silencio todas las actualizaciones.
 *
 * La forma la fija quien lo produce (`secretsStore.js`, `sealedBundleFor`) y quien lo lee
 * (`lib/src/service.js`, que recorre `wraps.ns` y `wraps.dev`). Los dos estaban de acuerdo;
 * el único equivocado era esto. Y de haber funcionado habría sido peor: escribía `wraps`
 * como lista y el servicio se habría quedado sin envolturas, que es no poder abrir nada.
 *
 * Las de cada lado se SUMAN por generación: son de aparatos distintos y ninguna estorba.
 */
function mergeWraps (a, b) {
  const out = {}
  for (const side of ['ns', 'dev']) {
    const byGen = new Map()
    for (const w of [...(a?.[side] || []), ...(b?.[side] || [])]) byGen.set(w.gen, w)
    out[side] = [...byGen.values()].sort((x, y) => x.gen - y.gen)
  }
  return out
}

/** La clave de un sobre: es POR (cajón, aparato), porque va tallado a quien lo pide. */
export const bundleKey = (ns, devicePub) => `${ns} ${devicePub}`

/** Lo que este replicador sabe de la cuenta: su papel, el acta y los sobres. */
export function openReplicaStore (dir) {
  fs.mkdirSync(dir, { recursive: true })
  const atRest = atRestFor(dir)
  const read = (f, d) => readJson(path.join(dir, f), d, atRest)
  const write = (f, v) => writeJson(path.join(dir, f), v, atRest)

  let link = read(LINK, null)
  let state = read(STATE, null) || { seq: 0, acta: null, bundles: {} }

  return {
    get link () { return link },
    get acta () { return state.acta },
    get seq () { return state.seq },
    setLink (v) { link = v; write(LINK, v) },
    bundleFor (ns, devicePub) { return state.bundles[bundleKey(ns, devicePub)] || null },
    get bundles () { return Object.keys(state.bundles).length },
    /**
     * SOLO HACIA ADELANTE. Es el mismo freno que el pin del cliente: un empujón con un
     * acta más vieja de la que ya tenemos es un rollback, y aceptarlo convertiría al
     * replicador en el camino para servir un acta donde un aparato revocado sigue dentro.
     * @returns {boolean} si se aplicó (false = venía atrasado y se descartó)
     */
    apply ({ seq, acta, bundles }) {
      if (typeof seq !== 'number' || seq < state.seq) return false
      const mixed = { ...state.bundles }
      for (const [k, newer] of Object.entries(bundles || {})) mixed[k] = mergeBundle(mixed[k], newer)
      state = { seq, acta: acta || state.acta, bundles: mixed }
      write(STATE, state)
      return true
    }
  }
}

/**
 * Arranca el replicador. No crea ninguna maestra ni ningún perfil: si no está enrolado,
 * lo dice y se para. Estrenar una identidad aquí sería justo lo que no debe existir.
 * @param {{ dir?: string, proxyUrl?: string, wakeUrl?: string | null, onActivity?: (() => void) | null, log?: (...a: any[]) => void }} [opts]
 */
export async function runReplica ({ dir = replicaDir(), proxyUrl, wakeUrl = null, onActivity = null, log = console.log } = {}) {
  const store = openReplicaStore(dir)
  const link = store.link
  if (!link?.device?.privateJwk || !link?.cert || !link?.iss) {
    throw Object.assign(
      new Error('this replica is not enrolled yet: run `dotrino-vault replica enroll <invitation>` here first'),
      { code: 'replica-not-enrolled' })
  }
  const url = proxyUrl || link.proxy || process.env.PROXY_URL || 'wss://proxy.dotrino.com'
  const id = await keyLabel(link.device.publickey)

  const sign = (data) => signWithDevice({ privateJwk: link.device.privateJwk, data })
  // CONTESTAR es por la CONEXIÓN (`send`) y no por la llave (`sendByPubkey`): `from` es el
  // identificador de quien escribe en el proxio, no su pubkey. Mandar por llave a un `from`
  // no falla — se va a la nada, y quien preguntó se queda esperando el plazo entero.
  // Por llave solo se habla con la BÓVEDA (`tellVault`), que es a quien queremos alcanzar
  // aunque no esté conectada ahora mismo.

  /**
   * LA LLAVE DE TRANSPORTE (`docs/sealed-requests.md`): con ella abre lo que los servicios le
   * sellan —qué cajón piden, desde qué máquina— y nada más. No es una llave del acta: el acta
   * sigue sin nombrarle llave de cifrado, así que ningún sobre de secretos puede ir a ella.
   * Se estrena una vez y se guarda con el enlace (cifrado en reposo); su pública la anuncia el
   * pilar, firmada por la llave del aparato, al identificarse.
   */
  if (!link.transport?.priv || !isEncPub(link.transport?.encPub)) {
    const kp = await makeEncKeypair()
    store.setLink({ ...link, transport: { encPub: kp.encPub, priv: await exportEncPrivate(kp.privateKey) } })
  }
  const transport = store.link.transport
  const client = new WebSocketProxyClient({ url, myEncPub: transport.encPub, myEncPrivateKey: await importEncPrivate(transport.priv) })
  await client.connect()
  // El sobre lo arma el pilar (`identifyAs`), que le pone el destinatario.
  await client.identifyAs({ publickey: link.device.publickey, sign: (d) => sign(d) })
  // LA LLAVE DE TRANSPORTE, ANUNCIADA ANTES DE SALUDAR. El pilar la anuncia por detrás al
  // identificarse, y el saludo hace que la bóveda conteste con un empujón SELLADO a ella: si
  // preguntara antes de que esté, no tendría a qué sellar y no mandaría nada.
  await client.announceEncPub({ publickey: link.device.publickey, encPub: transport.encPub, sign: (d) => sign(d) })
    .catch((e) => log(`[replica] could not announce the transport key (${e.code || 'error'}): ${e.message} — the vault cannot seal to this replica`))
  log(`[replica] ${id} · connected to ${url}`)
  log(`[replica] record #${store.seq}${store.acta ? '' : ' · no record yet: waiting for the vault'}`)

  // EL TIMBRE de una réplica que no vive conectada (la de una Lambda, `lambda/`). Es de SU
  // llave y no de la cuenta: un servicio le escribe a esta llave cuando la bóveda no
  // contesta, y lo encolado la despierta. El acta es lo que prueba que la llave es de la
  // cuenta, así que sin acta todavía se registra en cuanto llegue el primer empujón.
  let wakeRegistered = false
  async function registerWake () {
    if (!wakeUrl || wakeRegistered || !store.acta) return
    try {
      await client.registerWake({ publicKey: link.device.publickey, sign: (d) => sign(d), url: wakeUrl, acta: store.acta, self: true })
      wakeRegistered = true
      log('[replica] wake registered for this device key')
    } catch (e) { log(`[replica] could not register the wake (${e.code || 'error'}): ${e.message}`) }
  }
  await registerWake()

  /**
   * EL ACTA CON LA QUE SE SABE A QUIÉN SELLARLE: la del último empujón; recién enrolado, la que
   * trajo el emparejamiento; y en una réplica enrolada antes de que se guardara, la que el proxio
   * tiene de la cuenta, que solo vale si la selló la bóveda que la enroló.
   */
  async function knownActa () {
    if (store.acta || store.link.acta) return store.acta || store.link.acta
    const kept = /** @type {any[]} */ (await client.getActas(link.iss))
    for (const acta of kept.sort((a, b) => (b?.seq || 0) - (a?.seq || 0))) {
      if (acta?.sealedBy === link.iss && (await verifyActa({ acta })).ok) return acta
    }
    return null
  }

  /** DECIRLE A LA BÓVEDA POR DÓNDE VAMOS, sellado a ella. Callado: no despierta a una dormida. */
  async function tellVault ({ quiet = false } = {}) {
    const ack = { op: 'replica.ack', publickey: link.device.publickey, seq: store.seq, ts: Date.now() }
    await sendToVault(client, { dest: link.iss, acta: await knownActa(), payload: { type: MSG.REPLICA_ACK, body: ack, signature: (await sign(ack)).signature }, quiet })
  }

  /**
   * UN EMPUJÓN DE LA BÓVEDA. Va firmado con la llave de sellado que el acta nombra, así
   * que se comprueba de dónde viene antes de guardar nada. Y se comprueba contra el acta
   * QUE VIENE, después de verificar que la selló la maestra que este replicador conoce:
   * fiarse de la que ya tiene impediría para siempre recibir una nueva.
   */
  async function onPush (p, meta) {
    const body = p?.body
    if (!body || body.op !== 'replica.push') return
    // Una bóveda anterior a la 0.208 empuja sin sellar. Va firmado, así que se guarda, y se dice:
    // lo que hay que actualizar es la bóveda. Se deja de aceptar con el corte del plan
    // «nada en claro», cuando todas las bóvedas de la cuenta sellen.
    if (!meta?.sealed && !unsealedPushTold) {
      unsealedPushTold = true
      log('[replica] the vault pushed UNSEALED: whoever runs the proxy could read the drawer names — update the vault')
    }
    const acta = body.acta || store.acta
    if (!acta) return log('[replica] a push arrived with no record and none is stored: ignored')
    // LAS DOS SON MAESTRA (`docs/replicas.md` §11.5): vale la que enroló a este replicador o una
    // bóveda a la que el acta que ya guarda le dejaba sellar.
    const known = acta.sealedBy === link.iss || (store.acta && sealersOf(store.acta).includes(acta.sealedBy))
    if (!known) return log('[replica] the pushed record was sealed by a vault this replica does not know: ignored')
    if (!(await verifyActa({ acta })).ok) return log('[replica] the pushed record does not verify: ignored')
    const pub = sealKeyAt(acta, p.seal?.seq, p.seal?.vault ?? null)
    if (!pub || !(await verifyDeviceSig({ publickey: pub, data: body, signature: p.seal?.sig }))) {
      return log('[replica] the push is not signed by the key the record names: ignored')
    }
    if (!memberCan(acta, link.device.publickey, 'replica')) {
      return log('[replica] the record no longer lets this device serve as a replica: ignored')
    }
    if (!store.apply({ seq: body.seq, acta, bundles: body.bundles })) {
      return log(`[replica] a push arrived with an older record (#${body.seq} < #${store.seq}): refused`)
    }
    log(`[replica] record #${store.seq} · ${Object.keys(body.bundles || {}).length} bundle(s) stored`)
    await registerWake()
    await tellVault({ quiet: true })
  }

  /**
   * UNA PETICIÓN DE CLAVES. Se contesta con lo que hay guardado, cerrado a la efímera de
   * quien pregunta y firmado con NUESTRA llave — que es lo que el cliente acepta cuando el
   * acta nos reconoce `replica` (`verifyResponder` de `@dotrino/vault`).
   *
   * SE COMPRUEBA QUIÉN PIDE, con lo mismo que comprueba la bóveda. Durante un día esto no
   * miraba nada: bastaba con nombrar un cajón y una llave de aparato para llevarse el sobre
   * y, dentro de él, EL ACTA — que es el inventario de máquinas del dueño, y que la bóveda
   * no le enseña ni a un servicio de la casa. Un extraño con una llave recién hecha lo
   * sacaba entero (`smoke/replica.mjs`, «a un DESCONOCIDO…»).
   *
   * El argumento de entonces era que el sobre va cerrado a su destinatario, así que a quien
   * no le toque le llega algo que no puede abrir. Sigue siendo verdad y sigue siendo la
   * segunda línea — pero no es una puerta: repartir cifrado a desconocidos regala el acta,
   * deja el texto cifrado en manos de cualquiera para siempre, y no cuesta nada evitarlo.
   * La petición YA viaja firmada y con papel desde `fetchSecrets`; aquí solo se miraban.
   *
   * Lo que sigue sin decidirse aquí, y eso sí es a propósito: NADA sobre el contenido. El
   * replicador no abre, no filtra por clave y no sabe qué entrega. Comprobar quién llama no
   * lo convierte en alguien de quien haya que fiarse: si mintiera diciendo que sí, el sobre
   * sigue sin abrirse; si mintiera diciendo que no, es una caída, que es lo que un
   * replicador puede costar.
   *
   * `revoked` no se le pasa a `verifyChain` porque aquí no hay registro de revocaciones —
   * y no hace falta: quitar un aparato es sacarlo del acta (`docs/acta-de-perfil.md`), y de
   * eso se ocupa `memberCanReadSecrets` con el acta de abajo.
   */
  async function onSecrets (from, p, meta) {
    const ns = p?.data?.ns
    const ek = p?.data?.ek
    if (!isValidSecretsNs(ns) || typeof ek !== 'string') return
    // LO QUE SE CONTESTA VUELVE SELLADO a la llave de un solo uso de la petición (`data.rek`)
    // Una petición sin sellar no se atiende.
    const rek = p?.data?.rek
    if (!meta?.sealed) {
      log('[replica] a secrets request arrived UNSEALED: refused')
      return client.send(from, { type: MSG.ERROR, error: 'replica: requests must be sealed — update the client', code: 'request-unsealed' })
    }
    if (!isEncPub(rek)) {
      return client.send(from, { type: MSG.ERROR, error: 'replica: a sealed request needs data.rek to seal the reply to', code: 'no-reply-key' })
    }
    const send = (obj) => client.sendSealedTo(from, obj, { peerEncPub: rek, pilar: true })
      .catch((e) => log(`[replica] could not send a sealed reply (${e.code || 'error'}): ${e.message}`))
    if (!store.acta) return send({ type: MSG.ERROR, error: 'replica: no record yet' })
    const no = (error) => send({ type: MSG.ERROR, error })
    const acta = store.acta

    if (typeof p?.data?.ts !== 'number' || Math.abs(Date.now() - p.data.ts) > FRESH_WINDOW_MS) {
      log('[replica] a secrets request arrived outside the freshness window: refused')
      return no('replica: stale request')
    }
    const chk = await verifyChain({
      data: p.data,
      signature: p.signature,
      cert: p.cert,
      expectedScope: drawerChainScope(ns),
      actaSeq: acta.seq,
      sealers: sealersOf(acta)
    })
    if (!chk.ok) {
      log(`[replica] a secrets request for "${ns}" does not check out (${chk.reason}): refused`)
      return no('unauthorized: ' + chk.reason)
    }
    // EL ACTA MANDA, igual que en la bóveda: el papel dice qué se emitió, el acta dice qué
    // vale hoy. Un aparato al que le quitaron el cajón trae un papel intacto.
    if (!memberCanReadSecrets(acta, chk.device, ns)) {
      log(`[replica] the record does not let ${(await pubkeyId(chk.device)).slice(0, 8)} read "${ns}": refused`)
      return no(`unauthorized: cn — the record does not recognise this member as the "${ns}" service`)
    }
    const who = chk.device
    const b = store.bundleFor(ns, who)
    if (!b) {
      log(`[replica] asked for "${ns}" and has nothing stored for that device`)
      return send({
        type: MSG.ERROR,
        error: `replica: nothing stored for "${ns}" and this device — ask the vault once while it is up`
      })
    }
    const enc = await seal({ ek, payload: { sealed: b, acta: store.acta } })
    const body = { op: 'secrets.result', ns, enc, ts: Date.now() }
    // `by` y no `seq`: no tenemos la llave de sellado y no debemos tenerla. Quien recibe
    // mira el acta, ve que a esta llave le reconoce `replica`, y acepta.
    const { signature } = await sign(body)
    send({ type: MSG.SECRETS_RESULT, body, seal: { by: link.device.publickey, sig: signature } })
    log(`[replica] served "${ns}" from record #${store.seq}`)
  }

  /** Todo lo que DECIDE algo se contesta que no, y se dice por qué. */
  const NO_DECIDE = new Set([MSG.ENROLL, MSG.ADMIN, MSG.RENEW, MSG.RENOUNCE, MSG.SIGN, MSG.ACTA_SEALED])

  let unsealedPushTold = false
  client.on('message', (from, p, meta) => {
    onActivity?.()
    const t = p?.type
    if (t === MSG.REPLICA_PUSH) return onPush(p, meta).catch((e) => log('[replica] push: ' + e.message))
    if (t === MSG.SECRETS) return onSecrets(from, p, meta).catch((e) => log('[replica] secrets: ' + e.message))
    if (NO_DECIDE.has(t)) {
      log(`[replica] refused "${t}": a replica hands things out, it does not decide`)
      return client.send(from, {
        type: MSG.ERROR,
        error: 'replica: this is a replica — it has no master and decides nothing'
      })
    }
  })

  // EL ARRASTRE AL ARRANCAR (`docs/replicas.md` §6). Se dice por dónde vamos en cuanto hay
  // conexión: si la bóveda va por delante, contesta con un empujón. Sin esto, un
  // replicador recién encendido se queda vacío hasta que alguien cambie algo — y el
  // empujón del propio enrolamiento se manda cuando este proceso todavía no existe.
  await tellVault().catch((e) => log(`[replica] could not say hello to the vault (${e.code || 'error'}): ${e.message}`))

  log('[replica] ready · it hands out what the vault already signed, and nothing else')
  return {
    id,
    publickey: link.device.publickey,
    seq: () => store.seq,
    stop: () => { try { client.close() } catch (_) {} }
  }
}
