/**
 * ABRIR UN CAJÓN que entregó la bóveda, en cualquier sitio: un servicio en Node
 * (`service.js`) o el iframe de identidad (el cajón `transport` de un aparato con ese
 * permiso). Sin Node: lo vendoriza `dotrino-identity/vendor.mjs`.
 *
 * Quien llama pone `openWrap(wrap) → cek` con SU llave de cifrado, que no sale de donde vive.
 */

import { decryptWithCek } from '@dotrino/identity/content'
import { verifyActa, sealKeyAt, memberCan, actaHash, verifySealerChain } from '@dotrino/identity/acta'
import { verifyDeviceSig } from '@dotrino/identity/capabilities'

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
 * Abre un bundle sellado (un cajón tal como lo entrega `vault.secrets`): saca la CEK de la envoltura dirigida a este aparato y
 * descifra con ella las variables privadas. Las públicas vienen en claro.
 *
 * Un fallo al abrir es un ERROR DURO, nunca un salto a lo del scope ni un valor
 * omitido: silenciarlo convertiría una rotación mal sellada en «el servicio sigue
 * con el valor viejo y nadie se entera», que es el peor modo de fallo de todo esto.
 */
/**
 * @param {any} sealed  el bundle (`{ entries, ns, dev, wraps }`)
 * @param {{ openWrap: (wrap: any) => Promise<any>, acta?: any, masterPubkey?: string | null, sealers?: string[] | null, ns?: string | null }} opts
 * @returns {Promise<Record<string, string>>}
 */
export async function openDrawer (sealed, { openWrap: openWrapFn, acta = null, masterPubkey = null, sealers = null, ns = null }) {
  if (typeof openWrapFn !== 'function') throw new Error('openDrawer: needs openWrap(wrap) → cek')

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
    const cek = await openWrapFn(wrap)
    opened[which].set(gen, cek)
    return cek
  }

  const checkSignature = await makeSealCheck(acta, masterPubkey, undefined, sealers)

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
          ` — rewrite it in the vault (dotrino-vault unlock, then secret set ${ns || '<ns>'} ${key} …) or remove it`),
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
