/**
 * EL LADO DEL APARATO de un emparejamiento sellado, tal como saldrá en `@dotrino/identity/vault-seal`
 * (`greetVault`). La bóveda aprende a contestarlo ANTES de que ningún aparato lo use, así que mientras
 * el pilar no lo publique la prueba lleva su copia. Al subir identity: borrar esto e importarlo de allí.
 */
import { verifyDeviceSig } from '@dotrino/identity/capabilities'
import { acceptReply } from '@dotrino/identity/vault-seal'

const withCode = (message, code) => Object.assign(new Error(message), { code })

/**
 * EMPEZAR A EMPAREJARSE SIN DECIR NADA EN CLARO. El aparato no conoce todavía a la bóveda: lo que
 * comparten es la invitación. El saludo va cerrado con ella (`sealInvite`) y lleva dentro la llave
 * de un solo uso (`rek`) a la que la bóveda sella todo lo que contesta; la bóveda dice, firmado, a
 * qué llave se le sella el resto. El `sn` ya no viaja, y nadie más ve el nombre del aparato.
 *
 * NO HAY REPLIEGUE AL CLARO: una bóveda anterior no entiende el saludo y no contesta, y eso se dice
 * (`vault-no-reply`). Bajar al claro cuando no contestan dejaría que el proxio forzara la bajada.
 *
 * @param {any} client  un cliente de `@dotrino/proxy-client` (≥ 0.84.0), ya conectado
 * @param {{ sn: string, conn?: string, iss?: string, proxy?: string, acct?: string, m?: any }} qr
 * @param {{ timeoutMs?: number }} [opts]
 * @returns {Promise<{ iss: string, proxy: string | undefined, acct: string, m: any, rek: string,
 *   send: (payload: object) => Promise<void>, close: () => void }>}
 *   `rek`: va dentro de lo que se le manda (en lo firmado, si va firmado); `send`: sella a la bóveda
 *   y se lo manda; `close`: suelta la llave de la respuesta.
 */
export async function greetVault (client, qr, { timeoutMs = 15000 } = {}) {
  if (!qr?.sn || !(qr.conn || qr.iss)) throw withCode('that invitation is not complete', 'bad-invite')
  const { makeEncKeypair, sealInvite, isEncPub } = await import('@dotrino/proxy-client')
  const rk = await makeEncKeypair()
  const greeting = await sealInvite(qr.sn, 'guest', { type: 'vault.hello', sn: qr.sn, rek: rk.encPub })
  /** @type {string | null} */
  let target = null
  // Con `iss` ya se sabe a qué llave escribir: la cita se quema al canjearla, y quien preguntó antes
  // el nombre de la cuenta ya la gastó.
  if (!qr.iss) {
    const r = await client.redeemPairingCode(qr.conn)
    if (!r?.ok || !r.instance) throw withCode(r?.error || 'that pairing code is no longer valid', 'bad-invite')
    target = r.instance
  }
  const close = client.openWith(rk.privateKey)
  try {
    const body = await new Promise((resolve, reject) => {
      const off = client.on('message', (/** @type {string} */ _f, /** @type {any} */ p, /** @type {any} */ meta) => {
        if (!acceptReply({ meta, local: !!client.local })) return
        // Un «no» de mi bóveda (la invitación ya no vale): solo puede sellarme quien abrió el saludo.
        if (p?.type === 'vault.error') { done(); reject(withCode(p.error || 'the vault refused the invitation', p.code || 'bad-invite')) }
        if (p?.type !== 'vault.hello.ok') return
        const b = p.body
        verifyDeviceSig({ publickey: b?.iss, data: b, signature: p.signature }).catch(() => false).then((ok) => {
          if (!ok || b.sn !== qr.sn || (qr.iss && b.iss !== qr.iss)) return   // no es la de esta invitación
          done()
          if (isEncPub(b.encPub)) resolve(b)
          else reject(withCode('the vault does not say which key to seal to: update the vault', 'vault-unsealable'))
        })
      })
      const t = setTimeout(() => { done(); reject(withCode('the vault did not answer: the invitation may have expired, or the vault needs an update', 'vault-no-reply')) }, timeoutMs)
      const done = () => { off(); clearTimeout(t) }
      try { target ? client.send(target, greeting) : client.sendByPubkey(qr.iss, greeting, { app: 'vault' }) } catch (e) { done(); reject(e) }
    })
    return {
      iss: body.iss,
      proxy: body.proxy || qr.proxy,
      acct: body.acct || '',
      m: body.m || qr.m,
      rek: rk.encPub,
      // POR SU LLAVE y no por la conexión del saludo: el dueño puede tardar minutos en teclear el
      // código, y si la bóveda reconecta entretanto su dirección ya es otra.
      send: (payload) => client.sendSealed([body.iss], payload, { peerEncPub: body.encPub, pilar: true, app: 'vault' }),
      close
    }
  } catch (e) { close(); throw e }
}
