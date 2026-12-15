// Un cliente de prueba que habla con la bóveda como un aparato de verdad: la petición va SELLADA
// a las llaves de la bóveda que nombra el acta, y lleva `rek` para que la respuesta vuelva sellada.
// Desde el 2026-12-15 la bóveda rechaza lo que llega en claro (`request-unsealed`).
import { WebSocketProxyClient, makeEncKeypair } from '@dotrino/proxy-client'
import { sendToVault } from '@dotrino/identity/vault-seal'

export async function sealedClient (proxyUrl) {
  const k = await makeEncKeypair()
  const c = new WebSocketProxyClient({ url: proxyUrl, enableWebRTC: false, autoReconnect: false, myEncPrivateKey: k.privateKey })
  c.replyKey = k.encPub
  await c.connect()
  return c
}

/** `data` firmable con la llave de respuesta de esta conexión. */
export const withRek = (c, data) => ({ ...data, rek: c.replyKey })

export async function sendSealedToVault (c, vault, payload) {
  const acta = (await vault.identity.profileActa()).acta
  return sendToVault(c, { dest: vault.master, acta, payload })
}
