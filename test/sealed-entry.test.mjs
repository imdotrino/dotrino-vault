/**
 * EMPAREJARSE Y ENTRAR CON CONTRASEÑA, SELLADOS (plan «nada en claro», fase 1): la bóveda ya sabe
 * leerlos, y sigue atendiendo a quien todavía los manda en claro. Contra el proxio de verdad y
 * mirando el cable (`fixtures/wire.mjs`).
 */
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { startWire } from './fixtures/wire.mjs'
import { greetVault } from './fixtures/greet-vault.mjs'
import { makeDeviceKey, makeDeviceEncKey, signWithDevice, makePairingCode, commitCode } from '@dotrino/identity/capabilities'
import { MSG } from '../lib/src/protocol.js'

const here = path.dirname(fileURLToPath(import.meta.url))
const N = { phone: 'telefono-de-prueba-S4', machine: 'Portatil-de-prueba-S4', drawer: 'cajon-de-prueba-s4' }
let wire, vault, WebSocketProxyClient, makeEncKeypair
const logs = []

before(async () => {
  wire = await startWire(path.join(here, '..', '..', 'dotrino-proxy', 'server.js'))
  ;({ WebSocketProxyClient, makeEncKeypair } = await import('@dotrino/proxy-client'))
  const { startVault } = await import('../src/vault.js')
  vault = await startVault({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'vault-entry-')), proxyUrl: wire.url, platform: { local: false, lan: false, bluetooth: null }, log: (...a) => logs.push(a.join(' ')) })
  await vault.setSecret(N.drawer, 'CLAVE', 'v')
})
after(async () => { try { vault?.close() } catch (_) {} await wire?.stop() })

async function connect () {
  const c = new WebSocketProxyClient({ url: wire.url, enableWebRTC: false, autoReconnect: false })
  await c.connect()
  return c
}

/** El alta entera por el camino sellado. */
async function enrolSealed (qr) {
  const client = await connect()
  try {
    const v = await greetVault(client, qr)
    const dev = await makeDeviceKey({ label: N.phone })
    const enc = await makeDeviceEncKey()
    const code = makePairingCode()
    const data = {
      op: 'enroll', dpub: dev.publickey, token: qr.token || qr.sn, sn: qr.sn, rek: v.rek, encPub: enc.encPublickey,
      commit: await commitCode({ code, dpub: dev.publickey, sn: qr.sn }), label: N.phone, machine: { host: N.machine, os: 'linux' }, ts: Date.now(), intent: 'join'
    }
    const { signature } = await signWithDevice({ privateJwk: dev.privateJwk, data })
    const got = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('no answer')), 8000)
      client.on('message', (_f, p, meta) => {
        assert.equal(meta.sealed, true, `${p.type} vuelve sellado`)
        if (p.type === MSG.ENROLL_CHALLENGE) vault.approveDevice(code).catch(reject)
        if (p.type === MSG.ENROLLED && p.code === code) { clearTimeout(t); resolve(p) }
        if (p.type === MSG.ERROR) { clearTimeout(t); reject(new Error(p.error)) }
      })
    })
    await v.send({ type: MSG.ENROLL, data, signature })
    return { ...(await got), dev }
  } finally { client.close() }
}

/** Lo del emparejamiento en el cable; los avisos a los demás miembros son otro caso (fase 2). */
const ofPairing = (l) => l.filter((x) => !/admin\.event|proxy disk/.test(x))

for (const form of ['corta', 'larga']) {
  test(`el alta sellada con la invitación ${form}: entra, y el proxio no lee ni el secreto ni un nombre`, async () => {
    const { qr } = await vault.startPairing({ scope: ['vault:sign'], label: N.phone, ttlMs: 60_000 })
    assert.ok(qr.conn, 'la invitación es la corta')
    // La larga es la que sale cuando el proxio no da citas: trae la llave en vez de la dirección.
    const inv = form === 'corta' ? qr : { ...qr, conn: undefined, iss: vault.master }
    wire.mark()
    const res = await enrolSealed(inv)
    const acta = (await vault.identity.profileActa()).acta
    assert.ok(acta.members.some((m) => m.pub === res.dev.publickey), 'quedó en el acta')
    assert.deepEqual({ names: ofPairing(wire.leaks({ ...N, invite: qr.sn })), plain: ofPairing(wire.plain()) }, { names: [], plain: [] })
  })
}

test('un saludo que no es de una invitación de aquí no se contesta', async () => {
  const client = await connect()
  try {
    await vault.startPairing({ scope: ['vault:sign'], ttlMs: 60_000 })
    await assert.rejects(greetVault(client, { sn: 'ffffffffffffffff', iss: vault.master }, { timeoutMs: 1200 }), { code: 'vault-no-reply' })
  } finally { client.close() }
})

test('una invitación gastada lo dice, sellado', async () => {
  const { qr } = await vault.startPairing({ scope: ['vault:sign'], ttlMs: 60_000 })
  await vault.startPairing({ scope: ['vault:sign'], ttlMs: 60_000 })
  const client = await connect()
  try {
    wire.mark()
    await assert.rejects(greetVault(client, { sn: qr.sn, iss: vault.master }, { timeoutMs: 3000 }), /no pairing session/)
    assert.deepEqual(wire.plain(), [])
  } finally { client.close() }
})

test('la entrada con contraseña sellada se contesta sellada; sin llave de respuesta no se contesta', async () => {
  const client = await connect()
  const comm = (await vault.identity.profileActa()).acta.members.find((m) => m.cn === 'vault').pub
  const rk = await makeEncKeypair()
  client.openWith(rk.privateKey)
  const got = []
  client.on('message', (_f, p, meta) => { if (p.type) got.push([p.type, meta.sealed, p.error]) })
  try {
    wire.mark()
    const start = { type: MSG.LOGIN_START, user: 'ines-de-prueba-S4', request: 'no-es-opaque' }
    await client.sendSealed([comm], { ...start, rek: rk.encPub }, { pilar: true, app: 'vault' })
    for (let i = 0; !got.length && i < 60; i++) await new Promise((r) => setTimeout(r, 50))
    assert.equal(got[0]?.[1], true, 'contestó, y sellado: ' + JSON.stringify(got))
    await client.sendSealed([comm], start, { pilar: true, app: 'vault' })
    await new Promise((r) => setTimeout(r, 400))
    assert.equal(got.length, 1, 'sin rek no hay respuesta')
    assert.deepEqual({ names: wire.leaks({ user: 'ines-de-prueba-S4' }), plain: wire.plain() }, { names: [], plain: [] })
  } finally { client.close() }
})
