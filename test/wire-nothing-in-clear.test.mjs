/**
 * NADA EN CLARO POR EL PROXIO, NUNCA (dueño, 2026-12-23). La prueba que manda sobre las demás:
 * un proxio de verdad que graba todas las tramas y su disco, y falla si puede leer el nombre de un
 * aparato, un cajón, una variable, una máquina, una cuenta, un usuario o el secreto de la
 * invitación. Sin exclusiones salvo UNA, escrita en `fixtures/wire.mjs`: el acta que se le
 * presenta al proxio para que enrute.
 *
 * Los casos llevan la letra del plan (`informes/plan-nada-en-claro.md` §3). Los que todavía fallan
 * van marcados `todo` con la fase que los cierra: la suite los corre y enseña qué se ve, y al
 * arreglarlos se les quita la marca. El caso I (el saludo de remote-agent) vive en su repo.
 */
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { client as opaqueClient } from '@dotrino/opaque'
import { enrollDevice, requestRenew, requestApproval } from '@dotrino/identity/vault/remote.js'
import { makeDeviceKey, makeDeviceEncKey } from '@dotrino/identity/capabilities'
import { startWire } from './fixtures/wire.mjs'
import { sealDeviceKeys } from '../lib/src/passwordLogins.js'

const here = path.dirname(fileURLToPath(import.meta.url))
const tmp = (name) => fs.mkdtempSync(path.join(os.tmpdir(), name))
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
async function until (fn, what, ms = 10_000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) { const v = await fn(); if (v) return v }
  throw new Error('timeout: ' + what)
}

/** Los nombres que el proxio no puede leer. Inventados, y ninguno contiene a otro. */
const N = {
  account: 'cuenta-rubi-7Q', phone: 'telefono-zafiro-7Q', machine: 'maquina-topacio-7Q', system: 'sistema-agata-7Q',
  service: 'servicio-opalo-7Q', drawer: 'cajon-esmeralda-7q', variable: 'VARIABLE_GRANATE_7Q',
  second: 'servicio-cuarzo-7Q', replica: 'replica-onix-7Q', user: 'usuario-ambar-7q', borrowed: 'equipo-jade-7Q'
}
const MACHINE = { kind: 'node', os: N.system, name: N.machine }

/** @type {Awaited<ReturnType<typeof startWire>>} */
let wire
let vault, WebSocketProxyClient, service, svcDir, svc, watcher
const logs = []

before(async () => {
  process.env.DOTRINO_VAULT_NOTICE_MS = '100'
  wire = await startWire(path.join(here, '..', '..', 'dotrino-proxy', 'server.js'))
  const { startVault } = await import('../src/vault.js')
  service = await import('../lib/src/service.js')
  ;({ WebSocketProxyClient } = await import('@dotrino/proxy-client'))
  vault = await startVault({
    dir: tmp('wire-vault-'), proxyUrl: wire.url, log: (...a) => { logs.push(a.join(' ')); if (process.env.VAULT_LOG) console.error(...a) },
    // Todo por el proxio, que es lo que se mira: ni el socket de esta máquina ni la red local.
    // `sealedChannelsMax: 1`: solo se recuerda por dónde contestar a la última petición (caso G).
    platform: { local: false, lan: false, bluetooth: null, sealedChannelsMax: 1 }
  })
})

after(async () => {
  watcher?.stop()
  try { vault?.close() } catch (_) {}
  await wire?.stop()
})

const acta = async () => (await vault.identity.profileActa()).acta
async function addCaps (pub, ...caps) {
  const m = (await acta()).members.find((x) => x.pub === pub)
  await vault.setCaps(pub, [...new Set([...(m?.caps || []), ...caps])])
}
/** Un aparato entra con su nombre y su máquina. Devuelve lo que necesita para pedir. */
async function pairDevice (label, caps = []) {
  const { qr } = await vault.startPairing({ scope: ['vault:sign', 'vault:store'], account: N.account, ttlMs: 60_000 })
  const enc = await makeDeviceEncKey()
  const r = await enrollDevice({ qr: { ...qr, proxy: wire.url }, label, machine: MACHINE, encPub: enc.encPublickey, onChallenge: ({ code }) => { vault.approveDevice(code).catch(() => {}) } })
  if (caps.length) await addCaps(r.cert.sub, ...caps)
  return { sn: qr.sn, pub: r.cert.sub, device: { ...r.device, machine: MACHINE }, cert: r.cert, master: r.master, acta: await acta() }
}
/** Un servicio entra en el cajón y queda guardado en `dir`. */
async function pairService (label, { dir = tmp('wire-svc-'), unattended = true } = {}) {
  const { qr } = await vault.startPairing({ scope: [`vault:secrets:${N.drawer}`], label, account: N.account, ttlMs: 60_000 })
  let perm = null
  await service.enrollService({ qr, ns: N.drawer, dir, label, onCode: ({ code }) => {
    perm = (async () => { const r = await vault.approveDevice(code); if (unattended) await addCaps(r.cert.sub, 'unattended'); return r.cert.sub })()
  } })
  return { sn: qr.sn, dir, pub: await perm }
}
/** Falla enseñando QUÉ se leyó y en qué mensaje. */
function assertClosed (extra = {}) {
  assert.deepEqual({ names: wire.leaks({ ...N, ...extra }), plain: wire.plain() }, { names: [], plain: [] })
}

test('A y B · emparejar un aparato', { todo: 'fase 2: el alta va sellada con la llave de la invitación' }, async () => {
  wire.mark()
  const phone = await pairDevice(N.phone)
  assertClosed({ invite: phone.sn })
})

test('A y B · emparejar un servicio', { todo: 'fase 2: el alta va sellada con la llave de la invitación' }, async () => {
  wire.mark()
  const s = await pairService(N.second)
  assertClosed({ invite: s.sn })
})

test('lo que pide un servicio y lo que se le contesta', async () => {
  // El cajón y su servicio, que usan los casos que siguen.
  svcDir = tmp('wire-svc-')
  svc = await pairService(N.service, { dir: svcDir })
  await vault.setSecret(N.drawer, N.variable, 'valor-secreto-7Q')
  await sleep(300) // que salga el aviso agrupado del cambio (caso D) antes de empezar a mirar
  wire.mark()
  assert.deepEqual(await service.fetchSecrets({ dir: svcDir }), { [N.variable]: 'valor-secreto-7Q' })
  assert.deepEqual(wire.plain(), [], 'ningún mensaje legible')
})

test('C · el aviso a quien aprueba, con el teléfono apagado', { todo: 'fase 2: los avisos van sellados a cada aparato' }, async () => {
  const phone = await pairDevice('otro-aparato-sin-mirar', ['approve'])
  vault.phone = phone
  wire.mark()
  const asker = await pairServiceAsker()
  const wait = service.fetchSecrets({ dir: asker.dir, approvalTimeoutMs: 8000 }).catch((e) => e)
  const pend = await until(() => vault.listApprovals()[0], 'the request is on the desk')
  await approve(phone, pend.id, 'deny')
  await wait
  // El alta del que pide es otro caso: aquí solo cuenta lo que lleva el aviso.
  assert.deepEqual({ names: wire.leaks({ drawer: N.drawer }).filter((x) => /admin\.event|disk/.test(x)), plain: wire.plain().filter((t) => t === 'vault.admin.event') }, { names: [], plain: [] })
})

/** Un servicio del cajón SIN `unattended`: tiene que pedir permiso. */
let askerCache = null
async function pairServiceAsker () { return (askerCache ||= await pairService('servicio-que-pide', { unattended: false })) }
async function approve (phone, id, op = 'approve') {
  const now = await acta()
  const cert = (await requestRenew({ master: phone.master, proxy: wire.url, device: phone.device, cert: phone.cert, acta: now })).cert
  return requestApproval({ master: phone.master, proxy: wire.url, device: phone.device, cert, acta: now, op, id })
}

test('D · un cajón cambia y se reparte la llave', { todo: 'fase 2: los avisos a los servicios van sellados' }, async () => {
  watcher = await service.watchSecretsChanges({ dir: svcDir, ns: N.drawer, graceMs: 0, minIntervalMs: 0, jitterMs: 0, reconcileMinMs: 1e9, log: () => {} })
  wire.mark()
  await vault.setSecret(N.drawer, 'OTRA_VARIABLE_7Q', 'x')
  await sleep(500)
  assertClosed()
})

test('E · los miembros y la otra bóveda se enteran de que el perfil cambió', { todo: 'fase 2: los avisos van sellados a cada miembro' }, async () => {
  // Una bóveda hermana que está apagada: lo suyo se queda en el disco del proxio.
  const comm = await makeDeviceKey(); const master = await makeDeviceKey()
  await vault.identity.admitMember({ pub: master.publickey, label: 'otra-boveda', caps: ['sealer', 'sign'] })
  await vault.identity.admitMember({ pub: comm.publickey, label: 'su-llave', cn: 'vault', caps: ['sign'], vault: master.publickey })
  wire.mark()
  await addCaps(svc.pub, 'store')
  await sleep(500)
  assertClosed()
})

test('F · la réplica recibe los sobres, y contesta hasta dónde llegó', async () => {
  const { runReplica, openReplicaStore, REPLICA_SCOPE } = await import('../src/replica.js')
  const { qr } = await vault.startPairing({ scope: [REPLICA_SCOPE], label: N.replica, ttlMs: 60_000 })
  const dir = tmp('wire-replica-')
  const r = await service.enrollWithVault({ qr, label: N.replica, expectedScope: REPLICA_SCOPE, withEncKey: false, onCode: ({ code }) => { vault.approveDevice(code).catch(() => {}) } })
  openReplicaStore(dir).setLink({ device: r.device, cert: r.cert, iss: r.iss, proxy: wire.url, acta: r.acta })
  await sleep(500)
  wire.mark()
  const replica = await runReplica({ dir, proxyUrl: wire.url, log: () => {} })
  try {
    await until(() => replica.seq() > 0, 'the vault pushes to the replica')
    assert.ok(openReplicaStore(dir).bundleFor(N.drawer, svc.pub), 'y guardó el sobre del servicio')
    await sleep(300)
    assert.deepEqual({
      names: wire.leaks({ drawer: N.drawer, variable: N.variable }).filter((x) => /replica/.test(x)),
      plain: wire.plain().filter((t) => /replica/.test(t))
    }, { names: [], plain: [] })
  } finally { replica.stop() }
})

for (const [op, says] of [['approve', 'aprobar'], ['deny', 'denegar']]) {
  test(`G · ${says} cuando la bóveda ya no recuerda por dónde preguntaron: llega, y sellado`, async () => {
    const asker = await pairServiceAsker()
    wire.mark()
    const wait = service.fetchSecrets({ dir: asker.dir, approvalTimeoutMs: 6000 }).then((v) => v, (e) => e)
    const pend = await until(() => vault.listApprovals()[0], 'the request is on the desk')
    // Quien aprueba habla con la bóveda, y con eso ella olvida el canal del que pidió.
    await approve(vault.phone, pend.id, op)
    const got = await wait
    if (op === 'approve') assert.equal(got?.[N.variable], 'valor-secreto-7Q', `las claves llegaron: ${got?.message || ''}`)
    else assert.match(String(got?.message), /unauthorized: denied/)
    assert.deepEqual(wire.plain().filter((t) => /secrets|error/.test(t)), [], 'nada legible')
  })
}

test('H · entrar con usuario y contraseña', { todo: 'fase 2: la entrada va sellada a la bóveda' }, async () => {
  const password = 'una contraseña larga de prueba'
  const device = await makeDeviceKey(); const enc = await makeDeviceEncKey()
  const start = opaqueClient.registrationStart({ password })
  const { response } = await vault.loginRegisterBegin({ user: N.user, request: start.request })
  const fin = opaqueClient.registrationFinish({ state: start.state, response, password })
  const blob = await sealDeviceKeys(fin.exportKey, { sign: device.privateJwk, enc: enc.encPrivateJwk })
  await vault.loginRegisterFinish({ user: N.user, upload: fin.upload, pub: device.publickey, encPub: enc.encPublickey, label: N.borrowed, blob })
  await sleep(300)
  const { loginWithPassword } = await import('../lib/src/loginClient.js')
  const { loginAddress } = await import('../lib/src/passwordLogins.js')
  const transport = new WebSocketProxyClient({ url: wire.url, enableWebRTC: false, autoReconnect: false })
  await transport.connect()
  try {
    wire.mark()
    const r = await loginWithPassword({ transport, address: loginAddress(N.user, vault.fingerprint), password, label: N.borrowed })
    assert.equal(r.publickey, device.publickey)
    assertClosed()
  } finally { transport.close() }
})

test('el acta: el proxio no lee los nombres que lleva', { todo: 'fase 4: credencial de ruta en vez del acta' }, () => {
  assert.deepEqual(wire.leaks(N, { record: true }), [])
})
