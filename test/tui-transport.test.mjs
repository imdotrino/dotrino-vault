/**
 * LA PESTAÑA «TRANSPORTE» de la TUI (dueño, 2026-12-06: «en el tui no veo la sección de
 * transporte»). Es el cajón `transport` visto de otra forma: dice si hay TURN y buzón, quién
 * los recibe (todo aparato de la cuenta) y qué variables faltan, sin abrir ningún valor.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { makeTheme } from '../src/tui/term.js'
import { __test as V } from '../src/tui/app.js'

const t = makeTheme()
const st = (vars = [], members = []) => ({ lang: 'es', screen: 'transport', sel: { transport: 0 }, secrets: { ns: vars.length ? { transport: vars.map((key) => ({ key, public: false })) } : {} }, members, devices: { issued: [] } })
const text = (rows) => rows.map((r) => r.text).join('\n')

test('el estado sale de los nombres: sin nada, a medias y completo', () => {
  assert.deepEqual(V.transportState([]), { turn: 'none', mailbox: 'none', tunnel: 'none' })
  assert.deepEqual(V.transportState(['TURN_PROVIDER', 'TURN_KEY_ID']), { turn: 'partial', mailbox: 'none', tunnel: 'none' })
  assert.deepEqual(V.transportState(['TURN_PROVIDER', 'TURN_KEY_ID', 'TURN_KEY_API_TOKEN']), { turn: 'ok', mailbox: 'none', tunnel: 'none' })
  assert.deepEqual(V.transportState(['TURN_PROVIDER', 'TURN_URLS', 'TURN_SECRET', 'MAILBOX_BUCKET', 'MAILBOX_ACCESS_KEY_ID', 'MAILBOX_SECRET_ACCESS_KEY']), { turn: 'ok', mailbox: 'ok', tunnel: 'none' })
  assert.deepEqual(V.transportState(['TUNNEL_PROVIDER']), { turn: 'none', mailbox: 'none', tunnel: 'ok' })
})

test('el servidor propio: se ofrece TUNNEL_PROVIDER y se enseña su estado', () => {
  const none = V.transportRows(st(), t)
  assert.ok(none.some((r) => r.meta?.missing && r.meta.key === 'TUNNEL_PROVIDER'))
  assert.match(text(none), /Servidor propio: sin configurar/)
  const on = V.transportRows(st(['TUNNEL_PROVIDER']), t)
  assert.match(text(on), /Servidor propio: configurado/)
  assert.ok(!on.some((r) => r.meta?.missing && r.meta.key === 'TUNNEL_PROVIDER'))
})

test('sin cajón: lo dice, dice que lo recibe todo aparato y ofrece lo que falta', () => {
  const rows = V.transportRows(st(), t)
  const all = text(rows)
  assert.match(all, /sin configurar/)
  assert.match(all, /todos los aparatos de tu cuenta/)
  const missing = rows.filter((r) => r.sel).map((r) => r.meta.key)
  for (const k of ['TURN_PROVIDER', 'TURN_KEY_ID', 'TURN_KEY_API_TOKEN', 'TURN_URLS', 'TURN_SECRET', 'MAILBOX_BUCKET']) assert.ok(missing.includes(k), k)
})

test('Cloudflare empezado: solo pide lo de Cloudflare', () => {
  const rows = V.transportRows(st(['TURN_PROVIDER', 'TURN_KEY_ID'], [{ pub: 'P1', id: 'AB12-CD34', caps: ['sign', 'transport'] }]), t)
  const missing = rows.filter((r) => r.meta?.missing).map((r) => r.meta.key)
  assert.ok(missing.includes('TURN_KEY_API_TOKEN'))
  assert.ok(!missing.includes('TURN_URLS'), 'no mezcla coturn')
  assert.match(text(rows), /incompleto/)
})

test('Enter en una que falta abre el cuadro para ponerla en el cajón transport', async () => {
  const s = st()
  const term = { t }
  await V.onKeyTransport(term, s, { name: 'enter' })
  assert.ok(s.input, 'abre la entrada')
  assert.match(s.input.label, /transport/)
  assert.match(s.input.label, /TURN_PROVIDER/)
})
