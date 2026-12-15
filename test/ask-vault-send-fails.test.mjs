// Si la petición no sale (p. ej. `no-vault-key` al sellar), la espera de la respuesta se suelta:
// antes quedaba armada sin nadie que la esperara y a los 30 s el rechazo sin atender tumbaba el
// proceso (el agente de la terminal y todas sus consolas, 2026-12-14).
import test from 'node:test'
import assert from 'node:assert/strict'
import { askVault } from '../lib/src/service.js'

function fakeClient () {
  const handlers = new Set()
  return {
    handlers,
    on (ev, fn) { handlers.add(fn); return () => handlers.delete(fn) },
    emit (payload) { for (const fn of handlers) fn('x', payload, { sealed: true }) }
  }
}

test('askVault: a failed send rejects with its error and leaves no armed wait', async () => {
  const client = fakeClient()
  const unhandled = []
  const onUnhandled = (e) => unhandled.push(e)
  process.on('unhandledRejection', onUnhandled)
  try {
    await assert.rejects(
      askVault(client, async () => { throw new Error('cannot seal the request to the vault (no-vault-key)') }, () => true, 50),
      /no-vault-key/
    )
    assert.equal(client.handlers.size, 0, 'the message listener is released')
    await new Promise((r) => setTimeout(r, 120))
    assert.deepEqual(unhandled, [], 'nothing rejects later on its own')
  } finally { process.off('unhandledRejection', onUnhandled) }
})

test('askVault: the wait is armed before sending (a reply during send is caught)', async () => {
  const client = fakeClient()
  const res = await askVault(client, async () => { client.emit({ type: 'vault.error', error: 'x' }) }, (p) => p.type === 'vault.error', 1000)
  assert.equal(res.error, 'x')
  assert.equal(client.handlers.size, 0)
})
