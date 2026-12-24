/**
 * FUNCIONA, Y CONVIENE SUBIRLA: el tercer estado de lo que corre un aparato
 * (`lib/src/deprecation.js`), y que se enseñe en la consola, la CLI y la TUI sin parecer un fallo.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import { loadManifest, deprecatedOf, currentOf } from '@dotrino/roadmap'
import { deprecationFor, deprecationText, deprecationSummary, REASONS } from '../lib/src/deprecation.js'

const root = fileURLToPath(new URL('..', import.meta.url))
const read = (f) => fs.readFileSync(root + f, 'utf8')
const old = { product: 'remote-agent', version: '0.71.0', compatible: true }

test('cada piso del registro tiene su motivo propio en los dos idiomas, y no sobra ninguno', () => {
  const floors = deprecatedOf(loadManifest()).map((d) => `${d.product}@${d.below}`)
  assert.ok(floors.length)
  assert.deepEqual(Object.keys(REASONS).sort(), floors.sort())
  for (const r of Object.values(REASONS)) assert.ok(r.es && r.en && r.es !== r.en)
})

test('deprecada no es «no cuadra» ni «al día», y quien no dice su versión no se marca', () => {
  assert.equal(deprecationFor(old).to, '0.72.0')
  assert.equal(deprecationFor({ ...old, version: '0.72.0' }), null, 'la del piso ya es buena')
  assert.equal(deprecationFor({ ...old, version: currentOf(loadManifest(), 'remote-agent') }), null)
  assert.equal(deprecationFor({ ...old, compatible: false }), null, 'si no cuadra, manda eso')
  for (const r of [null, undefined, {}, { product: 'remote-agent' }, { ...old, version: 'dev' }, { ...old, product: 'nadie' }]) {
    assert.equal(deprecationFor(r), null)
  }
})

test('los textos dicen qué corre, a cuál subir y por qué, sin pegar los del registro', () => {
  const d = deprecationFor(old)
  assert.equal(deprecationText(d, 'es'), 'remote-agent 0.71.0 funciona, pero conviene subir a la 0.72.0: todavía dice sin cifrar por el proxio si está encendido.')
  assert.equal(deprecationText(d, 'en'), 'remote-agent 0.71.0 works, but it is worth updating to 0.72.0: it still says unencrypted, through the proxy, whether it is on.')
  for (const e of deprecatedOf(loadManifest())) {
    for (const lang of ['es', 'en']) {
      const text = deprecationText({ product: e.product, version: '0.0.1', to: e.below, available: 'yes' }, lang)
      assert.ok(text.includes(e.below))
      assert.ok(!text.includes(e.why) && !text.includes(e.fix))
    }
  }
})

test('en Mac y Windows no se pide subir a una bóveda que no existe ahí', () => {
  const v = { product: 'vaultd', version: '0.208.1' }
  for (const os of ['macOS 25.1.0', 'Windows 10.0.22631', 'darwin', 'win32']) {
    const d = deprecationFor(v, { os })
    assert.equal(d.available, 'no', os)
    assert.match(deprecationText(d, 'es'), /todavía no la hay: sigue con la que tienes\.$/)
    assert.match(deprecationText(d, 'en'), /not out for Mac and Windows yet: keep the one you have\.$/)
    assert.doesNotMatch(deprecationText(d, 'es'), /conviene/)
    assert.equal(deprecationSummary([d]), '', 'y no cuenta como pendiente')
  }
  assert.equal(deprecationFor(v, { os: 'Linux 7.0.0' }).available, 'yes')
  const unknown = deprecationFor(v)
  assert.equal(unknown.available, 'unknown')
  assert.match(deprecationText(unknown, 'es'), /conviene subir a la 0\.209\.0.*En Mac y Windows todavía no la hay/)
  // Un agente sí tiene versión para todos.
  assert.equal(deprecationFor(old, { os: 'macOS 25.1.0' }).available, 'yes')
})

test('un piso nuevo sin motivo escrito se enseña igual, sin inventar el motivo', () => {
  const manifest = { deprecated: [{ product: 'x', below: '2.0.0', why: 'jerga', fix: 'jerga' }] }
  const d = deprecationFor({ product: 'x', version: '1.0.0' }, { manifest })
  assert.equal(deprecationText(d, 'es'), 'x 1.0.0 funciona, pero conviene subir a la 2.0.0.')
  assert.equal(deprecationText(d, 'en'), 'x 1.0.0 works, but it is worth updating to 2.0.0.')
})

test('el resumen: singular, plural y nada si no hay ninguno', () => {
  const d = deprecationFor(old)
  assert.equal(deprecationSummary([null, null]), '')
  assert.equal(deprecationSummary([d, null]), '1 aparato por actualizar')
  assert.equal(deprecationSummary([d, d], 'es'), '2 aparatos por actualizar')
  assert.equal(deprecationSummary([d], 'en'), '1 device to update')
  assert.equal(deprecationSummary([d, d], 'en'), '2 devices to update')
})

test('la consola lo enseña en el aparato, en la bóveda y arriba, y nunca como error', () => {
  const src = read('web/src/Console.vue')
  assert.match(src, /from '@dotrino\/vault\/deprecation'/, 'por el paquete: de ../../lib no encuentra el registro en CI')
  for (const id of ['deprecated-summary', 'vault-deprecated']) assert.match(src, new RegExp(`class="muted[^"]*" data-testid="${id}"`))
  assert.match(src, /v-if="m\.deprecated" class="muted svc-note"/)
  assert.match(src, /m\.running\.compatible \? 'runs' : 'out'/, '«no cuadra» sigue siendo un aviso')
})

test('la CLI y la TUI lo enseñan con la misma pieza', () => {
  const ctl = read('src/ctl.js')
  const status = ctl.slice(ctl.indexOf('function cmdStatus'), ctl.indexOf('function describeProfile'))
  const members = ctl.slice(ctl.indexOf('async function cmdMembers'), ctl.indexOf('async function cmdLabel'))
  for (const [name, body] of Object.entries({ status, members })) {
    assert.match(body, /deprecationSummary\(/, name)
    assert.match(body, /deprecationText\(/, name)
  }
  assert.match(read('src/tui/app.js'), /deprecationFor\(d\.running/)
})

test('no avisa a nadie: ni timbre, ni pedido, ni corte', () => {
  for (const f of ['lib/src/core/vault.js', 'src/daemon.js']) assert.doesNotMatch(read(f), /deprecation/, f)
})
