// @dotrino/env no tiene código propio: su versión ES la de @dotrino/vault (lib) y pide esa misma.
// Si se separan, `npm i -g @dotrino/env` instala un cliente viejo (packaging/release-env.mjs).
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const read = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), 'utf8'))

test('env-pkg va a la versión de lib y pide esa misma (node packaging/release-env.mjs)', () => {
  const lib = read('../lib/package.json')
  const env = read('../env-pkg/package.json')
  assert.equal(env.version, lib.version)
  assert.equal(env.dependencies['@dotrino/vault'], `^${lib.version}`)
})
