/**
 * LA CONSOLA CORRE EL `lib/` DE ESTE MISMO COMMIT.
 *
 * `web/` (vault.dotrino.com) instala `@dotrino/vault` desde `file:../lib` con
 * `install-links=true` en `web/.npmrc`: npm COPIA lib como si fuera un paquete publicado e
 * instala sus dependencias, así que `admin.js` encuentra `@dotrino/identity/content` por su
 * nombre aunque en CI solo se instale `web/` (lo que tumbó el deploy cuando se importaba de
 * `../../lib/src`, sin node_modules donde mirar).
 *
 * Antes la consola pineaba la versión de npm, y eso fallaba dos veces: el número se movía a
 * mano y se quedaba atrás (0.50 con lib en 0.52), y cuando sí se movía, el deploy corría en el
 * mismo push que el tag, antes de que npm la tuviera, y se caía (2026-12-06, 0.123.6 y
 * 0.123.7). Con `file:` no hay número que mover ni carrera con npm.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const repo = join(dirname(fileURLToPath(import.meta.url)), '..')

test('web instala @dotrino/vault desde el lib/ de este repo', async () => {
  const pkg = JSON.parse(await readFile(join(repo, 'web/package.json'), 'utf8'))
  assert.equal(pkg.dependencies['@dotrino/vault'], 'file:../lib')
})

test('y lo copia (install-links), no lo enlaza: un enlace deja a lib sin sus dependencias', async () => {
  const npmrc = await readFile(join(repo, 'web/.npmrc'), 'utf8')
  assert.match(npmrc, /^install-links=true$/m)
})
