#!/usr/bin/env node
/**
 * Publica @dotrino/env junto a @dotrino/vault, derivando su versión y su dependencia.
 *
 * POR QUÉ EXISTE: `@dotrino/env` no tiene código propio — su `bin` es un `import` de
 * cinco líneas a `@dotrino/vault/bin/dotrino-env.js`. Su versión y su rango de
 * dependencia se mantenían A MANO, y derivaron: lo publicado en npm pedía
 * `^0.33.2` mientras `lib` iba por 0.60.2. Como en semver `0.x` el caret no cruza
 * la minor, `npm i -g @dotrino/env` instalaba un cliente de veintisiete versiones
 * atrás. El síntoma no fue un fallo de instalación sino algo peor: enrolar contra
 * un vault al día devolvía `invalid cert: no-record`, porque ese cliente es anterior
 * al acta de perfil y no sabe con qué juzgar el certificado.
 *
 * Nada de esto se arregla bumpeando el número una vez: vuelve a pasar a la próxima
 * publicación de `lib`. Se arregla quitando el número de las manos.
 *
 * DESDE LA FORJA (2026-12-06) este script ya no publica: la versión se escribe aquí, se commitea
 * con la de lib, y la publica el tag `env-v<versión>` (dotrino.release del package.json: la forja
 * al espejo, el puente de GitHub a npm). test/env-pkg.test.mjs falla si las dos se separan, y
 * las pruebas corren antes de cada release.
 *
 *   node packaging/release-env.mjs     # pone env-pkg a la versión de lib
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const raiz = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const rutaLib = resolve(raiz, 'lib/package.json')
const rutaEnv = resolve(raiz, 'env-pkg/package.json')
const leer = (p) => JSON.parse(readFileSync(p, 'utf8'))

const lib = leer(rutaLib)
const env = leer(rutaEnv)
// La versión del wrapper ES la de lib: "env 0.60.2" significa exactamente "el cliente 0.60.2".
env.version = lib.version
env.dependencies = { ...env.dependencies, '@dotrino/vault': `^${lib.version}` }
writeFileSync(rutaEnv, JSON.stringify(env, null, 2) + '\n')
console.log(`@dotrino/env ${env.version}, pide @dotrino/vault ^${lib.version}`)
