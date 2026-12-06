// El daemon de Windows (SEA) compilado EN Windows: lo mismo que packaging/build-win.sh hace cruzado
// desde Linux, para la release de la forja (release-windows.ps1, en la VM de Windows), donde no hay
// bash. Deja dist/win/dotrino-vaultd.exe y dist/win/dotrino-vault.cmd, lo que espera el instalador.
//
// Se corre con el node.exe que se va a inyectar (v22.20.0, el mismo que usa build-win.sh): el blob
// lo genera el mismo Node que lo va a correr, porque su formato cambia entre versiones.
//
//   node packaging/build-win-native.mjs
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'

const NODE_VER = 'v22.20.0'
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const VER = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version
const WORK = path.join(ROOT, '.build-win')
const OUT = path.join(ROOT, 'dist', 'win')

if (process.platform !== 'win32') throw new Error('build-win-native: this runs on Windows (on Linux: packaging/build-win.sh)')
if (process.version !== NODE_VER) throw new Error(`build-win-native: run it with node ${NODE_VER} (this is ${process.version}): it is the node.exe that gets the blob`)

fs.rmSync(WORK, { recursive: true, force: true })
fs.mkdirSync(path.join(WORK, 'tools'), { recursive: true })
fs.mkdirSync(OUT, { recursive: true })
console.log(`dotrino-vault · Windows x64 build v${VER} (SEA on node ${NODE_VER})`)

// esbuild y postject no son dependencias del repo (build-win.sh y build-mac.sh los toman con npx).
// Desde su carpeta y sin pasar la ruta: npm.cmd necesita shell, y la ruta del usuario puede llevar
// espacios (C:\Users\Nombre Apellido).
fs.writeFileSync(path.join(WORK, 'tools', 'package.json'), '{"private":true}')
execFileSync('npm', ['install', '--no-audit', '--no-fund', 'esbuild', 'postject'], { cwd: path.join(WORK, 'tools'), stdio: 'inherit', shell: true })
const tools = createRequire(path.join(WORK, 'tools', 'node_modules', 'x.js'))

console.log('  → bundling with esbuild…')
const esbuild = await import(pathToFileURL(tools.resolve('esbuild')).href)
esbuild.buildSync({
  entryPoints: [path.join(ROOT, 'bin', 'sea-entry.js')],
  bundle: true, platform: 'node', format: 'cjs', target: 'node20',
  define: { __VAULT_VERSION__: JSON.stringify(VER) },
  outfile: path.join(WORK, 'bundle.cjs'),
  banner: { js: 'globalThis.__DOTRINO_SEA__=true;' }
})

const config = path.join(WORK, 'sea-config.json')
const blob = path.join(WORK, 'sea-prep.blob')
fs.writeFileSync(config, JSON.stringify({ main: path.join(WORK, 'bundle.cjs'), output: blob, disableExperimentalSEAWarning: true, useSnapshot: false, useCodeCache: false }))
console.log('  → SEA blob…')
execFileSync(process.execPath, ['--experimental-sea-config', config], { stdio: 'inherit' })

const exe = path.join(OUT, 'dotrino-vaultd.exe')
fs.copyFileSync(process.execPath, exe)
console.log('  → injecting the blob into the .exe…')
const { inject } = tools('postject')
await inject(exe, 'NODE_SEA_BLOB', fs.readFileSync(blob), { sentinelFuse: 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2' })

// El CLI es el MISMO binario (multicall por argv), como en build-win.sh.
fs.writeFileSync(path.join(OUT, 'dotrino-vault.cmd'), '@echo off\r\nrem Wrapper del CLI de control: delega en el binario autosuficiente.\r\n"%~dp0dotrino-vaultd.exe" --ctl %*\r\n')
console.log(`OK -> ${exe}`)
