/**
 * LO QUE IMPRIME LA CLI de lo deprecado: se corre `dotrino-vault` de verdad contra un directorio de
 * mentira, con este proceso haciendo de demonio (contesta el volcado que pide `members`).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { ipcWrite } from '../src/ipc.js'
import { deprecationFor, deprecationText } from '../lib/src/deprecation.js'

const bin = fileURLToPath(new URL('../bin/dotrino-vault.js', import.meta.url))
const old = { product: 'remote-agent', version: '0.71.0', compatible: true }

async function cli (command, { state = {}, acta = {} }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-deprecated-'))
  ipcWrite(path.join(dir, 'state.json'), { v: 2, version: '0.210.0', pid: process.pid, proxy: 'ws://127.0.0.1:1', profiles: [], ...state })
  const req = path.join(dir, 'dump-request.json')
  const daemon = setInterval(() => {
    if (!fs.existsSync(req)) return
    fs.rmSync(req, { force: true })
    ipcWrite(path.join(dir, 'acta.json'), { v: 1, at: Date.now(), ...acta })
  }, 20)
  // Sin esto Node escribe en el repo un informe de diagnóstico (con el entorno) al recibir SIGUSR2.
  if (process.report) process.report.reportOnSignal = false
  const ignore = () => {}
  process.on('SIGUSR2', ignore)   // la campanita que toca la CLI
  try {
    const child = spawn(process.execPath, [bin, command], { env: { ...process.env, DOTRINO_VAULT_DIR: dir } })
    let out = ''
    child.stdout.on('data', (d) => { out += d })
    child.stderr.on('data', (d) => { out += d })
    await new Promise((resolve) => child.on('close', resolve))
    return out
  } finally {
    clearInterval(daemon)
    process.off('SIGUSR2', ignore)
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

test('members: cada uno con su estado y el resumen arriba', async () => {
  const member = (id, running) => ({ pub: 'PUB-' + id, id, label: id, caps: ['sign'], running, machine: { kind: 'node', os: 'Linux 6.8.0', name: 'x' } })
  const out = await cli('members', {
    acta: {
      profileId: 'PUB-V',
      seq: 3,
      vault: { product: 'vaultd', version: '0.210.0', protocol: 2 },
      members: [
        member('OLD', old),
        member('OK', { ...old, version: '0.72.0' }),
        member('BAD', { product: 'vault', version: '0.33.2', compatible: false, reason: 'broken' }),
        member('MUTE', null)
      ]
    }
  })
  assert.match(out, /1 aparato por actualizar/)
  assert.ok(out.includes(deprecationText(deprecationFor(old))), out)
  assert.match(out, /corre remote-agent 0\.72\.0/)
  assert.match(out, /⚠ corre vault 0\.33\.2 · broken/)
  assert.equal(out.match(/conviene/g).length, 1)
})

test('status: cuenta por perfil, también cerrado, y dice si la atrasada es la bóveda', async () => {
  const profile = { id: 'p1', name: 'casa', current: true, protected: true, locked: true, online: true }
  const running = [{ ...old, os: 'Linux 6.8.0' }, { ...old, os: null }, { ...old, version: '0.72.0' }]
  const behind = await cli('status', { state: { version: '0.208.1', profiles: [{ ...profile, running }] } })
  assert.match(behind, /2 aparatos por actualizar · míralos con: {2}dotrino-vault members/)
  assert.match(behind, /vaultd 0\.208\.1 funciona/)

  // Un demonio anterior no manda `running`: no se dice nada.
  const quiet = await cli('status', { state: { profiles: [profile] } })
  assert.doesNotMatch(quiet, /por actualizar|conviene/)
})
