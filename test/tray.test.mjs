/**
 * EL ICONO DE LA BANDEJA: dónde está la ventana que lo dibuja y cuándo hay sesión gráfica.
 *
 * Sin `DISPLAY` ni `WAYLAND_DISPLAY` no se lanza nada (un servidor sin escritorio no tiene
 * bandeja), y fuera del binario tampoco: cada prueba que arranca un daemon sacaría un icono.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { findGui, graphicalEnv, parseEnvLines, startTray } from '../src/tray.js'

test('la ventana se busca al lado del binario y luego en el PATH', () => {
  const have = new Set(['/opt/v/dotrino-vault-desktop', '/usr/bin/dotrino-vault-desktop'])
  const exists = (p) => have.has(p)
  assert.equal(findGui({ platform: 'linux', execPath: '/opt/v/dotrino-vaultd', env: { PATH: '/usr/bin' }, exists }), '/opt/v/dotrino-vault-desktop')
  // El .deb: la bóveda en /usr/lib/dotrino-vault y la ventana en /usr/bin.
  assert.equal(findGui({ platform: 'linux', execPath: '/usr/lib/dotrino-vault/dotrino-vaultd', env: { PATH: ['/bin', '/usr/bin'].join(path.delimiter) }, exists }), '/usr/bin/dotrino-vault-desktop')
  assert.equal(findGui({ platform: 'linux', execPath: '/x/dotrino-vaultd', env: { PATH: '/bin' }, exists }), null)
})

test('sesión gráfica = DISPLAY o WAYLAND_DISPLAY', () => {
  assert.equal(graphicalEnv({ DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/1000/bus' }), null)
  assert.deepEqual(graphicalEnv({ DISPLAY: ':0', HOME: '/h' }), { DISPLAY: ':0' })
  assert.deepEqual(graphicalEnv({ WAYLAND_DISPLAY: 'wayland-0', DBUS_SESSION_BUS_ADDRESS: 'b' }), { WAYLAND_DISPLAY: 'wayland-0', DBUS_SESSION_BUS_ADDRESS: 'b' })
})

test('lee el entorno del gestor de systemd', () => {
  assert.deepEqual(parseEnvLines('DISPLAY=:0\nXAUTHORITY=/h/.Xauthority\nRARO\nA=b=c\n'), { DISPLAY: ':0', XAUTHORITY: '/h/.Xauthority', A: 'b=c' })
})

test('fuera del binario, o en macOS, no se lanza ningún icono', () => {
  assert.equal(startTray({ sea: false, platform: 'linux', env: { DISPLAY: ':0' } }), null)
  assert.equal(startTray({ sea: true, platform: 'darwin', env: {} }), null)
})
