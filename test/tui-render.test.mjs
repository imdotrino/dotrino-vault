/**
 * Render headless de la TUI: dibuja cada pantalla en muchos estados (incluidos
 * vacíos/nulos, modo entrada, confirmación y emparejamiento) con un `term` falso.
 * No prueba la interacción; prueba que el dibujo NUNCA lanza y respeta el alto y
 * el ancho del terminal (que es donde se rompen las TUIs).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { makeTheme, widthOf, trunc } from '../src/tui/term.js'
import { __test as V } from '../src/tui/app.js'
import { dict } from '../src/tui/i18n.js'
import { encodeInvite, inviteUrl } from '../lib/src/invite.js'
import { joinInvite } from '../src/vaultControl.js'

function fakeTerm (cols = 80, rows = 24) {
  let last = []
  return {
    t: makeTheme(), // sin TTY => sin color (texto plano)
    size: () => ({ cols, rows }),
    // Reproduce el recorte del term real (única fuente de recorte, term.js).
    render: (lines) => { last = lines.map((l) => trunc(l ?? '', cols)) },
    get last () { return last }
  }
}

function baseState (over = {}) {
  return {
    screen: 'profiles',
    sel: { profiles: 0, devices: 0, secrets: 0, caps: 0, devvars: 0 },
    me: null,
    scroll: {},
    profiles: { current: 'p1', profiles: [{ id: 'p1', name: 'Perfil 1', protected: false, locked: false, current: true, fingerprint: 'fp1' }] },
    devices: { issued: [], revoked: [] },
    secrets: { ns: {}, dev: [] },
    pending: null,
    pairing: null,
    state: { version: 'test' },
    daemonUp: true,
    busy: null,
    flash: null,
    input: null,
    confirm: null,
    ...over
  }
}

function assertClean (term, cols, rows) {
  const lines = term.last
  assert.equal(lines.length, rows, 'devuelve exactamente `rows` líneas')
  for (const l of lines) assert.ok(widthOf(l) <= cols, `línea no excede ${cols}: ${JSON.stringify(l)}`)
  // Las barras (header/ayuda) ocupan TODO el ancho.
  assert.equal(widthOf(lines[0]), cols, 'header bar llena el ancho')
  assert.equal(widthOf(lines[rows - 1]), cols, 'help bar llena el ancho')
}

test('render de todas las pantallas no lanza y respeta el tamaño', () => {
  for (const [cols, rows] of [[80, 24], [40, 12], [120, 40], [30, 10]]) {
    for (const screen of ['profiles', 'devices', 'secrets', 'pairing']) {
      const term = fakeTerm(cols, rows)
      const st = baseState({ screen })
      if (screen === 'pairing') st.pairing = { url: 'https://vault.dotrino.com/dispositivos#vault=AAAA', payload: '{"v":2,"token":"tok"}', b64: 'AAAA', expiresAt: Date.now() + 200000 }
      V.render(term, st)
      assertClean(term, cols, rows)
    }
  }
})

test('render con datos ricos + modos (input/confirm/flash/busy)', () => {
  const rich = {
    profiles: {
      current: 'p2',
      profiles: [
        { id: 'p1', name: 'Personal', protected: true, locked: true, current: false, fingerprint: 'aaaa1111' },
        { id: 'p2', name: 'Trabajo', protected: true, locked: false, current: true, fingerprint: 'bbbb2222' },
        { id: 'p3', name: '', protected: false, locked: false, current: false, fingerprint: 'cccc3333' }
      ]
    },
    devices: {
      issued: [
        { deviceId: 'AB12-CD34', label: 'móvil 🔒', scope: ['vault:sign', 'vault:read', 'vault:store'], exp: Date.now() + 8.64e7, nonce: 'n1' },
        { deviceId: 'EF56-7890', label: '', scope: ['vault:secrets:proxy'], exp: null, nonce: 'n2' }
      ],
      revoked: [{ nonce: 'n0' }]
    },
    secrets: {
      ns: {
        proxy: [{ key: 'TURN_KEY_ID', public: false }, { key: 'TURN_SECRET', public: false }],
        geo: [{ key: 'API_TOKEN', public: true }]
      },
      dev: [{ pub: 'PUB2', id: 'EF56-7890', label: '', cn: 'proxy', orphan: false, keys: [{ key: 'PORT', public: true }, { key: 'PUBLIC_URL', public: false }] }]
    }
  }
  const modes = [
    { screen: 'profiles', ...rich },
    { screen: 'devices', ...rich, pending: { deviceId: 'ZZ99-YY88' } },
    { screen: 'secrets', ...rich },
    { screen: 'me', ...rich },
    { screen: 'caps', ...rich },
    { screen: 'caps', ...rich, capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' }, members: [{ pub: 'PUB1', id: 'AB12-CD34', label: 'móvil', caps: ['sign', 'read'] }] },
    // Variables de UN aparato: con ellas, sin ellas, y sin aparato elegido.
    { screen: 'devvars', ...rich, varsFor: { pub: 'PUB2', deviceId: 'EF56-7890', label: 'proxy de casa', cn: 'proxy' } },
    { screen: 'devvars', ...rich, varsFor: { pub: 'PUB-SIN-VARS', deviceId: 'AB12-CD34', label: '', cn: 'geo' } },
    { screen: 'devvars', ...rich },
    { screen: 'me', ...rich, me: null },
    { screen: 'me', ...rich, me: undefined },
    { screen: 'secrets', ...rich, input: { label: 'Valor', value: 'topsecret', mask: true, hint: 'no se muestra' } },
    { screen: 'devices', ...rich, confirm: { text: '¿Revocar AB12-CD34?' } },
    { screen: 'profiles', ...rich, flash: { text: 'Guardado', kind: 'ok', at: Date.now() } },
    { screen: 'secrets', ...rich, flash: { text: 'Error grave', kind: 'danger', at: Date.now() } },
    { screen: 'profiles', ...rich, busy: 'Cargando…' }
  ]
  for (const over of modes) {
    const term = fakeTerm(80, 24)
    V.render(term, baseState(over))
    assertClean(term, 80, 24)
  }
})

test('terminal muy pequeño: no lanza y no desborda', () => {
  for (const [cols, rows] of [[20, 6], [10, 4], [80, 8]]) {
    const term = fakeTerm(cols, rows)
    V.render(term, baseState({ screen: 'profiles' }))
    assert.ok(term.last.length <= Math.max(rows, 2))
    for (const l of term.last) assert.ok(widthOf(l) <= cols)
  }
})

test('render sin datos cargados todavía (todo null)', () => {
  const term = fakeTerm(80, 24)
  const st = baseState({ profiles: null, devices: null, secrets: null })
  for (const screen of ['profiles', 'devices', 'secrets']) {
    st.screen = screen
    V.render(term, st)
    assertClean(term, 80, 24)
  }
})

test('en inglés: todas las pantallas dibujan igual de bien', () => {
  for (const [cols, rows] of [[80, 24], [40, 12], [120, 40]]) {
    for (const screen of ['profiles', 'devices', 'secrets', 'pairing']) {
      const term = fakeTerm(cols, rows)
      const st = baseState({ screen, lang: 'en' })
      if (screen === 'pairing') st.pairing = { url: 'https://vault.dotrino.com/dispositivos#vault=AAAA', payload: '{"v":2,"token":"tok"}', b64: 'AAAA', expiresAt: Date.now() + 200000, profileName: 'Work' }
      V.render(term, st)
      assertClean(term, cols, rows)
    }
  }
})

test('el idioma cambia el texto (pestañas, título y ayuda), no el tamaño', () => {
  const term = fakeTerm(100, 24)
  V.render(term, baseState({ screen: 'devices', lang: 'en' }))
  assert.match(term.last[3], /Devices/)
  assert.match(term.last[3], /Scopes & variables/)
  assert.match(term.last[23], /q quit/)

  V.render(term, baseState({ screen: 'profiles', lang: 'en' }))
  assert.match(term.last[3], /Vaults/)
  assert.match(term.last[1], /Active vault/)

  V.render(term, baseState({ screen: 'profiles', lang: 'es' }))
  assert.match(term.last[3], /Bóvedas/)
  assert.match(term.last[23], /q salir/)
})

test('la barra de ayuda se reparte en varias líneas y no pierde ninguna tecla', () => {
  // Antes, en 80 columnas, Bóvedas recortaba la ayuda por el medio y la mitad de las teclas
  // no existían en pantalla. Ahora tienen que estar TODAS, en las líneas que hagan falta.
  for (const lang of ['es', 'en']) {
    const segs = dict(lang).helpProfiles
    for (const cols of [120, 80, 60, 40]) {
      const term = fakeTerm(cols, 24)
      V.render(term, baseState({ screen: 'profiles', lang }))
      const n = V.wrapHelp(segs, cols).length
      const block = term.last.slice(24 - n)
      for (const l of block) assert.equal(widthOf(l), cols, `cada línea de ayuda llena el ancho (${cols})`)
      const text = block.join('\n')
      for (const seg of segs) assert.ok(text.includes(seg), `falta «${seg}» en ${cols} cols (${lang}):\n${text}`)
      assert.match(term.last[23], /q (salir|quit)/, 'la salida sigue en la última fila')
      // La línea de estado va justo encima, y el contenido no se pisa con la ayuda.
      assert.ok(!/·/.test(term.last[24 - n - 1]), 'la fila de estado no es ayuda')
    }
  }
})

test('en un terminal bajo, la ayuda no se come el contenido y conserva idioma y salida', () => {
  for (const lang of ['es', 'en']) {
    const term = fakeTerm(40, 10)
    V.render(term, baseState({ screen: 'profiles', lang }))
    const last = term.last[9]
    assert.ok(/ l /.test(last) || /·\s*l /.test(last), `falta el idioma: ${last}`)
    assert.match(last, /q (salir|quit)/)
  }
})

test('wrapHelp: segmentos enteros, ancho respetado y tope de líneas', () => {
  const segs = ['↑↓', 'aaaa uno', 'bbbb dos', 'cccc tres', 'dddd cuatro', 'l English', 'q salir']
  assert.deepEqual(V.wrapHelp(segs, 200), [segs.join(' · ')], 'si cabe, una sola línea')
  const lines = V.wrapHelp(segs, 30)
  assert.ok(lines.length > 1)
  for (const l of lines) assert.ok(widthOf(l) + 1 <= 30, `no cabe: ${l}`)
  assert.deepEqual(lines.join(' · ').split(' · '), segs, 'ningún segmento se parte ni se pierde')
  const capped = V.wrapHelp(segs, 30, 2)
  assert.equal(capped.length, 2)
  assert.ok(capped[1].includes('l English') && capped[1].includes('q salir'), 'con tope, la última conserva la cola')
  assert.deepEqual(V.wrapHelp([], 40), [''], 'sin segmentos, una línea vacía')
})

test('fitHelp respeta el ancho y conserva la cola', () => {
  const segs = ['↑↓', 'aaaa uno', 'bbbb dos', 'cccc tres', 'dddd cuatro', 'l English', 'q salir']
  assert.equal(V.fitHelp(segs, 200), segs.join(' · '))
  for (const cols of [80, 40, 30, 20]) {
    const out = V.fitHelp(segs, cols)
    assert.ok(out.includes('l English') && out.includes('q salir'), `cola perdida en ${cols}: ${out}`)
    if (cols >= 30) assert.ok(widthOf(out) + 1 <= cols, `no cabe en ${cols}: ${out}`)
  }
})

test('antes del QR, el vault PREGUNTA a qué cuenta entra el dispositivo', () => {
  const t = makeTheme()
  for (const [lang, aqui, nueva, servicio] of [
    ['es', /Entrar a esta cuenta: Perfil 1/, /Estrenar una cuenta nueva/, /Conectar un servicio/],
    ['en', /Join this account: Perfil 1/, /Start a new account/, /Connect a service/]
  ]) {
    const rows = V.pairModeRows(baseState({ screen: 'pairmode', lang }), t)
    const options = rows.filter((r) => r.sel)
    assert.equal(options.length, 3, 'hoy se puede responder de tres formas')
    assert.deepEqual(options.map((r) => r.meta.mode), ['here', 'new', 'service'])
    assert.match(rows.map((r) => r.text).join('\n'), aqui)
    assert.match(rows.map((r) => r.text).join('\n'), nueva)
    // Un SERVICIO se emparejaba solo por la línea de comandos (`pair --service <ns>`):
    // la TUI te dejaba a medias y había que salirse a la terminal a terminar.
    assert.match(rows.map((r) => r.text).join('\n'), servicio)
    // La tercera (adoptar la cuenta del dispositivo) se nombra pero NO se puede elegir.
    assert.match(rows.map((r) => r.text).join('\n'), lang === 'es' ? /Adoptar la cuenta que trae/ : /Adopt the account the device brings/)
    assert.ok(!options.some((r) => r.meta.mode === 'adopt'))
  }

  // Y se dibuja entera, en los dos idiomas y en terminales chicos.
  for (const lang of ['es', 'en']) {
    for (const [cols, rows] of [[80, 24], [40, 12]]) {
      const term = fakeTerm(cols, rows)
      V.render(term, baseState({ screen: 'pairmode', lang }))
      assertClean(term, cols, rows)
    }
  }
})

test('la pantalla de emparejar dice DE QUÉ CUENTA sale el QR', () => {
  const t = makeTheme()
  const st = baseState({ screen: 'pairing' })
  st.pairing = { url: 'https://vault.dotrino.com/dispositivos#vault=AAAA', payload: '{"v":2}', b64: 'AAAA', expiresAt: Date.now() + 200000, profile: 'p9', profileName: 'Trabajo' }
  assert.match(V.pairingBody(st, t, 80, 20)[0], /Cuenta que se comparte: Trabajo/)

  // Sin nombre en el pair.json, cae al de la bóveda activa (nunca queda vacío).
  st.pairing.profileName = ''
  assert.match(V.pairingBody(st, t, 80, 20)[0], /Cuenta que se comparte: Perfil 1/)

  st.lang = 'en'
  assert.match(V.pairingBody(st, t, 80, 20)[0], /Account being shared/)
})

test('un QR de SERVICIO lo dice, y el de un aparato normal no inventa un servicio', () => {
  const t = makeTheme()
  const st = baseState({ screen: 'pairing' })
  st.pairing = { url: 'https://vault.dotrino.com/d#v=AAAA', payload: '{"v":2}', b64: 'AAAA', expiresAt: Date.now() + 200000 }
  assert.ok(!V.pairingBody(st, t, 80, 20).some((l) => /SERVICIO/.test(l)), 'un aparato normal no lleva ese aviso')

  // Con servicio: se dice ANTES del QR qué papel se está entregando (no firma, no ve
  // el contenido, solo lee las variables de su ns).
  st.pairing.service = 'proxy'
  assert.match(V.pairingBody(st, t, 80, 20)[1], /SERVICIO «proxy»/)
  st.lang = 'en'
  assert.match(V.pairingBody(st, t, 80, 20)[1], /SERVICE “proxy”/)
})

test('el QR se dibuja cuando cabe de ancho, y el código pegable es base64', () => {
  const t = makeTheme()
  const st = baseState({ screen: 'pairing' })
  st.pairing = { url: 'https://vault.dotrino.com/d#v=AAAA', payload: '{"v":2}', b64: 'eyJ2IjoyfQ', expiresAt: Date.now() + 200000 }
  const body = V.pairingBody(st, t, 80, 20)
  const text = body.join('\n')
  // El QR debe aparecer (líneas con escapes ANSI de bloques Unicode).
  assert.match(text, /\x1b\[[0-9;]*m▀/)
  // El código pegable es el base64, no el JSON crudo.
  assert.match(text, /eyJ2IjoyfQ/)
  assert.doesNotMatch(text, /"v":2/)
})

/**
 * El QR de un emparejamiento REAL tiene que caber en una terminal normal. Es la
 * razón de ser del formato compacto: con el JSON de antes salía de 69 módulos
 * (77×39 con la zona de silencio) y no había ventana que lo mostrara entero.
 */
test('el QR de una invitación real cabe en una terminal normal', async () => {
  const { inviteUrl } = await import('../lib/src/invite.js')
  const { qrToString } = await import('../src/qr.js')
  const par = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const hex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, '0')).join('')
  const qr = {
    v: 2,
    iss: JSON.stringify(await crypto.subtle.exportKey('jwk', par.publicKey)),
    proxy: 'wss://proxy.dotrino.com',
    token: hex(12),
    sn: hex(12),
    m: 'join',
    acct: 'Perfil 1'
  }
  const lines = qrToString(inviteUrl(qr)).replace(/\n$/, '').split('\n')
  const width = Math.max(...lines.map((l) => l.replace(/\x1b\[[0-9;]*m/g, '').length))
  assert.ok(width <= 53, `el QR mide ${width} columnas`)
  assert.ok(lines.length <= 27, `el QR mide ${lines.length} filas`)

  // Y se dibuja de verdad en la pantalla de emparejar de una terminal de 80 columnas.
  const st = baseState({ screen: 'pairing' })
  st.pairing = { url: inviteUrl(qr), b64: 'x', payload: '{}', expiresAt: Date.now() + 200000 }
  const text = V.pairingBody(st, makeTheme(), 80, 40).join('\n')
  assert.match(text, /\x1b\[[0-9;]*m▀/)
})

test('scrollBody desplaza líneas planas sin perder el ancho', () => {
  const lines = ['a', 'b', 'c', 'd', 'e']
  const ref = { value: 0 }
  assert.deepEqual(V.scrollBody(lines, 3, ref), ['a', 'b', 'c'])
  ref.value = 2
  assert.deepEqual(V.scrollBody(lines, 3, ref), ['c', 'd', 'e'])
  ref.value = 10
  assert.deepEqual(V.scrollBody(lines, 3, ref), ['c', 'd', 'e'])
  assert.equal(ref.value, 2)
})

test('Dispositivos y Scopes muestran la barra de pestañas; Bóvedas no', () => {
  const term = fakeTerm(80, 24)
  V.render(term, baseState({ screen: 'devices' }))
  const devicesLine3 = term.last[3]
  assert.match(devicesLine3, /Dispositivos/)
  assert.match(devicesLine3, /Scopes y variables/)
  // Cómo se cambia: con la palabra si cabe, y si no (seis pestañas en 80 columnas) las flechas.
  assert.match(devicesLine3, /cambiar|←→/)

  V.render(term, baseState({ screen: 'secrets' }))
  assert.match(term.last[3], /Dispositivos/)
  assert.match(term.last[3], /Scopes y variables/)

  V.render(term, baseState({ screen: 'profiles' }))
  assert.match(term.last[3], /Bóvedas/)
  assert.doesNotMatch(term.last[3], /cambiar/)
})


test('DOS SITIOS: el scope en su pestaña, el aparato en la suya (y una apunta a la otra)', () => {
  const term = fakeTerm(100, 24)
  const secrets = {
    ns: { proxy: [{ key: 'TURN_KEY_ID', public: false }] },
    dev: [{ pub: 'PUB2', id: 'EF56-7890', label: '', cn: 'proxy', orphan: false, keys: [{ key: 'PORT', public: true }] }]
  }

  // La pestaña de scopes lista lo COMPARTIDO y no repite lo del aparato: dice dónde está.
  V.render(term, baseState({ screen: 'secrets', secrets }))
  const scopes = term.last.join('\n')
  assert.match(scopes, /TURN_KEY_ID/)
  assert.doesNotMatch(scopes, /PORT/, 'lo del aparato no se duplica aquí')
  assert.match(scopes, /Dispositivos \(tecla e\)/, 'y se dice dónde se pone')

  // La del aparato lista lo suyo, con el servicio que es (dato, no explicación).
  V.render(term, baseState({
    screen: 'devvars',
    secrets,
    varsFor: { pub: 'PUB2', deviceId: 'EF56-7890', label: 'proxy de casa', cn: 'proxy' }
  }))
  const vars = term.last.join('\n')
  assert.match(vars, /EF56-7890/)
  assert.match(vars, /PORT/)
  assert.match(vars, /proxy/)
  assert.doesNotMatch(vars, /TURN_KEY_ID/, 'ni la de scope se cuela aquí')
})

test('la lista de dispositivos avisa cuántas variables propias tiene cada uno', () => {
  const term = fakeTerm(110, 24)
  V.render(term, baseState({
    screen: 'devices',
    members: [{ pub: 'PUB2', id: 'EF56-7890', label: 'proxy de casa', caps: [], cn: 'proxy' }],
    devices: { issued: [{ sub: 'PUB2', deviceId: 'EF56-7890', label: 'proxy de casa', scope: ['vault:secrets:proxy'], exp: Date.now() + 8.64e7, nonce: 'n2' }], revoked: [] },
    secrets: { ns: {}, dev: [{ pub: 'PUB2', id: 'EF56-7890', label: '', cn: 'proxy', orphan: false, keys: [{ key: 'PORT', public: false }, { key: 'PUBLIC_URL', public: false }] }] }
  }))
  assert.match(term.last.join('\n'), /vars:2/)
})

test('arrancar con la bóveda activa CERRADA: se carga la lista y no se pide su contenido', async () => {
  // La regresión, en la función donde ocurrió. Antes se pedía el volcado de la activa
  // ANTES que la lista: la petición fallaba con «bloqueada», se salía por el error, y
  // `st.profiles` se quedaba en null → pantalla de entrada vacía.
  const vaults = {
    current: 'p1',
    profiles: [
      { id: 'p1', name: 'Dotrino', protected: true, locked: true, current: true, fingerprint: 'fp1' },
      { id: 'p2', name: 'Trabajo', protected: false, locked: false, current: false, fingerprint: 'fp2' }
    ]
  }
  let askedForContent = false
  const api = {
    listProfiles: async () => vaults,
    snapshot: async () => { askedForContent = true; throw Object.assign(new Error('profile locked'), { code: 'PROFILE_LOCKED' }) },
    deviceIdOf: async () => 'AB12-CD34'
  }
  const st = baseState({ profiles: null, devices: { issued: [{ deviceId: 'VIEJO' }], revoked: [] }, secrets: { ns: { viejo: [] }, dev: [] } })

  await V.refreshAll(fakeTerm(80, 24), st, api)

  assert.deepEqual(st.profiles, vaults, 'la lista de bóvedas se carga igual')
  assert.equal(askedForContent, false, 'y ni se pide lo de la cerrada')
  assert.equal(st.devices, null, 'lo que hubiera cargado se suelta, no se queda en pantalla')
  assert.equal(st.secrets, null)
  assert.equal(st.flash, null, 'mirar una bóveda cerrada desde fuera no es un error')

  // Abierta, todo lo demás sigue igual que siempre.
  vaults.profiles[0].locked = false
  api.snapshot = async () => ({
    profiles: vaults,
    devices: { issued: [{ sub: 'PUB1', nonce: 'n1' }], revoked: [] },
    secrets: { ns: { proxy: [{ key: 'K', public: false }] }, dev: [] },
    record: { members: [{ pub: 'PUB1', id: 'AB12-CD34', caps: ['sign'] }] }
  })
  await V.refreshAll(fakeTerm(80, 24), st, api)
  assert.equal(st.devices.issued.length, 1)
  assert.deepEqual(st.secrets.ns.proxy, [{ key: 'K', public: false }])
  assert.equal(st.members.length, 1)
})

test('una bóveda CERRADA no te deja fuera del vault: la lista se sigue viendo', () => {
  // El candado es POR BÓVEDA. Que la activa esté cerrada no puede vaciar la pantalla de
  // entrada: si no, una contraseña te deja fuera del vault entero y sin forma de entrar a
  // las otras. (Era exactamente el fallo: se pedía el volcado de la activa ANTES que la
  // lista, y al fallar se salía sin llegar a guardarla.)
  const term = fakeTerm(90, 24)
  const st = baseState({
    screen: 'profiles',
    profiles: {
      current: 'p1',
      profiles: [
        { id: 'p1', name: 'Dotrino', protected: true, locked: true, current: true, fingerprint: 'fp1' },
        { id: 'p2', name: 'Trabajo', protected: false, locked: false, current: false, fingerprint: 'fp2' }
      ]
    },
    devices: null,
    secrets: null,
    members: []
  })

  assert.equal(V.activeLocked(st), true, 'se sabe que la activa está cerrada…')
  V.render(term, st)
  const out = term.last.join('\n')
  assert.match(out, /Dotrino/, '…y aun así sale en la lista')
  assert.match(out, /Trabajo/, 'y las demás también, para poder entrar a ellas')
  assert.match(out, /🔒/, 'con su candado a la vista')

  // Sin contraseña, o abierta, no hay candado que valga.
  st.profiles.profiles[0].locked = false
  assert.equal(V.activeLocked(st), false)
  st.profiles.profiles[0].protected = false
  assert.equal(V.activeLocked(st), false)
})

test('Perfil: muestra lo que sincronizó el aparato, y NUNCA los bytes de la foto', () => {
  const t = makeTheme()
  const me = {
    nickname: 'Seyacat',
    avatar: { type: 'image/jpeg', bytes: 8000 },
    nombres: 'Santiago',
    email: 'sandrade@dotrino.com',
    telefono: '0999', telefonoVisible: false,
    links: [{ id: '1', type: 'github', value: 'seyacat', visible: true }],
    updatedAt: Date.now()
  }
  const text = V.meRows(baseState({ screen: 'me', me }), t).map((r) => r.text).join('\n')
  assert.match(text, /Seyacat/)
  assert.match(text, /image\/jpeg/)
  assert.match(text, /7\.8 KB/, 'el tamaño en KB, no en bytes crudos')
  assert.match(text, /sandrade@dotrino\.com/)
  assert.match(text, /0999/)
  assert.match(text, /oculto/, 'lo que el usuario marcó como oculto se dice')
  assert.match(text, /github/)
  assert.ok(!text.includes('base64'), 'la foto se resume, no se vuelca')
})

test('Perfil vacío: lo dice y explica qué hacer, sin reventar', () => {
  const t = makeTheme()
  for (const me of [null, undefined]) {
    const text = V.meRows(baseState({ screen: 'me', me }), t).map((r) => r.text).join('\n')
    assert.ok(text.length > 0, 'siempre dibuja algo')
  }
  const empty = V.meRows(baseState({ screen: 'me', me: null }), t).map((r) => r.text).join('\n')
  assert.match(empty, /perfil/i)
})


test('Permisos: TODOS los del acta, en cristiano, con su marca — y admin destacado', () => {
  const t = makeTheme()
  const st = baseState({
    screen: 'caps',
    capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' },
    members: [{ pub: 'PUB1', id: 'AB12-CD34', label: 'móvil', caps: ['sign', 'read'] }]
  })
  const text = V.capsRows(st, t).map((r) => r.text).join('\n')
  assert.match(text, /AB12-CD34/)
  // EL TÍTULO ES EL NOMBRE DEL PERMISO, y es la palabra que se teclea en `caps <ID> +…`
  // (dueño, 2026-09-03: «deben decir siempre lo que SON»). Describirlo en su lugar dejaba
  // una lista donde no se sabía qué permiso era cuál ni cómo nombrarlo fuera de aquí.
  assert.match(text, /\[x\] +sign$/m, 'lo que tiene va marcado')
  assert.match(text, /\[ \] +admin$/m, 'lo que no tiene, sin marcar')
  assert.match(text, /sin venir aquí/, 'y debajo, el detalle')
  // Nada de argot: la pantalla la lee alguien que no sabe qué es un scope (§9.1).
  assert.ok(!/vault:|scope|cert/i.test(text), 'sin jerga: ' + text)
  // Y la palabra tiene que servir en la CLI: si el título dejara de coincidir con lo que
  // acepta `caps`, la pantalla explicaría un permiso que después no se puede conceder.
  const ctl = fs.readFileSync(new URL('../src/ctl.js', import.meta.url), 'utf8')
  for (const palabra of ['sign', 'store', 'read', 'admin', 'approve', 'passwords',
    'terminal', 'desktop', 'sealer', 'unattended', 'replica']) {
    assert.match(text, new RegExp('^ \\[[x ]\\] +' + palabra + '$', 'm'),
      'la pantalla nombra «' + palabra + '»')
    assert.match(ctl, new RegExp('[{,\\s]' + palabra + ':'),
      '`caps <ID> +' + palabra + '` tiene que existir')
  }
  // Se puede elegir cada permiso, y están LOS NUEVE que el acta reconoce (`passkeys` entró
  // con identity 0.100.0 y se fusionó en `passwords` con la 0.118.0). Eran cinco:
  // `aprueba` y `sella` solo se podían dar por la CLI y no se veían aquí, que es la
  // pantalla que se llama «permisos»; `desatendido` era peor —una marca local de la
  // bóveda, invisible aquí y con el sentido invertido—; `replica` entró el 2026-09-02, y
  // `terminal` y `desktop` el 2026-11-16 (identity 0.139.0); `transport` fue permiso del
  // 2026-12-06 al 07 y salió (su cajón va a todo aparato). Si el acta gana o pierde uno, esto
  // se pone rojo a propósito.
  assert.equal(V.capsRows(st, t).filter((r) => r.meta?.cap).length, 11)
  assert.match(text, /Solo sirve en otra BÓVEDA/, 'de `sella` se dice dónde significa algo')
  // El que decide si un servidor se lleva tus claves solo. Verlo APAGADO es media
  // explicación: dice que hoy te lo pregunta.
  assert.match(text, /sin preguntarte/, 'y de `desatendido`, qué significa tenerlo encendido')
})

/**
 * EL DISPOSITIVO FANTASMA, en la pantalla del PC.
 *
 * La lista sale del ACTA, no de los certificados. Un miembro al que le retiraron el papel
 * pero no lo sacaron del acta no aparecía aquí —solo en la del navegador—, así que desde el
 * PC no se veía que existiera y no había forma de quitarlo salvo adivinar su ID para el
 * `revoke` de la línea de comandos.
 */
test('Dispositivos: un miembro SIN certificado sale igual, marcado, y se puede quitar', () => {
  const t = makeTheme()
  const members = [
    { pub: 'PUB-MASTER', id: '6729-403E', label: '', isMaster: true, caps: ['sign'] },
    { pub: 'PUB-GHOST', id: '9E32-02BC', label: 'Mac1', caps: ['sign', 'read'] },
    { pub: 'PUB-OK', id: 'C8AA-7DCF', label: 'Mac1', caps: ['sign', 'read'] }
  ]
  const st = baseState({
    screen: 'devices',
    members,
    devices: {
      issued: [{ sub: 'PUB-OK', deviceId: 'C8AA-7DCF', label: 'Mac1', scope: ['vault:sign'], exp: Date.now() + 8.64e7, nonce: 'n1' }],
      revoked: [{ nonce: 'n0' }]
    }
  })
  const rows = V.deviceRows(st, t)
  const text = rows.map((r) => r.text).join('\n')

  assert.match(text, /9E32-02BC/, 'el fantasma se ve')
  assert.match(text, /SIN ACCESO/, 'y se dice que no puede entrar')
  assert.match(text, /C8AA-7DCF/, 'el que sí tiene papel también')

  // Y se puede seleccionar para quitarlo: sin `sub` la tecla de quitar no hace nada.
  const ghost = rows.find((r) => r.sel && r.meta?.deviceId === '9E32-02BC')
  assert.ok(ghost, 'la fila es seleccionable')
  assert.equal(ghost.meta.sub, 'PUB-GHOST', 'y lleva la llave, que es por lo que se quita')

  // El master es la bóveda: ni «sin acceso» (no necesita papel) ni quitable.
  const master = rows.find((r) => r.meta?.deviceId === '6729-403E')
  assert.equal(master.meta.noAccess, false)
  assert.equal(master.meta.isMaster, true)
})

test('Dispositivos: sin acta todavía, se cae a los certificados y no se queda en blanco', () => {
  const t = makeTheme()
  const st = baseState({
    screen: 'devices',
    members: [],
    devices: { issued: [{ sub: 'PUB-OK', deviceId: 'C8AA-7DCF', label: 'Mac1', scope: ['vault:sign'], exp: null, nonce: 'n1' }], revoked: [] }
  })
  assert.match(V.deviceRows(st, t).map((r) => r.text).join('\n'), /C8AA-7DCF/)
})

test('Permisos de un aparato que ya no está en el acta: lo dice y no revienta', () => {
  const t = makeTheme()
  const st = baseState({ screen: 'caps', capsFor: { pub: 'FUERA', deviceId: 'ZZ99-YY88' }, members: [] })
  assert.ok(V.capsRows(st, t).map((r) => r.text).join('').length > 0)
})

test('la contraseña vale para TODA la sesión: si el daemon pierde el candado, no se vuelve a pedir', async () => {
  // La regresión: el estado «abierta» vive en la MEMORIA DEL DAEMON, así que un
  // `systemctl restart` (o una petición perdida) la dejaba cerrada otra vez a mitad de
  // sesión y la TUI volvía a pedir la contraseña. Tecleada una vez, vale hasta el
  // candado (`k`) o hasta salir.
  const vault = { id: 'p1', name: 'Dotrino', protected: true, locked: true, current: true, fingerprint: 'fp1' }
  const list = { current: 'p1', profiles: [vault] }
  let unlocks = 0
  const api = {
    listProfiles: async () => list,
    unlockProfile: async (id, pwd) => {
      unlocks++
      if (pwd !== 'buena') throw Object.assign(new Error('wrong password'), { code: 'WRONG_PASSWORD' })
      vault.locked = false
      return list
    }
  }
  const st = baseState({ profiles: list, unlockedHere: new Set(), sessionPwd: new Map() })
  const term = fakeTerm(90, 24)

  // 1) La primera vez SÍ se pide: queda el campo abierto esperando.
  let entries = 0
  await V.ensureUnlocked(term, st, vault, () => { entries++ }, null, api)
  assert.ok(st.input, 'la primera vez pide la contraseña')
  assert.equal(entries, 0)
  await st.input.onSubmit('buena')
  assert.equal(entries, 1, 'con la contraseña buena, sigue adelante')
  assert.equal(st.sessionPwd.get('p1'), 'buena', 'y se la queda para esta sesión')
  assert.ok(st.unlockedHere.has('p1'), 'para volver a cerrarla al salir')

  // 2) El daemon pierde el candado (reinicio del servicio): vuelve a decir «cerrada».
  vault.locked = true
  st.input = null
  await V.ensureUnlocked(term, st, vault, () => { entries++ }, null, api)
  assert.equal(st.input, null, 'NO se vuelve a preguntar')
  assert.equal(entries, 2, 'se entra igual')
  assert.equal(vault.locked, false, 'porque se reabrió sola con la de la sesión')
  assert.equal(unlocks, 2)

  // 3) Si la contraseña guardada ya no vale, se pregunta (y se olvida la vieja).
  vault.locked = true
  st.sessionPwd.set('p1', 'vieja')
  await V.ensureUnlocked(term, st, vault, () => { entries++ }, null, api)
  assert.ok(st.input, 'vuelve a preguntar')
  assert.equal(st.sessionPwd.has('p1'), false, 'y no se queda con una que ya no sirve')
})

// --------------------------- bloqueo automático ------------------------------

test('cuando la bóveda se cierra sola, la TUI OLVIDA su contraseña y sale de su contenido', async () => {
  // La otra mitad del bloqueo automático. Sin esto la TUI se quedaba con la contraseña
  // en memoria y la reabría sola a la siguiente tecla (`reunlockSilently`): el candado
  // del daemon no habría cerrado nada, y la pantalla seguiría enseñando los aparatos y
  // los nombres de las variables de una bóveda ya cerrada.
  const cerrada = { id: 'p1', name: 'Perfil 1', protected: true, locked: true, current: true, fingerprint: 'fp1' }
  const api = { listProfiles: async () => ({ current: 'p1', profiles: [cerrada] }) }
  const st = baseState({
    screen: 'secrets',
    sessionPwd: new Map([['p1', 'frase-de-prueba-larga']]),
    unlockedHere: new Set(['p1']),
    devices: { issued: [{ sub: 'AAA' }], revoked: [] },
    secrets: { ns: { proxy: { TOKEN: null } }, dev: [] },
    // La foto del daemon dice que ya está cerrada (el plazo lo lleva él).
    state: { version: 'test', autoLockMs: 5 * 60 * 1000, current: 'p1', profiles: [cerrada] }
  })
  const term = fakeTerm(90, 24)

  assert.deepEqual(V.autoLockedIds(st), ['p1'])
  assert.equal(await V.forgetAutoLocked(term, st, api), true)

  assert.equal(st.sessionPwd.size, 0, 'la contraseña se olvida')
  assert.equal(st.unlockedHere.size, 0)
  assert.equal(st.screen, 'profiles', 'y se sale de lo que se estaba mirando')
  assert.equal(st.devices, null, 'sin dejar en pantalla lo de antes')
  assert.equal(st.secrets, null)
  assert.match(st.flash.text, /5 min/, 'se dice por qué, con el plazo')

  // Ya no hay nada que olvidar: no vuelve a avisar en cada vuelta del bucle.
  assert.equal(await V.forgetAutoLocked(term, st, api), false)
})

test('la TUI se despierta a tiempo para enterarse del cierre (y no antes)', () => {
  const abierta = { id: 'p1', protected: true, locked: false, current: true, until: Date.now() + 10000 }
  const st = baseState({ sessionPwd: new Map([['p1', 'x']]), unlockedHere: new Set(), state: { profiles: [abierta] } })
  const wake = V.autoLockWakeIn(st)
  assert.ok(wake > 10000 && wake < 13000, `despierta pasado el plazo, no antes: ${wake}`)

  // Sin nada abierto por esta sesión no hay por qué despertarse: el bucle se queda
  // dormido en la tecla, como siempre.
  st.sessionPwd = new Map()
  assert.equal(V.autoLockWakeIn(st), 0)
})

test('una bóveda que ESTA sesión no abrió no le hace olvidar nada', () => {
  // El candado es por bóveda: que se cierre la de trabajo no puede tocar a la personal.
  const otra = { id: 'p2', protected: true, locked: true, current: false }
  const st = baseState({
    sessionPwd: new Map([['p1', 'x']]),
    unlockedHere: new Set(['p1']),
    state: { profiles: [{ id: 'p1', protected: true, locked: false, current: true, until: Date.now() + 9000 }, otra] }
  })
  assert.deepEqual(V.autoLockedIds(st), [])
})

/**
 * CUÁNDO ENTRÓ CADA APARATO, en la lista.
 *
 * El dato venía en el acta y se perdía en `mergeMembersAndCerts`, así que la pantalla no
 * podía enseñarlo por mucho que se quisiera — se vio con tres aparatos y ninguna forma de
 * distinguirlos (dueño, 2026-08-31). Se prueban las dos mitades: que sobrevive al merge y
 * que sale pintado.
 */
test('la lista de aparatos dice desde cuándo está cada uno', () => {
  const t = makeTheme(false)
  const cuando = Date.parse('2026-08-31T12:00:00Z')
  const members = [
    { pub: 'PUB-A', id: 'AAAA-1111', label: 'CELX', caps: ['sign'], addedAt: cuando }
  ]
  const st = baseState({
    screen: 'devices',
    members,
    devices: { issued: [{ sub: 'PUB-A', deviceId: 'AAAA-1111', label: 'CELX', scope: ['vault:sign'], exp: Date.now() + 8.64e7, nonce: 'n1' }], revoked: [] }
  })

  const fusionado = V.mergeMembersAndCerts(members, st.devices.issued)
  assert.equal(fusionado[0].addedAt, cuando, 'el merge no puede tirarlo: era el fallo')

  assert.match(V.deviceRows(st, t).map((r) => r.text).join('\n'), /2026-08-31/,
    'y la fila lo enseña')
})

/**
 * TECLEAR ES USO. El candado se cierra a los 5 min de NO USARSE, pero «usar» solo contaba
 * cuando algo pedía al daemon: se podía estar media hora navegando esta pantalla y se
 * cerraba igual — o sea, 5 minutos desde que se ABRIÓ, que es lo contrario de lo que dice
 * el diseño (dueño, 2026-08-31).
 */
test('teclear estira el candado, y no una vez por tecla', () => {
  const tocados = []
  const api = { touchProfile: async (id) => { tocados.push(id); return {} } }
  const st = baseState({ state: { profiles: [{ id: 'P1', current: true, protected: true, locked: false }] } })

  V.resetToque()
  V.seguirAqui(st, api)
  V.seguirAqui(st, api)
  V.seguirAqui(st, api)
  assert.deepEqual(tocados, ['P1'], 'tres teclas seguidas avisan UNA vez: no un archivo por tecla')
})

/**
 * QUIETO NO ES USO. La pantalla de aparatos se despierta sola cada 800 ms (`tick`) y eso
 * contaba como tecla: la bóveda no se cerraba nunca con la TUI abierta y nadie delante
 * (dueño, 2026-11-11).
 */
test('el sondeo y el cambio de tamaño no estiran el candado', () => {
  assert.equal(V.isUse({ name: 'tick' }), false, 'el despertar del sondeo no es una persona')
  assert.equal(V.isUse({ name: 'resize' }), false, 'redimensionar tampoco')
  assert.equal(V.isUse({ name: 'char', ch: 'x' }), true)
  assert.equal(V.isUse({ name: 'down' }), true)
})

test('sin candado que estirar, no se molesta al daemon', () => {
  const tocados = []
  const api = { touchProfile: async (id) => { tocados.push(id); return {} } }

  V.resetToque()
  V.seguirAqui(baseState({ state: { profiles: [{ id: 'P1', current: true, protected: false, locked: false }] } }), api)
  assert.deepEqual(tocados, [], 'un perfil sin contraseña no tiene plazo que estirar')

  V.resetToque()
  V.seguirAqui(baseState({ state: { profiles: [{ id: 'P1', current: true, protected: true, locked: true }] } }), api)
  assert.deepEqual(tocados, [], 'y uno ya cerrado no se mantiene abierto tecleando')
})

/**
 * EL BORRADOR: se toca, se ve lo que cambia, y se firma UNA VEZ.
 *
 * Antes cada Enter sellaba un acta. Cambiar cuatro permisos eran cuatro actas, cuatro
 * avisos a todos los aparatos y cuatro renovaciones — y la cuenta pasaba por estados
 * intermedios que nadie quiso (un aparato con `admin` pero todavía sin `read`).
 */
test('Permisos: Enter mueve un BORRADOR y no firma nada', async () => {
  const t = makeTheme()
  const st = baseState({
    screen: 'caps',
    capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' },
    members: [{ pub: 'PUB1', id: 'AB12-CD34', label: 'móvil', caps: ['sign', 'read'] }]
  })
  const enter = { name: 'enter' }
  // Se marca «guarda» (que no tenía) y se desmarca «firma» (que sí).
  st.sel.caps = 1                                    // store
  await V.onKeyCaps({ t }, st, enter)
  st.sel.caps = 0                                    // sign
  await V.onKeyCaps({ t }, st, enter)

  assert.deepEqual([...st.capsDrafts.PUB1].sort(), ['read', 'store'], 'el borrador se movió')
  assert.deepEqual(st.members[0].caps, ['sign', 'read'], 'y el acta NO: no se firmó nada')

  const text = V.capsRows(st, t).map((r) => r.text).join('\n')
  assert.match(text, /\*/, 'lo que cambia va marcado')
  assert.match(text, /2 cambio\(s\) sin guardar/, 'y se dice cuántos, para no firmar a ciegas')
})

/**
 * EL BORRADOR ABARCA VARIOS APARATOS (dueño, 2026-09-26). Esc vuelve a la lista SIN tirar
 * lo marcado —así se pasa al siguiente aparato—, y G firma todos los aparatos en UNA acta.
 */
test('Permisos: Esc vuelve a la lista y el borrador se QUEDA; G guarda varios aparatos en una sola llamada', async () => {
  const t = makeTheme()
  const members = [
    { pub: 'PUB1', id: 'AB12-CD34', label: 'móvil', caps: ['sign'] },
    { pub: 'PUB2', id: 'EF56-7890', label: 'portátil', caps: ['sign'] }
  ]
  const st = baseState({ screen: 'caps', capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' }, members })
  st.sel.caps = 1                                    // store en el primero
  await V.onKeyCaps({ t }, st, { name: 'enter' })
  await V.onKeyCaps({ t }, st, { name: 'escape' })
  assert.equal(st.screen, 'devices', 'vuelve a la lista')
  assert.equal(st.confirm, null, 'sin preguntar: no se tira nada')
  assert.deepEqual(st.capsDrafts.PUB1.sort(), ['sign', 'store'], 'y lo marcado sigue ahí')

  // Segundo aparato.
  st.screen = 'caps'; st.capsFor = { pub: 'PUB2', deviceId: 'EF56-7890' }
  st.sel.caps = 2                                    // read en el segundo
  await V.onKeyCaps({ t }, st, { name: 'enter' })
  const texto = V.capsRows(st, t).map((r) => r.text).join('\n')
  assert.match(texto, /1 aparato\(s\) más/, 'se dice que hay cambios en otro aparato')
  assert.equal(V.draftChanges(st).length, 2, 'dos aparatos en el borrador')

  // Volver a dejar un aparato como estaba lo saca del borrador.
  await V.onKeyCaps({ t }, st, { name: 'enter' })
  assert.equal(V.draftChanges(st).length, 1)
  await V.onKeyCaps({ t }, st, { name: 'enter' })

  // La lista marca los dos y anuncia G.
  st.screen = 'devices'
  const lista = V.deviceRows(st, t).map((r) => r.text).join('\n')
  assert.match(lista, /2 aparato\(s\) con permisos sin guardar/)
})

test('Permisos: salir de la bóveda con cambios sin guardar PREGUNTA antes de tirarlos', async () => {
  const t = makeTheme()
  const st = baseState({
    screen: 'caps',
    capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' },
    members: [{ pub: 'PUB1', id: 'AB12-CD34', label: 'móvil', caps: ['sign'] }]
  })
  st.sel.caps = 1
  await V.onKeyCaps({ t }, st, { name: 'enter' })
  await V.onKeyCaps({ t }, st, { name: 'escape' })
  // F5 en la lista con borrador: se pregunta.
  await V.onKeyDevices({ t }, st, { name: 'f5' })
  assert.ok(st.confirm, 'se pregunta')
  assert.match(st.confirm.text, /Descartar/i)
})

/**
 * A UN SERVICIO SE LE ENSEÑA SU CAJÓN; a un aparato tuyo, no.
 *
 * `secrets` faltaba en esta pantalla y es EL permiso de un servicio — el que decide si
 * abre su cajón. No verlo hacía creer que no existe, exactamente lo mismo que pasaba con
 * `unattended` y con `sealer`. Y a un aparato sin `cn` no se le ofrece: no hay cajón que
 * abrir, el acta lo filtra, y una casilla que no hace nada es peor que ninguna.
 */
test('Permisos: el cajón de un servicio se DICE, no es una casilla', () => {
  const t = makeTheme()
  const servicio = baseState({
    screen: 'caps',
    capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' },
    members: [{ pub: 'PUB1', id: 'AB12-CD34', label: 'proxy1', cn: 'proxy', caps: [] }]
  })
  const filas = V.capsRows(servicio, t)
  const texto = filas.map((r) => r.text).join('\n')
  assert.match(texto, /abre el cajón «proxy» y ningún otro/, 'dice QUÉ cajón abre, y que no abre otro')
  assert.doesNotMatch(texto, /\[.\].*proxy/, 'pero no es algo que se marque')
  assert.equal(filas.filter((r) => r.meta?.cap).length, 11, 'los mismos once que cualquier aparato')
  assert.equal(filas.find((r) => r.meta?.cap === 'secrets'), undefined)
  // Y el cajón es una fila propia que se edita (dueño, 2026-10-28): servicio ↔ dispositivo.
  assert.equal(filas.filter((r) => r.meta?.drawer).length, 1)

  // Un aparato TUYO no tiene cajón, y la fila lo dice: es un dispositivo.
  const aparato = baseState({
    screen: 'caps',
    capsFor: { pub: 'PUB2', deviceId: 'EF56-7890' },
    members: [{ pub: 'PUB2', id: 'EF56-7890', label: 'teléfono', caps: ['sign'] }]
  })
  const suyas = V.capsRows(aparato, t)
  assert.equal(suyas.filter((r) => r.meta?.cap).length, 11)
  assert.match(suyas.map((r) => r.text).join('\n'), /sin cajón · es un dispositivo/)
})

/**
 * F5 TAMPOCO TIRA EL BORRADOR CALLANDO.
 *
 * Refrescar trae el acta otra vez y el borrador se queda sin con qué compararse, así que
 * hay que descartarlo — pero descartarlo sin decirlo es perder trabajo en silencio, que es
 * justo lo que Esc dejó de hacer. Se pregunta lo mismo, y por la misma razón.
 */
test('Permisos: F5 con cambios sin guardar PREGUNTA, igual que Esc', async () => {
  const t = makeTheme()
  const st = baseState({
    screen: 'caps',
    capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' },
    members: [{ pub: 'PUB1', id: 'AB12-CD34', label: 'móvil', caps: ['sign'] }]
  })
  st.sel.caps = 1
  await V.onKeyCaps({ t }, st, { name: 'enter' })
  const antes = [...st.capsDrafts.PUB1]
  await V.onKeyCaps({ t }, st, { name: 'f5' })
  assert.ok(st.confirm, 'se pregunta antes de refrescar')
  assert.match(st.confirm.text, /Descartar/i)
  assert.deepEqual([...st.capsDrafts.PUB1], antes, 'y el borrador sigue ahí hasta que contestes')
})

/**
 * PULSAR «r» ABRE EL CUADRO Y DEVUELVE EL CONTROL. Si no vuelve, la TUI está muerta.
 *
 * `onKeySecrets` se AWAITA desde el bucle de teclas, y ese bucle es el único que llama a
 * `onInputKey` — o sea, el único que puede llegar a ejecutar el `onSubmit` del cuadro.
 * Cuando el prompt devolvía una promesa que solo resolvía dentro de `onSubmit`, el bucle
 * se quedaba esperando a una tecla que él mismo tenía que leer: interbloqueo. Desde fuera
 * la TUI no respondía a NADA —tampoco a Esc ni a Ctrl-C, que se atienden en ese mismo
 * bucle— y la única salida era cerrar la terminal. Le pasó al dueño el 2026-09-05.
 *
 * El test es la carrera contra un reloj a propósito: lo que se comprueba no es qué pinta,
 * es que la llamada TERMINE.
 */
test('renombrar una variable no bloquea el bucle de teclas', async () => {
  const term = fakeTerm()
  const st = baseState({
    screen: 'secrets',
    secrets: { ns: { proxy: [{ key: 'TURN_KEY_ID', public: false }] }, dev: [] },
    // 0 es la fila del SCOPE (`key: null`, no se renombra); 1 es la variable.
    sel: { profiles: 0, devices: 0, secrets: 1, caps: 0, devvars: 0 }
  })
  const tarde = new Promise((_, no) => setTimeout(() => no(new Error('onKeySecrets no volvió: la TUI se queda congelada')), 2000))
  await Promise.race([V.onKeySecrets(term, st, { name: 'char', ch: 'r' }), tarde])

  // Y dejó el cuadro abierto, que es lo que la tecla tenía que hacer.
  assert.ok(st.input, 'se abrió el cuadro de entrada')
  assert.equal(st.input.value, 'TURN_KEY_ID', 'viene relleno con el nombre actual, para editarlo')

  // Y el cuadro se cierra solo con Esc, sin dejar nada colgado.
  await st.input.onCancel()
  assert.equal(st.input, null)
})

// ---------------------------------------------------------------------------
// Unirse a la cuenta de otra bóveda desde la TUI (`j` en Bóvedas)
// ---------------------------------------------------------------------------

const QR = { v: 2, sn: 'abcdef0123456789', conn: 'xy12ab', proxy: 'wss://proxy.dotrino.com' }

test('j: una invitación que no se entiende se dice ANTES de preguntar el nombre', async () => {
  const term = fakeTerm()
  const st = baseState()
  let started = false
  const api = { joinInvite, startJoin: async () => { started = true; return 'r1' } }
  V.promptJoin(term, st, api)
  st.input.value = 'esto no es una invitación'
  await st.input.onSubmit(st.input.value)
  assert.equal(st.input, null, 'no se pide el nombre')
  assert.equal(started, false, 'ni se le pide nada al daemon')
  assert.match(st.flash.text, /invitación no se entiende/)
})

test('j: vale el código suelto y la URL del QR, y lleva el nombre al daemon', async () => {
  for (const pegado of [encodeInvite(QR), inviteUrl(QR)]) {
    const term = fakeTerm()
    const st = baseState()
    let pedido = null
    const api = { joinInvite, startJoin: async (o) => { pedido = o; return 'r1' } }
    V.promptJoin(term, st, api)
    await st.input.onSubmit(pegado)
    assert.ok(st.input, 'la invitación vale: ahora pregunta el nombre')
    await st.input.onSubmit('  Cepi  ')
    assert.deepEqual(pedido, { invite: pegado, name: 'Cepi' })
    assert.equal(st.screen, 'join')
    assert.equal(st.join.id, 'r1')
    assert.equal(st.join.state, 'waiting')
  }
})

test('j: la pantalla enseña el código, termina en la cuenta nueva y avisa de la contraseña', async () => {
  const term = fakeTerm()
  const perfiles = { current: 'p2', profiles: [
    { id: 'p1', name: 'Perfil 1', protected: false, locked: false, current: false, fingerprint: 'fp1' },
    { id: 'p2', name: 'Cepi', protected: false, locked: false, current: true, fingerprint: 'fp2' }
  ] }
  let status = null
  const api = {
    joinStatus: (id) => (id === 'r1' ? status : null),
    listProfiles: async () => perfiles,
    snapshot: async () => ({ profiles: perfiles, devices: { issued: [], revoked: [] }, secrets: { ns: {}, dev: [] }, record: { members: [] } }),
    deviceIdOf: async () => 'AB12-CD34'
  }
  const st = baseState({ screen: 'join', join: { id: 'r1', startedAt: Date.now(), state: 'waiting', code: null } })
  const tick = { name: 'tick' }

  await V.onKeyJoin(term, st, tick, api)
  assert.match(V.joinBody(st, term.t, 80).join('\n'), /Conectando/)

  status = { req: 'r1', state: 'waiting', code: '482913' }
  await V.onKeyJoin(term, st, tick, api)
  const conCodigo = V.joinBody(st, term.t, 80).join('\n')
  assert.match(conCodigo, /482913/)
  assert.match(conCodigo, /OTRA bóveda/)
  V.render(term, st)
  assert.match(term.last[3], /Entrar en la cuenta de otra bóveda/)

  status = { req: 'r1', state: 'done', seq: 7, profile: 'p2' }
  await V.onKeyJoin(term, st, tick, api)
  assert.equal(st.join.state, 'done')
  assert.equal(st.sel.profiles, 1, 'la selección queda sobre la cuenta nueva')
  const hecho = V.joinBody(st, term.t, 60).join('\n')
  assert.match(hecho, /acta #7/)
  assert.match(hecho, /contraseña/)
  for (const l of V.joinBody(st, term.t, 60)) assert.ok(widthOf(l) <= 60, 'el aviso se parte al ancho')

  await V.onKeyJoin(term, st, { name: 'enter' }, api)
  assert.equal(st.screen, 'profiles')
  assert.equal(st.join, null)
})

test('j: un error del daemon se traduce, y salir esperando dice que la espera sigue', async () => {
  const term = fakeTerm()
  const api = { joinStatus: () => ({ req: 'r1', state: 'error', errorCode: 'JOIN_BUSY', error: 'another join is still waiting for its code' }), listProfiles: async () => baseState().profiles }
  const st = baseState({ screen: 'join', join: { id: 'r1', startedAt: Date.now(), state: 'waiting', code: null } })
  await V.onKeyJoin(term, st, { name: 'tick' }, api)
  assert.equal(st.join.state, 'error')
  assert.match(V.joinBody(st, term.t, 80).join(' '), /Ya hay otra entrada en curso/)

  const st2 = baseState({ screen: 'join', join: { id: 'r2', startedAt: Date.now(), state: 'waiting', code: '111222' } })
  await V.onKeyJoin(term, st2, { name: 'escape' }, { listProfiles: async () => baseState().profiles })
  assert.equal(st2.screen, 'profiles')
  assert.match(st2.flash.text, /La espera sigue/)
})

test('j: la respuesta de OTRO intento no se toma por la propia', async () => {
  const term = fakeTerm()
  const st = baseState({ screen: 'join', join: { id: 'r1', startedAt: Date.now(), state: 'waiting', code: null } })
  // `joinStatus` de verdad filtra por `req`; aquí se simula que ya lo hizo y no hay nada.
  await V.onKeyJoin(term, st, { name: 'tick' }, { joinStatus: () => null })
  assert.equal(st.join.state, 'waiting')
  // Y si nunca contesta nadie, se rinde con un mensaje que dice qué mirar.
  st.join.startedAt = Date.now() - 10 * 60 * 1000
  await V.onKeyJoin(term, st, { name: 'tick' }, { joinStatus: () => null })
  assert.equal(st.join.state, 'error')
  assert.match(st.join.error, /aprobó el código/)
})

test('j en Bóvedas abre el cuadro de la invitación', async () => {
  const term = fakeTerm()
  const st = baseState()
  await V.onKeyProfiles(term, st, { name: 'char', ch: 'j' })
  assert.ok(st.input)
  assert.match(st.input.label, /Invitación de la otra bóveda/)
})

/**
 * AL EMPAREJAR SE ELIGEN LOS PERMISOS (dueño, 2026-09-26: «caso contrario estoy obligado
 * a hacer dos actas»). La pantalla sale con los de siempre marcados, ofrece TODOS —
 * `administra` y `aprueba` incluidos— y Esc cancela avisando a quien la abrió.
 */
test('Emparejar: se eligen los permisos antes del código, y Esc cancela limpiando', async () => {
  const t = makeTheme()
  let limpio = null
  const st = baseState({ screen: 'paircaps', pairCaps: { profile: 'p1', service: null, label: 'tablet', caps: ['sign', 'read', 'store'], after: async (ok) => { limpio = ok } } })
  const filas = V.pairCapsRows(st, t)
  const texto = filas.map((r) => r.text).join('\n')
  assert.match(texto, /«tablet»/)
  const caps = filas.filter((r) => r.sel).map((r) => r.meta.cap)
  assert.ok(caps.includes('admin') && caps.includes('approve'), 'se ofrecen todos los permisos')
  assert.ok(!caps.includes('secrets'), 'sin cajón para un aparato que no es servicio')

  st.sel.paircaps = caps.indexOf('admin')
  await V.onKeyPairCaps({ t }, st, { name: 'enter' })
  assert.ok(st.pairCaps.caps.includes('admin'), 'Enter marca')

  await V.onKeyPairCaps({ t }, st, { name: 'escape' })
  assert.equal(st.screen, 'devices')
  assert.equal(st.pairCaps, null)
  assert.equal(limpio, false, 'quien la abrió se entera de que no hubo emparejamiento')
})

/**
 * BLOQUEAR SIN QUITAR (dueño, 2026-10-07). El bloqueo no toca el acta: es una lista de la
 * bóveda, y la pantalla la enseña en la fila del aparato y ofrece la tecla contraria a su
 * estado (`b bloquear` / `b desbloquear`). La bóveda misma no se bloquea.
 */
test('dispositivos: la fila marca BLOQUEADO y la ayuda ofrece la tecla contraria', () => {
  const t = makeTheme()
  const members = [
    { pub: 'MASTER', id: 'AAAA-0000', label: 'bóveda', isMaster: true },
    { pub: 'PUB-1', id: 'AB12-CD34', label: 'portátil' },
    { pub: 'PUB-2', id: 'EF56-0011', label: 'teléfono' }
  ]
  const st = baseState({ screen: 'devices', members, blocked: [{ pub: 'PUB-2', since: 1, by: 'AB12-CD34' }] })
  const rows = V.deviceRows(st, t).filter((r) => r.sel)
  assert.equal(rows.length, 3)
  assert.ok(!rows[1].text.includes('BLOQUEADO'), 'el no bloqueado no lleva la marca')
  assert.ok(rows[2].text.includes('BLOQUEADO'), 'el bloqueado lleva la marca en su fila')

  // La ayuda: con el portátil seleccionado, «b bloquear»; con el teléfono, «b desbloquear».
  const term = fakeTerm(120, 24)
  st.sel.devices = 1; V.render(term, st)
  assert.ok(term.last.slice(-3).join(' ').includes('b bloquear'), 'ofrece bloquear al que no lo está')
  st.sel.devices = 2; V.render(term, st)
  assert.ok(term.last.slice(-3).join(' ').includes('b desbloquear'), 'ofrece desbloquear al bloqueado')
})

test('dispositivos: `b` sobre la propia bóveda avisa y no llama al daemon', async () => {
  const t = makeTheme()
  const st = baseState({ screen: 'devices', members: [{ pub: 'MASTER', id: 'AAAA-0000', label: 'bóveda', isMaster: true }] })
  await V.onKeyDevices({ t }, st, { name: 'char', ch: 'b' })
  assert.equal(st.flash?.text, dict('es').cantBlockMaster)
})

/**
 * APLICAR CIERRA EL CUADRO. Renombrar un aparato dejaba el cuadro abierto después de Enter:
 * el nombre ya estaba cambiado y la pantalla seguía preguntando, así que parecía que no
 * había pasado nada (dueño, 2026-10-13). Los otros prompts ponen `st.input = null` antes de
 * trabajar; este no lo hacía.
 *
 * La bóveda de la prueba es un directorio vacío: la orden falla («no está en marcha») y el
 * cuadro se tiene que cerrar igual, que es justo cuando más confunde que se quede.
 */
test('renombrar un aparato cierra el cuadro al aplicar', async () => {
  const antes = process.env.DOTRINO_VAULT_DIR
  process.env.DOTRINO_VAULT_DIR = fs.mkdtempSync('/tmp/vault-tui-')
  try {
    const term = fakeTerm()
    const st = baseState({
      screen: 'devices',
      members: [{ pub: 'PUB2', id: 'EF56-7890', label: 'proxy de casa', caps: [], cn: 'proxy' }],
      devices: { issued: [{ sub: 'PUB2', deviceId: 'EF56-7890', label: 'proxy de casa', scope: ['vault:secrets:proxy'], exp: Date.now() + 8.64e7, nonce: 'n2' }], revoked: [] }
    })
    await V.onKeyDevices(term, st, { name: 'char', ch: 'r' })
    assert.ok(st.input, 'se abrió el cuadro de entrada')
    assert.equal(st.input.value, 'proxy de casa', 'viene relleno con el nombre actual')

    await V.onInputKey(st, { name: 'char', ch: '2' })
    await V.onInputKey(st, { name: 'enter' })
    assert.equal(st.input, null, 'Enter cierra el cuadro')
    assert.ok(st.flash, 'y dice qué pasó')
  } finally {
    if (antes === undefined) delete process.env.DOTRINO_VAULT_DIR
    else process.env.DOTRINO_VAULT_DIR = antes
  }
})

/**
 * AL ENTRAR SE AVISA DE LA VERSIÓN NUEVA Y SE OFRECE INSTALARLA; AL TERMINAR, REINICIAR
 * (dueño, 2026-10-13: como la app de Terminal). Lo que se clava aquí son las tres cosas que
 * se pueden romper sin que nadie lo note: que «no se pudo mirar» no pase por «estás al día»,
 * que se pregunte una sola vez, y que un fallo al instalar no ofrezca reiniciar.
 */
test('versión nueva: se ofrece instalar una vez, y al terminar se ofrece reiniciar', async () => {
  const term = fakeTerm()
  // Sin versión del servicio: si no, la cabecera la ocupa «el servicio corre otra versión».
  const st = baseState({ state: {} })
  const release = { ok: true, version: '999.0.0', assets: [] }

  // Decir que no deja el aviso arriba y no vuelve a preguntar.
  st.update = { release, offer: true }
  V.offerUpdate(term, st)
  assert.match(st.confirm.text, /999\.0\.0/)
  assert.equal(st.update.offer, undefined, 'no se vuelve a preguntar en esta sesión')
  st.confirm = null
  V.render(term, st)
  assert.match(term.last.join('\n'), /999\.0\.0.*dotrino-vault update/, 'el aviso se queda en la cabecera')

  // Una instalación que no es de usuario no se toca: se dice el comando.
  let llamado = false
  await V.installUpdate(term, st, release, { userInstall: () => false, install: async () => { llamado = true } })
  assert.equal(llamado, false)
  assert.equal(st.confirm, null, 'y no se ofrece reiniciar')
  assert.equal(st.flash.kind, 'warn')

  // Si la firma no cuadra no se instala nada, y tampoco se ofrece reiniciar.
  await V.installUpdate(term, st, release, { userInstall: () => true, install: async () => ({ ok: false, reason: 'la firma no cuadra' }) })
  assert.equal(st.confirm, null)
  assert.match(st.flash.text, /la firma no cuadra/)

  // Instalada: se ofrece reiniciar, y decir que no avisa de que se reinicia sola.
  const antes = process.env.DOTRINO_VAULT_DIR
  process.env.DOTRINO_VAULT_DIR = fs.mkdtempSync('/tmp/vault-tui-')
  try {
    await V.installUpdate(term, st, release, { userInstall: () => true, install: async () => ({ ok: true, version: '999.0.0' }) })
  } finally {
    if (antes === undefined) delete process.env.DOTRINO_VAULT_DIR
    else process.env.DOTRINO_VAULT_DIR = antes
  }
  assert.match(st.confirm.text, /999\.0\.0/, 'se ofrece reiniciar')
  assert.equal(st.update.installed, '999.0.0')
  await st.confirm.onNo()
  assert.match(st.flash.text, /se reinicia sola/)
  assert.notEqual(st.relaunch, true)
})

test('versión nueva: «no se pudo mirar» no es «estás al día»', async () => {
  const esperar = () => new Promise((r) => setTimeout(r, 20))
  const caida = baseState()
  V.checkForUpdate(caida, { latest: async () => ({ ok: false, reason: 'sin red' }) })
  await esperar()
  // En desarrollo (`dev`) no se mira nada: no hay versión con la que comparar.
  if (caida.update) {
    assert.equal(caida.update.failed, 'sin red')
    assert.equal(caida.update.current, undefined)
    const alDia = baseState()
    V.checkForUpdate(alDia, { latest: async () => ({ ok: true, version: '0.0.1', assets: [] }) })
    await esperar()
    assert.equal(alDia.update.current, true)
    const nueva = baseState()
    V.checkForUpdate(nueva, { latest: async () => ({ ok: true, version: '999.0.0', assets: [] }) })
    await esperar()
    assert.equal(nueva.update.offer, true)
  }
})

test('Dispositivos: en grupos — bóvedas (con su llave de comunicación debajo), aparatos y servicios', () => {
  const t = makeTheme()
  const members = [
    { pub: 'PUB-OTRA', id: '3B48-962A', label: '', isMaster: true },
    { pub: 'PUB-COMM', id: '64AA-2758', label: 'esta bóveda', cn: 'vault', vault: 'PUB-AQUI', caps: ['sign'] },
    { pub: 'PUB-SRV', id: '52B5-A72A', label: 'aws-glassnote', cn: 'aws-glassnote', caps: [] },
    { pub: 'PUB-TEL', id: 'B274-8978', label: 'CelXApp', caps: ['approve', 'sign'] },
    { pub: 'PUB-AQUI', id: '6B07-9A06', label: 'BovedaLocal', isMaster: true, isMe: true }
  ]
  const st = baseState({ screen: 'devices', members, devices: { issued: [], revoked: [] } })
  const lineas = V.deviceRows(st, t).map((r) => r.text)
  const at = (re) => lineas.findIndex((l) => re.test(l))
  assert.ok(at(/BÓVEDAS/) < at(/6B07-9A06/), 'las bóvedas primero')
  assert.ok(at(/6B07-9A06/) < at(/3B48-962A/), 'la de aquí delante de su hermana')
  assert.match(lineas[at(/6B07-9A06/)], /esta · sella el acta/)
  assert.doesNotMatch(lineas[at(/3B48-962A/)], /esta/, '«esta» solo en la de aquí')
  assert.equal(at(/64AA-2758/), at(/6B07-9A06/) + 1, 'su llave de comunicación justo debajo')
  assert.match(lineas[at(/64AA-2758/)], /└ .*llave de comunicación/)
  assert.ok(at(/APARATOS/) < at(/B274-8978/) && at(/B274-8978/) < at(/SERVICIOS/))
  assert.ok(at(/SERVICIOS/) < at(/52B5-A72A/))
})

/**
 * DISPOSITIVO O SERVICIO, DESDE LA TUI (dueño, 2026-10-28). El cajón es la última fila de los
 * permisos: se escribe (vacío = dispositivo), va al mismo borrador y G lo guarda en la misma
 * acta. Sin re-enrolar.
 */
test('Permisos: el cajón se escribe en el borrador y G lo manda junto con los permisos', async () => {
  const t = makeTheme()
  const members = [{ pub: 'PUB1', id: 'AB12-CD34', label: 'fexa', caps: ['sign', 'read', 'store'], cn: 'fexa' }]
  const st = baseState({ screen: 'caps', capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' }, members })
  let text = V.capsRows(st, t).map((r) => r.text).join('\n')
  assert.match(text, /cajón «fexa» · es un servicio/)
  st.sel.caps = V.capsRows(st, t).filter((r) => r.sel).findIndex((r) => r.meta?.drawer)
  await V.onKeyCaps({ t }, st, { name: 'enter' })
  assert.equal(st.input.value, 'fexa', 'se abre con el cajón actual')
  await st.input.onSubmit('')
  assert.equal(st.input, null)
  assert.deepEqual(st.members[0].cn, 'fexa', 'el acta no se toca hasta G')
  text = V.capsRows(st, t).map((r) => r.text).join('\n')
  assert.match(text, /sin cajón · es un dispositivo/)
  assert.match(text, /1 cambio\(s\) sin guardar/)
  const [c] = V.draftChanges(st)
  assert.equal(c.cn, null, 'va como dispositivo')
  assert.deepEqual(c.caps.sort(), ['read', 'sign', 'store'], 'con los permisos de siempre')
})

test('Permisos: un cajón que no vale no entra al borrador, y la llave de la bóveda no tiene fila de cajón', async () => {
  const t = makeTheme()
  const members = [
    { pub: 'PUB1', id: 'AB12-CD34', label: 'túnel', caps: ['sign'] },
    { pub: 'COMM', id: 'CC00-0000', label: 'esta bóveda', caps: ['sign'], cn: 'vault' }
  ]
  const st = baseState({ screen: 'caps', capsFor: { pub: 'PUB1', deviceId: 'AB12-CD34' }, members })
  st.sel.caps = V.capsRows(st, t).filter((r) => r.sel).findIndex((r) => r.meta?.drawer)
  await V.onKeyCaps({ t }, st, { name: 'enter' })
  await st.input.onSubmit('vault')
  assert.ok(st.input, 'sigue pidiendo')
  assert.equal(V.draftChanges(st).length, 0)
  await st.input.onSubmit('tunnel')
  assert.equal(V.draftChanges(st)[0].cn, 'tunnel')
  st.capsFor = { pub: 'COMM', deviceId: 'CC00-0000' }
  assert.ok(!V.capsRows(st, t).some((r) => r.meta?.drawer), 'la llave de comunicación no se convierte')
})

test('sin cuentas (instalación nueva): la lista propone crear o unirse, y Enter abre cada una', async () => {
  const term = fakeTerm(80, 24)
  const st = baseState({ profiles: { current: null, profiles: [] }, devices: null, secrets: null })
  V.render(term, st)
  assertClean(term, 80, 24)
  const pantalla = term.last.join('\n')
  assert.match(pantalla, /todavía no tiene ninguna cuenta/)
  assert.match(pantalla, /Crear una cuenta nueva/)
  assert.match(pantalla, /Unirme a mi cuenta/)
  // La ayuda solo ofrece lo que se puede hacer sin cuenta: nada de renombrar ni borrar.
  assert.doesNotMatch(pantalla, /renombrar|borrar/)

  const filas = V.profileRows(st, term.t).filter((r) => r.sel)
  assert.deepEqual(filas.map((r) => r.meta.action), ['new', 'join'])

  // Enter en «crear» pregunta el nombre; en «unirse», la invitación.
  await V.onKeyProfiles(term, st, { name: 'enter' })
  assert.match(st.input?.label || '', /Nombre de la nueva bóveda/)
  st.input = null
  await V.onKeyProfiles(term, st, { name: 'down' })
  await V.onKeyProfiles(term, st, { name: 'enter' })
  assert.match(st.input?.label || '', /Invitación de la otra bóveda/)
  st.input = null
  // Y las teclas de perfil no reciben una acción: `r` no abre «renombrar».
  await V.onKeyProfiles(term, st, { name: 'char', ch: 'r' })
  assert.equal(st.input, null)
})

test('mientras la lista carga (null) no se propone crear una cuenta', () => {
  const term = fakeTerm(80, 24)
  const st = baseState({ profiles: null })
  assert.equal(V.profileRows(st, term.t).length, 0)
})
