/**
 * LA LLAVE QUE FIRMA EL TRANSPORTE NO RECIBE SOBRES. NUNCA.
 *
 * Regla del dueño (2026-08-30), y es la que hace posible el multivault: la llave de
 * sellado firma las respuestas —y por eso puede vivir en una bóveda que no es la
 * principal— pero **no puede abrir nada**. Si algún día se le envolviera una CEK,
 * repartir la capacidad de servir repartiría también la de leer, y todo el reparto de
 * roles se vendría abajo sin que nadie lo notara.
 *
 * La garantía es ESTRUCTURAL, no una comprobación en tiempo de ejecución. En el acta hay
 * dos sitios distintos y no se tocan:
 *
 *   · `members[]`   → a QUIÉN se le envuelven los sobres (`recipientsOf` sale de aquí)
 *   · `sealPub` / `sealKeys[]` → QUÉ llave firma (`sealKeyAt` sale de aquí)
 *
 * Lo que no se crea no se puede saltar: si la llave de sellado no está en `members`, no
 * hay camino por el que le llegue un sobre.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { CAPS, sealKeyAt, memberCanReadSecrets, capScope } from '@dotrino/identity/acta'

/** Un acta mínima con las dos zonas pobladas por llaves distintas. */
const acta = {
  v: 1,
  seq: 5,
  sealSince: 4,
  sealPub: 'LLAVE-DE-SELLADO',
  sealKeys: [{ pub: 'LLAVE-DE-SELLADO-VIEJA', from: 1, to: 3 }],
  members: [
    { pub: 'APARATO-DEL-DUENO', encPub: 'e1', cn: null, caps: ['sign', 'read', 'store'] },
    { pub: 'SERVICIO-PROXY', encPub: 'e2', cn: 'proxy', caps: [] }
  ]
}

test('quien firma no está entre quienes reciben', () => {
  const miembros = acta.members.map((m) => m.pub)
  assert.ok(!miembros.includes(acta.sealPub), 'la llave de sellado no puede ser miembro')
  for (const k of acta.sealKeys) {
    assert.ok(!miembros.includes(k.pub), 'ninguna llave de sellado anterior puede ser miembro')
  }
})

test('sealKeyAt devuelve llaves de sellado y JAMÁS un miembro', () => {
  assert.equal(sealKeyAt(acta, 5), 'LLAVE-DE-SELLADO')
  assert.equal(sealKeyAt(acta, 4), 'LLAVE-DE-SELLADO')
  assert.equal(sealKeyAt(acta, 2), 'LLAVE-DE-SELLADO-VIEJA', 'un sobre viejo se comprueba con la que mandaba entonces')

  const miembros = new Set(acta.members.map((m) => m.pub))
  for (let seq = 1; seq <= acta.seq; seq++) {
    const k = sealKeyAt(acta, seq)
    assert.ok(!miembros.has(k), `#${seq}: la llave que firma no puede ser un destinatario`)
  }
})

/**
 * DOS COSAS QUE AHORA SE LLAMAN CASI IGUAL, y conviene no confundirlas nunca:
 *
 *   · el permiso **`sealer`** (2026-08-30) = SELLAR EL ACTA. Lo tiene la otra bóveda, va
 *     en el acta como cualquier permiso, y quien lo tiene **sí** recibe sobres — tiene que
 *     poder regenerarlos, para eso existe.
 *   · la llave **`sealPub`** = FIRMAR EL TRANSPORTE Y LOS SOBRES. No es un miembro, no es
 *     un permiso y **no recibe nada**.
 *
 * Lo que esta prueba fija es la segunda: que no aparezca una capacidad de miembro que
 * conceda firmar el transporte. Si la hubiera, se podría pedir «déjame firmar respuestas»
 * y llevarse de paso los sobres que recibe un miembro.
 *
 * La lista literal es a propósito: si alguien añade una capacidad al pilar, esto se cae y
 * obliga a mirar en cuál de las dos columnas acaba de meterla.
 */
test('ninguna capacidad de miembro concede firmar el TRANSPORTE', () => {
  // La lista va a mano, no derivada: que crezca sin que nadie la mire es el fallo que
  // esta prueba existe para impedir. `unattended` entró el 2026-09-01, `replica` el
  // 2026-09-02; `passkeys` estuvo de identity 0.100.0 a 0.118.0, fusionado en `passwords`;
  // `terminal` y `desktop` entraron el 2026-11-16 (abrir consolas y usar el escritorio de tus
  // máquinas: los mira el agente, no firman el transporte).
  //
  // `transport` entró el 2026-12-06 y va en la columna de MIEMBRO, no en la de firmar: es
  // RECIBIR el cajón `transport` (el TURN y el buzón del perfil), con envoltura a su `encPub`
  // como cualquier cajón. No firma ninguna respuesta. El nombre se parece y por eso se dice
  // aquí: lo que esta prueba prohíbe es una capacidad que conceda firmar con la `sealPub`.
  assert.deepEqual([...CAPS].sort(),
    ['admin', 'approve', 'desktop', 'passwords', 'read', 'replica', 'sealer', 'sign', 'store', 'terminal', 'transport', 'unattended'])
  assert.notEqual(capScope('transport'), 'vault:sign', '`transport` recibe un cajón; no firma')
  for (const c of ['seal', 'serve']) {
    assert.ok(!CAPS.includes(c), `«${c}» no puede ser una capacidad de miembro: firmar el transporte no es leer`)
  }
  // Y `sealer`, que sí está, es sellar el ACTA — no la llave que firma las respuestas.
  assert.ok(CAPS.includes('sealer'))
})

/**
 * `replica` ESTABA EN LA LISTA PROHIBIDA DE ARRIBA, y el dueño decidió lo contrario el
 * 2026-09-02: un replicador **sí** es un miembro con su permiso. El razonamiento que lo
 * prohibía —«firmar el transporte no es leer»— sigue siendo el correcto; lo que cambia es
 * cómo se garantiza.
 *
 * Antes se garantizaba NO CREANDO el permiso. Ahora existe, así que la garantía es la
 * misma que sostiene a la llave de comunicación: **entra sin `encPub`**, y sin pública de
 * cifrado no hay a dónde envolverle nada. Regla del dueño, textual: *«el replicador
 * recibirá todos los sobres que se generen, ningún sobre firmado para él»*.
 *
 * Y no basta con no darle `encPub`: tampoco puede llevar `secrets`, que es el permiso que
 * abre un cajón. Las dos cosas, por la misma razón por la que la llave de comunicación
 * necesitó dos cerrojos y no uno.
 */
test('un replicador reparte los sobres y no puede abrir ninguno', () => {
  const conReplica = {
    ...acta,
    members: [
      ...acta.members,
      // Tal y como lo mete el enrolamiento de un replicador: sin `encPub` y sin `cn`.
      { pub: 'REPLICADOR', encPub: null, cn: null, caps: ['replica'] }
    ]
  }
  const m = conReplica.members.find((x) => x.pub === 'REPLICADOR')
  assert.equal(m.encPub, null, 'sin pública de cifrado no hay a dónde envolverle un sobre')
  assert.equal(memberCanReadSecrets(conReplica, 'REPLICADOR', 'proxy'), false,
    'y tampoco abre un cajón: repartir no es leer')
  // Ni el suyo propio, porque no tiene ninguno: un replicador no lleva `cn`.
  assert.equal(memberCanReadSecrets(conReplica, 'REPLICADOR', 'vault'), false)
})

/**
 * LA LLAVE DE COMUNICACIÓN TAMPOCO. Es otro caso, y de los peligrosos: al revés que la de
 * sellado, ESTA SÍ ES MIEMBRO del acta (entra con `cn: 'vault'` y `caps: ['sign']`, ver
 * `src/commKey.js`), así que la garantía estructural de arriba —«no está en `members`»— no
 * la cubre. Y firma con el perfil CERRADO: un sobre dirigido a ella sería una manera de
 * leer secretos sin abrir la bóveda, que es exactamente lo que el candado impide.
 *
 * Dos cerrojos, y ninguno es un accidente:
 *
 *   1. **No tiene `encPub`.** Un sobre se cierra contra una pública de CIFRADO y esta es un
 *      par de FIRMA. `recipientsFor` filtra por `encPub`, así que no hay a dónde envolver.
 *   2. **El acta no le reconoce `secrets`.** Esta es la que faltaba: `nsMembers` miraba solo
 *      el `cn`, y `cn` es texto libre — un cajón llamado `vault` (nombre válido) contaba a
 *      la llave entre sus dueños. No llegaba a recibir sobre por el cerrojo 1, pero bastaba
 *      apuntarle una `encPub` para que sí. Ahora se pregunta por el PERMISO.
 */
test('la llave de COMUNICACIÓN es miembro, pero el acta no la deja leer ningún cajón', () => {
  const conVault = {
    ...acta,
    members: [
      ...acta.members,
      // Tal y como la mete `commKey.js`: sirve para hablar, no para leer.
      { pub: 'LLAVE-DE-COMUNICACION', cn: 'vault', caps: ['sign'] }
    ]
  }
  // El cajón que se llama como su `cn`: la trampa.
  assert.equal(memberCanReadSecrets(conVault, 'LLAVE-DE-COMUNICACION', 'vault'), false,
    'llevar el cn `vault` no puede bastar para abrir el cajón `vault`')
  // Y ningún otro, por si acaso.
  for (const ns of ['proxy', 'content', 'eco']) {
    assert.equal(memberCanReadSecrets(conVault, 'LLAVE-DE-COMUNICACION', ns), false, ns)
  }
  // El servicio de verdad sí, que es lo que hace la comprobación significativa.
  assert.equal(memberCanReadSecrets(conVault, 'SERVICIO-PROXY', 'proxy'), true)

  // Cerrojo 1: sin llave de cifrado no hay sobre posible, tenga los permisos que tenga.
  const comm = conVault.members.find((m) => m.pub === 'LLAVE-DE-COMUNICACION')
  assert.equal(comm.encPub ?? null, null, 'es un par de FIRMA: no tiene pública de cifrado')
})
