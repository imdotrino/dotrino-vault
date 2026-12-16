// QUÉ SE LES CUENTA A QUIENES APRUEBAN cuando un aparato se lleva claves o una contraseña sin
// pedir permiso (tiene `unattended`). Lo usa vault.js (`announceDelivered`) y lo enseña
// @dotrino/decisions. «Timbrar» es el aviso en el teléfono (la app Dotrino); «solo en la lista»
// es el movimiento apuntado en la bóveda, que se ve al abrir la app, sin timbre.
//
// Sin dependencias: es un objeto con la forma que @dotrino/decisions lee.

/**
 * @typedef {object} DeliveredSituation
 * @property {boolean} unattended  el aparato tiene `unattended` en el acta (no tuvo que pedir)
 * @property {boolean} approvers   hay alguien con `approve` en el acta
 * @property {boolean} recent      ya se contó lo mismo (aparato, tipo, cajón) hace menos de 1 h
 * @property {boolean} named       se sabe el ID del aparato, para nombrarlo
 * @property {'secrets' | 'passwords'} kind  qué se llevó
 */

/**
 * @param {DeliveredSituation} s
 * @returns {{ tell: 'ring' | 'list' | 'none' }}
 */
export function decideDelivered (s) {
  // Lo que se pidió y se aprobó ya lo vio quien aprobó; sin aprobadores no hay a quién contar.
  if (!s.unattended || !s.approvers) return { tell: 'none' }
  // Un servicio que arranca seguido no timbra cada vez: enseña a ignorar el timbre.
  if (s.recent) return { tell: 'none' }
  // Un aviso que no dice quién no sirve para decidir nada.
  if (!s.named) return { tell: 'none' }
  // Dueño, 2026-12-15: un aparato desatendido que se lleva lo suyo no timbra; queda en la lista.
  return { tell: 'list' }
}

const yesNo = { true: { es: 'sí', en: 'yes' }, false: { es: 'no', en: 'no' } }
/** @param {string} es @param {string} en */
const L = (es, en) => ({ es, en })

export default {
  id: 'vault.delivered',
  concern: 'vault.notices',
  order: ['unattended', 'approvers', 'kind', 'recent', 'named'],
  title: L('Un aparato desatendido se llevó claves: qué se avisa', 'An unattended device took keys: what is told'),
  describe: L('Un servicio con `unattended` que saca un cajón ya no timbra el teléfono de quien aprueba (dueño, 2026-12-15): «claudeLoca took the keys of claude» queda solo en la lista de movimientos de la bóveda (una vez por hora por aparato y cajón).',
    'A service with `unattended` that takes a drawer no longer rings the approver\'s phone (owner, 2026-12-15): «claudeLoca took the keys of claude» only goes to the vault\'s activity list (once an hour per device and drawer).'),
  signals: [
    { pattern: String.raw`notices\.add\('delivered'`, why: L('apunta el aviso por su cuenta', 'records the notice on its own') },
  ],
  inputs: {
    unattended: { label: L('El aparato tiene `unattended`', 'The device has `unattended`'), values: [true, false], valueLabels: yesNo, source: 'vault.js: Acta.memberCan(record, device, \'unattended\')' },
    approvers: { label: L('Hay quien aprueba', 'There is an approver'), values: [true, false], valueLabels: yesNo, source: 'vault.js: miembros con `approve`' },
    kind: {
      label: L('Qué se llevó', 'What it took'), values: ['secrets', 'passwords'],
      valueLabels: { secrets: L('claves de un cajón', 'a drawer\'s keys'), passwords: L('una contraseña', 'a password') },
      source: 'vault.js: announceDelivered({ kind })',
    },
    recent: { label: L('Ya se contó hace < 1 h', 'Told < 1 h ago'), values: [true, false], valueLabels: yesNo, source: 'vault.js: deliveredAt (DELIVERED_EVERY_MS)' },
    named: { label: L('Se sabe qué aparato fue', 'The device is known'), values: [true, false], valueLabels: yesNo, source: 'vault.js: deviceIdOf(device)' },
  },
  outputs: {
    tell: {
      label: L('Qué se hace', 'What happens'), values: ['ring', 'list', 'none'],
      valueLabels: { ring: L('timbra el teléfono', 'rings the phone'), list: L('solo en la lista de movimientos', 'only in the activity list'), none: L('nada', 'nothing') },
    },
  },
  impossible: [],
  decide: decideDelivered,
}
