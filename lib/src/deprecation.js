/**
 * deprecation.js — LA PIEZA FUNCIONA, Y CONVIENE SUBIRLA.
 *
 * Es el tercer estado de lo que corre un aparato, y no se mezcla con los otros dos: el que «no
 * cuadra» falla o puede fallar, el que está al día no necesita nada, y este sigue trabajando pero
 * su versión es anterior a la primera buena según el registro (`deprecatedOf` de
 * `@dotrino/roadmap`). Informa y nada más: aquí no se decide a quién se atiende.
 *
 * SE MIRA AL ENSEÑAR, con el registro que lleva quien enseña (la consola, la CLI, la TUI), y no en
 * el núcleo de la bóveda: el registro viaja dentro de cada versión, así que una bóveda atrasada no
 * puede saber que lo está. La consola web, que se pone al día sola, sí.
 *
 * LOS TEXTOS SON DE AQUÍ, en los dos idiomas. El `why` y el `fix` del registro son técnicos y
 * solo están en español; de él sale la versión. Una prueba (`test/deprecation.test.mjs`) falla si
 * el registro trae un piso sin su motivo en esta tabla.
 */
import { loadManifest, deprecationOf } from '@dotrino/roadmap'

/** @typedef {{ product: string, version: string, compatible?: boolean }} Running  lo que dijo correr */
/**
 * @typedef {object} Deprecation
 * @property {string} product
 * @property {string} version  la que corre
 * @property {string} to       la primera buena, según el registro
 * @property {'yes'|'no'|'unknown'} available  si hay esa versión para el sistema donde corre
 */

const PAIRING = {
  es: 'todavía empareja y abre sesión sin cifrar por el proxio',
  en: 'it still pairs and signs in unencrypted through the proxy'
}
const PRESENCE = {
  es: 'todavía dice sin cifrar por el proxio si está encendido',
  en: 'it still says unencrypted, through the proxy, whether it is on'
}
const CONNECTING = {
  es: 'todavía manda sin cifrar por el proxio los avisos con los que se conecta',
  en: 'it still sends the messages it uses to connect unencrypted through the proxy'
}

/**
 * El motivo, por piso exacto (`producto@versión`): si el registro sube el piso, el motivo es otro
 * y hay que escribirlo.
 * @type {Record<string, { es: string, en: string }>}
 */
export const REASONS = {
  'vaultd@0.209.0': PAIRING,
  'identity@0.147.0': PAIRING,
  'vault@0.135.0': PAIRING,
  'env@0.135.0': PAIRING,
  'proxy-client@0.85.0': {
    es: 'todavía deja a la vista del proxio la lista de tus aparatos y el texto de tus recordatorios',
    en: 'it still lets the proxy see the list of your devices and the text of your reminders'
  },
  'proxy@1.18.0': {
    es: 'todavía pide ver la lista de aparatos de quien se conecta',
    en: 'it still asks to see the device list of whoever connects'
  },
  'remote-agent@0.72.0': PRESENCE,
  'terminal-agent@0.82.0': PRESENCE,
  'terminal@0.18.0': {
    es: 'todavía pregunta sin cifrar por el proxio qué aparatos tuyos están encendidos',
    en: 'it still asks unencrypted, through the proxy, which of your devices are on'
  },
  'remote-desktop@0.19.0': CONNECTING,
  'remote-desktop-agent@0.13.0': CONNECTING,
  'passmanager-extension@0.64.13': PAIRING
}

/**
 * Pisos que no existen para todos los sistemas. El registro solo lo dice en prosa. Va por piso
 * exacto: cuando haya versión para Mac y Windows, esta línea se quita.
 */
const NOT_ON_MAC_OR_WINDOWS = new Set(['vaultd@0.209.0'])

/** @param {string} floor @param {string|null|undefined} os @returns {'yes'|'no'|'unknown'} */
function availableOn (floor, os) {
  if (!NOT_ON_MAC_OR_WINDOWS.has(floor)) return 'yes'
  if (!os) return 'unknown'
  return /^(mac|darwin|win)/i.test(os) ? 'no' : 'yes'
}

/**
 * ¿Lo que corre este aparato está deprecado? `null` si no lo está, si no dijo su versión, o si no
 * cuadra: eso es más grave y ya se enseña aparte.
 * @param {Running|null|undefined} running
 * @param {{ os?: string|null, manifest?: import('@dotrino/roadmap').Manifest }} [opts]  `os`: el sistema donde corre (`machine.os`)
 * @returns {Deprecation|null}
 */
export function deprecationFor (running, { os = null, manifest = loadManifest() } = {}) {
  if (!running?.product || !running.version || running.compatible === false) return null
  const { product, version } = running
  const entry = deprecationOf(manifest, { product, version })
  if (!entry) return null
  return { product, version, to: entry.below, available: availableOn(`${product}@${entry.below}`, os) }
}

/**
 * La línea para la persona.
 * @param {Deprecation} d
 * @param {'es'|'en'} [lang]
 */
export function deprecationText (d, lang = 'es') {
  const why = REASONS[`${d.product}@${d.to}`]?.[lang]
  const it = `${d.product} ${d.version}`
  if (lang === 'en') {
    if (d.available === 'no') return `${it} works${why ? `, although ${why}` : ''}. ${d.to} fixes that, but it is not out for Mac and Windows yet: keep the one you have.`
    return `${it} works, but it is worth updating to ${d.to}${why ? `: ${why}` : ''}.` +
      (d.available === 'unknown' ? ' It is not out for Mac and Windows yet: there, keep the one you have.' : '')
  }
  if (d.available === 'no') return `${it} funciona${why ? `, aunque ${why}` : ''}. La ${d.to} lo corrige, pero en Mac y Windows todavía no la hay: sigue con la que tienes.`
  return `${it} funciona, pero conviene subir a la ${d.to}${why ? `: ${why}` : ''}.` +
    (d.available === 'unknown' ? ' En Mac y Windows todavía no la hay: ahí sigue con la que tienes.' : '')
}

/**
 * El resumen de una línea, o `''` si no hay nada que subir. No cuenta a quien no puede: sería
 * pedirle algo imposible.
 * @param {(Deprecation|null)[]} list
 * @param {'es'|'en'} [lang]
 */
export function deprecationSummary (list, lang = 'es') {
  const n = list.filter((d) => d && d.available !== 'no').length
  if (!n) return ''
  if (lang === 'en') return n === 1 ? '1 device to update' : `${n} devices to update`
  return n === 1 ? '1 aparato por actualizar' : `${n} aparatos por actualizar`
}

export default { deprecationFor, deprecationText, deprecationSummary, REASONS }
