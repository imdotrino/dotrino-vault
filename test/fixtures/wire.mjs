/**
 * EL CABLE, VISTO DESDE EL PROXIO (dueño, 2026-12-23: «nada tiene que pasar en claro por el
 * proxio, nunca»). Levanta el proxio de verdad (repo hermano `dotrino-proxy`), graba TODAS las
 * tramas que entran y salen y deja su SQLite en un archivo, y dice qué nombres conocidos se ven.
 *
 * Mira dos cosas, y hacen falta las dos:
 *   · `leaks(names)`: si algún nombre conocido (aparato, cajón, variable, máquina, cuenta,
 *     usuario, el `sn` de la invitación) aparece en una trama o en el archivo del proxio;
 *   · `plain()`: qué mensajes DIRIGIDOS llevan un cuerpo legible, tengan o no un nombre conocido.
 *
 * LA EXCEPCIÓN, ESCRITA: el acta y el papel que el aparato le presenta AL PROXIO para que lo
 * enrute (`identify`, `acta-put`, `acta-get`, `push-subscribe`). El proxio los comprueba, así que
 * los ve enteros, con los nombres dentro. Solo se perdona en esas tramas de control, nunca dentro
 * de un mensaje dirigido, y solo hasta que exista la credencial de ruta
 * (`informes/plan-nada-en-claro.md` §4). `leaks(names, { record: true })` la quita.
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'

/** Tramas de control en las que se le presenta el acta o el papel al proxio. */
const CONTROL_WITH_RECORD = new Set(['identify', 'identified', 'acta-put', 'acta-get', 'push-subscribe'])
const RECORD_FIELDS = new Set(['acta', 'actas', 'cert'])

const asText = (d) => {
  if (typeof d === 'string') return d
  if (Buffer.isBuffer(d)) return d.toString('latin1')
  if (Array.isArray(d)) return Buffer.concat(d).toString('latin1')
  if (d instanceof ArrayBuffer) return Buffer.from(d).toString('latin1')
  return String(d)
}
/** JSON dentro de JSON: sin las barras, un nombre se ve igual a cualquier profundidad. */
const flat = (s) => s.replace(/\\/g, '')
const parse = (s) => { try { return JSON.parse(s) } catch (_) { return null } }

/** La trama sin el acta que se le presenta al proxio (ver la excepción de arriba). */
function withoutRecord (text) {
  const o = parse(text)
  if (!o || !CONTROL_WITH_RECORD.has(o.type)) return text
  return JSON.stringify(o, (k, v) => (RECORD_FIELDS.has(k) ? '[record]' : v))
}

/** ¿Es un sobre, o una trama del pilar que solo lleva llaves públicas y direcciones? */
function isClosed (body) {
  if (body == null) return true
  if (typeof body !== 'object') return false
  if (body.sealed) return true                                   // el sobre del pilar o el de la bóveda de la app
  if (body.v === 1 && body.invite?.ct) return true               // el saludo de un emparejamiento, cerrado con la invitación
  if (typeof body.t === 'string') return true                    // el saludo del pilar (`helloTo`): una llave pública
  return false
}

/**
 * @param {string} proxyServerPath
 * @returns {Promise<{ url: string, proxy: any, mark: () => void, leaks: Function, plain: Function, stop: () => Promise<void> }>}
 */
export async function startWire (proxyServerPath) {
  const require = createRequire(import.meta.url)
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wire-proxy-'))
  const db = path.join(dir, 'proxy.db')
  process.env.NODE_ENV = 'test'
  process.env.PROXY_DB_FILE = db
  // CON IDENTIDAD DE NODO, como en producción: sin ella no da citas de emparejamiento, y se probaría
  // solo la invitación larga, que casi nadie usa.
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const service = path.join(dir, 'vault-service')
  fs.mkdirSync(service)
  fs.writeFileSync(path.join(service, 'service-identity.json'), JSON.stringify({ v: 1, ns: 'proxy', device: { publickey: JSON.stringify(await crypto.subtle.exportKey('jwk', publicKey)), privateJwk: await crypto.subtle.exportKey('jwk', privateKey) } }))
  process.env.VAULT_SERVICE_DIR = service

  const WS = require(path.join(path.dirname(proxyServerPath), 'node_modules', 'ws'))
  const { send, emit } = WS.prototype
  /** @type {Array<{ dir: 'in' | 'out', text: string }>} */
  let frames = []
  WS.prototype.send = function (data, ...rest) { frames.push({ dir: 'out', text: asText(data) }); return send.call(this, data, ...rest) }
  WS.prototype.emit = function (ev, data, ...rest) { if (ev === 'message') frames.push({ dir: 'in', text: asText(data) }); return emit.call(this, ev, data, ...rest) }

  const proxy = require(proxyServerPath)
  const url = `ws://127.0.0.1:${await proxy.start(0)}`

  /** Lo que hay en el disco del proxio ahora mismo: la base y su diario. */
  const disk = () => fs.readdirSync(dir).filter((f) => f !== 'vault-service').map((f) => fs.readFileSync(path.join(dir, f)).toString('latin1')).join('\n')

  return {
    url,
    proxy,
    /** Se empieza a mirar desde aquí. El disco se mira siempre entero. */
    mark () { frames = [] },
    /**
     * Los nombres conocidos que el proxio puede leer.
     * @param {Record<string, string>} names  qué es → cómo se llama
     * @param {{ record?: boolean }} [opts]  `record`: mira también el acta que se le presenta al proxio
     * @returns {string[]}  «qué es · dónde», sin repetir
     */
    leaks (names, { record = false } = {}) {
      const seen = new Set()
      const texts = frames.map((f) => ({ ...f, text: flat(record ? f.text : withoutRecord(f.text)) }))
      const stored = flat(disk())
      for (const [what, name] of Object.entries(names)) {
        if (typeof name !== 'string' || name.length < 6) throw new Error(`wire: "${what}" is too short to look for`)
        for (const f of texts) {
          if (!f.text.includes(name)) continue
          const type = /"message":\s*"?\{[^{]*?"type":"([\w.-]+)"/.exec(f.text)?.[1] || /"type":"([\w.-]+)"/.exec(f.text)?.[1] || '?'
          seen.add(`${what} · ${type}`)
        }
        if (stored.includes(name)) seen.add(`${what} · proxy disk`)
      }
      return [...seen].sort()
    },
    /** Los tipos de los mensajes dirigidos que llegaron al proxio con el cuerpo legible. */
    plain () {
      const types = new Set()
      for (const f of frames) {
        if (f.dir !== 'in') continue
        const o = parse(f.text)
        if (!o || !(o.to || o.to_publickey) || !('message' in o)) continue
        const body = typeof o.message === 'string' ? (parse(o.message) ?? o.message) : o.message
        if (!isClosed(body)) types.add(body?.type || 'text')
      }
      return [...types].sort()
    },
    async stop () {
      WS.prototype.send = send
      WS.prototype.emit = emit
      try { await proxy.stop() } catch (_) {}
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }
}
