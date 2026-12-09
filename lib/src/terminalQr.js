/**
 * qr.js — render de un QR en la terminal con bloques Unicode.
 *
 * Usa el encoder QR `qrcode-generator` (MIT, Kazuhiko Arase) VENDORIZADO en
 * `lib/src/vendor/qrcode-generator.cjs`: JS puro, sin red ni telemetría, y se empaqueta
 * dentro del binario SEA (regla de privacidad del ecosistema: nada de JS de
 * terceros cargado en runtime, todo va embebido). No reimplementamos el QR a mano.
 *
 * Render con medio bloque por carácter: un QR es "alto", así que dibujamos dos
 * filas de módulos por línea de texto con ▀▄█/espacio.
 */
// Import estático del encoder vendorizado (UMD/CJS). Así esbuild lo INLINE-a en
// el binario SEA y en dev funciona por el interop ESM↔CJS de Node.
import qrcodeMod from './vendor/qrcode-generator.cjs'

// Según el interop ESM↔CJS llega la función, o un módulo con ella en `default`.
const qrcodeImport = /** @type {typeof qrcodeMod | { default: typeof qrcodeMod }} */ (qrcodeMod)
const qrcode = typeof qrcodeImport === 'function' ? qrcodeImport : qrcodeImport.default

/**
 * Devuelve una string con el QR listo para imprimir en la terminal, **negro sobre
 * blanco** y con zona de silencio blanca, INDEPENDIENTE del tema del terminal.
 *
 * Por qué: los escáneres esperan módulos oscuros sobre fondo claro. Si se dibuja
 * con los colores del terminal (claro sobre oscuro en un terminal oscuro), el QR
 * queda invertido y sin margen blanco → no escanea. Aquí forzamos el color con
 * ANSI: medio bloque superior `▀` con color de TEXTO = módulo de arriba y color de
 * FONDO = módulo de abajo (oscuro=negro, claro=blanco). Compacto (2 filas de
 * módulos por línea) y siempre con el contraste correcto.
 *
 * @param {string} text  Contenido a codificar (modo byte / UTF-8).
 * @param {number} [quiet=5]  Zona de silencio en módulos.
 *
 * La norma pide 4 como MÍNIMO; aquí va uno más a propósito. En una terminal el blanco
 * que dibujamos es lo único que separa el código del fondo oscuro y del texto de la
 * línea de arriba, y un módulo de margen cuesta 2 columnas y 1 fila — mucho menos que
 * un QR que no engancha. Ir por debajo de 4 no se hace ni para ganar filas.
 */
export function qrToString (text, quiet = 5) {
  // typeNumber 0 = autoseleccionar la versión mínima; EC level 'L' (más capacidad).
  const qr = qrcode(0, 'L')
  qr.addData(text) // 'Byte' por defecto para datos no numéricos/alfanuméricos
  qr.make()

  const n = qr.getModuleCount()
  const N = n + quiet * 2
  // Fuera de la cuadrícula = zona de silencio = claro (blanco).
  const dark = (r, c) => {
    const rr = r - quiet; const cc = c - quiet
    if (rr < 0 || cc < 0 || rr >= n || cc >= n) return false
    return qr.isDark(rr, cc)
  }

  const FG = (d) => (d ? 30 : 37) // texto: negro / blanco
  const BG = (d) => (d ? 40 : 47) // fondo: negro / blanco
  const RESET = '\x1b[0m'

  let out = ''
  for (let r = 0; r < N; r += 2) {
    for (let c = 0; c < N; c++) {
      const top = dark(r, c)
      const bot = r + 1 < N ? dark(r + 1, c) : false
      out += `\x1b[${FG(top)};${BG(bot)}m▀`
    }
    out += RESET + '\n'
  }
  return out
}
