/**
 * Tipos de `qrcode-generator.cjs` (MIT, Kazuhiko Arase), vendorizado tal cual: lo que usa
 * `src/qr.js`. El código de terceros no se toca; esto solo dice su forma.
 */
declare namespace qrcode {
  type ErrorCorrectionLevel = 'L' | 'M' | 'Q' | 'H'
  type Mode = 'Numeric' | 'Alphanumeric' | 'Byte' | 'Kanji'
  interface QRCode {
    addData (data: string, mode?: Mode): void
    make (): void
    getModuleCount (): number
    isDark (row: number, col: number): boolean
  }
}
/** `typeNumber` 0 = la versión mínima que quepa. */
declare function qrcode (typeNumber: number, errorCorrectionLevel: qrcode.ErrorCorrectionLevel): qrcode.QRCode
export = qrcode
