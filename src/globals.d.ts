/**
 * La versión que el empaquetado (esbuild `define`) escribe en el binario. Sin empaquetar no
 * existe, y `version.js` la lee entonces del `package.json`.
 */
declare const __VAULT_VERSION__: string | undefined
