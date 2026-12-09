/**
 * `@dotrino/vault/node` — la bóveda en Node: el núcleo (`../core/vault.js`) con la plataforma
 * de Node. La usa el daemon (`vaultd`) y cualquier agente que sea la bóveda de su propio perfil
 * (`dotrino-remote-agent/docs/perfil-propio.md`). El protocolo y las reglas son los mismos: solo
 * cambia quién corre la bóveda.
 */
export { startNodeVault } from './vault.js'
export { startVaultManager, assertCanRemove } from './manager.js'
export { openProfiles } from './profiles.js'
export { nodePlatform } from './platform.js'
export { nodeDisk } from './disk.js'
export { installNodeGlobals, fileLocalStorage } from './globals.js'
export { takeLock } from '../lock.js'
export { assertKeyOwnsDir, keyOwnerOf, keyDirName, OWNER_FILE } from './keyowner.js'
