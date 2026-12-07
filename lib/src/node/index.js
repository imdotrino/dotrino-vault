/**
 * `@dotrino/vault/node` — la bóveda en Node: el núcleo (`../core/vault.js`) con la plataforma
 * de Node. La usa el daemon (`vaultd`) y cualquier agente que sea la bóveda de su propio perfil
 * (`dotrino-remote-agent/docs/perfil-propio.md`). El protocolo y las reglas son los mismos: solo
 * cambia quién corre la bóveda.
 */
import { startVault as startVaultCore } from '../core/vault.js'
import { nodePlatform } from './platform.js'

/**
 * Levanta la bóveda de un perfil cuyo directorio es `dir`.
 *
 * @param {{ dir: string, product: string, version: string, platform?: object | null } & Omit<Parameters<typeof startVaultCore>[0], 'platform'>} opts
 */
export async function startNodeVault ({ dir, product, version, platform = null, ...opts }) {
  if (!dir) throw Object.assign(new Error('startNodeVault: dir is required'), { code: 'no-dir' })
  return startVaultCore({ ...opts, platform: { ...nodePlatform(dir, { product, version }), ...(platform || {}) } })
}

export { nodePlatform } from './platform.js'
export { nodeDisk } from './disk.js'
export { installNodeGlobals, fileLocalStorage } from './globals.js'
export { assertKeyOwnsDir, keyOwnerOf, keyDirName, OWNER_FILE } from './keyowner.js'
