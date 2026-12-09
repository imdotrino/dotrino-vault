/**
 * La bóveda de UN perfil en Node: el núcleo (`../core/vault.js`) con la plataforma de Node.
 * Aparte de `index.js` para que el gestor de perfiles (`manager.js`) la importe sin ciclo.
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
