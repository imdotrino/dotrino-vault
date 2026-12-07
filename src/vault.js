/**
 * LA BÓVEDA DEL BINARIO: el núcleo compartido (`lib/src/core/vault.js`) con la plataforma de
 * Node (`@dotrino/vault/node`), como `vaultd`. La pestaña y la extensión corren el MISMO núcleo
 * con la plataforma del navegador, y un agente con perfil propio lo corre con la de Node.
 */
import { startNodeVault } from '../lib/src/node/index.js'
import { dataDir } from './paths.js'
import { VERSION } from './version.js'

/**
 * `platform` suma o cambia piezas de la del binario: la Lambda (`lambda/session.mjs`) pone
 * la URL que la despierta y un cliente del proxio que le dice cuándo hay trabajo.
 * El resto de opciones van tal cual al núcleo.
 * @param {{ dir?: string, platform?: Partial<import('../lib/src/core/vault.js').VaultPlatform> | null } & Omit<Parameters<typeof import('../lib/src/core/vault.js').startVault>[0], 'platform'>} [opts]
 */
export async function startVault ({ dir = dataDir(), platform = null, ...opts } = {}) {
  return startNodeVault({ ...opts, dir, product: 'vaultd', version: VERSION, platform })
}

export default { startVault }
