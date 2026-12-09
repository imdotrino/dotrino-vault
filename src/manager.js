/**
 * Vive en la librería: `lib/src/node/manager.js` (`@dotrino/vault/node`), para que un agente con
 * perfil propio corra el MISMO gestor de perfiles. Aquí solo se dice que quien lo corre es `vaultd`.
 */
import { startVaultManager as startLibManager } from '../lib/src/node/manager.js'
import { VERSION } from './version.js'

/** @param {Omit<Parameters<typeof startLibManager>[0], 'product' | 'version'>} [opts] */
export const startVaultManager = (opts = {}) => startLibManager({ ...opts, product: 'vaultd', version: VERSION })
export * from '../lib/src/node/manager.js'
