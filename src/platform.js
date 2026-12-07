/**
 * La plataforma de Node vive en la librería (`lib/src/node/platform.js`, `@dotrino/vault/node`)
 * porque un agente puede ser la bóveda de su propio perfil. El daemon la usa como `vaultd`.
 */
import { nodePlatform as libNodePlatform } from '../lib/src/node/platform.js'
import { VERSION } from './version.js'

/** @param {string} dir  el directorio del perfil */
export const nodePlatform = (dir) => libNodePlatform(dir, { product: 'vaultd', version: VERSION })

export default { nodePlatform }
