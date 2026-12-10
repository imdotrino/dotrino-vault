/**
 * LO QUE NODE PONE PARA CORRER LA BÓVEDA (`../core/vault.js`): el disco del perfil, la
 * identidad leída de su directorio, `/proc`, el nombre de la máquina y el socket de esta máquina
 * por socket de archivo. El navegador pone lo suyo; el núcleo es el mismo.
 *
 * Vive en la librería (`@dotrino/vault/node`) y no solo en el daemon porque cualquier
 * agente de Node puede ser la bóveda de su propio perfil (`dotrino-remote-agent/docs/
 * perfil-propio.md`): levanta el mismo núcleo con esta plataforma. Quien la usa dice qué
 * producto es y su versión.
 */
import os from 'node:os'
import path from 'node:path'
import { Identity } from '@dotrino/identity/node'
import { readProcContext } from '../proc.js'
import { kekFor, migrateFile, encryptText, decryptText, atRestFor } from '../atrest.js'
import { assertKeyOwnsDir } from './keyowner.js'
import { installNodeGlobals } from './globals.js'
import { nodeDisk } from './disk.js'

/**
 * @param {string} dir  el directorio del perfil
 * @param {{ product: string, version: string }} who  quién corre la bóveda (`vaultd`, `terminal-agent`…)
 */
export function nodePlatform (dir, { product, version } = /** @type {any} */ ({})) {
  if (!product || !version) {
    throw Object.assign(new Error('nodePlatform: product and version are required'), { code: 'no-product' })
  }
  const disk = nodeDisk(dir)
  // El transporte del ecosistema guarda su par en `localStorage`, y en Node no lo hay.
  installNodeGlobals(dir)
  return {
    disk,
    product,
    version,
    hostname: () => os.hostname(),
    readProcContext,
    noticeGroupMs: Number(process.env.DOTRINO_VAULT_NOTICE_MS) || 3000,
    // EL BLUETOOTH del transporte (proxy-client docs/bluetooth.md): en Linux, por BlueZ; en
    // otro sistema el pilar no encuentra con qué y sigue sin él. Sirve para anunciar cerca la
    // invitación de emparejar (pairing-protocol.md §1.6) y como escalón directo.
    bluetooth: true,
    // LA RED LOCAL (proxy-client docs/lan.md): la misma invitación por mDNS, en Linux, macOS y
    // Windows. No abre ningún puerto: es un anuncio multicast.
    lan: true,
    // EL SOCKET DE ESTA MÁQUINA (proxy-client docs/socket-local.md): escalón 1. Un servicio de la
    // misma máquina le habla sin salir a internet, y sin proxio. Antes era un socket propio
    // (`localdesk.js`) que elegía por su cuenta, fuera de la escalera.
    local: true,
    async openIdentity ({ openKey = null, log = console.log } = {}) {
      // CIFRADO EN REPOSO ligado a esta máquina: ningún archivo del dir queda en claro, así
      // que copiarlos a otro equipo no sirve de nada. La identidad se migra AQUÍ (verificando
      // antes de reemplazar); el resto lo hace su propio almacén al abrirse.
      try {
        const r = migrateFile(path.join(dir, 'identity.json'), kekFor(dir))
        if (r === 'migrated') log('[vault] identity encrypted at rest (bound to this machine)')
      } catch (e) { log('[vault] could not encrypt the identity at rest:', e.message) }
      /**
       * EL CANDADO DE LA MAESTRA. La mitad privada se guarda sellada con la llave que sale de
       * la contraseña del perfil (`openKey`), no con la de la máquina: cerrada, la maestra no
       * está en memoria y no hay con qué sacarla del disco. Un perfil sin contraseña no tiene
       * `openKey`: se queda bajo la llave de máquina, y la consola lo dice en voz alta.
       */
      const keyLock = {
        seal: async (text) => { const k = openKey?.(); return k ? encryptText(text, k) : null },
        open: async (blob) => { const k = openKey?.(); if (!k) return null; try { return decryptText(blob, k) } catch (_) { return null } }
      }
      const identity = await Identity.connect({ dir, atRest: atRestFor(dir), keyLock })
      // ESTE DIRECTORIO ES DE ESTA LLAVE: varias bóvedas en un disco, cada una con el suyo.
      assertKeyOwnsDir(dir, identity.me?.publickey || null)
      return identity
    }
  }
}

export default { nodePlatform }
