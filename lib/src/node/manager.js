/**
 * manager.js — corre TODOS los perfiles del vault a la vez.
 *
 * Cada perfil es un `startVault` independiente: su propia maestra, su propio
 * directorio y su propia conexión al proxy (identificada con SU pubkey). Los N
 * conviven en el mismo daemon: los dispositivos se direccionan por pubkey, así
 * que el perfil «activo» NO limita el servicio —es solo el destino por defecto de
 * la CLI cuando no pasas `--profile`—. Un dispositivo enrolado en el perfil de
 * trabajo sigue funcionando mientras usas el personal, sin cambiar nada.
 */
import { startNodeVault } from './vault.js'
import { openProfiles } from './profiles.js'
import { installNodeGlobals } from './globals.js'
import { dataDir, ensureDir } from './paths.js'
import { Identity } from '@dotrino/identity/node'
import { atRestFor, kekFor } from '../atrest.js'

/**
 * D12 (`docs/acta-de-perfil.md`): la bóveda **no** borra una cuenta que ella manda si
 * quedan otros miembros — antes tiene que pasarle el acta a un dispositivo conectado.
 * Es D6 ("perder el master es perder la cuenta") leído al derecho: con más miembros,
 * el que borra no la pierde solo para él.
 *
 * Pura a propósito (recibe el veredicto ya calculado) para poder probar la regla sin
 * levantar un vault entero.
 */
export function assertCanRemove ({ isMaster, memberCount, sealerCount = 1, name = '' }) {
  // `isMaster` ahora es «¿puedo sellar?». Y con varios selladores, borrar esta bóveda ya
  // NO deja la cuenta muerta si queda otro que pueda sellar: eso es exactamente para lo
  // que existe el multivault, y el freno tiene que dejar de estorbar en ese caso.
  if (!isMaster || memberCount <= 1 || sealerCount > 1) return true
  const others = memberCount - 1
  /** @type {Error & { code?: string, members?: number }} */
  const e = new Error(
    `this vault is the only one that can seal account "${name}", and it has ${others} more device(s): ` +
    'give another one the sealing permission first (`caps <ID> +sealer`). Deleting it like this ' +
    'leaves them with their key and nobody able to seal the record again.'
  )
  e.code = 'MASTER_WITH_MEMBERS'
  e.members = memberCount
  throw e
}

/**
 * Levanta todos los perfiles de `root`, cada uno con su bóveda.
 * @param {object} [opts]
 * @param {string} [opts.root]  la raíz de datos (def. la del usuario)
 * @param {string} [opts.product]  quién corre la bóveda (`vaultd`, `terminal-agent`…); obligatorio
 * @param {string} [opts.version]  su versión; obligatoria
 * @param {string} [opts.proxyUrl]
 * @param {(...a: any[]) => void} [opts.log]
 * @param {(info: { deviceId: string, scope: any, machine: any, profile: string, profileName: string }) => void} [opts.onEnrollChallenge]
 * @param {number} [opts.autoLockMs]  cuánto tarda la consola en cerrarse sola; sin él, el de `openProfiles`
 */
export async function startVaultManager ({ root = dataDir(), product, version, proxyUrl, log = console.log, onEnrollChallenge, autoLockMs } = {}) {
  // Quién corre la bóveda (`vaultd`, `terminal-agent`…): se anuncia con eso (`@dotrino/compat`).
  if (!product || !version) throw Object.assign(new Error('startVaultManager: product and version are required'), { code: 'no-product' })
  ensureDir(root)
  // El keypair de transporte del proxy-client es del PROCESO, no de la identidad:
  // se instala apuntando a la RAÍZ (no al dir de un perfil) para que los perfiles
  // no se peleen por el archivo ni se lo lleven al borrarse.
  installNodeGlobals(root)

  const profiles = openProfiles(root, {
    ...(autoLockMs === undefined ? {} : { autoLockMs }),
    // Que se cierre solo tiene que VERSE: si no, quien vuelve y encuentra la consola
    // pidiendo la contraseña otra vez cree que algo se rompió.
    onAutoLock: (id) => {
      log('[vault] profile %s locked itself after %d min idle (the console; devices keep working)',
        id, Math.round(profiles.autoLockMs / 60000))
      // Y la maestra se va con el candado. Cerrarse solo tiene que soltarla igual que
      // cerrarla a mano: si no, bastaba con esperar a que se cerrara sola para tenerla
      // descifrada en memoria sin candado que valga.
      running.get(id)?.dropMasterKey?.().catch(() => {})
    }
  })
  /**
   * ACUÑAR (o simplemente LEER) la llave de una carpeta, y cerrarla enseguida.
   *
   * Existe porque el nombre de la carpeta sale de la llave y hay que saber cuál es antes
   * de poder ponérselo. La llave se genera en memoria y se escribe acto seguido —no hay
   * costura entre las dos cosas en `Identity.connect`—, así que se acuña donde sea y
   * después se mueve la carpeta.
   *
   * Se CIERRA (`destroy`) antes de devolver: quien llama va a renombrar la carpeta, y una
   * identidad abierta se quedó con la ruta vieja como texto.
   */
  async function mintKey (dir) {
    const identity = await Identity.connect({ dir, atRest: atRestFor(dir) })
    try {
      if (!identity.me?.publickey) await identity.setMyNickname('')
      return identity.me?.publickey || null
    } finally { try { identity.destroy() } catch (_) {} }
  }

  const migrated = await profiles.migrate(mintKey)
  if (migrated?.migrated) log('[vault] single-profile identity migrated to profile %s', migrated.id)

  const running = new Map() // id -> instancia de startVault

  async function open (id) {
    const p = profiles.get(id)
    const tag = p?.name ? `${p.name}` : id
    const v = await startNodeVault({
      dir: profiles.dirOf(id),
      product,
      version,
      proxyUrl,
      log: (...a) => log(`[${tag}]`, ...a),
      isLocked: () => profiles.isLocked(id),
      // Para poder DECIR que este perfil no tiene contraseña, y por tanto que sus
      // variables privadas se abren con material que vive en este mismo disco.
      hasPassword: () => !!profiles.get(id)?.protected,
      // Para la consola remota: la contraseña llega dentro del sobre firmado y hay que
      // convertirla en la llave que abre la copia maestra de los secretos.
      deriveAdminKey: (password) => profiles.adminKey(id, password),
      // ABRIR A DISTANCIA (`docs/abrir-a-distancia.md`). La bóveda no toca el registro de
      // perfiles: se le pasan las tres cosas que necesita y nada más — con qué números
      // deriva el admin, cómo se abre con la derivada, y si hay contraseña de admin puesta.
      secondaryParams: () => profiles.secondaryParams(id),
      openWithSecondary: async (derived) => {
        const r = await profiles.openWithSecondary(id, derived)
        // Igual que `unlock`: abrir el perfil no basta, hay que traer la maestra a memoria.
        // Sin esto el candado diría «abierto» y todo lo que la necesita fallaría en otro
        // sitio y por otro motivo, que es el fallo que ya se pagó una vez.
        try { await running.get(id)?.takeMasterKey?.() } catch (e) {
          try { profiles.lock(id) } catch (_) {}
          throw new Error(`opened the profile but could not open it: ${e.message}`)
        }
        return r
      },
      hasSecondary: () => profiles.hasSecondary(id),
      // La llave del perfil MIENTRAS esté abierto, o null. Con ella, enrolar un servicio
      // con la bóveda abierta le envuelve su cajón en el acto en vez de dejarlo entrar
      // sin poder leer nada (ver `profiles.js`, `llaves`).
      openKey: () => profiles.openKey(id),
      // Camino A: nació para adoptar la cuenta de un aparato (ver profiles.add).
      forAdoption: !!p?.adopt,
      // Ya adoptó: la marca se consume (no vuelve a estar «a la espera»).
      onAdopted: () => { try { profiles.clearAdopt(id) } catch (_) {} },
      onEnrollChallenge: (info) => onEnrollChallenge?.({ ...info, profile: id, profileName: p?.name || '' })
    })
    running.set(id, v)
    return v
  }

  for (const p of profiles.list()) {
    // ANTES de abrir: la carpeta tiene que llamarse como su llave. Es toda la migración
    // (mover la data a la carpeta que le toca) y va aquí porque es el único momento en que
    // la identidad está cerrada — renombrarla abierta la deja escribiendo en la ruta vieja.
    let id = p.id
    try {
      id = await profiles.ensureNamedByKey(p.id, mintKey)
      if (id !== p.id) log('[vault] profile %s renamed to %s (the folder is named after its key)', p.id, id)
    } catch (e) { log('[vault] could not name the folder of %s after its key: %s', p.id, e.message) }
    try { await open(id) } catch (e) { log('[vault] could not open profile %s: %s', id, e.message); continue }
    await ensureProfileKey(id)
  }

  const get = (id) => {
    const v = running.get(id)
    if (!v) throw new Error('profile is not open: ' + id)
    return v
  }

  /**
   * ABRIR Y CERRAR EL PERFIL, con la maestra siguiendo al candado.
   *
   * Va aquí y no en `profiles.js` porque el registro de perfiles no sabe de bóvedas
   * corriendo: sabe de contraseñas. Quien tiene las dos cosas delante es esto.
   */
  /**
   * ABRIR DE VERDAD, NO SOLO QUITAR EL CANDADO.
   *
   * Esto decía `running.get(id)?.takeMasterKey?.()`, y con un `?.` de por medio un perfil
   * que **no estaba corriendo** se marcaba desbloqueado sin abrir nada. Y hay un caso muy
   * normal en el que no está corriendo: **su maestra está sellada bajo la contraseña**, así
   * que al arrancar el servicio no hay frase con la que abrirlo y se queda fuera
   * (`could not open profile …: vault locked`). Justo el perfil que más falta hace abrir
   * era el único al que `unlock` no le hacía nada.
   *
   * Lo que se veía: `status` decía `🔓 desbloqueado` y **cada** petición contestaba
   * `profile is not open`. La TUI se quedaba sin dispositivos, sin un error a la vista.
   *
   * Ahora se arranca si hace falta, y **si algo falla se vuelve a cerrar**: un candado que
   * dice «abierto» sin estarlo es peor que uno cerrado, porque todo lo que venga detrás
   * falla en otro sitio y por otro motivo.
   */
  async function unlock (id, creds) {
    const r = await profiles.unlock(id, creds)
    try {
      // El orden importa: `profiles.unlock` ya dejó la llave del perfil disponible
      // (`openKey`), así que ahora `startVault` sí puede abrir su maestra.
      const v = running.get(id) || await open(id)
      // `takeMasterKey` además la deja SELLADA la primera vez: un perfil que ya tenía
      // contraseña guardaba la maestra bajo la llave de máquina, y se migra aquí, que es el
      // único momento en que la llave del perfil está en la mano.
      await v.takeMasterKey()
    } catch (e) {
      try { profiles.lock(id) } catch (_) {}
      throw new Error(`unlocked the profile but could not open it, so it stays closed: ${e.message}`)
    }
    return r
  }

  /**
   * PONER UNA PUERTA (contraseña o llave de hardware), sellando en el acto.
   *
   * Si el perfil no tenía llave —nunca tuvo candado—, `ensureKey` estrena una, y lo que hasta
   * ahora estaba bajo la llave de la máquina pasa a ella: la copia de recuperación de los
   * secretos y la maestra. El orden importa: primero la puerta (guardada), después volver a
   * sellar. Al revés, un fallo entre medias dejaría la maestra sellada con una llave sin
   * ninguna puerta que la abra, que es justo el fallo que las puertas vienen a quitar.
   */
  async function addDoor (id, spec) {
    const { K, fresh } = profiles.ensureKey(id, { password: spec.kind === 'password' ? spec.password : null })
    // La puerta se fabrica (y se valida) ANTES de sellar nada con esta llave: si fallara
    // después de sellar la maestra, quedaría sellada con una llave que se tira.
    let prepared
    try { prepared = profiles.prepareDoor(id, spec) } catch (e) { if (fresh) profiles.dropFreshKey(id); throw e }
    let v = null
    if (fresh) {
      // ANTES DE GUARDAR NADA: la maestra tiene que abrir con esta llave. Si estaba sellada con
      // otra (un perfil al que se le quitó la contraseña antes de las puertas), una puerta nueva
      // daría un candado que no abre la maestra. Se para y se dice cómo recuperarla.
      try {
        v = running.get(id) || await open(id)
        const r = await v.takeMasterKey()
        if (r?.locked !== false) throw Object.assign(new Error('the master key is sealed with an earlier password: set that same password to recover it'), { code: 'MASTER_SEALED_ELSEWHERE' })
      } catch (e) { profiles.dropFreshKey(id); throw e }
    }
    let door
    try { door = profiles.addDoor(id, { prepared }) } catch (e) { if (fresh) profiles.dropFreshKey(id); throw e }
    if (fresh) {
      const machine = new Uint8Array(kekFor(profiles.dirOf(id)))
      try {
        const r = await v.rekeySecrets?.(machine, K)
        if (r?.rekeyed) log('[vault] secrets recovery copy moved from the machine key to the profile key')
      } catch (e) {
        // No se arrastra: abrir el perfil vuelve a intentarlo (`migrarRecuperacionALaFrase`).
        log('[vault] could not move the recovery copy to the profile key (it will be retried on unlock): %s', e.message)
      } finally { machine.fill(0) }
    }
    return door
  }

  /**
   * TODO PERFIL TIENE LLAVE (dueño, 2026-10-25: «la contraseña puede ser vacía para no estar
   * peleando con el código»). Uno que nació sin ella —todos los anteriores a 0.178 que nunca
   * tuvieron contraseña— lleva la maestra bajo la llave de la máquina; aquí recibe la contraseña
   * VACÍA por el mismo camino que poner cualquier contraseña, que ya sella la maestra y la copia
   * de recuperación con la llave nueva. A partir de ahí hay un solo caso: la maestra va sellada
   * con `K`, y «sin contraseña» es una contraseña más.
   *
   * Si falla no se arrastra: el perfil sigue sirviendo como hasta ahora, y se dice.
   */
  async function ensureProfileKey (id) {
    if (profiles.hasKey(id)) return false
    try {
      await addDoor(id, { kind: 'password', password: '' })
      log('[vault] profile %s now has its own key (empty password): the master key is sealed with it', id)
      return true
    } catch (e) {
      log('[vault] could not give profile %s its own key: %s', id, e.message)
      return false
    }
  }

  /** Quitar una puerta (por id, o `'password'`). Sin la última, el perfil queda sin candado. */
  async function removeDoor (id, which) {
    return profiles.removeDoor(id, which)
  }

  async function lock (id) {
    const r = profiles.lock(id)
    try { await running.get(id)?.dropMasterKey?.() } catch (_) {}
    return r
  }

  /** Resumen para state.json / `profile ls`: identidad + candado de cada perfil. */
  const summary = () => profiles.list().map((p) => {
    const v = running.get(p.id)
    // `online` es ALCANZABLE, no «corriendo»: la bóveda puede estar abierta y con el socket
    // en pie y aun así fuera de la red, si el proxio le rechazó el `identify` (un reloj
    // atrasado al arrancar, p. ej.). Sin esto, eso solo se veía en una línea del log.
    return { ...p, fingerprint: v?.fingerprint || null, iss: v?.master || null, online: v ? !!v.isIdentified?.() : false, running: v?.runningNow?.() || [] }
  })

  return {
    profiles,
    // Abrir y cerrar pasan por AQUÍ, no por `profiles`: son las que mueven la maestra
    // dentro y fuera de la memoria. Llamar a `profiles.lock` a secas deja la llave puesta.
    unlock,
    lock,
    addDoor,
    removeDoor,
    running,
    get,
    list: () => profiles.list(),
    summary,
    current: () => get(profiles.current()),
    currentId: () => profiles.current(),
    resolve: (ref) => profiles.resolve(ref),

    /**
     * Crea un perfil. Con `adopt: true` nace **vacío, esperando la cuenta de un aparato**
     * (camino A): la bóveda pone el sitio y la llave que entrará como miembro, pero la
     * cuenta la trae el dispositivo y se adopta al emparejar.
     */
    async add (name, { adopt = false, kek = null } = {}) {
      const p = await profiles.add(name, { adopt, kek, mintKey })
      await open(p.id)
      await ensureProfileKey(p.id)
      log('[vault] profile created%s: %s (%s)', adopt ? ' (waiting to adopt an account)' : '', p.name || '(no name)', p.id)
      return profiles.get(p.id)
    },

    /** Borra el perfil: cierra su conexión y elimina su maestra y sus datos. */
    async remove (ref) {
      const id = profiles.resolve(ref)
      // FRENO D12 (acta-de-perfil.md): si esta bóveda MANDA la cuenta y quedan otros
      // miembros, borrarla los deja con su llave y sin nadie que pueda volver a sellar
      // el acta: la cuenta muere para todos, en silencio. Primero se le pasa el mando
      // a un dispositivo conectado. (En el dispositivo no hay tal freno: allí borrar
      // se lleva su llave y su copia, y la cuenta sigue viva donde vive el master.)
      const v = running.get(id)
      if (v) {
        const [isMaster, record] = await Promise.all([
          v.isMaster().catch(() => false),
          v.profileMembers().catch(() => ({ members: [] }))
        ])
        // Se cuentan los OTROS: la llave de comunicación de esta misma bóveda es un
        // miembro del acta (`vault` = esta maestra), pero se borra con ella. Contarla
        // impedía borrar cualquier cuenta, aunque no tuviera ni un aparato.
        const members = record?.members || []
        const me = members.find((m) => m.isMe)?.pub
        assertCanRemove({
          isMaster,
          memberCount: members.filter((m) => !(me && m.vault === me)).length,
          sealerCount: (record?.sealers || []).length || 1,
          name: profiles.get(id)?.name || id
        })
      } else {
        log('[vault] profile %s is not open: deleting without being able to check its record', id)
      }
      const res = profiles.remove(id) // valida: no es el único, no está bloqueado
      try { running.get(id)?.close() } catch (_) {}
      running.delete(id)
      log('[vault] profile deleted: %s (%s)', res.name || '(no name)', id)
      return res
    },

    close () { for (const v of running.values()) { try { v.close() } catch (_) {} } running.clear() }
  }
}
