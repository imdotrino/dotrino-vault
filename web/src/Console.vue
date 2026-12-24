<script setup>
/**
 * Consola «Dónde vive tu perfil» — la ÚNICA pantalla del ecosistema donde se gestionan
 * los dispositivos de un perfil. Muestra el acta: quién es del perfil, qué puede hacer
 * cada uno y quién manda (el master, el único que puede cambiarla).
 *
 * Cero criptografía aquí dentro: todo va por RPC al iframe de identidad
 * (`@dotrino/identity`), que es quien custodia la llave y sella el acta.
 * Diseño: dotrino-vault/docs/acta-de-perfil.md
 */
import { ref, computed, watch, markRaw, onMounted, onBeforeUnmount, defineAsyncComponent } from 'vue'
/**
 * Del PAQUETE, no de `../../lib/src`. Es tentador —el `lib/` está aquí al lado, y
 * `invite.js` sí se importa así—, pero `admin.js` importa `@dotrino/identity/content`
 * por su nombre, y ese nombre se resuelve desde donde vive el archivo: en CI solo se
 * instala `web/`, así que desde `lib/` no hay `node_modules` que valga y el build falla.
 * `invite.js` se salva porque no importa nada.
 *
 * Lo que sí se arregla es la VERSIÓN: iba por 0.50 con el `lib/` de este mismo repo en
 * 0.52, y nadie lo miraba porque el `package.json` no miente — dice exactamente lo viejo
 * que es. Ahora `test/web-pin-up-to-date.test.mjs` no deja que se separen.
 */
import { buildSealedVar } from '@dotrino/vault/admin'
// La MISMA cripto que usa la bóveda para abrirlo: se importa, no se copia.
import { sealedAdminKey } from './adminKey.js'
import { makeEphemeralKey, openSealed, seal } from '@dotrino/vault/sealed'
import { sealKeyAt, sealersOf, verifyActa } from '@dotrino/identity/acta'
import { verifyDeviceSig } from '@dotrino/identity/capabilities'
import { Identity } from '@dotrino/identity'
// El permiso → scope lo dice el acta, no una tabla copiada aquí.
import { capScope, DEVICE_CAPS } from '@dotrino/identity/acta'
import { machineLine } from '@dotrino/identity/machine'
import { deprecationFor, deprecationText, deprecationSummary } from '@dotrino/vault/deprecation'
// El QR, el del ecosistema: dibujarlo y leerlo (cámara o foto) con @dotrino/qr.
import { qrSvg } from '@dotrino/qr/svg'
import { scanFrame, scanImageFile } from '@dotrino/qr'
import Vars from './Vars.vue'
import { identityOptions } from './identity.js'
import { parseInvite, inviteUrl } from '../../lib/src/invite.js'
import { groupMembers, isCommKey } from '../../lib/src/core/memberGroups.js'

/**
 * La bóveda-en-pestaña (lo que atiende las peticiones de contraseñas) se carga aparte:
 * arrastra el transporte y el gestor, y solo hace falta cuando la bóveda es ESTE aparato.
 */
const Vault = defineAsyncComponent(() => import('./Vault.vue'))

/**
 * `mode`:
 *   · `console` (`/vault`) — la pantalla ADMINISTRATIVA: dónde vive tu bóveda, el acta,
 *     los miembros y los permisos. Ignora cualquier invitación que venga en la URL: aquí
 *     no se empareja.
 *   · `pair` (`/d`)          — SOLO emparejar. Es la dirección corta a la que apunta el
 *     QR, y lo que hace es una cosa y nada más. Mezclarla con la consola era lo que
 *     hacía que llegar por un QR te dejara delante de una pantalla llena de botones sin
 *     saber en cuál estabas.
 */
const props = defineProps({
  lang: { type: String, default: 'es' },
  mode: { type: String, default: 'console' }
})
const pairOnly = computed(() => props.mode === 'pair')
// /approvals: SOLO los pedidos. Responsabilidades separadas: /vault administra el perfil,
// /approvals es donde se dice que sí o que no (y a donde apunta el aviso del teléfono).
const approvalsOnly = computed(() => props.mode === 'approvals')

const T = {
  es: {
    title: 'Dónde vive tu perfil',
    lead: 'Estos son los dispositivos de tu perfil y lo que puede hacer cada uno. El acta la firman tus bóvedas, todas con la misma autoridad, y ninguna llave sale nunca de su dispositivo.',
    loading: 'Cargando…',
    err_connect: 'No se pudo abrir tu identidad. Recarga la página e inténtalo otra vez.',
    profile: 'Perfil', version: 'Versión del acta', master: 'Bóvedas',
    page_build: 'Esta página sale del commit',
    copy_id: 'Copiar el identificador completo',
    members: 'Dispositivos', me: 'este dispositivo', is_master: 'Bóveda',
    grp: { vaults: 'Bóvedas', devices: 'Aparatos', services: 'Servicios' }, comm_key: 'llave de comunicación',
    caps: { sign: 'Firma por ti', store: 'Guarda tu contenido', read: 'Lee tu contenido', admin: 'Administra el perfil', approve: 'Aprueba pedidos', passwords: 'Pide tus contraseñas y passkeys', sealer: 'Sella el acta (otra bóveda)', unattended: 'Recibe claves sin aprobación', replica: 'Atiende cuando la bóveda no está', terminal: 'Abre consolas en tus máquinas', desktop: 'Usa el escritorio de tus máquinas', transport: 'Recibe el TURN y el buzón del perfil' },
    service: 'servicio',
    service_note: 'Un servicio solo puede abrir las claves de su propio nombre: no ve nada más de lo tuyo.',
    debt_t: 'Este aparato todavía no puede abrir:',
    debt_b: 'se le entregan solas cuando abras la bóveda en su máquina, o en cuanto otro aparato del mismo servicio esté encendido.',
    caps_none: 'sin permisos',
    caps_draft: (n) => `Permisos sin guardar en ${n} dispositivo(s). Se guardan todos juntos.`,
    caps_save: 'Guardar', caps_discard: 'Descartar',
    info_label: 'Qué es esto',
    sync_err_t: 'No se pudo hablar con tu bóveda',
    // El reintento es AUTOMÁTICO: nadie tiene que pulsar nada para que una lista se ponga
    // al día. Lo único que se enseña es el estado — cuándo se confirmó por última vez.
    sync_checking: 'comprobando con tu bóveda…',
    sync_at: (h) => `confirmado con tu bóveda a las ${h}`,
    sync_stale: 'sin confirmar con tu bóveda',
    // Este aparato guarda el acta de una bóveda con la que ya no puede hablar. No es un
    // fallo de red, y por eso se callaba: se tomaba por «todavía no está en ninguna».
    nolink_t: 'Este dispositivo ya no puede hablar con tu bóveda',
    nolink_b: 'No le queda conexión guardada, así que lo de abajo es una copia vieja y no hay forma de actualizarla desde aquí. Conéctalo otra vez.',
    sync_err_b: 'Lo de abajo es la última copia que tiene este dispositivo, puede estar desfasada. ¿Está encendida la bóveda?',
    solo_warn_t: 'Solo tienes este dispositivo',
    solo_warn_b: 'Si lo pierdes, pierdes el perfil: no hay forma de recuperarlo. Conecta al menos otro dispositivo o tu bóveda.',
    not_master_t: 'Este dispositivo no es una bóveda',
    not_master_b: 'Los cambios (conectar, quitar o cambiar permisos) se hacen desde una bóveda.',
    not_master_admin_b: 'Pero puede administrar: conectar y quitar dispositivos desde aquí. Cambiar permisos sigue siendo cosa de una bóveda.',
    act_add: 'Conectar un dispositivo', act_remove: 'Quitar',
    act_renounce: 'Que este dispositivo deje de firmar por su cuenta', act_renounced: 'Ya no firma',
    // Se dice lo que PASA, incluido el límite: a un aparato apagado no le llega nada. Lo
    // único que le borra la cuenta es el aviso firmado, y ese necesita que se conecte.
    // Callarlo hacía creer que quitar borra al instante en el otro lado, y no.
    confirm_remove: '¿Quitar este dispositivo del perfil? Dejará de entrar y no podrá abrir lo que guardes a partir de ahora. Si está apagado, lo suyo sigue ahí hasta que se conecte: es entonces cuando se le borra.',
    // Quitarse a UNO MISMO no es lo mismo y no puede preguntarse igual: aquí se acaba la
    // cuenta en este aparato, y eso hay que decirlo antes, no descubrirlo después.
    confirm_remove_me: 'Vas a quitar ESTE dispositivo. Aquí se cierra la cuenta: dejará de firmar, de leer y de guardar, y lo que tenga guardado se borra. Para volver a usarla habría que conectarlo otra vez desde tu bóveda.',
    // Estado de cada aparato: no es documentación, es el dato que hace falta para decidir.
    dev_until: (d) => 'conectado hasta el ' + d,
    dev_since: (d) => 'se conectó el ' + d,
    // Abrir la bóveda desde aquí. Es una pantalla ADMINISTRATIVA: dice el estado y ofrece
    // la acción, sin explicar qué es una bóveda (§5.1).
    lock_t: 'La bóveda está cerrada',
    lock_state_open: 'abierta',
    lock_state_closed: 'cerrada',
    lock_b: 'Puedes abrirla desde aquí con su contraseña de administración. No es la tuya de siempre: es otra, aparte, que solo sirve por este camino.',
    lock_no: 'Si quieres abrirla desde aquí, ponle una contraseña de administración en su máquina:',
    lock_pwd: 'Contraseña de administración',
    lock_go: 'Abrir',
    lock_going: 'Abriendo…',
    unlock_no: 'la bóveda no dio con qué cifrar: puede que sea una versión anterior',
    unlock_wait: (s) => `Demasiados intentos. Espera ${s} s.`,
    // Qué versión corre cada aparato (CONVENCIONES §14). El aviso no bloquea nada: existe
    // para que una incompatibilidad deje de parecer que ese aparato está apagado.
    dev_runs: (v) => 'corre ' + v,
    dev_notify_yes: 'le llegan avisos', dev_notify_unknown: 'no ha dicho si le llegan avisos',
    dev_mismatch: (p, v) => '⚠ ' + p + ' ' + v + ' no cuadra',
    dev_needs: (caps) => '⚠ necesita ' + caps,
    dev_needs_b: (caps) => 'Este servicio dice que necesita ' + caps + ' y el acta no se lo da: sin eso no funciona del todo.',
    dev_needs_add: 'Añadir lo que falta',
    vault_runs: (p, v, n) => 'Esta bóveda corre ' + p + ' ' + v + ' (protocolo ' + n + ')',
    dev_nocert: 'sin acceso',
    dev_cert_by: (v) => `con papel de ${v || 'otra bóveda'}`,
    dev_nocert_b: 'Está en tu lista pero ya no puede entrar. Si ya no lo usas, quítalo; si lo sigues usando, conéctalo otra vez.',
    // Este dispositivo salió del perfil (lo quitaron aquí o desde otro lado).
    gone_t: 'Este dispositivo ya no está en el perfil',
    gone_b: 'Se quitó del perfil y la cuenta se borró de este aparato con lo que tenía guardado.',
    // Qué queda al recargar lo decide el arranque (otra cuenta tuya, o una nueva si esa
    // era la única), así que aquí no se promete cuál: se dice que recargues.
    gone_reload: 'Recarga y seguirás con otra de tus cuentas; si esa era la única, se estrenará una nueva.',
    gone_reload_go: 'Recargar',
    gone_stuck: 'La cuenta no se pudo borrar de este aparato:',
    gone_go: 'Conectar este dispositivo',
    // La bóveda nos rechaza pero SIN aviso firmado: se cuenta, no se borra nada.
    rejected_t: 'Tu bóveda está rechazando a este dispositivo',
    rejected_b: 'Puede que lo hayan quitado del perfil. Aquí no se borra nada por un mensaje suelto: enciende tu bóveda y vuelve a abrir esta página para saberlo con certeza.',
    confirm_renounce: 'Este dispositivo dejará de firmar con su propia llave: a partir de ahora le pedirá cada firma a tu bóveda. Podrás devolvérselo desde una bóveda. ¿Seguir?',
    yes: 'Sí, hazlo', cancel: 'Cancelar',
    // --- Pantalla del PROCESO de conectar (se lleva la página entera) ---
    flow_connecting: 'Hablando con tu bóveda…',
    flow_connecting_b: 'Un momento. En cuanto responda te daremos un código de seis dígitos.',
    flow_waiting: 'Esperando a que lo apruebes…',
    pair_code_cli: 'Si tu bóveda es la de la computadora:',
    flow_close: 'Ver mis dispositivos',
    flow_failed: 'No se pudo conectar',
    pair_t: 'Conectar este dispositivo a una bóveda',
    pair_b: 'Escanea el código que te muestra tu bóveda, o pégalo aquí.',
    pair_scan: 'Escanear con la cámara', pair_file: 'Abrir imagen o archivo',
    pair_paste: 'Pegar el código', pair_go: 'Conectar',
    pair_bad: 'Ese código no vale. Copia otra vez el que te muestra tu bóveda.',
    pair_old: 'Ese código es de una versión antigua. Genera uno nuevo en tu bóveda.',
    pair_wait: 'Conectando… espera un momento.',
    pair_code_t: 'Escribe este código en tu bóveda',
    pair_code_b: 'Ábrela y teclea estos seis dígitos para aprobar la conexión. Nadie más los conoce.',
    pair_done: 'Listo, este dispositivo ya está conectado.',
    // ALTA NATIVA (app de Dotrino): la llave vive en el chip del teléfono y solo aprueba.
    native_step: 'Para aprobar desde la pantalla Pedidos de este teléfono, asígnale el permiso en tu bóveda:',
    adopt_done: 'Listo, tu cuenta ya vive en tu bóveda.',
    adopt_done_b: 'Sigue siendo la misma cuenta de siempre: los mismos contactos, lo mismo firmado, nada que volver a hacer. Lo que cambió es que ahora la guarda tu bóveda, que es quien firma sus cambios, y este aparato es uno más de los que la usan.',
    pair_new_account: 'Se creará aquí una cuenta nueva: la de tu bóveda. La que estás usando ahora no se toca.',
    ann_t: 'Esto es lo que quiere hacer tu bóveda',
    ann_join_h: (n) => n ? `Crear en este dispositivo una cuenta nueva: «${n}», la de tu bóveda.` : 'Crear en este dispositivo una cuenta nueva: la de tu bóveda.',
    ann_join_c: 'La cuenta que estás usando ahora no se toca. Al terminar tendrás dos y podrás cambiar entre ellas cuando quieras.',
    ann_adopt_h: (n) => n ? `Guardar y administrar tu cuenta «${n}»: pasaría a vivir en tu bóveda.` : 'Guardar y administrar la cuenta que usas en este dispositivo.',
    ann_adopt_c: 'Tu cuenta seguiría siendo la misma para todo el mundo, pero a partir de ahí los cambios los firmaría tu bóveda: este dispositivo dejaría de ser quien firma los cambios.',
    ann_adopt_no: 'Este dispositivo todavía no sabe entregar su cuenta. Actualiza la página, o elige la otra opción en tu bóveda.',
    ann_go: 'Continuar', ann_cancel: 'Cancelar',
    two_title: 'Ahora tienes dos cuentas en este aparato',
    two_body: 'La que ya usabas sigue intacta, y se agregó la de tu bóveda, que es la que estás usando ahora. Puedes cambiar entre ellas cuando quieras desde el botón de tu foto, arriba.',
    two_del: 'Si no quieres conservar la anterior:',
    two_del_1: 'Abre tu página de perfil.',
    two_del_2: 'En «Tus perfiles», pulsa Borrar en la cuenta que no quieras.',
    two_del_3: 'Confirma. Se va con todo lo suyo y no se puede deshacer.',
    two_del_link: 'Abrir mi página de perfil',
    pair_fail: 'No se pudo conectar: ',
    cam_err: 'No se pudo abrir la cámara. Pega el código a mano.',
    no_qr: 'No se encontró ningún código en esa imagen.',
    // DÓNDE VIVE TU BÓVEDA. Es el dato del que cuelga todo lo demás de esta pantalla, y
    // por eso va arriba y sin (i): no es una explicación, es el estado.
    at_self: 'Tu bóveda es este dispositivo',
    at_self_on: 'escuchando a tus otros aparatos',
    at_self_wait: 'encendiendo…',
    at_self_busy: 'la está atendiendo otra pestaña tuya',
    at_self_err: 'no pudo encenderse:',
    at_remote: (n) => (n ? `Tu bóveda es «${n}»` : 'Tu bóveda es otra máquina'),
    at_remote_off: 'sin confirmar todavía',
    // QUÉ BÓVEDA SE ADMINISTRA, cuando la cuenta tiene más de una (la de este navegador y la
    // de la nube, por ejemplo). Todas guardan lo mismo; lo que cambia es a cuál se le habla.
    pick_label: 'Qué bóveda administras',
    choose_title: 'Tus bóvedas',
    choose_current: 'perfil activo',
    choose_noname: 'Perfil sin nombre',
    choose_change: 'Cambiar de bóveda',
    pick_here: 'Este navegador',
    at_pick: (n) => `Administras «${n}»`,
    at_pick_wait: 'preguntando… si estaba dormida, tarda unos segundos en despertar',
    at_pick_on: 'contesta',
    pick_serve: 'La bóveda de este navegador funciona mientras haya una página suya abierta y visible: se abrió en otra ventana. Déjala abierta.',
    pick_serve_again: 'Abrir la ventana',
    self_b: 'Este aparato hace de bóveda mientras esta página esté abierta. Otros aparatos tuyos se conectan a él.',
    self_add: 'Conectar otro aparato a esta bóveda',
    self_pair: 'Generar el código',
    self_caps: 'Qué podrá hacer',
    self_caps_b: 'Entra ya con estos. Se pueden cambiar después en la lista de arriba.',
    self_caps_scope: 'Marca también firma, lee, guarda, contraseñas o réplica.',
    self_pending: 'Un dispositivo quiere conectarse',
    pass_t: 'Contraseñas que guarda esta bóveda',
    // ENTRAR CON USUARIO Y CONTRASEÑA. Pantalla administrativa (§5.1): lista, datos y
    // botones. El qué-es-esto va detrás de la (i).
    lg_t: 'Entrar con usuario y contraseña',
    lg_b: 'Un aparato de tu cuenta que se abre escribiendo una dirección y una contraseña, sin tener que conectar nada. Sirve para entrar desde un equipo prestado. Su llave vive aquí, cerrada con algo que solo sale de esa contraseña.',
    lg_none: 'No hay ninguno.',
    bk_t: 'Respaldo',
    bk_b: 'Un archivo cifrado con una contraseña que eliges tú, con lo que guarda esta bóveda: las variables de cada cajón, tu perfil y tus contraseñas. Las llaves no van. Sirve de copia y para mover un cajón a otra bóveda.',
    bk_all: 'Sin marcar ninguno, se exportan todos.',
    bk_some: (n) => n === 1 ? 'Se exporta el cajón marcado.' : `Se exportan los ${n} cajones marcados.`,
    bk_none: 'No hay nada que respaldar todavía.',
    bk_passwords: 'contraseñas',
    bk_profile: '@me (tu perfil)',
    bk_device: (id, label) => `aparato ${id}${label ? ' (' + label + ')' : ''}`,
    bk_pass: 'Contraseña del respaldo',
    bk_pass2: 'Repítela',
    bk_short: 'Tiene que tener al menos 12 caracteres. Varias palabras al azar funcionan bien.',
    bk_export: 'Exportar',
    bk_exporting: 'Exportando…',
    bk_saved: (f) => `Descargado: ${f}. La contraseña no se puede recuperar.`,
    bk_saved_missing: (f, n) => `Descargado ${f}, pero ${n} contraseña(s) no entraron: ábrelas una vez desde un aparato con «contraseñas» y repite.`,
    bk_file: 'Archivo del respaldo',
    bk_plan: 'Ver qué trae',
    bk_opening: 'Abriendo…',
    bk_all_conflicts: 'Todos los choques:',
    bk_keep: 'Conservar lo de aquí',
    bk_replace: 'Reemplazar',
    bk_no_device: 'no entra: ese aparato no está en esta cuenta',
    bk_move_ph: 'otro grupo, o el ID de un aparato',
    bk_move: 'Mover',
    bk_status: { new: 'nuevo', same: 'igual', conflict: 'choca' },
    bk_counts: (c) => `${c.new} nuevo(s) · ${c.same} igual(es) · ${c.conflict} choque(s)${c.skipped ? ` · ${c.skipped} sin destino` : ''}`,
    bk_undecided: (n) => `Falta decidir ${n} choque(s)`,
    bk_import: 'Importar',
    bk_importing: 'Importando…',
    bk_imported: (w, k, p) => `Importado: ${w} escrito(s), ${k} conservado(s)${p ? ` · ${p} se quedan privadas` : ''}.`,
    bk_no_such_device: (id) => `No hay ningún aparato ${id} en esta cuenta.`,
    bk_bad_target: 'Usa el nombre de un grupo (minúsculas, números y guiones) o el ID de un aparato.',
    bk_err_locked: 'La bóveda está cerrada: ábrela para exportar o importar.',
    bk_err_password: 'Esa contraseña no abre este respaldo.',
    bk_err_not_backup: 'Ese archivo no es un respaldo de la bóveda.',
    bk_err_corrupt: 'El respaldo está dañado: no se puede leer.',
    bk_err_changed: 'La bóveda cambió y apareció un choque nuevo. No se importó nada: vuelve a ver qué trae.',
    lg_user: 'Usuario', lg_user_ph: 'ana',
    lg_label: 'Para qué equipo', lg_label_ph: 'el cyber de la esquina',
    lg_pass: 'Contraseña', lg_pass2: 'Repítela',
    lg_caps: 'Qué podrá hacer',
    lg_add: 'Crear', lg_adding: 'Creando…',
    lg_short: 'La contraseña tiene que tener al menos 12 caracteres.',
    lg_mismatch: 'Las dos contraseñas no son iguales.',
    lg_made: (a) => `Listo. Se entra con ${a} y esa contraseña.`,
    lg_addr: 'Dirección',
    lg_open: (n) => `${n} abierto${n === 1 ? '' : 's'}`,
    lg_used: 'usado',
    lg_blocked: (s) => `en espera ${s} s`,
    lg_close: 'Cerrar sesiones', lg_unblock: 'Quitar la espera',
    lg_passwd: 'Cambiar contraseña', lg_rm: 'Quitar',
    lg_old: 'Contraseña actual', lg_new: 'Contraseña nueva',
    lg_rm_sure: (u) => `¿Quitar «${u}»? Su llave sale del acta y ese equipo deja de entrar.`,
    lg_only_vault: 'Esto solo se administra desde la bóveda: abre esta página en el aparato que la hace.',
    self_code_ph: 'Los 6 dígitos que muestra',
    self_approve: 'Aprobar', self_reject: 'Rechazar',
    // --- Administrar la bóveda desde aquí (consola remota) ---
    // El QR solo sirve si el otro aparato tiene cámara y está delante. El enlace sirve
    // siempre, y es lo mismo: la misma invitación, escrita.
    invite_url: 'O pásale este enlace:',
    invite_copy: 'Copiar enlace', invite_copied: 'Copiado',
    // PEDIDOS DE APROBACIÓN: un cajón con aprobación por uso espera la firma de este aparato.
    apv_t: 'Pedidos',
    apv_none: 'Nadie está pidiendo nada.',
    // LAS ÚLTIMAS 24 HORAS: lo que ya pasó, para que un aviso que sonó tenga algo detrás.
    mv_t: 'Últimas 24 horas',
    mv_none: 'Nada en las últimas 24 horas.',
    mv_vault: 'La bóveda',
    mv_what: { read: (ns) => `pidió las claves de «${ns}»`, write: (ns) => `quiso guardar variables en «${ns}»`, reveal: (ns) => `pidió ver una variable de «${ns}»`, passwords: () => 'pidió una contraseña', update: () => 'pidió actualizarse', incident: () => 'incidente de seguridad' },
    mv_outcome: { approved: 'aprobado', denied: 'denegado', blocked: 'bloqueado', ignored: 'ignorado', withdrawn: 'retirado', expired: 'caducó sin respuesta' },
    mv_by: (who) => `por ${who}`,
    mv_delivered: { secrets: (ns) => `se llevó las claves de «${ns}» sin pedir aprobación`, passwords: () => 'se llevó una contraseña sin pedir aprobación' },
    mv_updated: (v) => `se actualizó a ${v}`,
    mv_needs_root: (v) => `tiene la versión ${v} esperando: instálala a mano (necesita permisos de administrador)`,
    mv_contested: 'Dos aparatos respondieron a la misma invitación de emparejar y se canceló.',
    apv_error: 'No se pudieron consultar los pedidos:',
    apv_asks: 'pide tus claves de',
    apv_writes: 'quiere guardar variables en',
    apv_reveals: 'quiere VER el valor de',
    apv_reveals_of: 'en',
    apv_update: (v, de) => `La bóveda quiere actualizarse a la ${v}` + (de ? ` (ahora ${de})` : '') + '. Se verifica antes de instalar.',
    apv_update_device: (quien, v, de) => `${quien} quiere actualizarse a la ${v}` + (de ? ` (ahora ${de})` : '') + '.',
    apv_keys: 'Variables:',
    apv_passwords: 'quiere leer una contraseña guardada',
    apv_passwords_remove: 'quiere borrar una contraseña o passkey guardada',
    apv_passwords_change: 'quiere cambiar una contraseña o passkey guardada',
    apv_fields: 'Campos:',
    apv_field: { password: 'contraseña', totp: 'código de verificación (2FA)', passkey: 'llave de acceso (passkey)', webauthn: 'llave de acceso (passkey)', notes: 'notas' },
    apv_passwords_hint: 'Al aprobar una contraseña, ese aparato puede leer contraseñas hasta que la bóveda se reinicie.',
    apv_left: 'vence en',
    apv_approve: 'Aprobar', apv_deny: 'Denegar',
    apv_incident: (reporter) => `falló la clave de la terminal de ${reporter} tres veces seguidas`,
    apv_block: 'Bloquear', apv_ignore: 'Ignorar',
    apv_block_hint: 'Bloquear deja al aparato fuera de la bóveda y de tus máquinas sin quitarlo de la cuenta; se desbloquea en la bóveda (dotrino-vault unblock) o desde /vault.',
    blocked_title: 'Bloqueados', blocked_since: 'desde', blocked_by: 'por', blocked_unblock: 'Desbloquear', blocked_block: 'Bloquear',
    apv_warn: 'Aprueba solo si eres tú quien acaba de pedirlas desde ese aparato. Si no esperabas este pedido, deniégalo.',
    apv_push_ask: 'Avisarme de pedidos en este navegador',
    apv_push_on: 'Este navegador te avisa de los pedidos, también con la pestaña cerrada.',
    apv_push_denied: 'El navegador tiene bloqueados los avisos de esta página: sin ellos solo verás los pedidos con esta pestaña abierta.',
    apv_push_err: 'No se pudieron activar los avisos:',
    apv_cmd: 'Está ejecutando',
    apv_cwd: 'desde',
    apv_nocmd: 'No dice qué está ejecutando.',
    apv_cmderr: 'No se pudo leer qué está ejecutando:',
    apv_proc: 'comprobado en la máquina de la bóveda',
    apv_declared: 'lo dice el propio aparato, sin comprobar',
    apv_grant_hint: 'Al aprobar, este mismo comando desde esta misma carpeta entra durante una hora, y la hora se renueva cada vez que lo pide. Cualquier otro comando vuelve a preguntarte.',
    apv_grants_t: 'Aprobados por ahora',
    apv_grants_none: 'Nada aprobado por ahora.',
    apv_grants_left: 'caduca en',
    apv_grants_min: 'min sin usarse',
    apv_grants_revoke: 'Quitar',
    apv_grants_uses: 'usos',
    apv_error: 'no se pudo preguntar a esta cuenta:',
    apv_nocap: 'Este aparato no aprueba pedidos. Concédeselo desde la bóveda, en tu computadora:',
    // VARIABLES DE ENTORNO. Lenguaje llano (CONVENCIONES §9.1): no se dice «secreto de
    // servicio» ni «namespace», se dice qué es y quién lo puede ver.
    var_t: 'Variables de tus aplicaciones',
    var_awaiting: 'Falta tu aprobación: la variable se guarda cuando la apruebes desde un aparato que aprueba —el teléfono o un navegador— (tienes 5 minutos).',
    var_b: 'Son los datos de configuración que tus aplicaciones necesitan para funcionar (una clave, una dirección, un número). Los guarda tu bóveda. Un grupo lo usan todas las máquinas; las de un servicio están en su fila, arriba, y solo las ve él. Todas se guardan cifradas. Las públicas puedes verlas aquí; las privadas no enseñan su valor —no sale de la computadora de tu bóveda— pero le puedes dar uno nuevo igual. Marcarla «privada» también es pedir que te avise antes de entregarla.',
    var_shared: 'la usan todas las máquinas',
    pend_t: 'Hay variables sin entregar',
    pend_b: 'Estos aparatos aún no tienen la llave de su grupo, así que no leen esas variables. Se arregla solo cuando otro aparato del grupo está encendido y se la reparte, o al abrir la bóveda en su computadora.',
    pend_rotate: 'salió un aparato del grupo',
    pend_rewrap: 'sin llave todavía',
    pend_vault: (v) => `A otra bóveda de la cuenta se la pone ${v ? '«' + v + '»' : 'esta bóveda'} al abrirse: abrir esa otra no lo arregla.`,
    nopwd_t: 'Esta bóveda no tiene contraseña',
    nopwd_b: 'Sus variables privadas se abren con una llave de la computadora donde vive la bóveda, y esa llave está en ese mismo disco: quien copie el disco las abre. Ponle una contraseña en esa computadora.',
    var_dev_t: 'Sus variables',
    var_dev_hint: 'Las variables de un aparato se ponen en su fila, arriba.',
    var_orphan: 'ya no está en el perfil',
    var_private: 'privada',
    var_save: 'Guardar',
    // UN solo botón: se edita todo y se confirma una vez. Cada guardado reinicia la
    // aplicación que usa esas variables, así que guardar de una en una la reiniciaba
    // por cada una, y arrancaba con la configuración a medias.
    var_save_n: (n) => `Guardar ${n} cambio${n === 1 ? '' : 's'}`,
    var_save_hint: 'Se guardan juntas: la aplicación se reinicia una sola vez.',
    var_pending: 'sin guardar',
    var_incomplete: 'Hay una fila sin nombre o sin valor.',
    var_group_new: 'Grupo nuevo',
    var_scope_ph: 'nombre del grupo (p. ej. correo)',
    var_key_ph: 'NOMBRE_DE_LA_VARIABLE',
    // Lo único que queda del cuadro de texto de antes: decir dónde se pega el archivo
    // entero. La fila nueva aparece sola al escribir, así que no hay botón que explicar.
    var_paste_hint: 'Para cargar varias de una vez, pega tu configuración (NOMBRE=valor, una por línea) en el campo del nombre.',
    var_value_ph: 'valor',
    vars_none: 'La bóveda no mandó la lista de variables.',
    var_reveal: 'Ver',
    var_hide: 'Ocultar',
    var_revealing: 'Esperando aprobación…',
    var_reveal_timeout: 'Nadie aprobó a tiempo.',
    var_reveal_none: 'La bóveda no devolvió el valor.',
    var_reveal_bad: 'La respuesta no viene firmada por tu bóveda: no se enseña.',
    var_private_ask: 'Privada',
    var_private_final: 'Una variable privada no se puede volver pública: bórrala y créala de nuevo.',
    var_paste_err: (e) => ({
      shape: `línea ${e.line}: no tiene la forma NOMBRE=valor`,
      key: `línea ${e.line}: «${e.key}» va en MAYUSCULAS_CON_GUION_BAJO`,
      novalue: `línea ${e.line}: ${e.key} no tiene valor`,
      dup: `línea ${e.line}: ${e.key} ya venía en la línea ${e.first}`,
      empty: 'No hay ninguna variable ahí'
    })[e.code],
    back: 'Volver'
  },
  en: {
    title: 'Where your profile lives',
    lead: 'These are your profile’s devices and what each one can do. Your vaults sign the record, all with the same authority, and no key ever leaves its device.',
    loading: 'Loading…',
    err_connect: 'Could not open your identity. Reload the page and try again.',
    profile: 'Profile', version: 'Record version', master: 'Vaults',
    page_build: 'This page was built from commit',
    copy_id: 'Copy the full identifier',
    members: 'Devices', me: 'this device', is_master: 'Vault',
    grp: { vaults: 'Vaults', devices: 'Devices', services: 'Services' }, comm_key: 'communication key',
    caps: { sign: 'Signs for you', store: 'Stores your content', read: 'Reads your content', admin: 'Manages the profile', approve: 'Approves requests', passwords: 'Asks for your passwords and passkeys', sealer: 'Seals the record (another vault)', unattended: 'Gets keys without approval', replica: 'Answers while the vault is away', terminal: 'Opens consoles on your machines', desktop: 'Uses the desktop of your machines', transport: 'Gets the profile TURN and mailbox' },
    service: 'service',
    service_note: 'A service can only open the keys under its own name: it sees nothing else of yours.',
    debt_t: 'This device cannot open yet:',
    debt_b: 'it gets them on its own when you open the vault on its machine, or as soon as another device of the same service is up.',
    caps_none: 'no permissions',
    caps_draft: (n) => `Unsaved permissions on ${n} device(s). They are saved together.`,
    caps_save: 'Save', caps_discard: 'Discard',
    info_label: 'What is this',
    sync_err_t: 'Could not reach your vault',
    sync_checking: 'checking with your vault…',
    sync_at: (h) => `confirmed with your vault at ${h}`,
    sync_stale: 'not confirmed with your vault',
    nolink_t: 'This device can no longer talk to your vault',
    nolink_b: 'It has no saved connection left, so the list below is an old copy and there is no way to update it from here. Connect it again.',
    sync_err_b: 'What you see below is the last copy this device has, and it may be out of date. Is the vault running?',
    solo_warn_t: 'You only have this device',
    solo_warn_b: 'If you lose it, you lose the profile: there is no way to recover it. Connect at least one more device or your vault.',
    not_master_t: 'This device is not a vault',
    not_master_b: 'Changes (connecting, removing or changing permissions) are made from a vault.',
    not_master_admin_b: 'But it can manage: connect and remove devices from here. Changing permissions is still a vault\u2019s job.',
    act_add: 'Connect a device', act_remove: 'Remove',
    act_renounce: 'Stop this device signing on its own', act_renounced: 'No longer signs',
    confirm_remove: 'Remove this device from the profile? It will no longer get in, and it will not be able to open anything you save from now on. If it is switched off, what it has stays there until it connects: that is when it is erased.',
    confirm_remove_me: 'You are removing THIS device. The account ends here: it will stop signing, reading and storing, and whatever it has saved is erased. To use it again you would have to connect it from your vault.',
    dev_until: (d) => 'connected until ' + d,
    dev_since: (d) => 'connected on ' + d,
    lock_t: 'The vault is closed',
    lock_state_open: 'open',
    lock_state_closed: 'closed',
    lock_b: 'You can open it from here with its admin password. It is not your usual one: it is a separate password that only works this way.',
    lock_no: 'If you want to open it from here, set an admin password on its machine:',
    lock_pwd: 'Admin password',
    lock_go: 'Open',
    lock_going: 'Opening…',
    unlock_no: 'the vault gave nothing to encrypt to: it may be an older version',
    unlock_wait: (s) => `Too many tries. Wait ${s} s.`,
    dev_runs: (v) => 'runs ' + v,
    dev_notify_yes: 'gets notifications', dev_notify_unknown: 'has not said if notifications reach it',
    dev_mismatch: (p, v) => '⚠ ' + p + ' ' + v + ' does not match',
    dev_needs: (caps) => '⚠ needs ' + caps,
    dev_needs_b: (caps) => 'This service says it needs ' + caps + ' and the record does not give it: without it, it does not fully work.',
    dev_needs_add: 'Add what is missing',
    vault_runs: (p, v, n) => 'This vault runs ' + p + ' ' + v + ' (protocol ' + n + ')',
    dev_nocert: 'no access',
    dev_cert_by: (v) => `with a paper from ${v || 'another vault'}`,
    dev_nocert_b: 'It is on your list but it can no longer get in. If you do not use it any more, remove it; if you do, connect it again.',
    gone_t: 'This device is no longer in the profile',
    gone_b: 'It was removed from the profile and the account was erased from this device, along with whatever it had saved.',
    gone_reload: 'Reload and you will carry on with another of your accounts; if that was the only one, a new one is created.',
    gone_reload_go: 'Reload',
    gone_stuck: 'The account could not be erased from this device:',
    gone_go: 'Connect this device',
    rejected_t: 'Your vault is turning this device away',
    rejected_b: 'It may have been removed from the profile. Nothing is erased here on the strength of a bare message: turn your vault on and open this page again to know for sure.',
    confirm_renounce: 'This device will stop signing with its own key: from now on it will ask your vault for every signature. You can give it back from a vault. Continue?',
    yes: 'Yes, do it', cancel: 'Cancel',
    // --- The pairing PROCESS screen (takes over the whole page) ---
    flow_connecting: 'Talking to your vault…',
    flow_connecting_b: 'One moment. As soon as it answers we will give you a six-digit code.',
    flow_waiting: 'Waiting for you to approve it…',
    pair_code_cli: 'If your vault is the one on your computer:',
    flow_close: 'See my devices',
    flow_failed: 'Could not connect',
    pair_t: 'Connect this device to a vault',
    pair_b: 'Scan the code your vault shows you, or paste it here.',
    pair_scan: 'Scan with the camera', pair_file: 'Open image or file',
    pair_paste: 'Paste the code', pair_go: 'Connect',
    pair_bad: 'That code is not valid. Copy the one your vault shows again.',
    pair_old: 'That code is from an old version. Generate a new one in your vault.',
    pair_wait: 'Connecting… hold on.',
    pair_code_t: 'Type this code in your vault',
    pair_code_b: 'Open it and type these six digits to approve the connection. Nobody else knows them.',
    pair_done: 'Done, this device is connected.',
    native_step: 'To approve from this phone\'s Requests screen, give it permission in your vault:',
    adopt_done: 'Done, your account now lives in your vault.',
    adopt_done_b: 'It is the same account as always: same contacts, same signed history, nothing to redo. What changed is that your vault now keeps it and signs its changes, and this device is one more that uses it.',
    pair_new_account: 'A new account will be created here: your vault\'s. The one you are using now is left untouched.',
    ann_t: 'This is what your vault wants to do',
    ann_join_h: (n) => n ? `Create a new account on this device: “${n}”, your vault's.` : 'Create a new account on this device: your vault\'s.',
    ann_join_c: 'The account you are using now is left untouched. When it is done you will have two, and you can switch between them any time.',
    ann_adopt_h: (n) => n ? `Keep and manage your account “${n}”: it would move into your vault.` : 'Keep and manage the account you use on this device.',
    ann_adopt_c: 'Your account would stay the same for everyone else, but from then on your vault signs its changes: this device would no longer sign its changes.',
    ann_adopt_no: 'This device cannot hand its account over yet. Reload the page, or choose the other option in your vault.',
    ann_go: 'Continue', ann_cancel: 'Cancel',
    two_title: 'You now have two accounts on this device',
    two_body: 'The one you were using is untouched, and your vault\'s was added — that is the one you are using now. You can switch between them any time from your photo button, above.',
    two_del: 'If you do not want to keep the previous one:',
    two_del_1: 'Open your profile page.',
    two_del_2: 'Under “Your profiles”, press Delete on the account you do not want.',
    two_del_3: 'Confirm. It goes with everything in it and cannot be undone.',
    two_del_link: 'Open my profile page',
    pair_fail: 'Could not connect: ',
    cam_err: 'Could not open the camera. Paste the code by hand.',
    no_qr: 'No code found in that image.',
    at_self: 'Your vault is this device',
    at_self_on: 'listening to your other devices',
    at_self_wait: 'starting…',
    at_self_busy: 'another tab of yours is holding it',
    at_self_err: 'could not start:',
    at_remote: (n) => (n ? `Your vault is “${n}”` : 'Your vault is another machine'),
    at_remote_off: 'not confirmed yet',
    pick_label: 'Which vault you manage',
    choose_title: 'Your vaults',
    choose_current: 'active profile',
    choose_noname: 'Unnamed profile',
    choose_change: 'Switch vault',
    pick_here: 'This browser',
    at_pick: (n) => `Managing “${n}”`,
    at_pick_wait: 'asking… if it was asleep, it takes a few seconds to wake up',
    at_pick_on: 'answering',
    pick_serve: 'This browser’s vault works while one of its pages is open and visible: it opened in another window. Keep it open.',
    pick_serve_again: 'Open the window',
    self_b: 'This device acts as the vault while this page is open. Your other devices connect to it.',
    self_add: 'Connect another device to this vault',
    self_pair: 'Create the code',
    self_caps: 'What it will be able to do',
    self_caps_b: 'It joins with these. They can be changed later in the list above.',
    self_caps_scope: 'Also tick sign, read, store, passwords or replica.',
    self_pending: 'A device wants to connect',
    pass_t: 'Passwords kept in this vault',
    lg_t: 'Sign in with a username and password',
    lg_b: 'A device of your account that opens by typing an address and a password, with nothing to connect. It is how you sign in from a borrowed computer. Its key lives here, sealed with something only that password produces.',
    lg_none: 'There are none.',
    bk_t: 'Backup',
    bk_b: 'A file encrypted with a password you choose, with what this vault keeps: the variables of each drawer, your profile and your passwords. Keys do not go. It works as a copy and to move a drawer to another vault.',
    bk_all: 'With none marked, all of them are exported.',
    bk_some: (n) => n === 1 ? 'The marked drawer is exported.' : `The ${n} marked drawers are exported.`,
    bk_none: 'There is nothing to back up yet.',
    bk_passwords: 'passwords',
    bk_profile: '@me (your profile)',
    bk_device: (id, label) => `device ${id}${label ? ' (' + label + ')' : ''}`,
    bk_pass: 'Backup password',
    bk_pass2: 'Repeat it',
    bk_short: 'It must be at least 12 characters. A few random words work well.',
    bk_export: 'Export',
    bk_exporting: 'Exporting…',
    bk_saved: (f) => `Downloaded: ${f}. The password cannot be recovered.`,
    bk_saved_missing: (f, n) => `Downloaded ${f}, but ${n} password(s) did not go in: open them once from a device with «passwords» and repeat.`,
    bk_file: 'Backup file',
    bk_plan: 'See what it brings',
    bk_opening: 'Opening…',
    bk_all_conflicts: 'All conflicts:',
    bk_keep: 'Keep what is here',
    bk_replace: 'Replace',
    bk_no_device: 'does not go in: that device is not in this account',
    bk_move_ph: 'another group, or a device ID',
    bk_move: 'Move',
    bk_status: { new: 'new', same: 'same', conflict: 'conflict' },
    bk_counts: (c) => `${c.new} new · ${c.same} same · ${c.conflict} conflict(s)${c.skipped ? ` · ${c.skipped} without a destination` : ''}`,
    bk_undecided: (n) => `${n} conflict(s) still undecided`,
    bk_import: 'Import',
    bk_importing: 'Importing…',
    bk_imported: (w, k, p) => `Imported: ${w} written, ${k} kept${p ? ` · ${p} stay private` : ''}.`,
    bk_no_such_device: (id) => `There is no device ${id} in this account.`,
    bk_bad_target: 'Use a group name (lowercase letters, digits and hyphens) or a device ID.',
    bk_err_locked: 'The vault is locked: open it to export or import.',
    bk_err_password: 'That password does not open this backup.',
    bk_err_not_backup: 'That file is not a vault backup.',
    bk_err_corrupt: 'The backup is damaged: it cannot be read.',
    bk_err_changed: 'The vault changed and a new conflict showed up. Nothing was imported: look at what it brings again.',
    lg_user: 'Username', lg_user_ph: 'ana',
    lg_label: 'For which computer', lg_label_ph: 'the cybercafé downstairs',
    lg_pass: 'Password', lg_pass2: 'Again',
    lg_caps: 'What it will be able to do',
    lg_add: 'Create', lg_adding: 'Creating…',
    lg_short: 'The password must be at least 12 characters.',
    lg_mismatch: 'The two passwords are not the same.',
    lg_made: (a) => `Done. Sign in with ${a} and that password.`,
    lg_addr: 'Address',
    lg_open: (n) => `${n} open`,
    lg_used: 'used',
    lg_blocked: (s) => `waiting ${s} s`,
    lg_close: 'Close sessions', lg_unblock: 'Clear the wait',
    lg_passwd: 'Change password', lg_rm: 'Remove',
    lg_old: 'Current password', lg_new: 'New password',
    lg_rm_sure: (u) => `Remove “${u}”? Its key leaves the account record and that computer stops getting in.`,
    lg_only_vault: 'This is managed from the vault itself: open this page on the device that acts as one.',
    invite_url: 'Or send it this link:',
    invite_copy: 'Copy link', invite_copied: 'Copied',
    apv_t: 'Requests',
    apv_none: 'Nobody is asking for anything.',
    mv_t: 'Last 24 hours',
    mv_none: 'Nothing in the last 24 hours.',
    mv_vault: 'The vault',
    mv_what: { read: (ns) => `asked for the keys of “${ns}”`, write: (ns) => `wanted to save variables in “${ns}”`, reveal: (ns) => `asked to see a variable of “${ns}”`, passwords: () => 'asked for a password', update: () => 'asked to update', incident: () => 'security incident' },
    mv_outcome: { approved: 'approved', denied: 'denied', blocked: 'blocked', ignored: 'ignored', withdrawn: 'withdrawn', expired: 'expired with no answer' },
    mv_by: (who) => `by ${who}`,
    mv_delivered: { secrets: (ns) => `took the keys of “${ns}” without asking for approval`, passwords: () => 'took a password without asking for approval' },
    mv_updated: (v) => `updated to ${v}`,
    mv_needs_root: (v) => `has version ${v} waiting: install it by hand (it needs administrator rights)`,
    mv_contested: 'Two devices answered the same pairing invitation, and it was cancelled.',
    apv_error: 'Could not check for requests:',
    apv_asks: 'asks for your keys of',
    apv_writes: 'wants to save variables in',
    apv_reveals: 'wants to SEE the value of',
    apv_reveals_of: 'in',
    apv_update: (v, from) => `The vault wants to update to ${v}` + (from ? ` (now ${from})` : '') + '. It is verified before installing.',
    apv_update_device: (who, v, from) => `${who} wants to update to ${v}` + (from ? ` (now ${from})` : '') + '.',
    apv_keys: 'Variables:',
    apv_passwords: 'wants to read a saved password',
    apv_passwords_remove: 'wants to delete a saved password or passkey',
    apv_passwords_change: 'wants to change a saved password or passkey',
    apv_fields: 'Fields:',
    apv_field: { password: 'password', totp: 'verification code (2FA)', passkey: 'passkey', webauthn: 'passkey', notes: 'notes' },
    apv_passwords_hint: 'Approving a password lets that device read passwords until the vault restarts.',
    apv_left: 'expires in',
    apv_approve: 'Approve', apv_deny: 'Deny',
    apv_incident: (reporter) => `failed the terminal code of ${reporter} three times in a row`,
    apv_block: 'Block', apv_ignore: 'Ignore',
    apv_block_hint: 'Blocking keeps the device out of the vault and of your machines without removing it from the account; it is unblocked on the vault (dotrino-vault unblock) or from /vault.',
    blocked_title: 'Blocked', blocked_since: 'since', blocked_by: 'by', blocked_unblock: 'Unblock', blocked_block: 'Block',
    apv_warn: 'Approve only if it was you who just asked from that device. If you were not expecting this request, deny it.',
    apv_push_ask: 'Notify me about requests in this browser',
    apv_push_on: 'This browser notifies you about requests, even with the tab closed.',
    apv_push_denied: 'The browser blocks notifications from this page: without them you only see requests with this tab open.',
    apv_push_err: 'Could not turn notifications on:',
    apv_cmd: 'Running',
    apv_cwd: 'from',
    apv_nocmd: 'It does not say what it is running.',
    apv_cmderr: 'Could not read what it is running:',
    apv_proc: 'checked on the vault machine',
    apv_declared: 'as claimed by the device, unchecked',
    apv_grant_hint: 'Approving lets this same command, from this same folder, through for an hour — and the hour restarts every time it asks. Any other command asks you again.',
    apv_grants_t: 'Approved for now',
    apv_grants_none: 'Nothing approved right now.',
    apv_grants_left: 'expires in',
    apv_grants_min: 'min unused',
    apv_grants_revoke: 'Remove',
    apv_grants_uses: 'uses',
    apv_error: 'could not ask this account:',
    apv_nocap: 'This device does not approve requests. Grant it from the vault, on your computer:',
    var_t: 'Your apps\u2019 variables',
    var_awaiting: 'Your approval is needed: the variable is saved once you approve it from a device that approves —your phone or a browser— (you have 5 minutes).',
    var_b: 'These are the settings your apps need to run (a key, an address, a number). Your vault keeps them. A group is used by every machine; a service\u2019s own ones live in its row above and only it can see them. They are all stored encrypted. You can see the public ones here; a private one does not show its value \u2014it never leaves your vault\u2019s computer\u2014 but you can still give it a new one. Marking one private also asks to be told before it is handed over.',
    var_shared: 'used by every machine',
    pend_t: 'Some variables are not being delivered',
    pend_b: 'These devices do not have their group key yet, so they are not reading those variables. It fixes itself when another device of the group is on and hands it out, or when the vault is opened on its computer.',
    pend_rotate: 'a device left the group',
    pend_rewrap: 'no key yet',
    pend_vault: (v) => `Another vault of the account gets it from ${v ? '«' + v + '»' : 'this vault'} when it is opened: opening that other one does not fix it.`,
    nopwd_t: 'This vault has no password',
    nopwd_b: 'Its private variables open with a key from the computer where the vault lives, and that key sits on the same disk: whoever copies the disk opens them. Set a password on that computer.',
    var_dev_t: 'Its variables',
    var_dev_hint: 'A device’s variables live in its own row, above.',
    var_orphan: 'no longer in the profile',
    var_private: 'private',
    var_save: 'Save',
    var_save_n: (n) => `Save ${n} change${n === 1 ? '' : 's'}`,
    var_save_hint: 'They are saved together: the app restarts only once.',
    var_pending: 'unsaved',
    var_incomplete: 'A row has no name or no value.',
    var_paste_err: (e) => ({
      shape: `line ${e.line}: not in the form NAME=value`,
      key: `line ${e.line}: "${e.key}" must be UPPERCASE_WITH_UNDERSCORES`,
      novalue: `line ${e.line}: ${e.key} has no value`,
      dup: `line ${e.line}: ${e.key} already came on line ${e.first}`,
      empty: 'There is no variable there'
    })[e.code],
    var_group_new: 'New group',
    var_scope_ph: 'group name (e.g. email)',
    var_key_ph: 'VARIABLE_NAME',
    var_paste_hint: 'To load several at once, paste your configuration (NAME=value, one per line) into the name field.',
    var_value_ph: 'value',
    vars_none: 'The vault did not send the variable list.',
    var_reveal: 'Show',
    var_hide: 'Hide',
    var_revealing: 'Waiting for approval…',
    var_reveal_timeout: 'Nobody approved in time.',
    var_reveal_none: 'The vault did not return the value.',
    var_reveal_bad: 'The reply is not signed by your vault: it is not shown.',
    var_private_ask: 'Private',
    var_private_final: 'A private variable cannot be made public: delete it and create it again.',
    self_code_ph: 'The 6 digits it shows',
    self_approve: 'Approve', self_reject: 'Reject',
    back: 'Back'
  }
}
const t = computed(() => T[props.lang] || T.es)

const id = ref(null)
const loading = ref(true)
const fatal = ref('')
const record = ref(null)
const members = ref([])
const mine = ref(null)
const msg = ref(null) // { kind:'ok'|'bad'|'info', text }
const busy = ref('')

const isMaster = computed(() => !!mine.value?.isMaster)
/**
 * ¿Este aparato YA vive en una bóveda? Si el que sella el acta es OTRO miembro, la cuenta
 * ya tiene su bóveda y este dispositivo es uno de sus invitados. Entonces no se le ofrece
 * ni «conectarse a una bóveda» (ya lo está) ni «ser la bóveda» (el mando lo tiene otro y
 * traspasarlo no es una casilla): eran dos pasos de alta que se quedaban a la vista para
 * siempre, invitando a hacer algo que no procede.
 */
const alreadyInVault = computed(() => !!record.value && !isMaster.value)
const soloMember = computed(() => members.value.length <= 1)
/**
 * El identificador del perfil es una **pubkey JWK**, no un id corto: recortarla a 8
 * caracteres no la hace legible, la deja pareciendo un error (`{"key_op`). Se enseña su
 * huella, que es la misma que ves al emparejar, en la lista de miembros y en el CLI.
 */
const shortId = (s) => (s || '').slice(0, 8)
const profileIdShort = ref('')
async function computeProfileIdShort () {
  const pub = record.value?.profileId
  if (!pub) { profileIdShort.value = ''; return }
  try {
    const { pubkeyId } = await import('@dotrino/identity/capabilities')
    const h = (await pubkeyId(pub)).slice(0, 8).toUpperCase()
    profileIdShort.value = h.slice(0, 4) + '-' + h.slice(4)
  } catch (_) { profileIdShort.value = shortId(pub) }
}

/**
 * EL ID DE **ESTE** APARATO, tal como lo escribe la bóveda (AB12-CD34).
 *
 * Hacía falta porque el cartel de «este aparato no aprueba» mandaba a ejecutar
 * `dotrino-vault caps <ID> +approve` con el `<ID>` LITERAL: quien lo lee tiene que ir a
 * buscar cuál es el suyo en otra pantalla, y de los tres aparatos de la lista no es obvio.
 * Un comando que no se puede copiar tal cual no es una ayuda, es un acertijo.
 */
const myDeviceIdShort = ref('')
async function computeMyDeviceId () {
  try {
    const me = await id.value.getMe()
    const { pubkeyId } = await import('@dotrino/identity/capabilities')
    const h = (await pubkeyId(me?.publickey)).slice(0, 8).toUpperCase()
    myDeviceIdShort.value = h.slice(0, 4) + '-' + h.slice(4)
  } catch (_) { myDeviceIdShort.value = '' }
}

/** Falla al hablar con la bóveda: se ENSEÑA, no se traga (ver `syncError`). */
const syncError = ref('')
/**
 * SIN CONEXIÓN GUARDADA: este aparato tiene el acta de una bóveda con la que ya no puede
 * hablar (no le queda certificado). Se callaba —se tomaba por «todavía no está en ninguna
 * bóveda»— y la pantalla seguía enseñando la copia vieja como si fuera de ahora: el perfil,
 * el master y sus permisos, todo de un acta de hace semanas. Y sin conexión tampoco puede
 * recibir el aviso firmado que le borraría la cuenta, así que se queda así para siempre.
 */
const notLinked = ref(false)
/** Comprobando contra la bóveda (el botón de actualizar) y cuándo se confirmó por última vez. */
const checking = ref(false)
const checkedAt = ref(0)
/** Copia vieja e incomprobable: hay acta de otro, y no hay con qué preguntarle. */
const staleCopy = computed(() => notLinked.value && !!record.value && !isMaster.value)
const shortTime = (ms) => {
  try { return new Date(ms).toLocaleTimeString(props.lang === 'en' ? 'en-US' : 'es-ES', { hour: '2-digit', minute: '2-digit' }) }
  catch (_) { return '' }
}

/**
 * BOTÓN (i): las explicaciones no se leen, estorban.
 *
 * Esta página es de ADMINISTRACIÓN, no de divulgación —para eso está el home—, así que lo
 * que se ve por defecto son los aparatos y los botones. El porqué de cada sección vive
 * detrás de una (i) y se abre cuando alguien lo busca. Una sola abierta a la vez.
 */
const info = ref('')
const toggleInfo = (k) => { info.value = info.value === k ? '' : k }

/**
 * Los CERTIFICADOS que la bóveda tiene emitidos, agrupados por llave (`sub`).
 *
 * No es otra lista de dispositivos —esa es una sola, el acta— sino el ESTADO de cada uno:
 * hasta cuándo puede entrar. Que estuviera pintado aparte, en su propia sección y con su
 * propio botón «Quitar», es lo que hacía que el mismo aparato saliera dos veces diciendo
 * cosas distintas: arriba como miembro, abajo como papel.
 */
const certBySub = ref(new Map())

function groupCerts (devices) {
  const m = new Map()
  for (const x of (devices || [])) {
    if (!x.sub) continue
    const y = m.get(x.sub)
    if (!y || (x.exp || 0) > (y.exp || 0)) m.set(x.sub, x)
  }
  return m
}

/**
 * REINTENTO AUTOMÁTICO. Que una lista se ponga al día no es trabajo del usuario: si no se
 * pudo confirmar con la bóveda, se vuelve a intentar solo —espaciando los intentos para no
 * castigar a una bóveda apagada—, y además al volver a esta pestaña y al recuperar la red,
 * que es cuando de verdad cambian las cosas.
 */
const RETRY_MS = [3000, 10000, 30000, 60000]
let failures = 0
let retryTimer = null
function scheduleRetry () {
  clearTimeout(retryTimer)
  retryTimer = setTimeout(() => { refresh() }, RETRY_MS[Math.min(failures - 1, RETRY_MS.length - 1)])
}
const onVisible = () => { if (document.visibilityState === 'visible' && failures) refresh() }
const onOnline = () => { if (failures) refresh() }
onMounted(() => {
  document.addEventListener('visibilitychange', onVisible)
  window.addEventListener('online', onOnline)
})
onBeforeUnmount(() => {
  clearTimeout(retryTimer)
  document.removeEventListener('visibilitychange', onVisible)
  window.removeEventListener('online', onOnline)
})

async function refresh () {
  // Si este aparato vive en una bóveda, lo PRIMERO es traerse su acta. Lo que se ve aquí
  // es lo que decidió el dueño en la bóveda —permisos, nombres, quién entró—, no la copia
  // del día que emparejamos. Sin esto la pantalla se quedaba congelada en ese día: el
  // dispositivo renombrado seguía con el nombre viejo y los permisos nuevos no salían.
  checking.value = true
  try {
    // A LA BÓVEDA QUE SE ADMINISTRA, no a la que emitió mi papel: la lista, sus papeles y sus
    // versiones son de esa bóveda (2026-10-27: «parece que mezcla cosas»).
    const r = await id.value.listVaultDevices(adminTo.value ? { to: adminTo.value } : {})
    certBySub.value = groupCerts(r?.devices)
    // Los papeles que emitieron las OTRAS bóvedas: un aparato que entra con el de la otra no está
    // «sin acceso», y se dice de quién es su papel.
    siblingCertBySub.value = new Map((r?.siblingCerts || []).filter((c) => c.sub).map((c) => [c.sub, c]))
    // QUÉ CORRE CADA UNO (CONVENCIONES §14). Viene con la lista, no del acta: el acta dice
    // quién puede qué, no qué build es. Y la de la bóveda, para el pie.
    runningBySub.value = new Map((r?.devices || []).filter((d) => d.sub && d.running).map((d) => [d.sub, d.running]))
    missingBySub.value = new Map((r?.devices || []).filter((d) => d.sub && d.missing?.length).map((d) => [d.sub, d.missing]))
    // DÓNDE CORRE CADA UNO, según lo último que le dijo a la bóveda (o lo del acta).
    machineBySub.value = new Map((r?.devices || []).filter((d) => d.sub && d.machine).map((d) => [d.sub, d.machine]))
    // SI A CADA UNO LE LLEGAN LOS AVISOS, según lo que le dijo a la bóveda. Es un dato para
    // enseñar en quien aprueba; no cambia a quién se le pide.
    notifiedBySub.value = new Map((r?.devices || []).filter((d) => d.sub && 'notifiedAt' in d).map((d) => [d.sub, d.notifiedAt]))
    vaultRunning.value = r?.vault || null
    syncError.value = ''
    notLinked.value = false
    checkedAt.value = Date.now()
    failures = 0
    clearTimeout(retryTimer)
  } catch (e) {
    // «No emparejado con ninguna bóveda» no siempre es lo mismo: en un aparato que todavía
    // no entró en ninguna (o que ES la bóveda) no hay nada que decir, pero en uno que
    // GUARDA un acta ajena significa que perdió la conexión — y eso hay que contarlo, no
    // tragárselo. Lo de antes lo callaba en los dos casos.
    const m = e?.message || String(e)
    const unpaired = /not paired with a vault/i.test(m)
    notLinked.value = unpaired
    syncError.value = unpaired ? '' : m
    // NO ES UN FALLO no estar emparejado: es el estado normal de un aparato que manda en su
    // propia cuenta. Ni se avisa ni se reintenta —reintentar lo que no depende de la red es
    // dar vueltas para siempre—; si además guarda un acta ajena, eso ya se dice en pantalla
    // (`copiaVieja`) y la salida es conectarlo, no insistir.
    if (unpaired) { failures = 0; clearTimeout(retryTimer) } else {
      // Lo que sí es un fallo, en la consola del navegador: no había ni una línea, así que
      // desde fuera era indistinguible de una pantalla que se cargó bien.
      console.warn('[vault-console] could not sync with the vault:', m)
      failures++
      scheduleRetry()
    }
  } finally { checking.value = false }
  const [a, m, mi, vc] = await Promise.all([
    id.value.profileActa().catch(() => null),
    id.value.profileMembers().catch(() => ({ members: [] })),
    id.value.myMembership().catch(() => null),
    id.value.getVaultCert().catch(() => null)
  ])
  record.value = a?.acta || null
  members.value = m.members || []
  computeProfileIdShort()
  mine.value = mi
  link.value = vc || { cert: null, acta: null }
  // Y con eso ya se sabe dónde vive la bóveda: escuchar o conectarse no es una casilla
  // que el dueño tenga que encontrar, es la consecuencia de dónde está.
  await applyVaultRole()
}

/**
 * LA lista de dispositivos, que es UNA: el acta, con el estado de cada uno pegado.
 *
 * Antes había dos —los miembros del acta arriba y los certificados abajo— y no coincidían:
 * quitar desde abajo retiraba los papeles pero dejaba al miembro dentro, así que el aparato
 * seguía apareciendo arriba para siempre. Eso es el «dispositivo fantasma»: la fila de
 * abajo desaparecía, la de arriba no.
 */
const runningBySub = ref(new Map())
/** Lo que cada aparato declaró necesitar (`needs`) y el acta no le da, según la bóveda. */
const missingBySub = ref(new Map())
const machineBySub = ref(new Map())
const notifiedBySub = ref(new Map())
/**
 * El texto de un pedido de actualización: de la bóveda (sin `product`, o el suyo) o de uno
 * de sus aparatos, que dice cuál.
 */
function updateText (p) {
  const c = p.ctx || {}
  const esAparato = typeof c.product === 'string' && c.product && c.product !== '@dotrino/vaultd'
  if (!esAparato) return t.value.apv_update(c.version || '?', c.from || '')
  return t.value.apv_update_device(p.label ? `${p.label} (${p.deviceId || '?'})` : (p.deviceId || '?'), c.version || '?', c.from || '')
}
const vaultRunning = ref(null)

/**
 * DE QUÉ BUILD ES ESTA PÁGINA.
 *
 * Esta pantalla enseña la versión de la bóveda y la de cada aparato (§14), y no enseñaba
 * la SUYA — la única que no se podía comprobar era justo la que hay que comprobar cuando
 * algo no cuadra. Y hace falta de verdad: la consola es una PWA, así que un teléfono puede
 * estar corriendo un paquete de hace horas mientras el dominio ya sirve otro, y desde
 * fuera no hay forma de saberlo (dueño, 2026-09-11: «¿no puedes saber qué página tiene la
 * app?» — no se podía).
 *
 * Sale del `<meta name="commit">` que escribe el despliegue, así que dice el commit EXACTO
 * del que salió lo que estás mirando, no lo que el servidor tiene ahora.
 */
const thisBuild = (() => {
  try { return document.querySelector('meta[name=commit]')?.content || '' } catch (_) { return '' }
})()

const siblingCertBySub = ref(new Map())
const devices = computed(() => members.value.map((m) => {
  const cert = certBySub.value.get(m.pub) || null
  const sib = cert ? null : siblingCertBySub.value.get(m.pub) || null
  const machine = machineBySub.value.get(m.pub) || m.machine
  const running = runningBySub.value.get(m.pub) || null
  return {
    ...m,
    exp: cert?.exp || null,
    // Un servicio y el master no tienen (ni necesitan) certificado emitido por la bóveda:
    // el master ES quien los firma. Marcar «sin acceso» ahí sería una alarma falsa.
    noAccess: !cert && !sib && !m.isMaster && !m.cn && !!certBySub.value.size,
    // Su papel lo emitió otra bóveda de la cuenta: se dice cuál.
    certBy: sib ? (members.value.find((x) => x.pub === sib.by)?.label || sib.byId || '') : null,
    running,
    // FUNCIONA Y CONVIENE SUBIRLO (`@dotrino/vault/deprecation`). Se mira aquí y no en la bóveda:
    // el registro viaja en cada versión, y el de esta página es el más nuevo.
    deprecated: deprecationFor(running, { os: machine?.os }),
    missing: missingBySub.value.get(m.pub) || [],
    // Dónde corre (`@dotrino/identity/machine`): lo último que dijo, o lo que dijo al entrar.
    machine: machineLine(machine),
    // `undefined` = no aprueba, o la bóveda no lo dice (anterior a 0.146): no se pinta.
    notified: (m.caps || []).includes('approve') && notifiedBySub.value.has(m.pub) ? notifiedBySub.value.get(m.pub) : undefined
  }
}))

/**
 * EN GRUPOS, COMO LA TUI (dueño, 2026-10-27): bóvedas —cada una con su llave de comunicación
 * debajo—, aparatos y servicios. La regla es la de la TUI (`lib/src/core/memberGroups.js`).
 */
const deviceGroups = computed(() => groupMembers(devices.value))

/** Lo mismo para la bóveda que se administra, que no dice su versión en la lista sino aparte. */
const vaultDeprecated = computed(() => {
  const pub = chosen.value?.master || members.value.find((m) => m.isMaster)?.pub
  const machine = machineBySub.value.get(pub) || members.value.find((m) => m.pub === pub)?.machine
  return deprecationFor(vaultRunning.value, { os: machine?.os })
})
const deprecatedLine = computed(() => deprecationSummary([...devices.value.map((d) => d.deprecated), vaultDeprecated.value], props.lang))

/** ¿Alguna de las deudas de variables es de otra bóveda de la cuenta? */
const pendingForVault = computed(() => pendingVars.value.some((p) => (p.members || []).some((x) => members.value.find((m) => m.id === x.id)?.isMaster)))

/** ¿Puede esta pantalla quitar a ese miembro? El master siempre; un admin, a distancia. */
const canRemove = (m) => !m.isMaster && (isMaster.value || canAdmin.value)

const shortDate = (ms) => {
  try { return new Date(ms).toLocaleDateString(props.lang === 'en' ? 'en-US' : 'es-ES', { day: 'numeric', month: 'long' }) }
  catch (_) { return '' }
}

/**
 * ESTE dispositivo salió del perfil. Lo dispara el aviso FIRMADO por la maestra (phase
 * 'revoked', que además borra el enlace y el acta) o el haberse quitado uno mismo desde
 * aquí. Sin esto la pantalla seguía enseñando el perfil, los miembros y los permisos de una
 * cuenta que ya no existía en este aparato, hasta que a alguien se le ocurriera recargar.
 */
const expelled = ref(false)
/**
 * La CUENTA de este aparato se borró al ser expulsado. Lo hace el pilar de identidad y lo
 * avisa; aquí solo se cuenta, porque si no el aparato se queda mirando una pantalla que no
 * dice qué pasó con su cuenta. Con cuál sigue lo decide el arranque al recargar.
 */
const accountGone = ref(null) // { error?:string }
/** La bóveda nos rechaza pero sin aviso firmado: se avisa, no se borra (wipe-DoS). */
const rejected = ref('')
/**
 * COPIAR el enlace de la invitación. `navigator.clipboard` no existe fuera de un sitio
 * seguro (y en algún navegador viejo tampoco), así que hay respaldo: se selecciona el
 * texto y se copia a la vieja usanza. Si ni eso, el enlace sigue a la vista para copiarlo
 * a mano — que es lo único que hacía falta y no había.
 */
const copied = ref('')
async function copyInvite (url, key) {
  if (!url) return
  try {
    await navigator.clipboard.writeText(url)
  } catch (_) {
    try {
      const ta = document.createElement('textarea')
      ta.value = url; ta.style.position = 'fixed'; ta.style.opacity = '0'
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove()
    } catch (__) { return }
  }
  copied.value = key
  setTimeout(() => { if (copied.value === key) copied.value = '' }, 2000)
}

/**
 * Cambiar de cuenta NO es reactivo (por diseño: las pestañas abiertas conservan la suya),
 * así que estrenar la que quedó puesta pasa por recargar. Se ofrece el botón en vez de
 * recargar solo: recargar debajo de los pies a alguien al que acaban de echar es justo lo
 * que hace que no se entienda qué pasó.
 */
const reloadNow = () => { location.href = '/vault' + location.search }

/** Volver a emparejar conserva la query (`?vault=` apunta al iframe con el que corre). */
const pairHref = computed(() => '/d' + location.search)

onMounted(async () => {
  // `markRaw`: la identidad NO puede volverse reactiva. Vue envuelve en un Proxy lo
  // que metes en un ref, y esta instancia habla con su iframe por `postMessage`, que
  // no sabe clonar un Proxy: emparejar moría con «#<Object> could not be cloned».
  // (Venía roto desde que existe esta consola; lo destapó una prueba de punta a punta.)
  try { id.value = markRaw(await Identity.connect(identityOptions())) } catch { fatal.value = t.value.err_connect; loading.value = false; return }
  await refresh()
  // Los perfiles ANTES de enseñar nada: la primera pantalla puede ser elegir bóveda, y esa
  // lista sale de todos ellos (`allVaults`).
  await refreshProfiles()
  loading.value = false
  // El QR de `dotrino-vault pair` abre esta página con el código en el #fragment
  // (que nunca llega al servidor). Si viene, arrancamos la conexión sola.
  // La invitación se queda en la barra MIENTRAS dura el emparejamiento; se limpia al
  // terminar (`connect`). Antes se borraba aquí mismo, nada más entrar, y eso hacía
  // que cualquier recarga durante el proceso cayera en la lista de dispositivos con
  // la invitación ya perdida — «de la nada me sacó a /vault». Y recargas hay: el
  // service worker está en `autoUpdate`, así que cuando se despliega una versión
  // nueva toma el control y RECARGA la página sola, justo encima del código de seis
  // dígitos. Conservando el #fragment la recarga es recuperable: al volver se
  // reanuncia y sale un código nuevo.
  const payload = pairOnly.value ? extractPayload(location.hash) : null
  if (payload) announce(payload)
  // PEDIDOS: los perfiles ANTES que nada, para poder decir de qué cuenta son los que se
  // enseñan y ofrecer las demás. Va aquí, y no en su propio `onMounted`, porque aquí `id`
  // ya está conectado: esperarlo con un temporizador desde otro sitio es una carrera.
  //
  // AQUÍ NO SE CAMBIA DE CUENTA. La versión anterior salía sola a buscar el pedido en los
  // otros perfiles, y cada salto era una recarga: el icono y el avatar cambiaban dos o tres
  // veces por abrir la pantalla. Funcionaba y era insufrible («rotan los perfiles, cambia
  // el icono y es molesto», dueño 2026-09-10). Mirar en los demás perfiles no puede costar
  // cambiarse a ellos — eso se arregla en el pilar de identidad, no aquí.
  if (approvalsOnly.value) {
    computeMyDeviceId()
    await refreshApprovals()
    // Y lo que ya está aprobado: al abrir, no al primer latido. Si no, la lista de
    // concesiones tarda cinco segundos en aparecer y parece que no hay ninguna.
    await refreshGrants()
    limpiarRestosDelPaseo()
  }
  offVault = id.value.onVault?.((e) => {
    if (e?.phase === 'acta' || e?.phase === 'renounced') refresh()
    // Nos echaron, y va FIRMADO por la maestra: el enlace y el acta ya se borraron solos.
    // La pantalla tiene que decirlo, no seguir pintando la cuenta que acaba de irse.
    else if (e?.phase === 'revoked') { expelled.value = true; confirming.value = null }
    else if (e?.phase === 'account-removed') { expelled.value = true; accountGone.value = { error: e.error || '' } }
    else if (e?.phase === 'rejected') rejected.value = e.reason || '1'
  })
  // El mostrador de esta bóveda no arranca en el mismo instante en que se enciende (pide
  // el candado de la pestaña visible), así que el estado se ESCUCHA en vez de sondearlo:
  // si no, la línea de arriba se quedaba en «encendiendo…» hasta que algo la refrescara.
  offSelf = id.value.onSelfVault?.((e) => {
    if (typeof e?.running === 'boolean') self.value = { ...self.value, running: e.running }
    if (Array.isArray(e?.pending)) selfPending.value = e.pending
    if (e?.error) selfError.value = e.error
  })
  await refreshAdmin()
  await refreshApprovals()
  registerNativePush()
})

let offVault = null
let offSelf = null
onBeforeUnmount(() => {
  try { offVault?.() } catch (_) {}
  try { offSelf?.() } catch (_) {}
})

// ---------- acciones del master ----------

const confirming = ref(null) // { kind, pub }

/**
 * La contraseña del perfil, SOLO en memoria y solo mientras la pestaña esté abierta.
 * Hace falta para escribir variables privadas: la bóveda la usa para abrir la copia
 * maestra y sellar cada valor a su destinatario. No se guarda en ningún sitio.
 */


async function run (key, fn) {
  busy.value = key; msg.value = null
  try { await fn(); await refresh() }
  catch (e) { msg.value = { kind: 'bad', text: e?.message || String(e) } }
  finally { busy.value = ''; confirming.value = null }
}

/**
 * UN BORRADOR DE PERMISOS PARA TODA LA LISTA (dueño, 2026-09-26). Antes cada clic sellaba un
 * acta —y un aviso a todos los aparatos—; ahora los clics mueven el borrador, en uno o en
 * varios aparatos, y «Guardar» los firma todos en UNA acta.
 */
const capsDraft = ref({})                     // { [pub]: caps[] } — solo lo que difiere del acta
const sameCaps = (a, b) => { const x = new Set(a || []); const y = new Set(b || []); return x.size === y.size && [...x].every((c) => y.has(c)) }
const capsOf = (m) => capsDraft.value[m.pub] || m.caps
const capChanged = (m, c) => capsOf(m).includes(c) !== m.caps.includes(c)
const toggleCap = (m, cap) => {
  const cur = capsOf(m)
  const caps = cur.includes(cap) ? cur.filter((c) => c !== cap) : [...cur, cap]
  const next = { ...capsDraft.value }
  if (sameCaps(caps, m.caps)) delete next[m.pub]; else next[m.pub] = caps
  capsDraft.value = next
}
const draftList = computed(() => members.value
  .filter((m) => capsDraft.value[m.pub] && !sameCaps(capsDraft.value[m.pub], m.caps))
  .map((m) => ({ pub: m.pub, caps: capsDraft.value[m.pub], m })))
const discardCaps = () => { capsDraft.value = {}; confirming.value = null }
/** Pone en el borrador lo que le falta a un aparato. Se guarda como cualquier cambio de permisos. */
const addMissing = (m) => {
  const caps = [...new Set([...capsOf(m), ...m.missing])]
  capsDraft.value = { ...capsDraft.value, [m.pub]: caps }
}
const saveCaps = () => run('caps-save', async () => {
  const changes = draftList.value.map(({ pub, caps }) => ({ pub, caps }))
  if (!changes.length) return
  await id.value.setCapsMany(changes)
  capsDraft.value = {}
})
/** Los permisos que se ofrecen a un miembro: los del acta. El cajón de un servicio lo abre su nombre, no un permiso. */
const capsFor = () => DEVICE_CAPS
/**
 * QUITAR UN DISPOSITIVO — una sola operación, se sea el master o se administre a distancia.
 *
 * Va SIEMPRE por la llave del aparato (`pub`/`sub`), nunca por un certificado suelto. Las
 * dos caras van juntas: fuera del acta (deja de ser miembro y de figurar en la lista) y
 * fuera los papeles (ningún certificado suyo vuelve a servir). Retirar solo el papel —que
 * es lo que hacía esta pantalla— dejaba al miembro dentro del acta sin poder entrar: un
 * fantasma que nadie podía quitar desde aquí, y al que la bóveda además NO le mandaba el
 * aviso firmado de expulsión (mientras siga en el acta, un papel retirado significa
 * «renueva», no «estás fuera»), así que el aparato se quedaba enseñando la cuenta para
 * siempre.
 */
const removeMember = (m) => run('rm-' + m.pub, async () => {
  const isSelf = !!m.isMe
  if (isMaster.value) await id.value.removeMember(m.pub)
  else await vaultAdmin('revoke', { sub: m.pub })
  if (!isSelf) return
  // Me quité a mí mismo: aquí se acabó la cuenta. Se dice ya (la bóveda acaba de sacarnos
  // del acta, eso es un hecho) y se fuerza un contacto para recoger el aviso FIRMADO, que
  // es lo único que puede borrar el enlace y el acta de este aparato.
  expelled.value = true
  try { await id.value.listVaultDevices() } catch (_) {}
})
const renounceSign = () => run('renounce', () => id.value.renounceCaps(['sign']))

// ---------- conectar este dispositivo a una bóveda ----------

const pairing = ref(false)
const pairCode = ref('')
const pasted = ref('')
// Recién emparejado: hay que explicar que el aparato quedó con DOS cuentas.
const justPaired = ref(false)
const pairError = ref('')
const scanHost = ref(null)
const fileInput = ref(null)

/**
 * Conectar un dispositivo se lleva la página entera mientras dura. Antes los seis
 * dígitos eran un recuadro más dentro de la consola completa —acta, lista de
 * dispositivos, permisos, «que este dispositivo sea la bóveda»—: llegabas por el QR
 * y no se entendía ni que estabas en medio de algo ni cuál de todos los botones te
 * tocaba.
 *
 * Y es UNA pantalla, no dos: escanear el QR YA es tu aceptación, así que no se
 * pregunta otra vez con un «Continuar» de por medio. Lo que la bóveda quiere hacer
 * se lee **junto al código de seis dígitos**, en la misma pantalla, mientras
 * esperas. El que decide de verdad es ese código: no se emite ningún certificado
 * hasta que lo tecleas en la bóveda, y ahí sí puedes no hacerlo.
 */
const pairFlow = computed(() => {
  if (justPaired.value) return 'done'
  if (pairError.value) return 'error'
  if (pairCode.value) return 'code'
  if (pairing.value) return 'connecting'
  return null
})
/** Sale del proceso y devuelve la consola completa. */
const closeFlow = () => {
  pairError.value = ''; justPaired.value = false
  // Emparejar termina donde empieza administrar: en `/vault`. `/d` no lista nada.
  // Se conserva la query: `?vault=` apunta al iframe de identidad y perderlo aquí
  // mandaría la página al de producción a mitad de camino.
  if (pairOnly.value) location.href = '/vault' + location.search
}

/**
 * Invitación legible: compacta (`iss`+`token`) o corta (`conn`), siempre con `sn`.
 * La bóveda vigente emite `t` (cita del proxy); las formas `c`/`b`/`j` siguen valiendo.
 */
function validInvite (o) {
  if (!o || !o.sn) return false
  if (o.v && o.v < 2) return false
  return !!((o.iss && o.token) || o.conn)
}

/**
 * Lee la invitación con el parser COMPARTIDO (`lib/src/invite.js`): la marca de
 * formato del payload dice cómo leerlo, sin probar a ver cuál cuela.
 */
function extractPayload (text) {
  const o = parseInvite(text)
  return validInvite(o) ? o : null
}

/**
 * El QR NO empareja de una: primero se anuncia QUÉ quiere hacer la bóveda y QUÉ
 * consecuencias tiene, y el dueño decide (V9 de `vinculacion-de-cuentas.md`: la
 * pregunta la hace el vault, el dispositivo la muestra con sus consecuencias).
 * El modo viaja en el QR (`m`) junto al nombre de la cuenta (`acct`); un código de
 * una bóveda vieja no trae nada de eso y se trata como `join`, que es lo único que
 * esa bóveda sabe hacer.
 */
function announce (qr) {
  if (!validInvite(qr)) { msg.value = { kind: 'bad', text: t.value.pair_bad }; return }
  msg.value = null
  const mode = qr.m === 'adopt' ? 'adopt' : 'join'
  const account = String(qr.acct || '').slice(0, 40)
  // `markRaw` + copia plana al conectar: el QR viaja por `postMessage` al iframe de
  // identidad, y un Proxy reactivo de Vue NO es clonable («could not be cloned») —
  // guardar el objeto en un ref rompía el emparejamiento entero.
  // Escanear el código YA es aceptar: se arranca de una y lo que la bóveda quiere
  // hacer se cuenta en la misma pantalla del código de seis dígitos.
  flowAccount.value = account
  flowMode.value = mode
  connect({ ...qr }, mode)
}

/** La cuenta que la bóveda declaró, para nombrarla en la pantalla del código. */
const flowAccount = ref('')
/** Qué camino se está haciendo: `join` (camino B) o `adopt` (camino A). */
const flowMode = ref('join')

/**
 * DENTRO DE LA APP DE DOTRINO la identidad crea su llave en el chip del teléfono, así que
 * emparejar aquí deja UN aparato con perfil que además podrá aprobar en Pedidos. Falta darle
 * el permiso en la bóveda, y eso se dice al terminar con su identificador.
 */
const inApp = typeof window !== 'undefined' && !!window.DotrinoNative
/** El identificador del aparato recién emparejado: lo que hay que teclear en `caps`. */
const pairedDevice = ref('')

/**
 * EMPAREJAR PUEDE CAMBIAR LA CUENTA ACTIVA, y el multi-perfil no es reactivo. El camino B crea
 * una cuenta nueva y la deja activa en la identidad, pero esta página —y el avatar del topbar—
 * seguían con la de antes hasta cambiar de página. Se recarga, como al elegir otra bóveda
 * (`chooseVault`), y la pantalla de «listo» se guarda aquí para enseñarla al volver.
 */
const JUST_PAIRED = 'dotrino.vault.justPaired'
try {
  const saved = JSON.parse(sessionStorage.getItem(JUST_PAIRED) || 'null')
  sessionStorage.removeItem(JUST_PAIRED)
  if (saved) {
    flowMode.value = saved.mode === 'adopt' ? 'adopt' : 'join'
    flowAccount.value = typeof saved.account === 'string' ? saved.account : ''
    pairedDevice.value = typeof saved.device === 'string' ? saved.device : ''
    justPaired.value = true
  }
} catch (_) { /* sin sessionStorage (modo privado): la pantalla de «listo» no se repite, nada más */ }

async function connect (qr, mode = 'join') {
  if (!validInvite(qr)) { msg.value = { kind: 'bad', text: t.value.pair_bad }; return }
  pairing.value = true; pairCode.value = ''; pairError.value = ''; msg.value = null
  const off = id.value.onVault((e) => { if (e?.phase === 'challenge') pairCode.value = e.code })
  try {
    // Cuál de los dos caminos (`vinculacion-de-cuentas.md`), según lo que declaró la bóveda:
    //   · `adopt` (camino A) → la cuenta que YA vive en este aparato pasa a vivir en la
    //     bóveda. Sigue siendo la misma cuenta; lo que cambia es quién manda.
    //   · `join`  (camino B) → la cuenta de la bóveda se materializa aquí como una cuenta
    //     MÁS, con llave nueva. La que estabas usando NO se toca — antes se sobrescribía
    //     sin preguntar, que era la fusión de cuentas que el modelo prohíbe.
    const before = (await id.value.currentProfile())?.id || null
    const r = await id.value.enrollDevice(qr, { join: mode === 'adopt' ? 'adopt' : 'new' })
    pairedDevice.value = r?.deviceId || ''
    if ((await id.value.currentProfile())?.id !== before) {
      try { sessionStorage.setItem(JUST_PAIRED, JSON.stringify({ mode, account: flowAccount.value, device: pairedDevice.value })) } catch (_) {}
      location.reload()
      return
    }
    // Emparejar deja DOS cuentas en el aparato, y eso hay que decirlo: si no, el
    // conmutador aparece con una entrada de más y nadie sabe de dónde salió.
    justPaired.value = true
    await refresh()
  } catch (e) {
    // El error se queda DENTRO del proceso: si se soltara a la consola entera, el
    // dueño acabaría en una pantalla llena de botones sin saber qué salió mal.
    // Y TAMBIÉN A LA CONSOLA. El mensaje de pantalla es para el dueño; este es para poder
    // averiguar qué pasó. Sin él, un emparejamiento fallido no dejaba rastro en ninguna
    // parte —en la app de Dotrino la consola del WebView va al registro del sistema, y
    // aun así no había nada que leer— y el diagnóstico salía a base de adivinar.
    console.error('[pair] pairing failed:', mode, e?.code || '', e?.message || e)
    pairError.value = t.value.pair_fail + (e?.message || e)
  } finally {
    off?.(); pairing.value = false; pairCode.value = ''
    // La invitación ya se usó (o se agotó el intento): fuera de la barra, para que
    // volver a abrir la página no dispare otro emparejamiento con un código muerto.
    // `pathname + search`: quitar solo el #fragment. Con `pathname` a secas se iba
    // también la query, y ahí viaja `?vault=` (el iframe de identidad contra el que
    // corre en local y en las pruebas): la página se quedaba apuntando al de producción.
    if (location.hash) { try { history.replaceState(null, '', location.pathname + location.search) } catch (_) {} }
  }
}

const connectPasted = () => announce(extractPayload(pasted.value))

async function onFile (ev) {
  const f = ev.target.files?.[0]; if (!f) return
  const text = /^image\//.test(f.type) ? await scanImageFile(f) : await f.text()
  if (!text) { msg.value = { kind: 'bad', text: t.value.no_qr }; return }
  announce(extractPayload(text))
}

const scanning = ref(false)
let scanStop = null
async function scan () {
  scanning.value = true
  const video = scanHost.value.querySelector('video')
  const c = document.createElement('canvas')
  let stream = null, raf = null, done = false
  const stop = (val) => {
    if (done) return; done = true
    if (raf) cancelAnimationFrame(raf)
    stream?.getTracks().forEach((x) => x.stop())
    scanning.value = false
    if (val) announce(extractPayload(val))
  }
  scanStop = () => stop(null)
  const tick = () => {
    if (done) return
    if (video.readyState >= 2 && video.videoWidth) {
      const text = scanFrame(video, c)
      if (text) return stop(text)
    }
    raf = requestAnimationFrame(tick)
  }
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } })
    video.srcObject = stream
    await video.play().catch(() => {})
    raf = requestAnimationFrame(tick)
  } catch { scanning.value = false; msg.value = { kind: 'bad', text: t.value.cam_err } }
}

// ---------- DÓNDE VIVE LA BÓVEDA, y qué hace esta página en consecuencia ----------

/**
 * Lo dice el CERTIFICADO de delegación de este aparato (`getVaultCert`), no la lista de
 * dispositivos. Es la única señal que no se contamina: en cuanto la bóveda es este mismo
 * navegador, `listVaultDevices` pasa a responder con lo local y el «no estás emparejado»
 * que servía para distinguirlo deja de llegar.
 *
 *   · `cert`            → la bóveda es OTRA máquina y hay con qué hablarle.
 *   · sin cert, con acta ajena → la hubo y ya no queda enlace (`staleCopy`).
 *   · lo demás          → la bóveda es ESTE aparato.
 */
const link = ref({ cert: null, acta: null })
const vaultAt = computed(() => {
  if (link.value?.cert) return 'remote'
  if (link.value?.acta && !isMaster.value) return 'lost'
  return 'self'
})
/** Cómo se llama la máquina que hace de bóveda, para poder nombrarla en vez de decir «tu bóveda». */
const masterLabel = computed(() => {
  const m = members.value.find((x) => x.isMaster)
  return m?.label || m?.id || ''
})
/** Fallo al encender el mostrador de esta bóveda. Se enseña; callarlo dejaba la página muda. */
const selfError = ref('')

// ---------- QUÉ BÓVEDA SE ADMINISTRA ----------

/**
 * LAS BÓVEDAS DE LA CUENTA. Con una alojada en la nube lo normal son dos: la del navegador
 * donde nació la cuenta y la de la nube. Guardan lo mismo y se sincronizan, pero cada una
 * tiene su estado (cerrada o abierta) y hay que poder hablarle a UNA.
 *
 * Se le habla por su llave de comunicación: el acta dice de qué bóveda es cada una (`vault`).
 * Por la maestra no sirve: la del perfil la reciben todas, y la de la alojada se entrega a los
 * aparatos que ella emparejó, no a ella.
 */
const vaults = computed(() => members.value
  .filter((c) => c.cn === 'vault' && c.vault)
  .map((c) => {
    const owner = members.value.find((x) => x.pub === c.vault)
    return { comm: c.pub, master: c.vault, id: owner?.id || '', label: owner?.label || owner?.id || '', here: !!owner?.isMe && vaultAt.value === 'self' }
  }))
// La elegida se recuerda en la pestaña (CONVENCIONES §4: es una vista, no una preferencia).
const VAULT_PICK = 'dotrino.vault.pick'
const picked = ref((() => { try { return sessionStorage.getItem(VAULT_PICK) || '' } catch (_) { return '' } })())
const chosen = computed(() => vaults.value.find((v) => v.comm === picked.value) || vaults.value.find((v) => v.here) || vaults.value[0] || null)
/**
 * A quién va lo que se administra. Con una sola bóveda, como siempre (sin `to`). Con varias, a
 * la elegida por su llave; salvo que sea la de este navegador y corra en esta misma pestaña,
 * que se atiende aquí sin dar la vuelta por el proxio.
 */
const adminTo = computed(() => {
  const v = chosen.value
  if (vaults.value.length < 2 || !v) return null
  return v.here && self.value.running ? null : v.comm
})
const vaultAdmin = (op, args = {}) => id.value.vaultAdmin(op, adminTo.value ? { ...args, to: adminTo.value } : args)
/** La de este navegador, elegida y sin servirse aquí: tiene que haber una página suya abierta. */
const serveElsewhere = computed(() => vaults.value.length > 1 && !!chosen.value?.here && !self.value.running)
function openServeWindow () {
  window.open(location.origin + '/vault', 'dotrino-vault-serve', 'popup,width=480,height=720')
}
/**
 * PRIMERO SE ELIGE LA BÓVEDA (dueño, 2026-10-26: «en esta página debería primero escoger la
 * bóveda que quiero abrir para administrar», como Terminal con sus máquinas), y SOLO ENTRE LAS
 * DEL PERFIL ACTIVO (dueño, 2026-10-27: «no tengo por qué ver bóvedas que no son del perfil
 * seleccionado»). Las de otro perfil se ven cambiando de perfil, desde su menú.
 *
 * La lista sale de `listProfiles` (identity ≥ 0.130.3). Con una sola bóveda no se pregunta nada.
 */
const allVaults = computed(() => profiles.value.filter((p) => p.current).flatMap((p) => (p.vaults || []).map((v) => ({
  ...v, profileId: p.id, profileName: p.name || '', current: !!p.current,
  here: !!p.current && !!vaults.value.find((x) => x.comm === v.comm)?.here
}))))
const vaultGroups = computed(() => {
  const out = []
  for (const v of allVaults.value) {
    let g = out.find((x) => x.id === v.profileId)
    if (!g) out.push(g = { id: v.profileId, name: v.profileName, current: v.current, vaults: [] })
    g.vaults.push(v)
  }
  return out
})
const VAULT_CHOSEN = 'dotrino.vault.chosen'
const choseHere = ref((() => { try { return !!sessionStorage.getItem(VAULT_CHOSEN) } catch (_) { return false } })())
const choosing = computed(() => allVaults.value.length > 1 && !choseHere.value)
async function chooseVault (v) {
  // Sin llave de comunicación conocida (la nombra solo su papel: el acta guardada de ese perfil es
  // vieja) no hay a cuál apuntar: al cambiar de perfil se lee el acta al día y vale la de siempre.
  try { sessionStorage.setItem(VAULT_PICK, v.comm || ''); sessionStorage.setItem(VAULT_CHOSEN, '1') } catch (_) {}
  if (!v.current) {
    await id.value.switchProfile(v.profileId)
    location.reload()
    return
  }
  choseHere.value = true
  const live = vaults.value.find((x) => x.comm === v.comm)
  if (live) await pickVault(live)
}
async function changeVault () {
  try { sessionStorage.removeItem(VAULT_CHOSEN) } catch (_) {}
  await refreshProfiles()
  choseHere.value = false
}

/**
 * VER UNA PRIVADA (`var.reveal`; la política es de la bóveda, `varsDesk.reveal`).
 *
 * NADA EN CLARO: lo que se pide va sellado a una llave de un uso de la bóveda
 * (`var.reveal.begin`), y la respuesta vuelve sellada a una efímera que se estrena aquí y no
 * sale de esta pestaña. Y ANTES DE ENSEÑAR NADA se comprueba de dónde viene: la firma tiene que
 * ser de la llave de sellado que el acta nombra, sobre lo que se pidió y para ESTA efímera.
 * El acta con la que se juzga es la que este aparato ya adoptó; una más nueva que traiga la
 * respuesta solo vale si la selló una bóveda que esa ya dejaba sellar.
 *
 * Si hay quien apruebe, la bóveda contesta «pendiente» y se le pregunta cada pocos segundos
 * hasta que el teléfono diga sí o no. Una aprobación es para este valor y una lectura.
 */
async function revealVar ({ target, key }) {
  const dest = target.startsWith('ns:') ? { ns: target.slice(3) } : { pub: target.slice(4) }
  const eph = await makeEphemeralKey()
  const door = await vaultAdmin('var.reveal.begin')
  const enc = await seal({ ek: door.ek, payload: { ...dest, key, ek: eph.ek } })
  let r = await vaultAdmin('var.reveal', { door: door.door, enc })
  const hasta = Date.now() + 5 * 60_000
  while (r?.pending) {
    if (Date.now() > hasta) throw new Error(t.value.var_reveal_timeout)
    await new Promise((resolve) => setTimeout(resolve, 3000))
    r = await vaultAdmin('var.reveal', { request: r.pending })
  }
  if (!r?.enc) throw new Error(t.value.var_reveal_none)
  const { body, seal: firma, acta } = await openSealed({ privateKey: eph.privateKey, enc: r.enc })
  const owner = dest.ns ? `ns:${dest.ns}` : `dev:${dest.pub}`
  if (!body || body.op !== 'var.reveal' || body.key !== key || body.owner !== owner || body.ek !== eph.ek) throw new Error(t.value.var_reveal_bad)
  const mine = (await id.value.profileActa?.().catch(() => null))?.acta || null
  if (!mine) throw new Error(t.value.var_reveal_bad)
  let ref = mine
  if (acta && acta.seq > mine.seq) {
    const okActa = acta.profileId === mine.profileId && sealersOf(mine).includes(acta.sealedBy) && (await verifyActa({ acta })).ok
    if (!okActa) throw new Error(t.value.var_reveal_bad)
    ref = acta
  }
  const pub = sealKeyAt(ref, firma?.seq, firma?.vault ?? null)
  if (!pub || !(await verifyDeviceSig({ publickey: pub, data: body, signature: firma.sig }))) throw new Error(t.value.var_reveal_bad)
  return body.value
}

async function pickVault (v) {
  picked.value = v.comm
  try { sessionStorage.setItem(VAULT_PICK, v.comm) } catch (_) {}
  // Lo que se enseñaba era de la otra: se le vuelve a preguntar a esta.
  vars.value = null
  lockState.value = null
  varsError.value = ''
  blockedList.value = []
  if (v.here && !self.value.running) openServeWindow()
  await refresh()
  await refreshAdmin()
}

/**
 * ESCUCHA O SE CONECTA, sin preguntar.
 *
 * Si la bóveda es este aparato, se enciende su mostrador y otros aparatos tuyos pueden
 * conectarse. Si vive en otra máquina, se apaga —una cuenta no tiene dos bóvedas— y lo
 * único que hace la página es hablar con ella.
 *
 * Antes esto era una casilla que había que encontrar y marcar, y hasta que alguien la
 * marcaba el aparato no atendía a nadie: la bóveda por defecto del ecosistema (el propio
 * aparato) existía en el código y no en la práctica.
 */
async function applyVaultRole () {
  const wantSelf = vaultAt.value === 'self'
  const cambia = wantSelf !== !!self.value.enabled
  try {
    if (cambia) await id.value.setSelfVault(wantSelf)
    selfError.value = ''
  } catch (e) { selfError.value = e?.message || String(e) }
  await refreshSelf()
  // Cambiar de papel cambia lo que se puede hacer a distancia (`canAdminVault` mira el
  // cert), así que hay que volver a preguntarlo: si no, recién emparejado el aparato
  // seguía sin ofrecer la consola remota hasta que alguien recargara.
  if (cambia) await refreshAdmin()
}

/** El resumen de una línea que va arriba del todo: qué bóveda es y si está respondiendo. */
const pickedRemote = computed(() => vaults.value.length > 1 && !!chosen.value && !chosen.value.here)
const listening = computed(() => (pickedRemote.value ? !!vars.value : vaultAt.value === 'self'
  ? !!self.value.running
  : vaultAt.value === 'remote' && !syncError.value && !!checkedAt.value))
const atTitle = computed(() => {
  if (pickedRemote.value) return t.value.at_pick(chosen.value.label)
  return vaultAt.value === 'self' ? t.value.at_self : t.value.at_remote(masterLabel.value)
})
const atState = computed(() => {
  if (pickedRemote.value) {
    if (varsError.value) return varsError.value
    return vars.value ? t.value.at_pick_on : t.value.at_pick_wait
  }
  if (vaultAt.value === 'self') {
    if (selfError.value) return t.value.at_self_err + ' ' + selfError.value
    if (self.value.running) return t.value.at_self_on
    return self.value.enabled ? t.value.at_self_busy : t.value.at_self_wait
  }
  if (vaultAt.value === 'lost') return t.value.sync_stale
  if (checking.value) return t.value.sync_checking
  return checkedAt.value ? t.value.sync_at(shortTime(checkedAt.value)) : t.value.at_remote_off
})

const self = ref({ enabled: false, running: false })
const selfQr = ref(null)
/**
 * La MISMA invitación que pinta el QR, en texto.
 *
 * El QR sirve cuando el otro aparato tiene cámara y está delante. Si no —un PC, un
 * teléfono que no enfoca, o alguien que quiere mandársela a otra pantalla suya— no había
 * nada que hacer: la dirección existía y no se enseñaba. Es la misma cadena que codifica
 * el QR, así que las dos formas llevan exactamente al mismo sitio.
 */
const selfUrl = ref('')
const selfPending = ref([])
const selfCode = ref('')
let selfTimer = null

async function refreshSelf () {
  try {
    self.value = await id.value.selfVaultStatus()
    selfPending.value = self.value.running ? await id.value.selfVaultPending() : []
    if (self.value.running) { await refreshLogins(); await refreshBackup() }
  } catch (_) {}
}
/**
 * QUÉ PERMISOS lleva el aparato que entre. Lo elige quien empareja, igual que en el PC
 * (`dotrino-vault pair --scope`), y por defecto lo mismo que allí: firma, lee y guarda.
 *
 * Sin esto la bóveda-en-pestaña emparejaba SIEMPRE con `vault:sign` a secas, y de ahí
 * salía el fallo que hacía que el gestor de contraseñas no funcionara contra ella: la
 * capacidad `passwords` no se podía conceder al conectar, y la pestaña solo atiende a
 * quien la tiene. Desde fuera se veía como «nadie respondió».
 *
 * Se ofrecen TODOS los permisos del acta (dueño, 2026-09-26: al emparejar se eligen, para
 * no tener que sellar otra acta después). El aparato entra al acta ya con ellos; el
 * certificado lleva solo los que se pueden firmar al emparejar (`PAIRABLE_SCOPES`).
 */
const PAIRABLE_CAPS = DEVICE_CAPS
const PAIRABLE_SCOPES = new Set(['vault:sign', 'vault:read', 'vault:store', 'vault:passwords', 'vault:replica'])
const selfCaps = ref(['sign', 'read', 'store'])
const toggleSelfCap = (cap) => {
  selfCaps.value = selfCaps.value.includes(cap)
    ? selfCaps.value.filter((c) => c !== cap)
    : [...selfCaps.value, cap]
}

const selfPair = () => run('selfpair', async () => {
  // Los permisos del acta viajan como scopes del cert: `passwords` ⇒ `vault:passwords`.
  const scope = selfCaps.value.map((c) => capScope(c)).filter((x) => PAIRABLE_SCOPES.has(x))
  if (!scope.length) throw new Error(t.value.self_caps_scope)
  const r = await id.value.selfVaultPairing({ scope, caps: [...selfCaps.value] })
  // El QR lleva el ENLACE compacto, no el JSON: así el otro aparato lo escanea con
  // la cámara y se le abre esta misma consola, en vez de quedarse con un texto que
  // hay que pegar a mano. Y de paso cabe: el JSON daba un QR de 69 módulos.
  selfUrl.value = r?.qr ? inviteUrl(r.qr) : ''
  selfQr.value = selfUrl.value ? qrSvg(selfUrl.value, { ecc: 'L', margin: 5 }) : null
  clearInterval(selfTimer)
  selfTimer = setInterval(refreshSelf, 2000)
})
// ---------- ENTRAR CON USUARIO Y CONTRASEÑA (`temporary-access.md`) ----------
//
// La bóveda-pestaña ya sabía ATENDER estos inicios de sesión; lo que no había era forma de
// crearlos, así que solo el binario daba de alta el aparato. Esto es la otra mitad, y va
// aquí porque es donde se administra lo de ESTA bóveda.
//
// La contraseña no sale del iframe de identidad: se la lleva `selfVaultLoginAdd`, que hace
// el OPAQUE y sella las llaves del aparato nuevo con lo que deriva de ella.
/** Fecha corta y local. Es un dato operativo: dice si un inicio de sesión sigue vivo. */
const fecha = (ms) => {
  if (!ms) return '—'
  try { return new Date(ms).toLocaleString(props.lang === 'en' ? 'en-US' : 'es-ES', { dateStyle: 'short', timeStyle: 'short' }) }
  catch (_) { return new Date(ms).toISOString().slice(0, 16).replace('T', ' ') }
}

const logins = ref([])
const lgUser = ref('')
const lgLabel = ref('')
const lgPass = ref('')
const lgPass2 = ref('')
const lgCaps = ref(['sign', 'read', 'store'])
const lgMsg = ref('')
const lgAddr = ref('')
const lgPasswdFor = ref('')
const lgOld = ref('')
const lgNew = ref('')

const toggleLgCap = (cap) => {
  lgCaps.value = lgCaps.value.includes(cap)
    ? lgCaps.value.filter((c) => c !== cap)
    : [...lgCaps.value, cap]
}

async function refreshLogins () {
  try { logins.value = await id.value.selfVaultLogins() } catch (_) { logins.value = [] }
}

const lgAdd = () => run('lg-add', async () => {
  lgMsg.value = ''; lgAddr.value = ''
  if (lgPass.value.length < 12) { lgMsg.value = t.value.lg_short; return }
  if (lgPass.value !== lgPass2.value) { lgMsg.value = t.value.lg_mismatch; return }
  const r = await id.value.selfVaultLoginAdd({
    user: lgUser.value.trim().toLowerCase(),
    password: lgPass.value,
    label: lgLabel.value.trim(),
    // Los permisos del acta, tal cual y cualquiera de ellos: los traduce el pilar.
    caps: lgCaps.value
  })
  lgAddr.value = r?.address || ''
  lgUser.value = ''; lgLabel.value = ''; lgPass.value = ''; lgPass2.value = ''
  await refreshLogins()
})

const lgClose = (user) => run('lg-close-' + user, async () => {
  await id.value.selfVaultLoginClose({ user }); await refreshLogins()
})
const lgUnblock = (user) => run('lg-unb-' + user, async () => {
  await id.value.selfVaultLoginUnblock(user); await refreshLogins()
})
const lgRemove = (user) => run('lg-rm-' + user, async () => {
  await id.value.selfVaultLoginRemove(user); await refreshLogins()
})
const lgPasswd = (user) => run('lg-pw-' + user, async () => {
  lgMsg.value = ''
  if (lgNew.value.length < 12) { lgMsg.value = t.value.lg_short; return }
  await id.value.selfVaultLoginPasswd({ user, oldPassword: lgOld.value, newPassword: lgNew.value })
  lgOld.value = ''; lgNew.value = ''; lgPasswdFor.value = ''
  await refreshLogins()
})

// ---------- EL RESPALDO de la bóveda que es este navegador ----------
// Todo pasa por el iframe de identidad (`selfVaultBackup*`), que solo atiende a esta consola.
// Lo que llega aquí es el archivo YA CIFRADO, o el plan con nombres y estados.
const bkDrawers = ref([])
const bkChosen = ref([])
const bkPass = ref('')
const bkPass2 = ref('')
const bkMsg = ref(null)
const bkFile = ref(null)
const bkFileName = ref('')
const bkInPass = ref('')
const bkPlan = ref(null)
const bkMap = ref({})
const bkMoveTo = ref({})
const bkDecisions = ref({})
const bkInMsg = ref(null)

const bkName = (owner, device) => owner === 'passwords'
  ? t.value.bk_passwords
  : owner === 'ns:@me' ? t.value.bk_profile
    : owner.startsWith('ns:') ? owner.slice(3)
      : t.value.bk_device(device?.id || owner.slice(4, 12), device?.label || null)
const bkToggle = (owner) => {
  bkChosen.value = bkChosen.value.includes(owner) ? bkChosen.value.filter((o) => o !== owner) : [...bkChosen.value, owner]
}
const bkConflicts = computed(() => (bkPlan.value?.drawers || [])
  .flatMap((d) => d.items.filter((i) => i.status === 'conflict').map((i) => d.to + ' ' + i.key)))
const bkUndecided = computed(() => bkConflicts.value.filter((r) => !bkDecisions.value[r]).length)
const bkDecide = (to, key, how) => { bkDecisions.value = { ...bkDecisions.value, [to + ' ' + key]: how } }
const bkDecideAll = (how) => { bkDecisions.value = Object.fromEntries(bkConflicts.value.map((r) => [r, how])) }

/** Los errores del respaldo, en el idioma de la pantalla. */
const bkErr = (e) => ({
  VAULT_LOCKED: t.value.bk_err_locked,
  WRONG_PASSWORD: t.value.bk_err_password,
  NOT_A_BACKUP: t.value.bk_err_not_backup,
  BACKUP_CORRUPT: t.value.bk_err_corrupt,
  WEAK_PASSWORD: t.value.bk_short,
  BACKUP_CONFLICTS: t.value.bk_err_changed
})[e?.code] || e?.message || String(e)

async function refreshBackup () {
  try { bkDrawers.value = await id.value.selfVaultBackupDrawers() } catch (_) { bkDrawers.value = [] }
}

async function bkExport () {
  bkMsg.value = null
  if (bkPass.value.length < 12) { bkMsg.value = { kind: 'bad', text: t.value.bk_short }; return }
  if (bkPass.value !== bkPass2.value) { bkMsg.value = { kind: 'bad', text: t.value.lg_mismatch }; return }
  busy.value = 'bk-export'
  try {
    const r = await id.value.selfVaultBackupExport({ drawers: bkChosen.value.length ? bkChosen.value : null, password: bkPass.value })
    const name = `dotrino-vault-backup-${new Date().toISOString().slice(0, 10)}.json`
    const url = URL.createObjectURL(new Blob([JSON.stringify(r.file, null, 2) + '\n'], { type: 'application/json' }))
    const a = Object.assign(document.createElement('a'), { href: url, download: name })
    document.body.appendChild(a); a.click(); a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 10000)
    bkPass.value = ''; bkPass2.value = ''
    bkMsg.value = r.summary?.passwordsUnreadable
      ? { kind: 'bad', text: t.value.bk_saved_missing(name, r.summary.passwordsUnreadable) }
      : { kind: 'ok', text: t.value.bk_saved(name) }
  } catch (e) { bkMsg.value = { kind: 'bad', text: bkErr(e) } }
  finally { busy.value = '' }
}

async function bkPick (ev) {
  bkPlan.value = null; bkDecisions.value = {}; bkMap.value = {}; bkInMsg.value = null
  const f = ev.target.files?.[0]
  if (!f) { bkFile.value = null; return }
  try { bkFile.value = JSON.parse(await f.text()); bkFileName.value = f.name } catch (_) {
    bkFile.value = null
    bkInMsg.value = { kind: 'bad', text: t.value.bk_err_not_backup }
  }
}

async function bkPlanIt () {
  bkInMsg.value = null
  busy.value = 'bk-plan'
  try {
    bkPlan.value = await id.value.selfVaultBackupPlan({ file: bkFile.value, password: bkInPass.value, map: bkMap.value })
    const valid = new Set(bkConflicts.value)
    bkDecisions.value = Object.fromEntries(Object.entries(bkDecisions.value).filter(([k]) => valid.has(k)))
  } catch (e) { bkPlan.value = null; bkInMsg.value = { kind: 'bad', text: bkErr(e) } }
  finally { busy.value = '' }
}

async function bkMove (from) {
  const w = String(bkMoveTo.value[from] || '').trim()
  if (!w) { const m = { ...bkMap.value }; delete m[from]; bkMap.value = m; return bkPlanIt() }
  let to
  if (/^[0-9A-F]{4}-[0-9A-F]{4}$/i.test(w)) {
    const m = members.value.find((x) => x.id === w.toUpperCase())
    if (!m) { bkInMsg.value = { kind: 'bad', text: t.value.bk_no_such_device(w) }; return }
    to = 'dev:' + m.pub
  } else if (/^[a-z0-9-]{1,32}$/.test(w)) to = 'ns:' + w
  else { bkInMsg.value = { kind: 'bad', text: t.value.bk_bad_target }; return }
  bkMap.value = { ...bkMap.value, [from]: to }
  await bkPlanIt()
}

async function bkImport () {
  bkInMsg.value = null
  busy.value = 'bk-import'
  try {
    const r = await id.value.selfVaultBackupImport({ file: bkFile.value, password: bkInPass.value, map: bkMap.value, decisions: bkDecisions.value })
    bkInMsg.value = { kind: 'ok', text: t.value.bk_imported(r.written, r.kept, r.keptPrivate?.length || 0) }
    bkPlan.value = null; bkDecisions.value = {}; bkInPass.value = ''
    await refreshBackup()
    await refresh()
  } catch (e) { bkInMsg.value = { kind: 'bad', text: bkErr(e) } }
  finally { busy.value = '' }
}

const selfApprove = (deviceId) => run('sa-' + deviceId, async () => {
  await id.value.selfVaultApprove(deviceId, selfCode.value.trim())
  selfCode.value = ''; selfQr.value = null; selfUrl.value = ''; clearInterval(selfTimer); await refreshSelf()
})
const selfReject = (deviceId) => run('sr-' + deviceId, async () => {
  await id.value.selfVaultReject(deviceId); await refreshSelf()
})
// ---------- administrar la bóveda REMOTA desde aquí (consola remota) ----------
// docs/consola-remota.md. Lo que se puede hacer sale del cert de este aparato, no de
// esta pantalla: la bóveda vuelve a comprobarlo en cada petición.

const canAdmin = ref(false)      // ¿mi cert lleva `vault:admin`?

/**
 * AGREGAR APARATOS DESDE AQUÍ SE QUITÓ (dueño, 2026-08-31). El multivault quita la
 * fricción que lo justificaba —cualquier otra selladora abierta admite el aparato— y a
 * cambio pedía lo caro: que la maestra firmara a distancia, cuando su trabajo es sellar el
 * acta y reenvolver sobres, y con la bóveda cerrada no firma nada.
 *
 * Quitado de raíz: no hay operación en la bóveda, ni mensaje, ni botón. Esconder el botón
 * habría dejado la puerta abierta y el código volvería solo en el siguiente refactor.
 *
 * Lo que queda administrando a distancia: mirar, QUITAR un aparato (en su fila, junto a su
 * nombre, que es donde se ve a quién quitas) y las variables de entorno.
 */
async function refreshAdmin () {
  try {
    // PUNTO MUERTO que esto arregla: preguntar primero por el cert dejaba la consola
    // escondida para siempre. `canAdminVault` mira el acta que hay GUARDADA aquí, y la
    // única cosa que trae el acta de la bóveda es `listVaultDevices`… que estaba detrás
    // del `if`. Así que un permiso concedido en la bóveda no llegaba nunca: el acta no se
    // refrescaba porque no se administraba, y no se administraba porque el acta no se
    // refrescaba. Primero se sincroniza (`refresh`), y luego se decide.
    canAdmin.value = await id.value.canAdminVault()
    if (!canAdmin.value) return
    if (!vars.value) await loadVars().catch((e) => { vars.value = null; varsError.value = e?.message || String(e) })
    await loadBlocked()
    await loadAdminGrants()
  } catch (_) { canAdmin.value = false }
}

// LOS BLOQUEADOS (dueño, 2026-10-07): los bloquea un aprobador tras un incidente, y se
// desbloquean desde la bóveda o desde aquí, con `vault:admin`. Se ven en su fila, con su
// botón, igual que quitar.
const blockedList = ref([])
const blockedOf = (pub) => blockedList.value.find((b) => b.pub === pub) || null
async function loadBlocked () {
  try { blockedList.value = (await vaultAdmin('blocked'))?.items || [] } catch (_) { blockedList.value = [] }
}
/**
 * LAS CONCESIONES desde la administración (`vault:admin`), como en la TUI del binario: lo
 * aprobado que sigue valiendo, y cortarlo. Las mismas que ve el aprobador en /approvals; aquí
 * las ve quien administra la bóveda, aunque no apruebe (la bóveda del navegador se da
 * `admin` a sí misma, no `approve`). Si la bóveda no conoce la operación, se dice.
 */
const adminGrants = ref([])
const adminGrantsError = ref('')
async function loadAdminGrants () {
  try {
    adminGrants.value = (await vaultAdmin('grants'))?.items || []
    adminGrantsError.value = ''
  } catch (e) {
    adminGrants.value = []
    adminGrantsError.value = e?.message || String(e)
  }
}
const adminGrantRevoke = (g) => run('agrant-' + g.id, async () => { await vaultAdmin('grant-revoke', { id: g.id }); await loadAdminGrants() })
const unblock = (m) => run('unblock-' + m.pub, async () => { await vaultAdmin('unblock', { sub: m.pub }); await loadBlocked() })
// BLOQUEAR A MANO (dueño, 2026-10-07): no toca el acta, la bóveda simplemente deja de
// atender a ese aparato y sus agentes le cierran la puerta. Se deshace con Desbloquear.
const block = (m) => run('block-' + m.pub, async () => { await vaultAdmin('block', { sub: m.pub }); await loadBlocked() })

// ---------- PEDIDOS DE APROBACIÓN ----------
// Un cajón con `secret policy <ns> approval on` no se entrega solo: la bóveda apunta el
// pedido y espera la firma de un aparato con `aprueba` (este). Lo que se ve es el
// pedido —quién, qué cajón, cuánto le queda— y dos botones. Se sondea cada 5 s mientras
// la pantalla está a la vista; el aviso que despierta a la app llega por otro camino.
/**
 * LOS PEDIDOS, POR CUENTA — y todas a la vez.
 *
 * `vaultApprovalsAll` (identity ≥ 0.88) pregunta en cada cuenta de este aparato que
 * apruebe, firmando con la llave de cada una y SIN tocar cuál es la activa. Antes esto se
 * hacía cambiando de cuenta y recargando una vez por cuenta: el avatar y el icono de la app
 * cambiaban dos o tres veces por abrir la pantalla, y era insufrible.
 *
 * Cada entrada es `{ profile, name, current, items }` — o trae `error` si a esa cuenta no se
 * le pudo preguntar, y entonces se DICE: una cuenta muda se ve igual que una cuenta sin
 * pedidos, y son cosas distintas.
 */
const apvPorCuenta = ref([])
/** Los pedidos de todas las cuentas, planos y cada uno sabiendo de quién es. */
const approvals = computed(() => apvPorCuenta.value.flatMap((g) =>
  (g.items || []).map((it) => ({ ...it, profile: g.profile, profileName: g.name }))))
/**
 * LO QUE PASÓ EN LAS ÚLTIMAS 24 HORAS, de todas las cuentas y del más nuevo al más viejo: los
 * pedidos que se cerraron (y cómo), lo entregado sin aprobación y las actualizaciones. Es lo que
 * explica un aviso que sonó cuando al abrir ya no hay nada pendiente. El ancla de la bitácora no
 * va: no le cuenta nada a una persona.
 */
const movimientos = computed(() => apvPorCuenta.value
  .flatMap((g) => (g.notices || []).filter((n) => n && n.ev !== 'log-anchor')
    .map((n) => ({ ...n, profile: g.profile, profileName: g.name })))
  .sort((a, b) => b.ts - a.ts))
const mvWho = (n) => n.label ? `${n.label} (${n.deviceId || '?'})` : (n.deviceId || t.value.mv_vault)
function mvText (n) {
  const T_ = t.value
  if (n.ev === 'answered') {
    const what = (T_.mv_what[n.kind] || T_.mv_what.read)(n.ns || '?')
    const how = T_.mv_outcome[n.outcome] || n.outcome
    const by = n.by ? (n.byLabel ? `${n.byLabel} (${n.by})` : n.by) : ''
    return `${mvWho(n)} ${what}: ${how}${by ? ' ' + T_.mv_by(by) : ''}`
  }
  if (n.ev === 'delivered') return `${mvWho(n)} ${(T_.mv_delivered[n.kind] || T_.mv_delivered.secrets)(n.ns || '?')}`
  if (n.ev === 'updated') return `${n.deviceId ? mvWho(n) : T_.mv_vault} ${T_.mv_updated(n.version || '?')}`
  if (n.ev === 'update-needs-root') return `${n.deviceId ? mvWho(n) : T_.mv_vault} ${T_.mv_needs_root(n.version || '?')}`
  if (n.ev === 'pairing-contested') return T_.mv_contested
  return n.ev
}
/** Las cuentas a las que no se pudo preguntar. Se enseñan: callarlas es el fallo mudo. */
const apvFallos = computed(() => apvPorCuenta.value.filter((g) => g.error))
/** ¿Aprueba alguna cuenta de este aparato? Con ninguna, la pantalla no tiene nada que hacer. */
/**
 * ¿PUEDE ESTE APARATO APROBAR? Lo dice el CERT de sus perfiles, no si ahora mismo hay algo
 * pendiente.
 *
 * Estaba atado a la lista de pedidos, y como esa lista viene vacía cuando no hay ninguno
 * —o sea, casi siempre—, la pantalla decía «este aparato no aprueba pedidos» y mandaba a
 * concederse un permiso que ya tenía. El «nadie está pidiendo nada» tiene su propia frase
 * y no salía nunca. Costó un diagnóstico entero (dueño, 2026-09-11: *«me dice en el
 * teléfono que ese aparato no acepta aprobaciones, aun así lo tenga»*).
 *
 * `apvProfiles` sale de leer el cert de cada perfil del aparato, que es lo único que
 * contesta esa pregunta. Se conserva la otra mitad por si hay pedidos de una cuenta que
 * `listProfiles` no alcanzó a ver: con un pedido delante, claro que puede aprobar.
 */
const canApprove = computed(() => apvProfiles.value.length > 0 || apvPorCuenta.value.length > 0)
/** Lo que falló al preguntar. Sin esto, un fallo de red se veía como falta de permiso. */
const apvError = ref('')
/** Con una sola cuenta sobra decir de quién es cada pedido. */
const apvVariasCuentas = computed(() => apvPorCuenta.value.length > 1)
// ACORDEONES de /vault: la lista creció hasta hacerse ilegible, así que cada aparato y
// cada grupo de variables se pliega tras su cabecera. Nacen cerrados; el estado no se
// guarda (abrir es un gesto de la visita, no una preferencia).
const openMembers = ref(new Set())
const openGroups = ref(new Set())
// Ojo: en el template los `ref` llegan DESENVUELTOS, así que estas funciones cierran sobre
// el ref aquí (pasarlo como argumento entregaba el Set pelado y el toggle no era reactivo).
const toggleIn = (ref_, key) => { const s = new Set(ref_.value); if (s.has(key)) s.delete(key); else s.add(key); ref_.value = s }
const toggleMember = (key) => toggleIn(openMembers, key)
const toggleGroup = (key) => toggleIn(openGroups, key)
let apvTimer = null

/**
 * EL PEDIDO ES DE UN PERFIL, Y PUEDE NO SER EL ACTIVO.
 *
 * En un teléfono con varios perfiles, el timbre llega a la llave de UNO de ellos. La
 * página abría con el que estuviera activo y, si no era ese, decía «este aparato no
 * aprueba pedidos» — que es falso: el que aprueba es otro perfil. Y no había manera de
 * enterarse: ni de cuál era, ni de que el problema fuera ese.
 *
 * Ahora la lista de perfiles dice cuál está conectado a una bóveda y cuál aprueba
 * (`listProfiles` los trae leyendo el cert de cada uno, sin tocar el activo). Con eso la
 * pantalla puede llevarte al perfil correcto en vez de mentirte.
 *
 * El timbre NO dice a qué perfil llamó, y así se queda: el aviso viaja por FCM, o sea por
 * Google, y ahí no se mete nada que identifique la cuenta. Por eso la elección se resuelve
 * AQUÍ, con lo que ya está en el aparato.
 */
const profiles = ref([])
/** Los perfiles que pueden aprobar. Es lo que decide a dónde te lleva esta pantalla. */
const apvProfiles = computed(() => profiles.value.filter((p) => p.approve))
const apvCurrent = computed(() => profiles.value.find((p) => p.current) || null)
async function refreshProfiles () {
  try { profiles.value = await id.value.listProfiles() } catch (_) { profiles.value = [] }
}

/**
 * LO QUE QUEDÓ DEL PASEO, a la basura.
 *
 * Durante unas horas esta pantalla buscaba el pedido saltando de perfil en perfil, y cada
 * salto era una recarga. Se quitó: ver en qué cuentas hay algo no puede costar cambiarse a
 * ellas. Estas dos marcas vivían en `sessionStorage`, así que una pestaña que estuviera
 * abierta a mitad de un paseo se las trae; se borran al entrar y no se escriben nunca más.
 */
const limpiarRestosDelPaseo = () => {
  try { sessionStorage.removeItem('dotrino.apv.walk'); sessionStorage.removeItem('dotrino.apv.walk-done') } catch (_) {}
}

/**
 * NO HAY SELECTOR DE CUENTA EN ESTA PANTALLA, Y ES A PROPÓSITO.
 *
 * Hubo uno, y antes de él la pantalla te cambiaba de cuenta sola. Los dos existían por lo
 * mismo: los pedidos de las demás cuentas no se podían ver desde aquí. Ahora se ven todos
 * juntos y se aprueban sin moverse, así que un conmutador aquí solo serviría para cambiarte
 * de cuenta sin motivo — y cambiar de cuenta recarga la página. El de verdad, para cuando lo
 * quieras, sigue donde estaba: el botón de perfil de la barra de arriba.
 */

/**
 * LA VÍA DE UNA SOLA CUENTA, cuando la bóveda es vieja.
 *
 * `vaultApprovalsAll` trae los pedidos de todas las cuentas del aparato; un daemon sin
 * actualizar no conoce ese método, así que se pregunta una vez y, si contesta «Unknown
 * method», se baja a preguntar solo por la cuenta abierta durante el resto de la sesión.
 *
 * **Esta declaración faltaba**, y era el fallo entero: sin ella, la primerísima línea de
 * `refreshApprovals` lanzaba un `ReferenceError` —un módulo va en modo estricto— que el
 * `catch` de abajo se tragaba, dejando la lista vacía. Con la lista vacía la pantalla
 * decía «este aparato no aprueba pedidos», que es falso y manda a arreglar lo que no es.
 * Resultado: la pantalla de Pedidos NUNCA funcionó, y no había forma de verlo desde aquí
 * porque el vault ni se enteraba de que alguien preguntaba (dueño, 2026-09-11: «me llega
 * la notificación, pero en la web embebida no hay rastro de la petición»).
 */
let soloCuentaAbierta = false

async function refreshApprovals () {
  try {
    if (!soloCuentaAbierta) {
      try {
        const r = await id.value.vaultApprovalsAll({ notify: avisosAqui() })
        apvPorCuenta.value = Array.isArray(r) ? r : []
        apvError.value = ''
        return
      } catch (e) {
        if (!/Unknown method/i.test(e?.message || '')) throw e
        soloCuentaAbierta = true
      }
    }
    if (!(await id.value.canApproveVault())) { apvPorCuenta.value = []; return }
    const r = await id.value.vaultApprovals('approvals', { notify: avisosAqui() })
    apvPorCuenta.value = [{
      profile: apvCurrent.value?.id || '', name: apvCurrent.value?.name || '', current: true,
      items: Array.isArray(r?.items) ? r.items : [],
      notices: Array.isArray(r?.notices) ? r.notices : []
    }]
    apvError.value = ''
  } catch (e) {
    // NO se calla: preguntar y no poder es otra cosa que no tener nada que aprobar, y
    // antes las dos se veían igual (y encima con el cartel equivocado).
    apvPorCuenta.value = []
    apvError.value = e?.message || String(e)
  }
}
const apvLeft = (p) => Math.max(0, Math.round((p.exp - Date.now()) / 1000))
/** El comando en una línea. Sin argumentos, el binario ya dice algo. */
const apvCmd = (p) => {
  const c = p?.ctx
  if (!c) return ''
  return (Array.isArray(c.argv) && c.argv.length ? c.argv.join(' ') : c.exe || '') + (c.truncated ? ' …' : '')
}

/**
 * LO QUE YA ESTÁ APROBADO, y por cuánto.
 *
 * Aprobar deja pasar ese mismo comando durante una hora que se renueva con cada uso, así que
 * puede durar indefinidamente mientras el servicio siga vivo. Por eso se enseña aquí y se
 * puede cortar desde aquí: un permiso que no se ve es un permiso que nadie recuerda.
 */
const grantsPorCuenta = ref([])
const grants = computed(() => grantsPorCuenta.value.flatMap((g) =>
  (g.items || []).map((it) => ({ ...it, profile: g.profile, profileName: g.name }))))
const grantLeft = (g) => Math.max(0, Math.round((g.exp - Date.now()) / 60000))
async function refreshGrants () {
  const salida = []
  for (const c of apvPorCuenta.value) {
    if (c.error) continue
    try {
      const r = await id.value.vaultApprovals('grants', { profile: c.profile })
      salida.push({ profile: c.profile, name: c.name, items: Array.isArray(r?.items) ? r.items : [] })
    } catch (_) { /* una bóveda vieja no conoce este op: no hay concesiones que enseñar */ }
  }
  grantsPorCuenta.value = salida
}
const grantRevoke = (g) => run('grant-' + g.id, async () => {
  await id.value.vaultApprovals('grant-revoke', { id: g.id, profile: g.profile })
  await refreshGrants()
})
// El `profile` viaja con la acción: el pedido es de una cuenta concreta y lo firma SU llave.
// Sin esto, aprobar el de otra cuenta te obligaría a cambiarte a ella, que es lo que sobra.
const apvApprove = (p) => run('apv-' + p.id, async () => { await id.value.vaultApprovals('approve', { id: p.id, profile: p.profile }); await refreshApprovals(); await refreshGrants() })

const apvDeny = (p) => run('apvd-' + p.id, async () => { await id.value.vaultApprovals('deny', { id: p.id, profile: p.profile }); await refreshApprovals() })
// BLOQUEAR tras un incidente (dueño, 2026-10-07). Desbloquear no se hace desde aquí: es de la
// bóveda o del administrador (/vault, con `vault:admin`).
const apvBlock = (p) => run('apv-' + p.id, async () => { await id.value.vaultApprovals('block', { id: p.id, profile: p.profile }); await refreshApprovals(); await refreshGrants() })
/**
 * EL LATIDO ES PARA LOS PEDIDOS, no para las concesiones.
 *
 * Cada consulta abre y cierra una conexión al proxio POR CUENTA; los pedidos hay que verlos
 * llegar (vencen en 5 min) pero una concesión dura una hora y solo cambia cuando tú apruebas
 * o quitas algo — mirarla cada 5 s sería el doble de conexiones para enseñar lo mismo. Se
 * mira al abrir, al aprobar, al quitar, y de refilón una vez por minuto.
 */
let apvTicks = 0
const apvTick = () => {
  if (document.visibilityState !== 'visible') return
  refreshApprovals().then(() => { if (apvTicks++ % 12 === 0) return refreshGrants() })
}

// APP NATIVA: si esta página corre dentro de la app de Dotrino, el token de push (FCM en
// Android) llega por `window.DotrinoNative.pushToken()` o por el evento
// `dotrino-native-push-token`; se registra en el proxio bajo la llave de este aparato,
// para que la bóveda pueda timbrar el teléfono cuando haya un pedido.
/**
 * ¿LE LLEGAN LOS AVISOS A ESTE APARATO? Se le dice a la bóveda al pedir la lista de pedidos:
 * para actualizarse, solo pide permiso si hay un aprobador que pueda enterarse (dueño,
 * 2026-10-07). `true` y `false` son afirmaciones; `undefined` es «todavía no lo sé» (la
 * suscripción está en marcha) y no cambia lo ya dicho.
 */
let nativePushOk = false
function avisosAqui () {
  let estado
  try { estado = apvPush.value } catch (_) { return undefined }   // aún no se montó esa parte
  if (nativePushOk || estado === 'on') return true
  if (estado === 'granted') return undefined
  // Dentro de la app nativa el navegador embebido no tiene avisos propios: manda el token.
  if (typeof window.DotrinoNative?.pushToken === 'function') return undefined
  return false
}
async function registerNativePush (detail) {
  const token = detail?.token || (typeof window.DotrinoNative?.pushToken === 'function' ? window.DotrinoNative.pushToken() : null)
  if (!token) return
  try {
    // LA MARCA VA POR PERFIL, y ese era el fallo.
    //
    // El token se registra en el proxio bajo la llave del APARATO, que es distinta en cada
    // perfil. La marca de «ya está registrado», en cambio, era una sola para todo el sitio:
    // en cuanto un perfil registraba, el segundo salía por aquí sin registrar nunca. O sea
    // que con dos perfiles el teléfono solo timbraba para uno, y del otro no te enterabas.
    // El proxio guarda una suscripción POR LLAVE, así que el mismo token en dos perfiles es
    // exactamente lo que hay que hacer.
    const me = (await id.value.currentProfile().catch(() => null))?.id || 'p'
    const key = 'dotrino-native-push.' + me
    if (localStorage.getItem(key) === token) { nativePushOk = true; return }
    await id.value.registerPush({ kind: detail?.kind || 'fcm', token })
    try { localStorage.setItem(key, token) } catch (_) {}
    nativePushOk = true
    refreshApprovals()   // para decírselo ya a la bóveda (`avisosAqui`)
  } catch (_) {}
}
/**
 * AVISOS EN ESTE NAVEGADOR, para quien aprueba (dueño, 2026-09-30: «la aprobación no debe ser
 * exclusiva del teléfono»). La bóveda avisa a cada aparato con `aprueba`; si no está conectado,
 * el proxio lo encola y TIMBRA por Web Push, y el service worker enseña qué se pide y quién
 * (`push-sw.js`). Para eso el navegador se suscribe bajo SU llave —la del acta— firmando con la
 * identidad, igual que la bóveda en una pestaña (`Vault.vue`). Solo si puede aprobar: a quien no
 * aprueba no le llega nada que avisar.
 */
const apvPush = ref(typeof Notification === 'undefined' || !('serviceWorker' in navigator) ? 'unsupported' : Notification.permission)
const apvPushError = ref('')
let apvPushHecho = false
async function suscribirAvisos () {
  if (apvPushHecho) return
  apvPushHecho = true
  try {
    const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
    const st = await id.value.vaultStatus().catch(() => null)
    const client = new WebSocketProxyClient({ url: st?.proxy || 'wss://proxy.dotrino.com', autoReconnect: false, app: 'vault', acceptDirectFrom: () => false })
    await client.connect()
    try {
      // CON TOPE: sin él, un navegador que no llega a suscribirse (un service worker que no
      // arranca, un servicio de push que no contesta) dejaba esto colgado y la pantalla muda.
      await Promise.race([
        client.enablePush({ publicKey: id.value.me.publickey, sign: (d) => id.value.signData(d) }),
        new Promise((_, rej) => setTimeout(() => rej(new Error('the browser did not finish subscribing in 20 s')), 20000))
      ])
    } finally { try { client.close() } catch (_) {} }
    apvPush.value = 'on'
    apvPushError.value = ''
    refreshApprovals()   // para decírselo ya a la bóveda (`avisosAqui`)
  } catch (e) {
    apvPushHecho = false
    apvPushError.value = e?.message || String(e)
  }
}
async function activarAvisos () {
  const r = await Notification.requestPermission()
  apvPush.value = r
  if (r === 'granted') await suscribirAvisos()
}
/** ¿Aprueba este navegador en alguna cuenta? Lo dice que la bóveda le conteste la lista. */
const apruebaAqui = computed(() => apvPorCuenta.value.some((c) => !c.error))
watch(apruebaAqui, (si) => { if (si && apvPush.value === 'granted') suscribirAvisos() }, { immediate: true })

const onNativeToken = (e) => { registerNativePush(e.detail) }
onMounted(() => { window.addEventListener('dotrino-native-push-token', onNativeToken) })
onBeforeUnmount(() => { window.removeEventListener('dotrino-native-push-token', onNativeToken) })
onMounted(() => { apvTimer = setInterval(apvTick, 5000); document.addEventListener('visibilitychange', apvTick) })
onBeforeUnmount(() => { clearInterval(apvTimer); document.removeEventListener('visibilitychange', apvTick) })

// ---------- VARIABLES DE ENTORNO (docs/consola-remota.md) ----------
// Lo que se puede ver de una variable lo decide su dueño en la bóveda: de una PÚBLICA
// llega el valor, de una PRIVADA solo el nombre. Poner un valor nuevo se puede en las dos
// —rotar una llave que no puedes leer es justo para lo que sirve—, y borrar no existe.
// Todo viaja dentro de un sobre cifrado con la clave de contenido del perfil: el proxy
// transporta y no ve nada, ni siquiera los nombres.

const vars = ref(null)                       // { ns: {<scope>: [...]}, dev: [...] }
// Por qué no se pudo traer la lista. Estuvo tragándose el error («catch(() => null)») y el
// resultado fue una pantalla que se quedaba en «cargando…» para siempre sin decir nada:
// hizo falta abrir la consola del navegador para enterarse de que fallaba.
const varsError = ref('')
const newGroup = ref('')                   // el nombre que se está tecleando abajo
const newGroups = ref([])                 // grupos creados aquí y todavía sin ninguna variable

/** Destino de una variable: `ns:<scope>` o `dev:<pubkey>`. */
const targetOf = (t) => (t.startsWith('dev:') ? { pub: t.slice(4) } : { ns: t.slice(3) })

async function loadVars () {
  varsError.value = ''
  const r = await vaultAdmin('vars')
  lockState.value = r?.status || null
  // Sin lista no hay nada que abrir aquí, pero la tarjeta del candado ya sabe lo que tiene que
  // enseñar (arriba). El motivo se dice donde iba la lista.
  if (!r?.enc) throw new Error(r?.error || t.value.vars_none)
  const data = JSON.parse(await id.value.openContent(r.enc))
  // ABRIR LAS PÚBLICAS QUE LA BÓVEDA NOS MANDÓ (dueño, 2026-09-02).
  //
  // La bóveda decide qué envía para leer: de cada pública manda el sobre y la envoltura
  // dirigida a ESTE aparato. Se abre aquí, con la privada de cifrado que vive en el iframe
  // y no sale de él — así que ver un valor no pide ninguna contraseña, y solo se ve lo que
  // la bóveda quiso mandar. De una privada no llega sobre, y punto.
  //
  // Si una pública llega sin sobre —todavía no tiene envoltura para nosotros— se queda sin
  // valor y se ve como tal. Eso es verdad y se arregla abriendo la bóveda.
  const abrir = async (k) => {
    if (!k.e || !k.wrap) return k
    try { return { ...k, value: await id.value.openSealedValue({ wrap: k.wrap, envelope: k.e }) } }
    catch (_) { return k }   // no se pudo abrir: se enseña como lo que es, sin valor
  }
  for (const [ns, keys] of Object.entries(data.ns || {})) {
    data.ns[ns] = await Promise.all(keys.map(abrir))
  }
  for (const row of data.dev || []) row.keys = await Promise.all((row.keys || []).map(abrir))
  vars.value = data
}

/**
 * Los grupos: los que ya tienen variables y los que acabas de crear aquí. Un grupo VACÍO no
 * existe en la bóveda (un cajón sin nada se borra solo), así que el recién creado vive en
 * esta pantalla hasta que le pongas la primera variable. Es lo que permite el orden que se
 * espera: primero el grupo, y dentro las variables.
 */
const scopeNames = computed(() => {
  const del = Object.keys(vars.value?.ns || {})
  return [...new Set([...del, ...newGroups.value])].sort()
})

/**
 * La DEUDA de un aparato: qué variables no puede abrir (§8.11). Sale de la bóveda ya
 * calculada — es ella la que sabe qué envoltura tiene cada uno—, y se junta todo en una
 * lista de nombres porque a quien administra le da igual de qué cajón salga: lo que
 * necesita saber es que ese aparato NO está funcionando del todo.
 */
const debtOf = (pub) => {
  const d = (vars.value?.incomplete || []).find((x) => x.pub === pub)
  if (!d) return null
  const keys = [...new Set(Object.values(d.owners || {}).flat())]
  return keys.length ? { keys } : null
}

/** Las variables de un aparato, para pintarlas en SU fila. */
const varsOfDevice = (pub) => (vars.value?.dev || []).find((d) => d.pub === pub)?.keys || []
/**
 * Cajones de variables de aparatos que ya no están en el acta. No caben en ninguna fila, y
 * esconderlos sería dejar configuración invisible: se listan aparte, marcados.
 */
/**
 * Los cajones que quedaron a deber un sellado. No es un detalle de estado: mientras
 * esté ahí, esos aparatos NO leen su configuración, y quien administra desde aquí es
 * justo quien puede saldarlo — tiene la contraseña, la bóveda no.
 */
const pendingVars = computed(() => Object.entries(vars.value?.pending || {})
  .map(([owner, info]) => ({
    owner,
    kind: info?.kind || 'rewrap',
    // Calculado por la bóveda: quién no puede abrir qué. Se enseña por aparato (su ID,
    // que es como lo reconoce quien administra) y con las variables que le faltan.
    members: (info?.members || []).map((m) => ({
      id: members.value.find((x) => x.pub === m.pub)?.id || m.pub.slice(0, 8),
      keys: m.keys || []
    }))
  })))

/** La bóveda dice si su perfil tiene contraseña. Sin ella, el sellado no protege de
    una copia del disco, y eso se dice — no se calla por incómodo. */
const noPassword = computed(() => vars.value ? vars.value.hasPassword === false : false)

/**
 * ABRIR LA BÓVEDA DESDE AQUÍ (`docs/abrir-a-distancia.md`).
 *
 * Hasta ahora la consola ni siquiera SABÍA que estaba cerrada: se enteraba al chocar con un
 * `vault-locked` intentando algo. Ahora lo dice la propia bóveda, y con ello se distinguen
 * dos cosas que llevan a acciones distintas: que esté cerrada, y que se pueda abrir desde
 * aquí (hace falta haberle puesto una contraseña de admin en su máquina).
 */
// EL CANDADO SE LEE APARTE DE LA LISTA (`status`): una bóveda cerrada puede no poder cerrar la
// lista para nosotros, y sin esto la tarjeta de abrir desaparecía justo cuando hace falta.
const lockState = ref(null)
const locked = computed(() => !!(lockState.value?.locked ?? vars.value?.locked))
const canUnlock = computed(() => !!(lockState.value?.remoteUnlock ?? vars.value?.remoteUnlock))
const unlockPwd = ref('')
const unlockErr = ref('')
const unlockWait = ref(0)

/**
 * ABRE. El molino (scrypt) se hace AQUÍ, en el navegador, y lo que viaja es el resultado:
 * la bóveda nunca ve la contraseña. Y adivinar le cuesta el molino a quien prueba, en vez
 * de costarle CPU a ella.
 *
 * Dos pasos porque la bóveda tiene que aportar una llave EFÍMERA: el sobre lo abre solo
 * ella, y solo una vez. Su llave de cifrado fija no valdría — esa cae con el disco, y la
 * contraseña es justo lo único que un ladrón de disco no tiene.
 */
async function abrirBoveda () {
  if (!unlockPwd.value || busy.value === 'unlock') return
  busy.value = 'unlock'
  unlockErr.value = ''
  unlockWait.value = 0
  try {
    // DOS NONCES, uno por mensaje: el protocolo los quema al usarlos, así que repetirlo en
    // el segundo se rechaza con «nonce already used». Lo cazó el E2E, no la lectura.
    //
    // El del SEGUNDO es el que va también DENTRO del sobre: es el que impide que uno
    // capturado se reenvíe con un nonce nuevo. El del primero solo pide turno.
    const nuevoNonce = () => [...crypto.getRandomValues(new Uint8Array(16))]
      .map((b) => b.toString(16).padStart(2, '0')).join('')
    const params = await vaultAdmin('unlock.begin', { nonce: nuevoNonce() })
    if (!params?.ek) throw new Error(t.value.unlock_no)

    const nonce = nuevoNonce()
    const enc = await sealedAdminKey({ password: unlockPwd.value, params, nonce })
    unlockPwd.value = ''

    const opened = await vaultAdmin('unlock', { nonce, enc })
    // SE ENTERA EN EL ACTO (dueño, 2026-10-26: «una vez abierta… el admin ni se entera y se
    // queda con el input abierto»). `refresh` solo vuelve a pedir la lista si no estaba, así
    // que el candado se quedaba en «cerrada» hasta recargar. La respuesta ya lo dice, y la
    // lista se pide otra vez porque abierta trae lo que cerrada no podía mandar.
    lockState.value = { ...(lockState.value || {}), locked: opened?.locked !== false }
    vars.value = null
    await refresh()
    await loadVars().catch((e) => { varsError.value = e?.message || String(e) })
  } catch (e) {
    // El freno viaja con el rechazo, así que se puede decir CUÁNTO falta en vez de dejar
    // al usuario reintentando contra una puerta que ya no responde.
    unlockWait.value = Number(e?.waitSec) || 0
    unlockErr.value = unlockWait.value ? t.value.unlock_wait(unlockWait.value) : (e?.message || String(e))
  } finally {
    busy.value = ''
  }
}

const orphanVars = computed(() => (vars.value?.dev || [])
  .filter((d) => !members.value.some((m) => m.pub === d.pub)))

/**
 * Guarda TODO lo editado de un destino en UNA sola operación. Es lo que `Vars.vue` llama
 * desde su único botón.
 *
 * Que sea una sola no es una comodidad de la pantalla: cada guardado hace que la bóveda
 * avise a la aplicación de que su configuración cambió, y esa aplicación se reinicia para
 * leerla entera y fresca. Guardando de una en una, seis variables eran seis reinicios, y
 * los cinco primeros arrancaban la aplicación con la configuración a medio poner.
 *
 * Los nombres viajan DENTRO del sobre cifrado, igual que los valores: el proxy transporta
 * y no aprende ni cómo se llaman las variables de tus servicios.
 */
function saveVars ({ target, items }) {
  return run('var-' + target, async () => {
    // EL SOBRE LO HACE ESTA CONSOLA, Y LA BÓVEDA NO LO ABRE (dueño, 2026-09-02).
    //
    // Antes se sellaba el valor AL PERFIL y la bóveda lo abría para volver a cerrarlo. Ese
    // descifrado era el único motivo por el que la llave de cifrado del perfil tenía que
    // estar accesible con la bóveda CERRADA — o sea, la razón por la que una copia del
    // disco abría todo lo dirigido al perfil.
    //
    // Ahora: se le pregunta a la bóveda a quién hay que envolver (la lista sale del acta y
    // la sabe ella), se envuelve con esas PÚBLICAS —por eso esto se puede hacer en un
    // navegador— y se FIRMA. La firma la da el iframe de identidad: la privada del aparato
    // vive dentro y no sale, así que aquí solo se pide.
    //
    // Y guardar sigue sin pedir la contraseña, que era el punto de §8.1: envolver necesita
    // públicas, no secretos.
    const dest = targetOf(target)
    const owner = dest.ns ? `ns:${dest.ns}` : `dev:${dest.pub}`
    // LA LLAVE DE ESTE APARATO SALE DE `getMe`, no de `myMembership`: aquella dice si estás
    // en el acta y con qué permisos —`inProfile`, `caps`, `id`— y NO trae la pública, así
    // que `me.pub` era `undefined` y el sobre moría en «author needs { publickey, sign }».
    const me = await id.value.getMe()
    const author = { publickey: me.publickey, sign: (body) => id.value.signData(body) }
    // LA LISTA DEPENDE DE LA VISIBILIDAD: una pública se envuelve además para quien
    // administra, así que se pregunta por cada una. Se cachea por visibilidad porque en una
    // tanda suelen ser todas iguales y no hay que ir dos veces por lo mismo.
    const cache = new Map()
    const paraQuien = async (esPublica) => {
      if (!cache.has(esPublica)) cache.set(esPublica, await vaultAdmin('var.recipients', { ...dest, public: esPublica }))
      return cache.get(esPublica)
    }
    const sealados = []
    for (const it of items) {
      const esPublica = it.public === true
      sealados.push({
        key: it.key,
        ...(typeof it.public === 'boolean' ? { public: it.public } : {}),
        sealed: await buildSealedVar({ recipients: await paraQuien(esPublica), owner, key: it.key, value: it.value, author })
      })
    }
    const r = await vaultAdmin('var.setMany', { ...dest, items: sealados })
    // UN APARATO SIN `unattended` NO ESCRIBE SOLO: la bóveda deja la escritura esperando a
    // que la apruebes en el teléfono. No es un error, y tampoco está guardada todavía.
    if (r?.pending) msg.value = { kind: 'info', text: t.value.var_awaiting }
    await loadVars()
  })
}

/** Crear un grupo es solo abrirle su apartado: existe de verdad con la primera variable. */
function createGroup () {
  const ns = newGroup.value.trim().toLowerCase()
  if (!ns) return
  if (!newGroups.value.includes(ns)) newGroups.value = [...newGroups.value, ns]
  newGroup.value = ''
}

onBeforeUnmount(() => { clearInterval(selfTimer) })
</script>

<template>
  <section class="console">
    <!-- SIN título ni presentación, tampoco durante el emparejamiento. Una pantalla es
         administrativa o informativa, no las dos: aquí se opera, y lo que hay que hacer
         lo dice cada paso. El qué-es-esto vive en el home. -->

    <p v-if="loading" class="muted">{{ t.loading }}</p>
    <div v-else-if="fatal" class="banner bad">{{ fatal }}</div>

    <!-- ═══ Este dispositivo salió del perfil ═══
         Se lleva la pantalla entera, como el emparejamiento: seguir pintando la lista de
         miembros y los botones de una cuenta que aquí ya no existe era lo que hacía que
         quitarse a uno mismo pareciera no haber hecho nada. -->
    <div v-else-if="expelled" class="flow" data-testid="expelled">
      <div class="card bad">
        <strong>{{ t.gone_t }}</strong>
        <p>{{ t.gone_b }}</p>
        <p v-if="accountGone && !accountGone.error" data-testid="expelled-account">{{ t.gone_reload }}</p>
        <p v-else-if="accountGone" class="muted" data-testid="expelled-stuck">
          {{ t.gone_stuck }} <code class="mid">{{ accountGone.error }}</code>
        </p>
        <div class="row">
          <button v-if="accountGone && !accountGone.error" class="btn" data-testid="expelled-reload"
                  @click="reloadNow">{{ t.gone_reload_go }}</button>
          <a class="btn ghost" data-testid="expelled-pair" :href="pairHref">{{ t.gone_go }}</a>
        </div>
      </div>
    </div>

    <!-- ═══ Conectando este dispositivo: la página es SOLO esto mientras dura ═══
         Tres pasos, uno visible a la vez. Nada de acta, ni lista de dispositivos,
         ni permisos, ni «que este dispositivo sea la bóveda»: eso vuelve al
         terminar. Llegar por un QR y encontrarte la consola entera era no
         entender ni que estabas en medio de algo ni qué botón te tocaba. -->
    <div v-else-if="pairFlow" class="flow" data-testid="pair-flow">
      <!-- Hablando con la bóveda (dura un segundo) -->
      <div v-if="pairFlow === 'connecting'" class="card" data-testid="pair-connecting">
        <p class="big">{{ t.flow_connecting }}</p>
        <p class="muted">{{ t.flow_connecting_b }}</p>
      </div>

      <!-- LA pantalla del emparejamiento: los seis dígitos y, al lado, qué quiere
           hacer la bóveda. Aquí no hay botones a propósito — lo único que hay que
           hacer está en la bóveda, y no aprobar ahí es la forma de decir que no. -->
      <div v-else-if="pairFlow === 'code'" class="card codebox" data-testid="pair-code">
        <p class="big">{{ t.pair_code_t }}</p>
        <div class="digits">{{ pairCode }}</div>
        <p class="muted">{{ t.pair_code_b }}</p>
        <!-- Si la bóveda es la del PC, la acción es literalmente esta línea. Decirla
             quita toda duda sobre «dónde se aprueba». -->
        <p class="cmd">{{ t.pair_code_cli }} <code>dotrino-vault approve {{ pairCode }}</code></p>
        <p class="waiting">{{ t.flow_waiting }}</p>
        <div class="what" data-testid="announce-what">
          <strong>{{ t.ann_t }}</strong>
          <p>{{ flowMode === 'adopt' ? t.ann_adopt_h(flowAccount) : t.ann_join_h(flowAccount) }}</p>
          <p class="muted">{{ flowMode === 'adopt' ? t.ann_adopt_c : t.ann_join_c }}</p>
        </div>
      </div>

      <!-- Listo, y qué quedó en el aparato -->
      <div v-else-if="pairFlow === 'done'" class="card done" data-testid="two-accounts">
        <strong>{{ flowMode === 'adopt' ? t.adopt_done : t.pair_done }}</strong>
        <p v-if="flowMode === 'adopt'">{{ t.adopt_done_b }}</p>
        <p v-else>{{ t.two_title }}. {{ t.two_body }}</p>
        <!-- En la app, esta misma llave aprueba en Pedidos en cuanto tenga el permiso. -->
        <template v-if="inApp && pairedDevice">
          <p data-testid="native-step">{{ t.native_step }}</p>
          <p class="cmd"><code>dotrino-vault caps {{ pairedDevice }} +approve</code></p>
        </template>
        <details v-if="flowMode !== 'adopt'">
          <summary>{{ t.two_del }}</summary>
          <ol class="muted">
            <li>{{ t.two_del_1 }}</li>
            <li>{{ t.two_del_2 }}</li>
            <li>{{ t.two_del_3 }}</li>
          </ol>
          <a class="btn ghost sm" href="https://profile.dotrino.com/" target="_blank" rel="noopener"
             data-testid="goto-profile">{{ t.two_del_link }}</a>
        </details>
        <div class="row">
          <button class="btn" data-testid="flow-close" @click="closeFlow">{{ t.flow_close }}</button>
        </div>
      </div>

      <!-- No salió -->
      <div v-else-if="pairFlow === 'error'" class="card bad" data-testid="pair-error">
        <strong>{{ t.flow_failed }}</strong>
        <p>{{ pairError }}</p>
        <div class="row">
          <button class="btn ghost" data-testid="flow-back" @click="closeFlow">{{ t.back }}</button>
        </div>
      </div>
    </div>

    <!-- `/d` es SOLO emparejar: aquí abajo empieza lo administrativo, y eso vive en
         `/vault`. Sin invitación en la URL, lo único que se ofrece es la entrada al
         proceso (escanear / abrir / pegar). -->
    <template v-else-if="pairOnly">
      <div v-if="msg" class="banner" :class="msg.kind">{{ msg.text }}</div>
      <h2>{{ t.pair_t }}</h2>
      <p class="muted" data-testid="pair-new-account">{{ t.pair_new_account }}</p>
      <div class="row">
        <button class="btn" data-testid="scan" :disabled="pairing" @click="scan">{{ t.pair_scan }}</button>
        <button class="btn ghost" :disabled="pairing" @click="fileInput.click()">{{ t.pair_file }}</button>
      </div>
      <input ref="fileInput" type="file" accept="image/*,.dpair,.json,text/plain" hidden @change="onFile" />
      <div ref="scanHost" class="scanbox" v-show="scanning">
        <video playsinline muted></video>
        <button class="btn ghost sm" @click="scanStop && scanStop()">{{ t.cancel }}</button>
      </div>
      <details>
        <summary>{{ t.pair_paste }}</summary>
        <textarea v-model="pasted" rows="3" data-testid="pair-paste"
                  placeholder="cAgKy9m6jD310-TFoQuRirKOoh5EUSYOfjGi9BPEe-GX9sZT…"></textarea>
        <button class="btn ghost" data-testid="pair-go" :disabled="pairing" @click="connectPasted">{{ t.pair_go }}</button>
      </details>
    </template>

    <template v-else-if="approvalsOnly">
      <!-- /approvals: SOLO pedir el sí o el no. Lo administrativo vive en /vault. -->
      <template v-if="canApprove">
        <h2>{{ t.apv_t }}</h2>
        <!--
          LOS PEDIDOS DE TODAS TUS CUENTAS, JUNTOS. Cada uno dice de quién es cuando hay
          más de una (el nombre de la cuenta delante), y se aprueba ahí mismo: aprobar el de
          otra cuenta NO te cambia de cuenta. Lo que había antes —buscarlo saltando de
          cuenta en cuenta, con una recarga por salto— se quitó.
        -->
        <p v-if="apvError" class="banner err" data-testid="apv-error">{{ t.apv_error }} {{ apvError }}</p>
        <p v-else-if="!approvals.length" class="muted" data-testid="apv-none">{{ t.apv_none }}</p>
        <div v-for="p in approvals" :key="p.profile + ':' + p.id" class="pending apv" :data-apv-id="p.id" :data-apv-profile="p.profile" data-testid="apv-item">
          <span class="apvwho">
            <b v-if="apvVariasCuentas" class="apvtag" data-testid="apv-item-profile">{{ p.profileName || p.profile }}</b>
            <template v-if="p.kind === 'update'">{{ updateText(p) }}</template>
            <template v-else-if="p.kind === 'passwords'"><b>{{ p.label || p.deviceId }}</b> <code v-if="p.label">{{ p.deviceId }}</code> {{ p.ctx?.op === 'remove' ? t.apv_passwords_remove : (p.ctx?.op === 'put' || p.ctx?.op === 'patch') ? t.apv_passwords_change : t.apv_passwords }}</template>
            <template v-else-if="p.kind === 'incident'"><b>{{ p.label || p.deviceId }}</b> <code v-if="p.label">{{ p.deviceId }}</code> {{ t.apv_incident(p.ctx?.reporterLabel ? `${p.ctx.reporterLabel} (${p.ns})` : p.ns) }}</template>
            <template v-else><b>{{ p.label || p.deviceId }}</b> <code v-if="p.label">{{ p.deviceId }}</code> <template v-if="p.kind === 'reveal'">{{ t.apv_reveals }} <code>{{ (p.ctx?.keys || []).join(', ') }}</code> {{ t.apv_reveals_of }}</template><template v-else>{{ p.kind === 'write' ? t.apv_writes : t.apv_asks }}</template> <code>{{ p.ns }}</code></template>
            <span class="muted"> · {{ t.apv_left }} {{ apvLeft(p) }} s</span></span>
          <!-- QUÉ ESTÁ EJECUTANDO Y DESDE DÓNDE: es lo que hace que este pedido se pueda
               decidir. Sin esto solo se sabía qué aparato pide qué cajón, que no distingue
               el arranque que acabas de lanzar de cualquier otra cosa de esa máquina. -->
          <!-- UNA ESCRITURA no ejecuta nada: lo que hay que ver para decidir es QUÉ variables
               quiere guardar. Los nombres llegan sellados, igual que el comando. -->
          <!-- Un pedido de actualización no ejecuta nada: la versión ya va en la línea de arriba. -->
          <template v-if="p.kind === 'update' || p.kind === 'incident'"></template>
          <!-- UNA CONTRASEÑA: qué campos se quieren leer. La entrada y el sitio no se ven aquí:
               van sellados en el almacén y la bóveda no los abre. -->
          <div v-else-if="p.kind === 'passwords'" class="apvcmd" data-testid="apv-fields">
            <div v-if="p.ctx?.fields?.length" class="apvline">{{ t.apv_fields }} {{ p.ctx.fields.map((f) => t.apv_field[f] || f).join(', ') }}</div>
          </div>
          <div v-else-if="p.kind === 'write' && p.ctx" class="apvcmd" data-testid="apv-keys">
            <div class="apvline">{{ t.apv_keys }} <code class="cmd">{{ (p.ctx.keys || []).join(', ') }}</code></div>
          </div>
          <div v-else-if="p.ctx" class="apvcmd" data-testid="apv-cmd">
            <div class="apvline">{{ t.apv_cmd }} <code class="cmd">{{ apvCmd(p) }}</code></div>
            <div class="apvline muted">{{ t.apv_cwd }} <code class="mid">{{ p.ctx.cwd || '?' }}</code></div>
            <div class="apvline muted small" :class="{ warn: p.ctx.verified !== 'proc' }">
              {{ p.ctx.verified === 'proc' ? t.apv_proc : t.apv_declared }}
            </div>
          </div>
          <!-- SELLADO PERO SIN ABRIR: una app que todavía no sabe abrirlo (identity < 0.89)
               o una llave que no es la de este aparato. NO es lo mismo que un pedido que no
               dice nada, y verlo como «no dice» mandaría a buscar el fallo al otro lado. -->
          <div v-else-if="p.ctxError || p.ctxWrap || p.ctxSealed === false" class="apvcmd muted warn" data-testid="apv-cmd-error">
            {{ t.apv_cmderr }} <code class="mid">{{ p.ctxError || p.ctxReason || 'cannot-open' }}</code>
          </div>
          <div v-else class="apvcmd muted" data-testid="apv-nocmd">{{ t.apv_nocmd }}</div>
          <!-- UN INCIDENTE no se aprueba: se BLOQUEA al aparato o se IGNORA. -->
          <div v-if="p.kind === 'incident'" class="apvbtns">
            <button class="btn sm" data-testid="apv-block" :disabled="busy === 'apv-' + p.id" @click="apvBlock(p)">{{ t.apv_block }}</button>
            <button class="btn ghost sm" data-testid="apv-ignore" :disabled="busy === 'apvd-' + p.id" @click="apvDeny(p)">{{ t.apv_ignore }}</button>
          </div>
          <div v-else class="apvbtns">
            <button class="btn sm" data-testid="apv-approve" :disabled="busy === 'apv-' + p.id" @click="apvApprove(p)">{{ t.apv_approve }}</button>
            <button class="btn ghost sm" data-testid="apv-deny" :disabled="busy === 'apvd-' + p.id" @click="apvDeny(p)">{{ t.apv_deny }}</button>
          </div>
        </div>
        <!-- QUÉ PASA AL APROBAR. Aprobar dejó de ser «esta vez»: es este comando durante una
             hora que se renueva con cada uso. Decirlo aquí, antes de pulsar. -->
        <p v-if="approvals.some((p) => p.kind === 'read' || !p.kind)" class="muted small">{{ t.apv_grant_hint }}</p>
        <p v-if="approvals.some((p) => p.kind === 'passwords')" class="muted small">{{ t.apv_passwords_hint }}</p>
        <p v-if="approvals.some((p) => p.kind === 'incident')" class="muted small">{{ t.apv_block_hint }}</p>
        <!-- UNA CUENTA MUDA NO ES UNA CUENTA SIN PEDIDOS. Si a alguna no se le pudo
             preguntar, se dice con su nombre: callarlo deja creyendo que no hay nada. -->
        <p v-for="g in apvFallos" :key="'err-' + g.profile" class="muted warn" data-testid="apv-error">
          {{ g.name || g.profile }} — {{ t.apv_error }} <code class="mid">{{ g.error }}</code>
        </p>
        <p v-if="approvals.length" class="muted warn">{{ t.apv_warn }}</p>
        <!-- AVISOS EN ESTE NAVEGADOR: sin ellos, un pedido solo se ve con la pestaña abierta. -->
        <template v-if="apruebaAqui">
          <p v-if="apvPush === 'on'" class="muted small" data-testid="apv-push-on">{{ t.apv_push_on }}</p>
          <p v-else-if="apvPush === 'denied'" class="muted small warn" data-testid="apv-push-denied">{{ t.apv_push_denied }}</p>
          <p v-else-if="apvPush === 'default'"><button class="btn sm" data-testid="apv-push" @click="activarAvisos">{{ t.apv_push_ask }}</button></p>
          <p v-if="apvPushError" class="muted small warn" data-testid="apv-push-err">{{ t.apv_push_err }} <code class="mid">{{ apvPushError }}</code></p>
        </template>

        <!-- LAS ÚLTIMAS 24 HORAS: lo que ya pasó. Un aviso que sonó y ya no está pendiente
             tiene aquí su explicación (aprobado, denegado, caducado, entregado…). -->
        <h2 class="apvh">{{ t.mv_t }}</h2>
        <p v-if="!movimientos.length" class="muted" data-testid="mv-none">{{ t.mv_none }}</p>
        <ul v-else class="mv" data-testid="mv-list">
          <li v-for="n in movimientos" :key="n.profile + ':' + n.id" :data-mv-ev="n.ev" :data-mv-outcome="n.outcome || null" data-testid="mv-item">
            <span class="muted">{{ shortTime(n.ts) }}</span>
            <b v-if="apvVariasCuentas" class="apvtag">{{ n.profileName || n.profile }}</b>
            {{ mvText(n) }}
          </li>
        </ul>

        <!-- LO QUE YA DIJISTE QUE SÍ. Se renueva con cada uso, así que puede durar mientras
             el servicio viva: se ve y se corta desde el mismo sitio donde se aprobó. -->
        <h2 class="apvh">{{ t.apv_grants_t }}</h2>
        <p v-if="!grants.length" class="muted" data-testid="grants-none">{{ t.apv_grants_none }}</p>
        <div v-for="g in grants" :key="g.profile + ':' + g.id" class="pending apv" :data-grant-id="g.id" data-testid="grant-item">
          <span class="apvwho">
            <b v-if="apvVariasCuentas" class="apvtag">{{ g.profileName || g.profile }}</b>
            <code>{{ g.ns }}</code>
            <span class="muted"> · <template v-if="g.label">{{ g.label }} (</template>{{ g.deviceId }}<template v-if="g.label">)</template> · {{ t.apv_grants_left }} {{ grantLeft(g) }} {{ t.apv_grants_min }} · {{ g.uses }} {{ t.apv_grants_uses }}</span>
          </span>
          <div class="apvcmd"><code class="cmd">{{ apvCmd(g) || '—' }}</code>
            <div v-if="g.ctx" class="apvline muted">{{ t.apv_cwd }} <code class="mid">{{ g.ctx.cwd || '?' }}</code></div>
          </div>
          <div class="apvbtns">
            <button class="btn ghost sm" data-testid="grant-revoke" :disabled="busy === 'grant-' + g.id" @click="grantRevoke(g)">{{ t.apv_grants_revoke }}</button>
          </div>
        </div>
      </template>
      <p v-else class="muted" data-testid="apv-nocap">
        {{ t.apv_nocap }}
        <code class="mid">dotrino-vault caps {{ myDeviceIdShort || 'ID' }} +approve</code>
      </p>
    </template>

    <div v-else-if="choosing" class="vaultlist" data-testid="vault-choose">
      <span class="mlabel">{{ t.choose_title }}</span>
      <div v-for="g in vaultGroups" :key="g.id" class="vgroup" :data-profile="g.id">
        <p class="muted vgname">{{ g.name || t.choose_noname }}<template v-if="g.current"> · {{ t.choose_current }}</template></p>
        <button v-for="v in g.vaults" :key="v.comm || v.master" type="button" class="vaultrow" :data-vault="v.id"
                data-testid="vault-choose-item" @click="chooseVault(v)">
          <span>{{ v.here ? t.pick_here : (v.label || v.id) }}</span> <code>{{ v.id }}</code>
        </button>
      </div>
    </div>

    <template v-else>
      <div v-if="msg" class="banner" :class="msg.kind">{{ msg.text }}</div>

      <!-- DÓNDE VIVE TU BÓVEDA, y si está respondiendo. Es lo primero porque de eso
           cuelga todo lo demás de la pantalla: con la bóveda aquí, esto es un mostrador
           que atiende; con la bóveda en otra máquina, es una consola que le habla. No
           hay nada que marcar — la página ya hizo lo que tocaba. -->
      <div v-if="allVaults.length > 1" class="vaultpick" data-testid="vault-pick">
        <button type="button" class="btn ghost sm" data-testid="vault-change" @click="changeVault">{{ t.choose_change }}</button>
      </div>
      <p v-if="serveElsewhere" class="muted" data-testid="vault-serve-note">
        {{ t.pick_serve }}
        <button type="button" class="btn ghost sm" data-testid="vault-serve-open" @click="openServeWindow">{{ t.pick_serve_again }}</button>
      </p>
      <div class="vaultat" data-testid="vault-at" :data-where="vaultAt">
        <span class="dot" :class="{ on: listening }" aria-hidden="true"></span>
        <strong>{{ atTitle }}</strong>
        <span class="muted">— {{ atState }}</span>
        <!-- ABIERTA O CERRADA, a la vista (dueño, 2026-10-26: «ya estaba abierta… debería
             decirlo»). Sin esto, una bóveda abierta no enseñaba nada y parecía que faltaba el
             botón de abrir. Solo cuando la bóveda lo ha dicho (`status`). -->
        <span v-if="lockState" class="tag" :class="locked ? 'out' : 'ok'" data-testid="vault-lock-state">{{ locked ? t.lock_state_closed : t.lock_state_open }}</span>
      </div>

      <!-- Sin esto, un fallo de sincronía era INVISIBLE: la pantalla enseñaba tan
           tranquila la copia del acta del día que emparejaste, y no había forma de saber
           que llevaba semanas sin hablar con la bóveda. -->
      <div v-if="syncError" class="banner bad" data-testid="sync-error">
        <strong>{{ t.sync_err_t }}</strong> — {{ t.sync_err_b }}
        <code class="mid">{{ syncError }}</code>
      </div>

      <!-- Copia vieja Y sin forma de confirmarla: es lo que hay que decir en la cara, con
           la salida al lado. Callarlo dejaba una pantalla que parecía al día. -->
      <div v-else-if="staleCopy" class="banner warn" data-testid="no-link">
        <strong>{{ t.nolink_t }}</strong> — {{ t.nolink_b }}
        <div class="row">
          <a class="btn ghost sm" data-testid="nolink-pair" :href="pairHref">{{ t.gone_go }}</a>
        </div>
      </div>

      <!-- La bóveda nos rechaza, pero el mensaje NO va firmado: no borra nada (sería un
           wipe-DoS). Lo que sí se puede hacer es contarlo, en vez de callarlo. -->
      <div v-if="rejected" class="banner warn" data-testid="rejected">
        <strong>{{ t.rejected_t }}</strong> — {{ t.rejected_b }}
      </div>

      <div v-if="soloMember" class="banner warn" data-testid="solo-warning">
        <strong>{{ t.solo_warn_t }}</strong> — {{ t.solo_warn_b }}
      </div>

      <!-- Ficha del acta: qué cuenta es, por qué versión va y qué bóvedas la firman. Es
           DATO, no explicación, y por eso se queda a la vista. -->
      <ul class="facts" v-if="record">
        <!-- El identificador se enseña ABREVIADO y no se puede seleccionar con el ratón,
             así que copiarlo a mano era imposible: el botón copia el valor ENTERO. -->
        <li>
          {{ t.profile }} <code data-testid="profile-id">{{ profileIdShort || '—' }}</code>
          <button v-if="record?.profileId" type="button" class="copyid" data-testid="profile-id-copy"
                  :title="t.copy_id" :aria-label="t.copy_id"
                  @click="copyInvite(record.profileId, 'pid')">
            {{ copied === 'pid' ? '✓' : '⧉' }}
          </button>
        </li>
        <li>{{ t.version }} <code>#{{ record.seq }}</code></li>
        <li>{{ t.master }} <code>{{ members.filter(m => m.isMaster).map(m => m.label || m.id).join(', ') }}</code></li>
        <!-- CUÁNDO se confirmó esto con la bóveda. Solo cuando la bóveda es OTRA máquina:
             si es esta, no hay nada que confirmar con nadie y la línea sobraba. -->
        <li v-if="vaultAt !== 'self'" data-testid="sync-state" class="muted">
          {{ checking ? t.sync_checking : (checkedAt ? t.sync_at(shortTime(checkedAt)) : t.sync_stale) }}
        </li>
      </ul>

      <!-- LOS DISPOSITIVOS — una sola lista, la del acta, con el estado de cada uno.
           Lo que se pueda hacer con cada fila sale de lo que puede ESTE aparato: el
           master lo puede todo; uno con «administra» puede conectar y quitar. -->
      <!-- PERMISOS SIN GUARDAR: arriba de la lista y a la vista, con cuántos aparatos
           cambian, porque «Guardar» los firma todos juntos en una sola acta. -->
      <div v-if="draftList.length" class="capsbar" data-testid="caps-draft">
        <span>{{ t.caps_draft(draftList.length) }}</span>
        <button class="btn sm" data-testid="caps-save" :disabled="busy === 'caps-save'" @click="saveCaps">{{ t.caps_save }}</button>
        <button class="btn ghost sm" data-testid="caps-discard" :disabled="busy === 'caps-save'" @click="discardCaps">{{ t.caps_discard }}</button>
      </div>
      <p v-if="deprecatedLine" class="muted" data-testid="deprecated-summary">{{ deprecatedLine }}</p>
      <ul class="members" data-testid="members">
        <!-- CERRADA. Va arriba del todo porque cambia lo que se puede hacer en el resto de
             la pantalla: sin esto, quitar un aparato fallaba con un error y nadie sabía
             por qué. -->
        <li v-if="locked" class="member lockcard" data-testid="vault-locked">
          <div class="who">
            <strong>{{ t.lock_t }}</strong>
          </div>
          <p v-if="canUnlock" class="muted svc-note">{{ t.lock_b }}</p>
          <!-- Sin contraseña de administración no es un fallo: es la bóveda cerrada, que es
               su estado normal, y abrirla desde aquí es algo que se enciende a propósito.
               Se dice como sugerencia, con el comando aparte para poder copiarlo. -->
          <p v-else class="cmd svc-note" data-testid="unlock-howto">{{ t.lock_no }} <code>dotrino-vault profile admin-password</code></p>
          <form v-if="canUnlock" class="unlockform" @submit.prevent="abrirBoveda">
            <input v-model="unlockPwd" type="password" :placeholder="t.lock_pwd"
                   data-testid="unlock-pwd" autocomplete="off" :disabled="busy === 'unlock'">
            <button class="btn" type="submit" data-testid="unlock-go"
                    :disabled="!unlockPwd || busy === 'unlock'">
              {{ busy === 'unlock' ? t.lock_going : t.lock_go }}
            </button>
          </form>
          <p v-if="unlockErr" class="muted svc-note" data-testid="unlock-err">{{ unlockErr }}</p>
        </li>

        <template v-for="g in deviceGroups" :key="g.group">
        <li class="mgroup" :data-testid="'group-' + g.group"><h2>{{ t.grp[g.group] }}</h2></li>
        <li v-for="m in g.items" :key="m.pub" class="member" :class="{ open: openMembers.has(m.pub), child: m.child }" :data-member="m.id">
          <div class="who acc" role="button" tabindex="0" :aria-expanded="openMembers.has(m.pub)"
               :data-testid="'acc-member-' + m.id"
               @click="toggleMember(m.pub)" @keyup.enter="toggleMember(m.pub)">
            <span class="chev" aria-hidden="true">{{ openMembers.has(m.pub) ? '▾' : '▸' }}</span>
            <span v-if="m.child" class="muted" aria-hidden="true">└</span>
            <strong>{{ isCommKey(m) ? t.comm_key : (m.label || m.id) }}</strong>
            <span class="tag" v-if="m.isMe">{{ t.me }}</span>
            <span class="tag svc" v-if="m.cn && !isCommKey(m)">{{ t.service }} «{{ m.cn }}»</span>
            <!-- Está en el acta pero no puede entrar. Es un AVISO, no una explicación:
                 sin él, la fila parece un aparato normal y nadie la quita nunca. -->
            <span class="tag out" v-if="blockedOf(m.pub)" :data-testid="'blocked-' + m.id">{{ t.blocked_title }} · {{ t.blocked_since }} {{ shortDate(blockedOf(m.pub).since) }}<template v-if="blockedOf(m.pub).by"> · {{ t.blocked_by }} {{ blockedOf(m.pub).by }}</template></span>
            <button v-if="blockedOf(m.pub) && canAdmin" class="btn ghost sm" :data-testid="'unblock-' + m.id" :disabled="busy === 'unblock-' + m.pub" @click.stop="unblock(m)">{{ t.blocked_unblock }}</button>
            <button v-else-if="canAdmin && !m.isMaster && !m.isMe" class="btn ghost sm" :data-testid="'block-' + m.id" :disabled="busy === 'block-' + m.pub" @click.stop="block(m)">{{ t.blocked_block }}</button>
            <span class="tag out" v-if="m.noAccess" :data-testid="'noaccess-' + m.id">{{ t.dev_nocert }}</span>
            <span class="tag" v-else-if="m.exp">{{ t.dev_until(shortDate(m.exp)) }}</span>
            <span class="tag runs" v-else-if="m.certBy !== null" :data-testid="'cert-by-' + m.id">{{ t.dev_cert_by(m.certBy) }}</span>
            <!-- CUÁNDO ENTRÓ. El nombre lo pone el propio aparato y muchas veces no
                 distingue nada; la fecha es lo que deja saber cuál es cuál, y ver si hay
                 uno que no recuerdas haber conectado. -->
            <!-- QUÉ VERSIÓN CORRE. Sin esto una incompatibilidad se ve como que ese
                 aparato «no responde», que es el fallo más caro que ha tenido el
                 ecosistema. En gris si cuadra —es un dato— y en aviso si no. -->
            <!-- DÓNDE CORRE: sistema, máquina y si es navegador, extensión o app. Con
                 tres aparatos que se llaman igual, es lo que dice cuál es cuál. -->
            <span v-if="m.machine" class="tag runs" :data-testid="'machine-' + m.id">{{ m.machine }}</span>
            <span v-if="m.running && !m.deprecated" class="tag" :class="m.running.compatible ? 'runs' : 'out'"
                  :data-testid="'runs-' + m.id" :title="m.running.reason || ''">
              {{ m.running.compatible ? t.dev_runs(m.running.version) : t.dev_mismatch(m.running.product, m.running.version) }}
            </span>
            <!-- LO QUE NECESITA Y EL ACTA NO LE DA (`needs` de su anuncio, dueño 2026-10-27).
                 Es un aviso: sin eso ese servicio no funciona del todo, y nadie lo veía. -->
            <span v-if="m.missing.length" class="tag out" :data-testid="'needs-' + m.id">{{ t.dev_needs(m.missing.map((c) => t.caps[c] || c).join(', ')) }}</span>
            <!-- En quien aprueba: si dijo que le llegan los avisos. Es un dato (gris): deja
                 ver a cuál no le suena un pedido que lleva tiempo sin respuesta. -->
            <span v-if="m.notified !== undefined" class="tag runs" :data-testid="'notify-' + m.id">{{ m.notified ? t.dev_notify_yes : t.dev_notify_unknown }}</span>
            <code class="mid">{{ m.id }}</code>
          </div>
          <!-- FUNCIONA, Y CONVIENE SUBIRLO: a la vista sin desplegar la fila, y en gris porque no
               es un fallo ni bloquea nada. -->
          <p v-if="m.deprecated" class="muted svc-note" :data-testid="'deprecated-' + m.id">{{ deprecationText(m.deprecated, lang) }}</p>
          <template v-if="openMembers.has(m.pub)">
          <p v-if="m.noAccess" class="muted svc-note">{{ t.dev_nocert_b }}</p>
          <div class="caps">
            <button v-for="c in capsFor(m)" :key="c"
                    class="cap" :class="{ on: capsOf(m).includes(c), changed: capChanged(m, c) }"
                    :disabled="!isMaster || busy === 'caps-save'"
                    :data-testid="'cap-' + c + '-' + m.id"
                    @click="toggleCap(m, c)">{{ t.caps[c] }}</button>
            <span v-if="!capsOf(m).length" class="muted">{{ t.caps_none }}</span>
          </div>
          <p v-if="m.missing.length" class="warn" :data-testid="'needs-note-' + m.id">
            {{ t.dev_needs_b(m.missing.map((c) => t.caps[c] || c).join(', ')) }}
            <button class="btn ghost sm" :data-testid="'needs-add-' + m.id" :disabled="!isMaster || busy === 'caps-save'" @click="addMissing(m)">{{ t.dev_needs_add }}</button>
          </p>
          <p v-if="m.cn" class="muted svc-note">{{ t.service_note }}</p>
          <!-- APARATO EN DEUDA: está en el acta pero no puede abrir lo suyo. Pasa siempre
               que entra uno nuevo — envolverle su llave exige abrir la de contenido, y eso
               pide la frase. Se dice AQUÍ, en su fila, porque es una propiedad del aparato
               y no del cajón; y se dice qué hacer, que si no es solo un susto. -->
          <p v-if="debtOf(m.pub)" class="warn debt" :data-testid="'debt-' + m.id">
            {{ t.debt_t }} <code>{{ debtOf(m.pub).keys.join(', ') }}</code> — {{ t.debt_b }}
          </p>
          <!-- LAS VARIABLES DE UN SERVICIO, EN SU FILA. Son suyas —solo él las lee— así que
               se administran donde se le ve: nombre, permisos y configuración juntos. Antes
               había que bajar a otra sección y elegirlo en un desplegable «¿Dónde?».

               EN LOS DEMÁS APARATOS NO SALE NADA, ni el título ni una explicación de por qué:
               un teléfono no lee variables (`requireService`), así que un apartado vacío en su
               fila solo sería ruido repetido en toda la lista. Lo que un aparato así arrastre
               de antes se sigue viendo y se puede cambiar — configuración invisible es
               configuración que nadie arregla el día que falla. -->
          <div v-if="canAdmin && vars && (m.cn || varsOfDevice(m.pub).length)" class="devvars"
               :data-testid="'devvars-' + m.id">
            <h3>{{ t.var_dev_t }}</h3>
            <Vars :target="'dev:' + m.pub" :tid="m.id" :rows="varsOfDevice(m.pub)"
                  :t="t" :busy="busy" :save="saveVars" :reveal="revealVar" :add="!!m.cn" />
          </div>
          <div class="acts">
            <button v-if="m.isMe && m.caps.includes('sign')" class="btn ghost sm"
                    data-testid="renounce" @click="confirming = { kind: 'renounce', pub: m.pub }">{{ t.act_renounce }}</button>
            <!-- Quitar vive AQUÍ, en la fila del aparato, y en ningún otro sitio: es donde
                 se ve a quién se está quitando. El botón suelto de la sección de abajo
                 quitaba «C8AA-7DCF» sin decir que ese eras tú, y sin preguntar. -->
            <button v-if="canRemove(m)" class="btn danger sm" :data-testid="'remove-' + m.id"
                    @click="confirming = { kind: 'remove', pub: m.pub }">{{ t.act_remove }}</button>
          </div>
          <div v-if="confirming && confirming.pub === m.pub" class="confirm">
            <span>{{ confirming.kind === 'remove' ? (m.isMe ? t.confirm_remove_me : t.confirm_remove) : t.confirm_renounce }}</span>
            <button class="btn danger sm" data-testid="confirm-yes" :disabled="!!busy"
                    @click="confirming.kind === 'remove' ? removeMember(m) : renounceSign()">{{ t.yes }}</button>
            <button class="btn ghost sm" @click="confirming = null">{{ t.cancel }}</button>
          </div>
          </template>
        </li>
        </template>
      </ul>

      <!-- QUÉ CORRE LA PROPIA BÓVEDA. Va al pie de la lista y no arriba porque es el
           punto de comparación de todo lo de encima: sin él, «no cuadra» no dice con qué. -->
      <p v-if="vaultRunning" class="muted vault-runs" data-testid="vault-runs">
        {{ t.vault_runs(vaultRunning.product, vaultRunning.version, vaultRunning.protocol) }}
      </p>
      <p v-if="vaultDeprecated" class="muted vault-runs" data-testid="vault-deprecated">{{ deprecationText(vaultDeprecated, lang) }}</p>
      <!-- Y DE QUÉ BUILD ES ESTA PÁGINA. Va aquí, pegado a lo anterior, porque las dos
           contestan la misma pregunta: qué está corriendo de verdad. -->
      <p v-if="thisBuild" class="muted vault-runs" data-testid="this-build">
        {{ t.page_build }} <code>{{ thisBuild }}</code>
      </p>

      <!-- LA BÓVEDA ES ESTE APARATO: lo único que se administra aquí es a quién se deja
           entrar. Encenderla ya no es un paso — lo hizo la página al ver que no hay
           ninguna otra. Lo que queda es el código para el aparato siguiente. -->
      <template v-if="vaultAt === 'self'">
      <h2>
        {{ t.self_add }}
        <button type="button" class="i" data-testid="info-self" :aria-expanded="info === 'self'"
                :aria-label="t.info_label" @click="toggleInfo('self')">i</button>
      </h2>
      <p v-if="info === 'self'" class="muted info-panel">{{ t.self_b }}</p>
      <p class="muted">{{ t.self_caps }}</p>
      <div class="caps" data-testid="self-caps">
        <button v-for="c in PAIRABLE_CAPS" :key="c" class="cap" :class="{ on: selfCaps.includes(c) }"
                :disabled="busy === 'selfpair'" :data-cap="c"
                @click="toggleSelfCap(c)">{{ t.caps[c] }}</button>
      </div>
      <p class="muted">{{ t.self_caps_b }}</p>
      <div class="row">
        <button class="btn" data-testid="self-pair" :disabled="!self.running || !selfCaps.length || busy === 'selfpair'"
                @click="selfPair">{{ t.self_pair }}</button>
      </div>
      <div v-if="selfQr" class="qrbox" v-html="selfQr"></div>
      <div v-if="selfUrl" class="invite" data-testid="self-invite">
        <span class="muted">{{ t.invite_url }}</span>
        <code class="url">{{ selfUrl }}</code>
        <button class="btn ghost sm" data-testid="self-copy" @click="copyInvite(selfUrl, 'self')">
          {{ copied === 'self' ? t.invite_copied : t.invite_copy }}
        </button>
      </div>
      </template>

      <!-- Mudar ESTE dispositivo a otra bóveda. Sigue estando aunque el aparato ya haga
           de bóveda: es el camino a la del PC, que es la que sigue encendida cuando
           cierras el navegador. Aquí solo está la ENTRADA al proceso (escanear / abrir
           archivo / pegar); en cuanto hay una invitación, la pantalla del proceso se lo
           lleva todo (ver `pairFlow`). -->
      <template v-if="!alreadyInVault">
      <h2>
        {{ t.pair_t }}
        <button type="button" class="i" data-testid="info-pair" :aria-expanded="info === 'pair'"
                :aria-label="t.info_label" @click="toggleInfo('pair')">i</button>
      </h2>
      <p v-if="info === 'pair'" class="muted info-panel">{{ t.pair_b }}</p>
      <p class="muted" data-testid="pair-new-account">{{ t.pair_new_account }}</p>
      <div class="row">
        <button class="btn" data-testid="scan" :disabled="pairing" @click="scan">{{ t.pair_scan }}</button>
        <button class="btn ghost" :disabled="pairing" @click="fileInput.click()">{{ t.pair_file }}</button>
      </div>
      <input ref="fileInput" type="file" accept="image/*,.dpair,.json,text/plain" hidden @change="onFile" />
      <div ref="scanHost" class="scanbox" v-show="scanning">
        <video playsinline muted></video>
        <button class="btn ghost sm" @click="scanStop && scanStop()">{{ t.cancel }}</button>
      </div>
      <details>
        <summary>{{ t.pair_paste }}</summary>
        <textarea v-model="pasted" rows="3" data-testid="pair-paste"
                  placeholder="cAgKy9m6jD310-TFoQuRirKOoh5EUSYOfjGi9BPEe-GX9sZT…"></textarea>
        <button class="btn ghost" data-testid="pair-go" :disabled="pairing" @click="connectPasted">{{ t.pair_go }}</button>
      </details>

      </template>

      <div v-for="p in selfPending" :key="p.deviceId" class="pending" data-testid="self-pending">
        <span>{{ t.self_pending }}: <b v-if="p.label">{{ p.label }}</b> <code>{{ p.deviceId }}</code></span>
        <input v-model="selfCode" :placeholder="t.self_code_ph" inputmode="numeric" data-testid="self-code" />
        <button class="btn sm" data-testid="self-approve" @click="selfApprove(p.deviceId)">{{ t.self_approve }}</button>
        <button class="btn ghost sm" @click="selfReject(p.deviceId)">{{ t.self_reject }}</button>
      </div>

      <!-- ENTRAR CON USUARIO Y CONTRASEÑA. Pantalla administrativa: la lista con lo que
           hace falta para operar (dirección, sesiones abiertas, último uso, espera) y los
           botones. El qué-es-esto va detrás de la (i). Solo cuando la bóveda es ESTE
           aparato: los inicios de sesión los guarda quien los atiende. -->
      <template v-if="vaultAt === 'self'">
        <h2>
          {{ t.lg_t }}
          <button type="button" class="i" data-testid="info-logins" :aria-expanded="info === 'logins'"
                  :aria-label="t.info_label" @click="toggleInfo('logins')">i</button>
        </h2>
        <p v-if="info === 'logins'" class="muted info-panel">{{ t.lg_b }}</p>

        <p v-if="!logins.length" class="muted" data-testid="lg-none">{{ t.lg_none }}</p>
        <div v-for="l in logins" :key="l.user" class="row lg-row" data-testid="lg-row">
          <div>
            <strong>{{ l.user }}</strong>
            <span v-if="l.label" class="muted"> · {{ l.label }}</span>
            <br />
            <span class="muted">
              <code>{{ l.deviceId || '????-????' }}</code>
              · {{ t.lg_open(l.sessions.length) }}
              <template v-if="l.sessions.length">· {{ t.lg_used }} {{ fecha(l.sessions[0].lastUsedAt) }}</template>
              <template v-if="l.blockedUntil > Date.now()">
                · {{ t.lg_blocked(Math.ceil((l.blockedUntil - Date.now()) / 1000)) }}
              </template>
            </span>
          </div>
          <div class="row">
            <button class="btn ghost sm" :disabled="!l.sessions.length || busy === 'lg-close-' + l.user"
                    data-testid="lg-close" @click="lgClose(l.user)">{{ t.lg_close }}</button>
            <button class="btn ghost sm" :disabled="!(l.blockedUntil > Date.now()) || busy === 'lg-unb-' + l.user"
                    @click="lgUnblock(l.user)">{{ t.lg_unblock }}</button>
            <button class="btn ghost sm" data-testid="lg-passwd"
                    @click="lgPasswdFor = lgPasswdFor === l.user ? '' : l.user">{{ t.lg_passwd }}</button>
            <button class="btn ghost sm danger" :disabled="busy === 'lg-rm-' + l.user"
                    data-testid="lg-rm" @click="confirming = { kind: 'login', pub: l.user }">{{ t.lg_rm }}</button>
          </div>
          <!-- La confirmación es de esta pantalla, no un `confirm()` del navegador: ese
               bloquea, no se traduce y se ve fatal en un móvil (CONVENCIONES §5). -->
          <div v-if="confirming && confirming.kind === 'login' && confirming.pub === l.user" class="confirm">
            <span>{{ t.lg_rm_sure(l.user) }}</span>
            <button class="btn sm danger" data-testid="lg-rm-yes" @click="lgRemove(l.user)">{{ t.yes }}</button>
            <button class="btn ghost sm" @click="confirming = null">{{ t.cancel }}</button>
          </div>
        </div>

        <!-- CAMBIAR LA CONTRASEÑA es abrir y volver a cerrar: hace falta la vieja, y lo que
             estuviera abierto se cierra. -->
        <div v-if="lgPasswdFor" class="lg-form" data-testid="lg-passwd-form">
          <label>{{ t.lg_old }}<input v-model="lgOld" type="password" autocomplete="off" /></label>
          <label>{{ t.lg_new }}<input v-model="lgNew" type="password" autocomplete="new-password" /></label>
          <button class="btn sm" :disabled="busy === 'lg-pw-' + lgPasswdFor"
                  @click="lgPasswd(lgPasswdFor)">{{ t.lg_passwd }}</button>
        </div>

        <!-- ALTA. Se pueden tener VARIOS por perfil y cada uno con sus permisos: son
             miembros del acta como cualquier otro aparato. -->
        <div class="lg-form" data-testid="lg-add-form">
          <label>{{ t.lg_user }}<input v-model="lgUser" :placeholder="t.lg_user_ph" autocomplete="off" data-testid="lg-user" /></label>
          <label>{{ t.lg_label }}<input v-model="lgLabel" :placeholder="t.lg_label_ph" autocomplete="off" data-testid="lg-label" /></label>
          <label>{{ t.lg_pass }}<input v-model="lgPass" type="password" autocomplete="new-password" data-testid="lg-pass" /></label>
          <label>{{ t.lg_pass2 }}<input v-model="lgPass2" type="password" autocomplete="new-password" data-testid="lg-pass2" /></label>
          <p class="muted">{{ t.lg_caps }}</p>
          <div class="caps" data-testid="lg-caps">
            <button v-for="c in DEVICE_CAPS" :key="c" class="cap" :class="{ on: lgCaps.includes(c) }"
                    :data-cap="c" @click="toggleLgCap(c)">{{ t.caps[c] }}</button>
          </div>
          <button class="btn" :disabled="!lgUser || !lgPass || busy === 'lg-add'"
                  data-testid="lg-add" @click="lgAdd">{{ busy === 'lg-add' ? t.lg_adding : t.lg_add }}</button>
          <p v-if="lgMsg" class="muted bad" data-testid="lg-msg">{{ lgMsg }}</p>
          <p v-if="lgAddr" class="ok" data-testid="lg-addr">
            {{ t.lg_made(lgAddr) }}<br /><span class="muted">{{ t.lg_addr }}:</span> <code>{{ lgAddr }}</code>
          </p>
        </div>
      </template>

      <!-- LO QUE ESTA BÓVEDA GUARDA Y ATIENDE. Solo cuando la bóveda es este aparato: si
           vive en otra máquina, es ella quien responde a las peticiones y montar aquí un
           segundo mostrador sería tener dos bóvedas de la misma cuenta. -->
      <template v-if="vaultAt === 'self'">
        <h2>{{ t.pass_t }}</h2>
        <Vault :lang="lang" :identity="id" />
      </template>

      <!-- EL RESPALDO (dotrino-vault/docs/respaldo.md). Pantalla administrativa: cajones,
           contraseña y botones. Solo cuando la bóveda es ESTE aparato, y con la bóveda
           abierta: lo comprueba el núcleo. El archivo lo cierra el iframe de identidad. -->
      <template v-if="vaultAt === 'self'">
        <h2>
          {{ t.bk_t }}
          <button type="button" class="i" data-testid="info-backup" :aria-expanded="info === 'backup'"
                  :aria-label="t.info_label" @click="toggleInfo('backup')">i</button>
        </h2>
        <p v-if="info === 'backup'" class="muted info-panel">{{ t.bk_b }}</p>

        <div class="lg-form" data-testid="bk-export">
          <p class="muted">{{ bkChosen.length ? t.bk_some(bkChosen.length) : t.bk_all }}</p>
          <p v-if="!bkDrawers.length" class="muted" data-testid="bk-none">{{ t.bk_none }}</p>
          <div class="caps">
            <button v-for="d in bkDrawers" :key="d.owner" class="cap" :class="{ on: bkChosen.includes(d.owner) }"
                    data-testid="bk-drawer" :data-owner="d.owner" @click="bkToggle(d.owner)">
              {{ bkName(d.owner, d.device) }} · {{ d.count }}
            </button>
          </div>
          <label>{{ t.bk_pass }}<input v-model="bkPass" type="password" autocomplete="new-password" data-testid="bk-pass" /></label>
          <label>{{ t.bk_pass2 }}<input v-model="bkPass2" type="password" autocomplete="new-password" data-testid="bk-pass2" /></label>
          <button class="btn" :disabled="!bkDrawers.length || !bkPass || busy === 'bk-export'"
                  data-testid="bk-do-export" @click="bkExport">{{ busy === 'bk-export' ? t.bk_exporting : t.bk_export }}</button>
          <p v-if="bkMsg" :class="['muted', bkMsg.kind]" data-testid="bk-msg">{{ bkMsg.text }}</p>
        </div>

        <div class="lg-form" data-testid="bk-import">
          <label>{{ t.bk_file }}<input type="file" accept=".json,application/json" data-testid="bk-file" @change="bkPick" /></label>
          <label>{{ t.bk_pass }}<input v-model="bkInPass" type="password" autocomplete="off" data-testid="bk-in-pass" /></label>
          <button class="btn ghost" :disabled="!bkFile || !bkInPass || busy === 'bk-plan'"
                  data-testid="bk-do-plan" @click="bkPlanIt">{{ busy === 'bk-plan' ? t.bk_opening : t.bk_plan }}</button>

          <template v-if="bkPlan">
            <div v-if="bkConflicts.length" class="row">
              <span class="muted">{{ t.bk_all_conflicts }}</span>
              <button class="btn ghost sm" data-testid="bk-all-keep" @click="bkDecideAll('keep')">{{ t.bk_keep }}</button>
              <button class="btn ghost sm" data-testid="bk-all-replace" @click="bkDecideAll('replace')">{{ t.bk_replace }}</button>
            </div>
            <div v-for="d in bkPlan.drawers" :key="d.from" class="bk-drawer" data-testid="bk-plan-drawer">
              <strong>{{ d.from === d.to ? bkName(d.to, d.label) : bkName(d.from, d.label) + ' → ' + bkName(d.to) }}</strong>
              <span v-if="d.status !== 'ok'" class="bad"> · {{ t.bk_no_device }}</span>
              <span v-if="d.from !== 'passwords'" class="row bk-move">
                <input v-model="bkMoveTo[d.from]" :placeholder="t.bk_move_ph" autocomplete="off" />
                <button class="btn ghost sm" :disabled="busy === 'bk-plan'" @click="bkMove(d.from)">{{ t.bk_move }}</button>
              </span>
              <div v-for="it in d.items" :key="it.key" class="row bk-item" data-testid="bk-item" :data-status="it.status">
                <span :class="it.status === 'conflict' ? 'bad' : 'muted'">{{ t.bk_status[it.status] }}</span>
                <span>{{ it.title ? it.title + (it.username ? ' · ' + it.username : '') : it.key }}</span>
                <template v-if="it.status === 'conflict'">
                  <button class="cap" :class="{ on: bkDecisions[d.to + ' ' + it.key] === 'keep' }"
                          data-testid="bk-keep" @click="bkDecide(d.to, it.key, 'keep')">{{ t.bk_keep }}</button>
                  <button class="cap" :class="{ on: bkDecisions[d.to + ' ' + it.key] === 'replace' }"
                          data-testid="bk-replace" @click="bkDecide(d.to, it.key, 'replace')">{{ t.bk_replace }}</button>
                </template>
              </div>
            </div>
            <p class="muted">{{ t.bk_counts(bkPlan.counts) }}</p>
            <button class="btn" :disabled="bkUndecided > 0 || busy === 'bk-import'" data-testid="bk-do-import"
                    @click="bkImport">{{ bkUndecided ? t.bk_undecided(bkUndecided) : (busy === 'bk-import' ? t.bk_importing : t.bk_import) }}</button>
          </template>
          <p v-if="bkInMsg" :class="['muted', bkInMsg.kind]" data-testid="bk-in-msg">{{ bkInMsg.text }}</p>
        </div>
      </template>

      <!-- LO QUE PIDE «administra» EN EL CERT: las variables de las aplicaciones y,
           al final, conectar otro aparato a la bóveda. -->
      <template v-if="canAdmin">
        <!-- LO APROBADO QUE SIGUE VALIENDO: se renueva con cada uso, así que se ve y se corta
             desde la administración, igual que en la TUI. -->
        <h2>{{ t.apv_grants_t }}</h2>
        <p v-if="adminGrantsError" class="muted warn" data-testid="admin-grants-error">{{ adminGrantsError }}</p>
        <p v-else-if="!adminGrants.length" class="muted" data-testid="admin-grants-none">{{ t.apv_grants_none }}</p>
        <div v-for="g in adminGrants" :key="'ag:' + g.id" class="pending apv" :data-grant-id="g.id" data-testid="admin-grant-item">
          <span class="apvwho">
            <code>{{ g.ns }}</code>
            <span class="muted"> · <template v-if="g.label">{{ g.label }} (</template>{{ g.deviceId }}<template v-if="g.label">)</template> · {{ t.apv_grants_left }} {{ grantLeft(g) }} {{ t.apv_grants_min }} · {{ g.uses }} {{ t.apv_grants_uses }}</span>
          </span>
          <div v-if="g.ctx" class="apvcmd"><code class="cmd">{{ apvCmd(g) || '—' }}</code>
            <div class="apvline muted">{{ t.apv_cwd }} <code class="mid">{{ g.ctx.cwd || '?' }}</code></div>
          </div>
          <div v-else-if="g.ctxError || g.ctxWrap || g.ctxSealed === false" class="apvcmd muted warn" data-testid="admin-grant-cmd-error">
            {{ t.apv_cmderr }} <code class="mid">{{ g.ctxError || g.ctxReason || 'cannot-open' }}</code>
          </div>
          <div class="apvbtns">
            <button class="btn ghost sm" data-testid="admin-grant-revoke" :disabled="busy === 'agrant-' + g.id" @click="adminGrantRevoke(g)">{{ t.apv_grants_revoke }}</button>
          </div>
        </div>

        <!-- VARIABLES DE ENTORNO. Pantalla administrativa: lo que se ve son las variables
             y los botones. El qué-es-esto (qué significa pública) vive detrás de la (i);
             lo que NO se esconde es la marca de cada una, que es un dato operativo. -->
        <h2>
          {{ t.var_t }}
          <button type="button" class="i" data-testid="info-vars" :aria-expanded="info === 'vars'"
                  :aria-label="t.info_label" @click="toggleInfo('vars')">i</button>
        </h2>
        <p v-if="info === 'vars'" class="muted info-panel">{{ t.var_b }}</p>

        <!-- Puntero, no explicación: aquí abajo SOLO están los grupos, y quien busque las
             de un aparato tiene que saber que están arriba (lo mismo que hace la TUI). -->
        <p class="muted devhint" data-testid="var-dev-hint">{{ t.var_dev_hint }}</p>
        <p v-if="!vars && !varsError" class="muted" data-testid="vars-loading">{{ t.loading }}</p>
        <p v-if="varsError" class="muted warn" data-testid="vars-error">{{ varsError }}</p>
        <template v-else>
          <!-- SOLO LOS GRUPOS: las de un servicio se administran en su fila, arriba. Cada
               grupo lleva dentro sus variables y su formulario; el grupo se crea primero,
               abajo, y las variables se ponen dentro de su apartado. -->
          <!-- La contraseña aparece SOLO cuando la bóveda la pide, y una vez para toda
               la pantalla: es del perfil, no de cada variable. -->
          <div v-if="noPassword" class="pendbar" data-testid="vars-nopassword">
            <strong>{{ t.nopwd_t }}</strong>
            <small>{{ t.nopwd_b }}</small>
          </div>

          <div v-if="pendingVars.length" class="pendbar" data-testid="vars-pending">
            <strong>{{ t.pend_t }}</strong>
            <ul>
              <li v-for="p in pendingVars" :key="p.owner" :data-owner="p.owner">
                <code>{{ p.owner }}</code> — {{ p.kind === 'rotate' ? t.pend_rotate : t.pend_rewrap }}
                <span v-for="m in p.members" :key="m.id" class="debtm"><code>{{ m.id }}</code>: {{ m.keys.join(', ') }}</span>
              </li>
            </ul>
            <small>{{ t.pend_b }}</small>
            <!-- Si a quien le falta es OTRA BÓVEDA, abrir su computadora no lo arregla: la llave se
                 la pone la que lo dice, al abrirse. -->
            <small v-if="pendingForVault" data-testid="vars-pending-vault">{{ t.pend_vault(chosen?.label || '') }}</small>
          </div>

          <ul class="vars" data-testid="vars">
            <li v-for="ns in scopeNames" :key="ns" class="vargroup" :class="{ open: openGroups.has(ns) }" :data-scope="ns">
              <div class="who acc" role="button" tabindex="0" :aria-expanded="openGroups.has(ns)"
                   :data-testid="'acc-group-' + ns"
                   @click="toggleGroup(ns)" @keyup.enter="toggleGroup(ns)">
                <span class="chev" aria-hidden="true">{{ openGroups.has(ns) ? '▾' : '▸' }}</span>
                <strong>{{ ns }}</strong><span class="tag">{{ t.var_shared }}</span>
                <span class="muted count">{{ (vars.ns[ns] || []).length }}</span>
              </div>
              <Vars v-if="openGroups.has(ns)" :target="'ns:' + ns" :tid="ns" :rows="vars.ns[ns] || []"
                    :t="t" :busy="busy" :save="saveVars" :reveal="revealVar" />
            </li>

            <!-- Cajones de aparatos que ya no están en el acta: no tienen fila arriba. -->
            <li v-for="d in orphanVars" :key="d.pub" class="vargroup" :class="{ open: openGroups.has(d.pub) }" :data-device="d.id">
              <div class="who acc" role="button" tabindex="0" :aria-expanded="openGroups.has(d.pub)"
                   :data-testid="'acc-orphan-' + d.id"
                   @click="toggleGroup(d.pub)" @keyup.enter="toggleGroup(d.pub)">
                <span class="chev" aria-hidden="true">{{ openGroups.has(d.pub) ? '▾' : '▸' }}</span>
                <strong>{{ d.label || d.id }}</strong>
                <span class="tag svc" v-if="d.cn">{{ t.service }} «{{ d.cn }}»</span>
                <code class="mid">{{ d.id }}</code>
                <span class="tag out">{{ t.var_orphan }}</span>
              </div>
              <div v-if="openGroups.has(d.pub)" v-for="v in d.keys" :key="v.key" class="varrow" :data-var="d.id + '/' + v.key">
                <code>{{ v.key }}</code>
                <span v-if="v.public" class="val" :data-testid="'val-' + v.key">{{ v.value }}</span>
                <span v-else class="tag out">{{ t.var_private }}</span>
              </div>
            </li>
          </ul>

          <div class="varnew" data-testid="var-new-group">
            <input v-model="newGroup" type="text" :placeholder="t.var_scope_ph" data-testid="var-new-ns"
                   @keyup.enter="createGroup" />
            <button class="btn sm" data-testid="var-new-group-save"
                    :disabled="!newGroup.trim()" @click="createGroup">{{ t.var_group_new }}</button>
          </div>
        </template>

      </template>
    </template>
  </section>
</template>

<style scoped>
/* Lo que está sin entregar se dice en rojo y arriba: es lo único de esta pantalla que
   significa «algo tuyo no está funcionando ahora mismo». */
.pendbar { margin: .75rem 0; padding: .6rem .75rem; border-radius: 8px;
  border: 1px solid var(--bad, var(--dt-error)); background: color-mix(in srgb, var(--bad, var(--dt-error)) 8%, transparent); }
.pendbar ul { margin: .4rem 0 0; padding-left: 1.1rem; }
.pendbar li { margin: .15rem 0; }
.pendbar code { font-size: .92em; }
.pendbar small { display: block; margin-top: .45rem; opacity: .8; }

/* Botón (i): pequeño, al lado del título, sin robarle protagonismo a lo que se administra. */
.i {
  border: 1px solid currentColor; background: none; color: inherit; opacity: .5;
  border-radius: 50%; width: 1.25em; height: 1.25em; line-height: 1; font-size: .7em;
  font-style: italic; font-weight: 700; cursor: pointer; vertical-align: middle; margin-left: .5em;
  padding: 0;
}
.i:hover, .i[aria-expanded="true"] { opacity: 1; }
.debt { margin: .35rem 0 0; font-size: .9em; }
.debt code { font-size: .95em; }
/* Variables: una fila por variable, el valor a la vista solo si es pública. */
.vars { list-style: none; padding: 0; margin: 0; }
.vargroup { border-top: 1px solid var(--dt-line-soft); padding: 10px 0; }
.varrow { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: 6px 0 0 12px; }
.varrow .val { font-family: ui-monospace, monospace; font-size: 13px; word-break: break-all; }
.varnew { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 12px; }
.varnew input { background: var(--dt-surface); color: var(--dt-text); border: 1px solid var(--dt-line); border-radius: 8px; padding: 6px 10px; font: inherit; font-size: 13px; }
/* Las variables de un servicio, dentro de su fila: subordinadas a ella, no otra sección. */
.devvars { border-top: 1px solid var(--dt-line-soft); margin: 10px 0 0; padding-top: 10px; }
.devvars h3 { font-size: 13px; font-weight: 600; color: var(--dt-accent); margin: 0; }
.devhint { font-size: 13px; margin: 4px 0 0; }
.info-panel { margin-top: .35rem; }
.console { max-width: 860px; margin: 0 auto; padding: 24px 18px 64px; }
/* Dónde vive la bóveda: una línea, con su lucecita. Es estado, no un cartel. */
.vaultpick { display: flex; gap: 6px; flex-wrap: wrap; margin: 4px 0 8px; }
.vaultlist { display: flex; flex-direction: column; gap: 10px; margin: 4px 0 14px; }
.vaultlist .mlabel { font-weight: 600; }
.vgroup { display: flex; flex-direction: column; gap: 6px; }
.vgname { margin: 4px 0 0; font-size: 13px; }
.vaultrow { display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%; text-align: left;
  padding: 10px 12px; border-radius: var(--dt-radius, 12px); border: 1px solid var(--dt-border, var(--dt-surface-3));
  background: var(--dt-surface-2, transparent); color: inherit; font: inherit; cursor: pointer; }
.vaultrow:hover { border-color: var(--dt-primary, #00658c); }
.vaultat { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 4px 0 14px; font-size: 15px; }
.vaultat .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--dt-surface-3); }
.vaultat .dot.on { background: var(--dt-ok); box-shadow: 0 0 8px var(--dt-ok); }
.vaultat .muted { font-size: 13px; }
h1 { font-size: clamp(24px, 4vw, 34px); margin: 0 0 6px; }
h2 { font-size: 18px; margin: 32px 0 8px; }
.lead { color: var(--dt-accent); margin: 0 0 20px; }
.muted { color: var(--dt-accent); }
.facts { list-style: none; display: flex; flex-wrap: wrap; gap: 8px 18px; padding: 0; margin: 0 0 8px; color: var(--dt-accent); }
.facts code, .mid { background: var(--dt-surface); border-radius: 6px; padding: 1px 6px; font-size: 12px; }
.banner { border-radius: 10px; padding: 10px 12px; margin: 12px 0; font-size: 14px; }
.banner.ok { background: var(--dt-mint-soft); color: var(--dt-ok); }
.banner.bad { background: var(--dt-error-soft); color: var(--dt-error); }
/* ── La pantalla del PROCESO de conectar ─────────────────────────────────────
   Una sola tarjeta grande, centrada, con los tres pasos arriba. Nada compite con
   ella: mientras dura el proceso no hay nada más en la página. */
.flow { max-width: 560px; margin: 8px auto 0; }
.card { background: var(--dt-surface); border: 1px solid var(--dt-line); border-radius: 14px; padding: 20px; display: flex; flex-direction: column; gap: 8px; align-items: flex-start; }
.card p { margin: 0; }
.card strong { color: var(--dt-accent); font-size: 15px; }
/* Lo que la bóveda va a hacer se lee ANTES de aceptar: en grande, no al vuelo. */
.card .big { font-size: 18px; line-height: 1.35; color: var(--dt-text); }
.card.announce { border-color: var(--dt-line); }
.card.done { border-color: var(--dt-ok); }
.card.done strong { color: var(--dt-ok); }
.card.bad { border-color: var(--dt-error); }
.card.bad strong { color: var(--dt-error); }
.card details { width: 100%; }
.card ol { padding-left: 20px; display: flex; flex-direction: column; gap: 3px; margin: 0 0 8px; }
.waiting { color: var(--dt-busy); font-size: 13px; }
/* Qué quiere hacer la bóveda: en la MISMA pantalla del código, debajo. Es
   información para leer mientras esperas, no una pregunta que responder. */
.what { border-top: 1px solid var(--dt-line-soft); margin-top: 8px; padding-top: 14px; text-align: left; width: 100%; }
.what p { margin: 4px 0 0; }
.cmd { font-size: 12px; color: var(--dt-accent); }
.cmd code { background: var(--dt-surface); border-radius: 6px; padding: 2px 6px; font-family: ui-monospace, monospace; color: var(--dt-accent); }
.two-accounts, .announce { background: var(--dt-surface); border: 1px solid var(--dt-line); display: flex; flex-direction: column; gap: 6px; align-items: flex-start; }
.banner.info { background: var(--dt-accent-soft); color: var(--dt-accent); }
.banner.warn { background: color-mix(in srgb, var(--dt-busy) 14%, transparent); color: var(--dt-busy); }
/* Aviso junto al código de aprobación: es la única defensa contra que te lo dicten. */
.muted.warn { color: var(--dt-busy); }
.members { list-style: none; padding: 0; margin: 0; display: grid; gap: 10px; }
.member { background: var(--dt-surface); border: 1px solid var(--dt-line-soft); border-radius: 12px; padding: 12px 14px; }
/* Los grupos (bóvedas, aparatos, servicios) y la llave de comunicación colgada de su bóveda. */
.mgroup { list-style: none; margin-top: 8px; }
.mgroup h2 { margin: 0; }
.member.child { margin-left: 24px; }
.who { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.tag { font-size: 11px; background: var(--dt-surface-2); color: var(--dt-accent); border-radius: 999px; padding: 2px 8px; }
.tag.master { background: var(--dt-accent-soft); color: var(--dt-accent); }
.tag.svc { background: color-mix(in srgb, var(--dt-busy) 14%, transparent); color: var(--dt-busy); }
/* «Sin acceso»: está en el acta pero no puede entrar. Es un aviso, y se ve como tal. */
.tag.out { background: var(--dt-error-soft); color: var(--dt-error); }
.tag.ok { background: var(--dt-ok-soft, var(--dt-surface-2)); color: var(--dt-ok); }
/* La fecha acompaña; no compite con el nombre ni con las marcas que importan. */
.tag.since { background: transparent; color: var(--dt-accent); padding-left: 0; }
/* Qué corre: es un DATO, así que va en gris como la fecha. El que no cuadra usa `.out`,
   que ya es el color de aviso — no hace falta un tercero. */
.tag.runs { background: transparent; color: var(--dt-accent); padding-left: 0; }
/* Cerrada es el estado NORMAL de la bóveda, no una avería: se informa con el mismo tono
   que los demás avisos (`.announce`), no con el rojo de un error. */
.lockcard { background: var(--dt-surface); border-color: var(--dt-line); }
.unlockform { display: flex; gap: .5rem; padding: 0 .75rem .75rem; flex-wrap: wrap; }
.unlockform input { flex: 1 1 12rem; min-width: 0; }
.svc-note { font-size: 12px; margin: 8px 0 0; }
.caps { display: flex; gap: 6px; flex-wrap: wrap; margin: 10px 0 0; }
.cap { font-size: 12px; border-radius: 999px; padding: 4px 10px; border: 1px solid var(--dt-line); background: transparent; color: var(--dt-accent); cursor: pointer; }
.cap.on { background: var(--dt-accent-soft); color: var(--dt-accent); border-color: var(--dt-accent); }
.bk-drawer { margin: 10px 0; }
.bk-item { gap: 8px; align-items: center; flex-wrap: wrap; padding-left: 12px; }
.bk-move input { max-width: 220px; }
.cap.changed { border-style: dashed; border-color: var(--dt-busy); }
.capsbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: 0 0 12px; padding: 8px 12px; border: 1px dashed var(--dt-busy); border-radius: 10px; }
.cap:disabled { cursor: default; opacity: .75; }
.acts { display: flex; gap: 8px; margin-top: 10px; flex-wrap: wrap; }
.confirm { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 10px; font-size: 13px; color: var(--dt-busy); }
.btn { border-radius: 10px; padding: 8px 14px; border: 1px solid var(--dt-line); background: var(--dt-surface-2); color: var(--dt-text); cursor: pointer; font: inherit; }
.btn.ghost { background: transparent; }
.btn.danger { background: var(--dt-error-soft); border-color: var(--dt-error); color: var(--dt-error); }
.btn.sm { padding: 5px 10px; font-size: 13px; }
.btn:disabled { opacity: .5; cursor: default; }
.row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 10px 0; }
textarea { width: 100%; background: var(--dt-surface); color: var(--dt-text); border: 1px solid var(--dt-line); border-radius: 10px; padding: 10px; font-family: ui-monospace, monospace; font-size: 12px; }
.codebox { border-color: var(--dt-accent); text-align: center; align-items: center; }
.digits { font-size: clamp(38px, 12vw, 56px); letter-spacing: .18em; font-family: ui-monospace, monospace; color: var(--dt-accent); margin: 6px 0; }
.qrbox { background: var(--dt-surface); padding: 12px; border-radius: 12px; width: max-content; margin: 12px 0; }
.qrbox :deep(svg) { width: 220px; height: 220px; display: block; }
/* El enlace de la invitación: largo, así que se parte en vez de desbordar, y el botón
   de copiar no se encoge nunca. */
.copyid {
  margin-left: 6px; padding: 0 5px; line-height: 1.4;
  background: none; border: 1px solid var(--dt-line); border-radius: 5px;
  color: var(--dt-accent); font-size: .85em; cursor: pointer;
}
.copyid:hover { color: var(--dt-text); border-color: var(--dt-accent); }
.invite { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 4px 0 12px; }
.invite .url {
  background: var(--dt-surface); border-radius: 6px; padding: 6px 8px; font-size: 12px;
  font-family: ui-monospace, monospace; color: var(--dt-accent); overflow-wrap: anywhere;
  max-width: 100%; flex: 1 1 260px;
}
.invite .btn { flex: 0 0 auto; }
.scanbox { margin: 10px 0; }
.scanbox video { width: 100%; max-width: 360px; border-radius: 12px; background: var(--dt-bg); }
.who.acc { cursor: pointer; user-select: none; -webkit-tap-highlight-color: transparent; }
.who.acc:focus-visible { outline: 1px solid var(--dt-accent); border-radius: 8px; }
.chev { color: var(--dt-accent); width: 14px; display: inline-block; }
.count { font-size: 12px; }
.pending { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; background: var(--dt-accent-soft); border-radius: 10px; padding: 10px 12px; margin: 10px 0; }
.pending input { background: var(--dt-surface); color: var(--dt-text); border: 1px solid var(--dt-line); border-radius: 8px; padding: 6px 10px; width: 140px; font-family: ui-monospace, monospace; }
details summary { cursor: pointer; color: var(--dt-accent); margin: 10px 0 6px; }

/* LA CUENTA DE CADA PEDIDO. Solo aparece con más de una: es el dato que faltaba —«¿de
   quién es esto?»— y va delante, donde se lee primero. */
.apvtag {
  display: inline-block; margin-right: 6px; padding: 1px 8px;
  background: var(--dt-accent-soft); color: var(--dt-accent); border-radius: 999px; font-size: 12px;
}

/* EL PEDIDO, EN UN TELÉFONO. Una fila por dato y los botones al final: el comando puede ser
   largo y es lo que hay que leer antes de decidir, así que manda el ancho entero. */
.pending.apv { display: block; }
.apvwho { display: block; }
.apvcmd { margin: 8px 0 0; }
.apvline { margin-top: 2px; word-break: break-all; }
.apvcmd .cmd {
  display: inline-block; max-width: 100%; padding: 4px 8px; border-radius: 6px;
  background: var(--dt-surface); color: var(--dt-text); border: 1px solid var(--dt-line);
  font-family: ui-monospace, monospace; word-break: break-all; white-space: pre-wrap;
}
.apvbtns { display: flex; gap: 8px; margin-top: 10px; }
.apvh { margin-top: 26px; }
.mv { list-style: none; margin: 0; padding: 0; }
.mv li { padding: 6px 0; border-bottom: 1px solid var(--line); font-size: .92rem; overflow-wrap: anywhere; }
.mv li .muted { margin-right: 6px; font-variant-numeric: tabular-nums; }
.small { font-size: 12px; }
</style>
