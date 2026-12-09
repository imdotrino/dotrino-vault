I have everything needed. Writing the hardened pairing protocol decision document now.

---

# Protocolo de emparejamiento del vault de Dotrino — Diseño endurecido (documento de decisión)

Estado: APROBADO para implementación. Reemplaza el flujo de token al portador (bearer) hoy implementado en `dotrino-vault/src/{vault.js,client.js,ctl.js,daemon.js}`.

Resumen ejecutivo: el emparejamiento actual concede un certificado firmado por la maestra a **cualquiera que presente el token de 5 min**, con `scope` por defecto `[vault:sign, vault:read]` y sin confirmar qué clave de dispositivo se autoriza (`handleEnroll`, `vault.js:64-76`). Esto produce robo total de datos y secuestro de identidad por simple ingeniería social (relay del QR). El diseño endurecido elimina el token al portador como autoridad suficiente: el dispositivo prueba posesión de su clave `D`, el dueño **teclea en la bóveda** el código de 6 dígitos que enseña el dispositivo (solo viaja su compromiso), el dispositivo **valida la cadena** del cert que recibe contra el `iss` que el usuario vio, y el `scope` por defecto baja a mínimo. Se añade el self-wipe por revocación **autenticado por firma de la maestra** (cierra el wipe-DoS).

---

## 1. Flujo de emparejamiento endurecido (cierra el hueco "ingresar el código del atacante")

### 1.1 Principio de diseño

La autorización de un dispositivo nuevo se ancla a **tres** cosas, no a un secreto al portador:

1. **Posesión de la clave `D`** del dispositivo (prueba criptográfica, no "presentar un string").
2. **Confirmación humana en la máquina de la maestra** del `deviceId` concreto que se autoriza.
3. **Un código de 6 dígitos que solo conoce el dispositivo** y que el humano lee en su pantalla y teclea en la bóveda. El código lo genera el dispositivo al azar y **nunca viaja**: viaja su compromiso `SHA-256(code‖dpub‖sn)`. Aprobar exige haber estado delante del dispositivo, y un atacante remoto no puede poner su código en la pantalla del dispositivo de la víctima. (La primera versión de este documento derivaba un SAS con HKDF y lo comparaba entre pantallas. El código vigente es el compromiso: `lib/src/enroll.js`, cabecera.)

El token de pairing deja de ser "autoridad". Pasa a ser solo un **localizador de sesión** de baja sensibilidad: dice *a qué vault hablar y en qué ventana*, pero **no** basta para obtener un cert. Por eso el flujo es robusto aunque el token se filtre (foto del QR, copia-pega a un falso soporte, proxy malicioso que lo lee en claro).

### 1.2 Flujo paso a paso

Notación: `M` = pubkey maestra del daemon (vault); `D` = par de claves del dispositivo (`makeDeviceKey`, `capabilities.js:65`); `deviceId = pubkeyId(D.publickey)` (`capabilities.js:50`); `code` = 6 dígitos aleatorios que genera el dispositivo y no salen de él; `commit = SHA-256(code‖dpub‖sn)` (`commitCode`, `@dotrino/identity/capabilities`).

El diagrama se queda en lo esencial. Antes del paso 3 hay un `hello` firmado por la maestra con el `sn` dentro, y todo error del emparejamiento va firmado igual: el dispositivo solo obedece lo que verifica contra el `iss` y el `sn` de su invitación.

```
DISPOSITIVO (profile.dotrino.com / app)              VAULT (PC, daemon, custodia M)
──────────────────────────────────────              ──────────────────────────────
                                                     (1) `dotrino-vault pair`:
                                                         - genera sessionToken (128b) + sessionNonce
                                                         - estado: AWAITING_ENROLL
                                                         - imprime QR { v:2, iss:M, proxy, token,
                                                           sn: sessionNonce }
                                                         - banner rojo de scope/advertencia
                                                         - NO escribe pair.json en disco
                                                           (solo memoria del daemon; ver §5)
(2) usuario escanea/pega el QR (o lo descubre, §1.6).
    El DISPOSITIVO genera D = makeDeviceKey()
    y un code aleatorio de 6 dígitos.
(3) construye data = { op:'enroll', dpub:D.publickey,
       token, sn, label, ts, commit }
    firma con D: sig = signWithDevice(D, data)
    ───── sendByPubkey(M, {ENROLL, data, sig}) ─────▶
                                                     (4) handleEnroll:
                                                       - pend = pending.get(token); válido/no usado/no exp
                                                       - rawVerify(dpub, canon(data), sig)  ← PRUEBA DE POSESIÓN
                                                       - sn === pend.sn; commit presente
                                                       - otra dpub ya en esta sesión → §1.7
                                                       - calcula deviceId = pubkeyId(dpub)
                                                       - estado pend → PENDING_CONFIRM(dpub,deviceId,commit)
                                                       - responde {ENROLL_CHALLENGE, deviceId}
                                                       - MUESTRA: "Dispositivo XQ7F-3K9P quiere
                                                         enrolarse. Teclea el código que enseña."
                                  ◀──── {ENROLL_CHALLENGE, deviceId} ────
(5) el DISPOSITIVO muestra en su pantalla:
      "Tu código: 418 027 — deviceId XQ7F-3K9P.
       Tecléalo en tu bóveda."
(6) EL USUARIO lee el código en el dispositivo
    y lo teclea en la bóveda:
                                                     (7) `dotrino-vault approve 418027`:
                                                       - recalcula SHA-256(code‖dpub‖sn)
                                                       - no coincide con commit → no hay cert
                                                       - SOLO si coincide: signDelegation(dpub, scope, ttl)
                                                         (scope mínimo por defecto; ver §1.4)
                                                       - pending.delete
                                  ◀──── {ENROLLED, cert, iss:M, code} ────
(8) el DISPOSITIVO valida ESTRICTAMENTE antes de persistir:
      code === el suyo   (una bóveda que no vio el código no puede enrolarlo)
      AND verifyChain({ data:{publickey:D.publickey}, ...,
                    cert, trustedIssuer: qr.iss,
                    expectedSub: D.publickey,
                    expectedScope }) === ok
      AND cert.iss === qr.iss   (el iss que el USUARIO vio, NO res.iss)
      AND cert.sub === D.publickey
    si falla → descarta, NO empareja.
    si ok → guarda { device:D, cert, master: qr.iss, proxy: qr.proxy }
```

### 1.3 Qué verifica cada lado (resumen de invariantes)

| Lado | Verifica | Cierra |
|---|---|---|
| Vault (paso 4) | `rawVerify(dpub, data, sig)` — el remitente posee la privada de `D` | Un proxy/atacante que solo *vio* el token no puede enrolar **su** pubkey sin firmar con esa pubkey; y firmar con la pubkey de la víctima es imposible (no tiene su privada) |
| Vault (paso 7) | El código tecleado reproduce el `commit` **antes** de `signDelegation` | Emitir un cert sin que quien aprueba haya leído el código del dispositivo; un cliente malicioso ya no se queda con un cert válido |
| Usuario (paso 6) | Lee el código en el dispositivo que tiene delante | Relay remoto: el código del dispositivo del atacante **no** aparece en el dispositivo físico de la víctima |
| Dispositivo (paso 8) | Código devuelto == el suyo + `verifyChain` + `cert.iss === qr.iss` + `cert.sub === D.publickey` | Bóveda falsa (nunca vio el código) e inyección de cert de **otra** maestra por quien conteste primero (re-pairing silencioso) |

### 1.4 Formato del código y por qué NO depende de un secreto

El **QR/objeto** (`{ v:2, iss:M, proxy, token, sn }`) deja de ser sensible en el sentido de "quien lo tiene gana", porque:

- El `token` ya **no autoriza nada por sí solo**: para obtener un cert hay que (a) probar posesión de `D` y (b) que el dueño apruebe el `deviceId` en el PC. Filtrar el token solo permite *iniciar* un challenge que el dueño verá y rechazará si no lo reconoce.
- El **código de 6 dígitos** es el control anti-phishing. Es aleatorio, lo genera el dispositivo y **no viaja**: por la red solo va su compromiso, que no deja sacar el código. Quien no vea la pantalla del dispositivo no puede aprobarlo. Lo que no cierra: que alguien le **dicte** su código al dueño por otro canal (residual A1/A2).
- El `deviceId` (`pubkeyId(dpub).slice(0,8)`, agrupado legible tipo `XQ7F-3K9P`) es **público por diseño** (es un hash de una pubkey); su función es ser reconocible/comparable por el humano, no secreto.

Esto es la "dirección invertida" del diseño implementada de verdad: la **aprobación ocurre en la máquina que tiene la maestra**, y la decisión humana está atada a un código que el dispositivo legítimo muestra. No hay ningún secreto al portador cuya mera posesión conceda acceso.

### 1.5 Cómo VIAJA ese objeto (formato compacto) — `lib/src/invite.js`

El objeto de arriba es el contrato; su **codificación** es aparte, y está pensada para
que el QR quepa en una terminal. Serializado como JSON pesa ~340 caracteres —182 de
ellos son `iss`, que es una JWK *serializada como string*, con sus comillas
escapadas— y eso da un QR de **69 módulos**: 77×39 con la zona de silencio, más alto
que ninguna ventana de terminal razonable.

La forma vigente (marca **`c`**) mete los datos en binario y el binario en base64url:
**~100 caracteres**, QR de **41 módulos** (49×25). La misma cadena sirve para el QR y
para copiar y pegar, así que ya no hay dos codificaciones que mantener.

```
'c' + base64url(
  cabecera(1B)  bits 0-2 v · bit 3 modo (join/adopt) · bits 4-5 plantilla JWK
                bit 6 proxy propio · bit 7 token/sn de 12 B (si no, 16)
  iss(33B)      punto comprimido SEC1 de la P-256: 02/03 según la paridad de `y`,
                seguido de `x`. El lector recupera `y` resolviendo la curva.
  token(12B) · sn(12B) · len+acct(UTF-8) · [len+proxy(UTF-8)]
)
```

Dos cosas que **no** son opcionales:

1. **`iss` tiene que volver byte a byte igual.** El proxy direcciona por la string
   exacta de la JWK (`pubkeyToTokens`), así que rearmarla "equivalente" no sirve: una
   coma movida y el ENROLL no llega a ninguna parte. Por eso el orden de campos va en
   la cabecera como índice de PLANTILLA (WebCrypto de Node y de navegador exportan la
   JWK en órdenes distintos), y por eso `encodeInvite` **comprueba el viaje de vuelta**
   antes de entregar la forma compacta: si no reproduce el original exactamente, emite
   la forma larga (`b`, base64 del JSON). Una llave con una forma que no conocemos hace
   el QR más grande; nunca lo rompe.
2. **La invitación va en el `#fragment`, y el fragmento no se toca.** Hubo una versión
   que achicaba el QR mandando el JSON crudo en el enlace; el navegador percent-codifica
   `{`, `}` y `"`, así que lo que llegaba a `location.hash` ya no era lo emitido y el
   emparejamiento moría con «ese código no vale». base64url es seguro en una URL y no
   tiene ese problema. `parseInvite` sigue leyendo los formatos viejos (`j`, `b` y los
   que no llevan marca) porque hay enlaces y bóvedas sin actualizar por ahí.

El enlace es `https://vault.dotrino.com/d#v=<invitación>`. La ruta corta existe por lo
mismo que todo lo anterior: caracteres menos dentro del QR. Las direcciones largas de las
etapas anteriores (`/dispositivos`, `/devices`) ya no existen, pero **un enlace emitido
con ellas sigue emparejando**: `parseInvite` lee el `#fragment` y no mira la ruta, y la
página cae por `404.html`, que es la propia app.

### 1.6 Descubrir en la red local o por Bluetooth: otro medio para la MISMA invitación

> Decidido por el dueño el 2026-10-23. **Estado: implementado por los dos medios.** Bluetooth desde
> vaultd 0.172.0 / `@dotrino/vault` 0.100.0 (`@dotrino/proxy-client` 0.41.0); la red local (mDNS)
> desde vaultd 0.174.1 / `@dotrino/vault` 0.102.1 (`@dotrino/proxy-client` 0.44.1,
> `docs/lan.md`). La app Dotrino descubre por los dos a la vez (`Nearby`, `dotrino-native` 0.45.0).

En la bóveda se pulsa **«Emparejar»** y en el aparato **«Descubrir»**. Es un medio más
para que la invitación llegue al aparato, al lado del QR y de copiar y pegar. **No es otro
protocolo**: lo que se anuncia es exactamente la cadena de §1.5 (`c…`). Desde que el
aparato la tiene, todo sigue igual: `hello` firmado, ENROLL con el compromiso del código,
código tecleado en la bóveda y `cert.iss === qr.iss`. Por eso «sin invitación no se
enrola» sigue siendo literal: la invitación existe, lo único que cambia es por dónde llega.

**No reemplaza a la invitación de siempre**, y no puede:

- El navegador no descubre nada. Desde JS no hay mDNS ni UDP. Web Bluetooth solo existe
  en Chrome y solo como central: escanea, pero no anuncia. Safari en iOS no lo tiene. La
  pestaña, el iframe de `id.dotrino.com` y la extensión quedan fuera en los dos papeles.
- Muchos emparejamientos no comparten red ni aire: la bóveda del VPS, la réplica alojada,
  el equipo prestado, un aparato en otra ciudad.

**Cuándo se anuncia.** Solo con la ventana de «Emparejar» abierta. Se apaga al aprobar, al
cancelar o al caducar (`PAIRING_TTL_MS`). Fuera de esa ventana no hay baliza: una bóveda
anunciándose siempre le diría a todo el que pasa que ahí hay una bóveda y de qué cuenta es.
Dentro de la ventana se anuncia sola, sin una casilla aparte que explicar (regla de
simplificar). La protección viene del código tecleado y de §1.7, no de un interruptor más.

**En el aparato**, «Descubrir» es un botón que se pulsa, junto a «Escanear QR» y «Pegar
invitación». No escucha en segundo plano. Cada bóveda encontrada se lista con el **ID de
la cuenta** y el **identicon** (de `acct` / `iss`), para compararlos con la pantalla de la
bóveda antes de elegir.

| Pieza | Anuncia | Descubre |
|---|---|---|
| `vaultd` (PC) | mDNS, en JS puro (`dgram`), en Linux, macOS y Windows. BLE solo en Linux (BlueZ por D-Bus, sin `.node`) | — |
| Agentes de Node | — | mDNS (`@dotrino/proxy-client/lan`) |
| App nativa Android | NSD y BLE | NSD y BLE |
| App nativa iOS | Bonjour y BLE (permiso de red local y de Bluetooth) | Bonjour y BLE |
| Pestaña, iframe, extensión | no | no |

**No se abre ningún puerto.** mDNS es un anuncio UDP multicast. En BLE, la invitación
(~100 bytes) se lee de una característica GATT de solo lectura.

**En la red local el alta no pasa por el proxio** (dueño, 2026-12-09: *«emparejado local no debe
llegar nunca al proxy, sino si cae el proxy nunca se podría ni emparejar»*; vault 0.130.0,
proxy-client 0.60.0). Al anunciar la invitación, la bóveda abre el canal de esa invitación
(`openLocalPairing(sn, 'host')`, UDP con la llave sacada del `sn`). `enrollWithVault` busca a la
bóveda ahí 1,5 s, y si la encuentra, el hello, el ENROLL, el reto y el certificado van por ese
canal. Si no, por el proxio como siempre. Sin proxio la bóveda sigue arrancando y sirviendo, y
vuelve a marcar. Lo prueba `dotrino-test` (`smoke:lan-pairing`, con el proxio en una dirección
que no existe). Falta lo mismo en las apps nativas.

**La red local y el Bluetooth son ambiente seguro** (dueño, 2026-10-23). Por eso la bóveda
sí anuncia ahí su invitación, aunque por internet nunca manda invitaciones ni recibe el
código: la regla «la bóveda no invita por la red» habla de internet y del proxio, no del
alcance local. Lo que no cambia: el código no viaja (solo su compromiso
`SHA-256(code‖dpub‖sn)`), sin teclearlo en la bóveda no hay certificado, y si responden dos
aparatos se cancela (§1.7).

### 1.7 Dos aparatos responden a la misma invitación: se cancela y es un incidente

> Regla del dueño, 2026-10-23. **Vale para todos los medios** (QR, pegar, descubrir): es
> una regla, no dos. **Es SOLO del emparejamiento de la bóveda**: añadir amigos o juntarse
> varios en un juego por Bluetooth no tiene incidente, ahí que lleguen varios es lo normal
> (§1.8). **Estado: implementado** (vaultd 0.172.0: error `pairing-contested` a los dos aparatos
> y aviso `pairing-contested` a los aprobadores).

**Qué cuenta como segunda respuesta.** Un ENROLL **válido** (firma del aparato correcta,
`sn` de esta sesión, dentro de la ventana anti-replay) con una `dpub` **distinta** de la
primera. Que el mismo aparato reintente con la misma `dpub` no cuenta. Un ENROLL que no
pasa las comprobaciones se rechaza como hoy y no cancela nada: si cancelara, bastaría con
mandar basura para cortar cualquier emparejamiento.

**Qué hace la bóveda:**

1. **Cierra la sesión.** No aprueba a ninguno de los dos, aunque luego se teclee un código
   correcto. La invitación pasa a `gone`.
2. **Avisa a los dos aparatos** con un error firmado (maestra + `sn`, como todo error del
   emparejamiento) y un `code` propio (`pairing-contested`). Los dos aparatos enseñan que
   la invitación se canceló porque respondió otro aparato y que hay que empezar de nuevo.
   No reintentan solos.
3. **Apunta un incidente de seguridad**: el pedido `kind: 'incident'` que ya existe
   (`vault.incident`, `lib/src/protocol.js`), con el motivo `pairing-contested`, el ID y la
   máquina de los dos aparatos, el medio y la hora. Timbra a quien aprueba y queda en la
   bitácora. No se escribe otro tipo de aviso.

**Qué cambia respecto del código de hoy.** Hoy `lib/src/enroll.js` rechaza al segundo
(`another device is already using this pairing session`) y el primero sigue esperando. Si
el primero era el intruso, el aparato legítimo se queda fuera y el dueño solo ve un código
que no cuadra, sin saber por qué. Con la regla nueva el intento se ve como lo que es.

**El precio, que se dice:** alguien al alcance puede cortar cada emparejamiento por
descubrimiento. Se acepta: no entra, y queda a la vista. Si se repite, se empareja por QR,
que no anuncia nada.

### 1.8 La misma pieza sirve para añadir amigos, y los amigos son del ecosistema

> Pedido por el dueño el 2026-10-23. **Estado: implementado y compartido.** La pieza vive en
> `@dotrino/profile` 0.21.0 (`/friends`: libreta por cuenta, solicitudes y envío; `/friends-ui`:
> `<dotrino-add-friend>` y `<dotrino-friend-requests>`), y su versión nativa en `dotrino-native`
> 0.46.0 (`Friends` y `AddFriendSheet`, con «Cerca» por Bluetooth y red local vía `Nearby`). El
> messenger (web 0.8.2, Android y iOS) ya la usa. La tarjeta es el fragmento `#to=`
> (`dotrino-proxy-client/docs/bluetooth.md` §3 y `docs/lan.md`).

Añadir a un amigo es otra cosa que emparejar un aparato: **nadie entra en tu cuenta**. Se
intercambia la tarjeta pública de contacto (pubkey, llave de cifrado, apodo). Pero el
problema del medio es el mismo: hoy esa tarjeta viaja por QR, y por Bluetooth llegaría a
quien está al lado sin teclear ni escanear nada.

- **Una sola pieza de anunciar y descubrir**, en `dotrino-native` (regla de reutilización),
  con dos usos: la invitación de emparejar (§1.6) y la tarjeta de contacto. No hay dos
  implementaciones de BLE.
- **Los amigos ya son del ecosistema**: viven en la libreta de `@dotrino/identity`
  (`addContact` / `listContacts`, flag `isContact`). El **flujo de añadir** y el protocolo
  de solicitudes salieron del messenger a `@dotrino/profile` (web) y `dotrino-native`: se
  añaden amigos desde cualquier app y aparecen en todas.
- **Mismas reglas que §1.6**: solo se anuncia mientras está abierta la pantalla de añadir,
  y «Descubrir» es un botón.
- **Sin incidente** (dueño, 2026-10-23): que respondan varios a la vez es lo esperado —un
  grupo que se junta, varios jugadores en una partida por Bluetooth—. El §1.7 es solo de la
  bóveda, porque ahí lo que se juega es entrar en la cuenta. Cada lado ve el identicon y el apodo del otro antes de aceptar,
  y aceptar es de los dos (la solicitud entre pares del messenger).
- **En el navegador** solo hay QR, por lo mismo que en §1.6.

---

## 2. PIN + BORRADO: las tres acciones separadas, con el trigger de self-wipe autenticado

Se separan **explícitamente** tres acciones, cada una con su gesto y su consecuencia de datos. Ninguna es implícita.

### 2.1 CONECTAR (vincular por primera vez) — NO borra

Precondición: el dispositivo no tiene cert previo (`VAULT_CERT_STORAGE` vacío). Ejecuta el flujo §1. **No borra nada**: los datos locales (IndexedDB del store, identidad local) se conservan y se **suben** a la bóveda como paso manual "Subir mis datos a la bóveda" (`importThreads`, idempotente por `id`). Sin pérdida.

### 2.2 MOVER IDENTIDAD (cambiar de vault A → B) — borra, con doble confirmación

Precondición: ya hay cert de `A`. Cambiar a `B` es una acción **muy advertida**: el dispositivo muestra "Vas a desconectarte de tu bóveda actual y conectarte a otra. Se BORRARÁN los datos locales de este dispositivo (store + identidad de dispositivo) para empezar limpio." Requiere:

1. Confirmación textual explícita (escribir "CAMBIAR" o equivalente), no un solo clic.
2. El flujo §1 completo contra `B` (incluido el código tecleado).
3. Solo tras enrolar con éxito en `B`, se ejecuta el **clean-slate local**: borra `DEVICE_KEY_STORAGE` + `VAULT_CERT_STORAGE` del store y de identidad, y limpia el cache local. **No** se toca `KEY_STORAGE` (la maestra legacy del navegador) salvo que el usuario lo pida.

El borrado aquí es **local y disparado por el propio usuario** en su dispositivo; no llega por la red, así que no hay superficie de wipe-DoS.

### 2.3 REVOCAR (robo) — self-wipe disparado por la maestra, AUTENTICADO

Este es el punto crítico (hueco "wipe-DoS"). El borrado remoto **NUNCA** se dispara por un `MSG.ERROR`/"no autorizado" del proxy (forjable por cualquiera que conozca la pubkey pública del dispositivo). Se introduce un mensaje dedicado, **firmado por la maestra**:

```
MSG.REVOKED = 'vault.revoked'
cuerpo firmado por M:  body = { op:'revoke', sub: D.publickey, nonce, iat, exp }
sobre:  { type: MSG.REVOKED, body, sig }   donde sig = M.signData(canon(body))
```

Regla de oro del dispositivo (cierra wipe-DoS):

> El self-wipe solo se ejecuta si `rawVerify(masterPineado, canon(body), sig)` es verdadero, donde `masterPineado === qr.iss` guardado al emparejar (`VAULT_CERT_STORAGE.master`), Y `body.sub === D.publickey`, Y `body.op === 'revoke'`, Y `now <= body.exp`. Un `MSG.ERROR` plano, un "revocado" sin firma, o una firma de cualquier clave distinta a la maestra pineada **se ignoran** (a lo sumo: degradar/reintentar, jamás destruir datos).

Distinción obligatoria **expirado ≠ revocado**: un cert simplemente expirado dispara **re-enroll/renovación**, nunca wipe. Solo una revocación firmada explícita borra.

Entrega: el daemon, al `dotrino-vault revoke <deviceId>`, emite `MSG.REVOKED` por `sendByPubkey(D.publickey, …)` y lo **reintenta**; el proxy lo encola en la **cola offline 24 h**, de modo que un dispositivo que vuelve dentro de 24 h recibe el wipe al reconectar.

### 2.4 Ventana del ladrón offline (mitigación, no eliminación)

Propiedad irreductible del modelo: un cert + privada de `D` ya **exfiltrados** sobreviven mientras el ladrón esté offline (no recibe el `MSG.REVOKED`), y **los datos ya leídos no se "des-roban"**. Mitigaciones que **acotan la ventana**:

- ~~**`exp` corto por defecto**~~ **— YA NO APLICA (2026-08-31).** El cert lleva `seq` y muere con el acta, así que no hay `exp` que acortar ni renovación que exigir: quitarle el permiso al ladrón surte efecto al subir el acta, sin esperar a nada. Lo que sigue en pie es que quien nunca vio el acta nueva puede aceptar la vieja (R1). Decía: bajar a horas para `vault:store`/`vault:read` y exigir **renovación autenticada periódica** (heartbeat firmado por `D`, que el daemon solo concede si el `deviceId` no está revocado). Un cert robado caduca pronto **sin** depender de que el daemon esté online en el instante del robo.
- **Scope segregado** (§1.4): un cert robado solo daña su eje (no `[sign,read]` juntos por defecto).
- **Clave `D` no-extraíble en el navegador** (`CryptoKey` `extractable:false` en IndexedDB): un XSS puede *usar* `D` mientras vive el origin pero **no exfiltrarla** a otra máquina → degrada "ladrón remoto persistente" a "mientras dure el XSS en esa pestaña".
- **Detección**: el daemon registra `deviceId`/IP por request y alerta ante uso del mismo cert desde dos orígenes simultáneos (señal de clonación) para revocar antes de `exp`.

Se documenta explícitamente: la revocación es **forward-only**; el self-wipe protege al **dispositivo víctima honesto** (limita exposición futura), **no** es contramedida contra un portador hostil.

---

## 3. Por qué el auto-sync siempre-activo es seguro con este flujo

La premisa del diseño ("auto-sync solo manda datos a TU vault") se sostiene **solo si emparejar con un vault ajeno es imposible**. El flujo endurecido garantiza eso por dos cierres independientes:

1. **El dispositivo pinea `qr.iss` y valida la cadena** (paso 8): el cert que persiste **debe** estar firmado por la maestra que el usuario vio en el QR (`cert.iss === qr.iss`, con `verifyChain` contra ese `trustedIssuer`). Un proxy/atacante que conteste primero con un cert de **otra** maestra es rechazado. Por tanto, `VAULT_CERT_STORAGE.master` siempre es la maestra que el humano aprobó.
2. **El auto-sync cifra E2E hacia `qr.iss` pineado**, no hacia un `iss` devuelto por la red. Como el destino del sync es la maestra verificada, el auto-sync **no puede** exfiltrar a un vault atacante aunque el proxy sea hostil.

Consecuencia: con el cert anclado a la maestra correcta, **auto-sync siempre-on = subir a tu propio vault, siempre**. No hace falta un paso manual de sync.

**Lo que falta para cerrarlo del todo** (residual): el primer GET tras emparejar debe ser un **challenge-response** (el dispositivo manda un nonce; la maestra firma; el dispositivo valida contra `qr.iss`) para confirmar *en vivo* que el vault al otro lado realmente controla la privada de `qr.iss` antes de empezar a subir datos. Sin esto, un proxy podría tragarse el tráfico de sync (DoS), aunque **no** descifrarlo ni redirigirlo a otra maestra. Se incluye en Fase 2.

---

## 4. Tabla de amenazas → defensa que la cierra; y residuales

| # | Ataque confirmado (sev) | Defensa del protocolo endurecido | Residual |
|---|---|---|---|
| A1 | Robo del QR/token + redención con dpub del atacante (critical) | Prueba de posesión de `D` (paso 4) + código del dispositivo tecleado en la bóveda (paso 6-7). El token solo ya no autoriza | Token filtrado permite *iniciar* un challenge; el dueño debe rechazar correctamente (UX + copy) |
| A2 | Relay del QR disfrazado de soporte (critical) | Código leído en el dispositivo físico (paso 6): el atacante remoto no pone su código en la pantalla del dispositivo de la víctima | Que el atacante le dicte su código al dueño por otro canal — mitigado por copy y por mostrar el `deviceId` |
| A3 | Robo del token por proxy malicioso / enroll-stealing (critical) | Posesión de `D` (el proxy ve el token pero no puede firmar como otra `D`) + pin de `qr.iss` en el dispositivo | Proxy puede hacer DoS del enroll (descartar mensajes); no roba acceso |
| A4 | Sustitución del issuer `iss` por el proxy (high) | Paso 8: `cert.iss === qr.iss`, ignorar `res.iss`; `verifyChain(trustedIssuer: qr.iss)` | Ninguno relevante (sin la privada de `qr.iss` el proxy no forja un cert válido) |
| A5 / A12 | Inyección de cert de otra maestra / re-pairing silencioso (critical) | Paso 8 estricto: `verifyChain` ok + `iss`/`sub` correctos antes de persistir | Ninguno |
| A6 | Reply-to-token entrega el cert al atacante (high) | El cert se emite solo tras aprobación humana y se liga a `D`; sin aprobación no hay cert que entregar | Subsumido por A1 |
| A7 | Phishing amplificado por el proxy (high) | Aprobación por-dispositivo en el PC (paso 7) | UX-dependiente (igual que A1) |
| A8 | Proxy se hace pasar por el vault en el handshake (high) | Paso 8 + challenge-response del §3 | DoS del handshake por el proxy |
| A9 | Ladrón offline conserva cert revocado (high/medium) | `MSG.REVOKED` firmado + cola offline 24h + `exp` corto + renovación autenticada | **Residual real**: exfil pasada irrecuperable; ladrón permanentemente offline no recibe wipe → acotado solo por `exp` |
| A10 | Cert al portador exfiltrado (lectura/firma remota) (high) | `exp` corto, scope segregado, `D` no-extraíble en navegador, identify firmado por `D` ligado a la conexión | Dentro de la ventana de `exp`, un cert+privada robados funcionan — mitigado, no eliminado |
| A11 | Ventana del LADRÓN sin rotación de maestra (high) | `exp` corto + renovación; **rotación de maestra** como mejora (firma nueva maestra por la vieja con marca "comprometida desde T") | Rotación de maestra queda fuera del alcance inmediato; firmas dentro de la ventana indistinguibles hasta implementarla |
| A13 | Wipe-DoS por revocado falso no autenticado (latente) | §2.3: self-wipe solo con firma de `M` pineada; `MSG.ERROR` jamás dispara borrado | Ninguno (cerrado por diseño) |
| A14 | Race de re-pairing / robo de slot (medium) | Confirmación humana sincrónica + notificación persistente de cada enroll + alerta de "token ya consumido" | Subsumido por A1; reducido a evento visible |
| A15 | Persistencia/camuflaje (múltiples certs, label falsificable) (low) | Mostrar `deviceId` (`sub`) en `devices` y en el log de enroll; `revoke --all-except`; rotar token tras enroll | Auditabilidad mejorada; label sigue siendo libre (marcar duplicados) |
| A16 | Copy sin advertencia de scope (medium) | Banner rojo de scope en `pair` + scope mínimo por defecto + confirmación interactiva | UX-dependiente |
| A17 | `handleGet(id:'root')` = volcado total (low) | Scope acotado a subárbol (`vault:read:<nodeId>`), paginación, rate-limit/alerta | Defensa en profundidad; depende de A1 estar cerrado |
| A18 | Invitación anunciada por mDNS/BLE (ambiente local, que se considera seguro): quien esté al alcance la lee y pide entrar (low) | El código no viaja (compromiso) y se teclea en la bóveda; dos respuestas válidas cancelan la sesión y abren un incidente (§1.6, §1.7) | Quien esté al alcance puede cancelar emparejamientos por descubrimiento (DoS visible); salida: QR |

Residuales que se aceptan y documentan:
- **R1 (A9/A10/A11):** exfiltración pasada irreversible y ventana de `exp` para cert robado. Mitigación: `exp` corto + renovación + `D` no-extraíble. **No** se promete recuperación de datos ya copiados.
- **R2:** revocación no verificable por terceros (la lista vive en el daemon). Mitigación parcial: `exp` corto + scope mínimo. Endpoint público de revocación firmado = mejora futura.
- **R3:** blast radius del iframe `store.` (XSS = device-key de todas las apps). Mitigación: `D` no-extraíble, CSP estricta, allowlist de origin en `postMessage`, scope acotado.

---

## 5. Cambios concretos vs. el diseño/código original

> **Histórico.** Esta sección es el plan de la primera implementación y se deja como
> estaba. El SAS por HKDF (`deriveSAS`, `ENROLL_CHALLENGE { sas }`, `approve <deviceId>`)
> no llegó a quedarse: lo vigente es el código aleatorio del dispositivo con su compromiso
> (`commitCode`) y `dotrino-vault approve <código>` (§1.2).

### 5.1 `@dotrino/identity` — `vault/capabilities.js`

- Bajar `DEFAULT_DELEGATION_MS` de 24 h a, p. ej., **1 h** para scopes de lectura/store; mantener `MAX_DELEGATION_MS` como tope duro pero **no** concederlo por defecto.
- Añadir helper `deriveSAS(master, dpub, sn)` → 6 dígitos (HKDF-SHA-256 sobre `canonicalStringify({iss:master, sub:dpub, sn})`, módulo 10^6). Módulo puro, reusable por vault y dispositivo (misma cripto del ecosistema, no se reimplementa nada).
- Exponer `verifyChain`/`verifyDelegation` ya existentes (sin cambios) para que el **dispositivo** valide el cert en el paso 8.

### 5.2 CLI / daemon — `dotrino-vault`

`src/protocol.js` (preferiblemente movido a `@dotrino/identity/vault-protocol.js` y re-exportado para compat):
- Versión de QR `v:2` con campo `sn` (sessionNonce).
- Nuevos mensajes: `MSG.ENROLL_CHALLENGE = 'vault.enroll.challenge'`, `MSG.REVOKED = 'vault.revoked'`.
- `SCOPE` mínimo por defecto: enrolar con `[vault:read]` (o `[vault:store]`); `vault:sign` **solo** con gesto explícito.

`src/vault.js`:
- `startPairing`: scope por defecto **mínimo** (no `[SCOPE.SIGN, SCOPE.READ]`); generar y guardar `sn`; estado `AWAITING_ENROLL`. NO firmar nada aquí.
- `handleEnroll` (reescrito): exigir `data.signature` válida con `dpub` (`rawVerify`), `sn` correcto; calcular `deviceId` + `SAS`; pasar a estado `PENDING_CONFIRM`; responder `ENROLL_CHALLENGE { deviceId, sas }`; **mostrar al dueño en el PC** `deviceId`+`SAS` y esperar `approve`. **No** llamar `signDelegation` hasta la confirmación.
- Nuevo `handleApprove(deviceId)` (vía nuevo comando/Señal): solo entonces `signDelegation(dpub, scopeMínimo, ttlCorto)` y responder `ENROLLED { cert, iss, sas }`.
- Nuevo `emitRevoke(deviceId)`: construir `body={op:'revoke',sub,nonce,iat,exp}`, firmar con la maestra (`identity.signData`), `sendByPubkey(dpub, {MSG.REVOKED, body, sig})` con reintentos.
- `handleGet`: scope acotado a subárbol; rechazar `id:'root'` salvo scope explícito; anti-replay por `data.ts` + ventana.

`src/ctl.js`:
- `pair`: imprimir **solo el QR** por defecto (no el objeto JSON copia-pegable); banner rojo: "Este código autoriza LEER tus datos y FIRMAR con tu identidad. NUNCA lo compartas, ni con soporte. Caduca en N min y sirve una sola vez." Mostrar el `scope` en español llano.
- Nuevo `approve <deviceId>` y `reject <deviceId>`: confirma/rechaza un enroll pendiente (lo que dispara el `signDelegation`). Mostrar el `SAS` para que el usuario lo compare con el del dispositivo.
- `devices`: imprimir el `deviceId` (`sub`) de cada cert (el dato ya está en `devices.json`), no solo `label`/`nonce`. Añadir `revoke --all` / `revoke --all-except <deviceId>`.

`src/daemon.js`:
- SIGUSR1 (`pair`): **no** volcar el token a `pair.json` en claro de forma persistente; mantenerlo en memoria del daemon y entregar al CLI solo lo mínimo y efímero. `startPairing({ label:'cli' })` con scope mínimo.
- Nueva señal/IPC para `approve`/`reject` (mismo patrón de archivo-petición + SIGUSR2 ya usado para `revoke-request.json`).

`src/client.js` (referencia Node + base del navegador):
- `enroll`: firmar `data` con `D` y enviarla en el `ENROLL`; manejar `ENROLL_CHALLENGE` (mostrar SAS/deviceId); al recibir `ENROLLED`, **validar** con `verifyChain({ cert: res.cert, trustedIssuer: qr.iss, expectedSub: device.publickey, expectedScope })` y exigir `res.cert.iss === qr.iss` y `res.cert.sub === device.publickey` **antes** de retornar; **dejar de devolver `res.iss`** (devolver `qr.iss`).
- Nuevo manejador `MSG.REVOKED`: verificar firma de la maestra pineada antes de cualquier acción (en Node solo loguea; en el navegador dispara el self-wipe — §5.4).

### 5.3 `dotrino-profile-app` (UX de emparejar)

- Pantalla en modo `self`: pegar/escanear el QR `v:2`; mostrar el **fingerprint del `iss`** y, tras enviar el ENROLL, mostrar el **SAS** que devuelve el vault para que el usuario lo **compare** con el del PC antes de aprobar.
- Tres acciones separadas y claramente etiquetadas: **Conectar** (no borra), **Mover identidad a otra bóveda** (borra, con confirmación textual), **Desconectar**.
- Llama `Identity.enrollDevice(qr)` (scope `vault:sign`, on-demand) y `Store.vaultEnroll(qr)` (scope `vault:store`) — cada pilar enrola su propio `D`.

### 5.4 `@dotrino/store` (iframe `store.dotrino.com`)

- `D` generado con `CryptoKey` `extractable:false` en IndexedDB (no exportable) → cierra exfiltración por XSS.
- `vault-backend.js`: en cada `call(op,args)`, identify firmado por `D`, ops cifradas E2E de cara al proxy, validación estricta del cert en enroll (igual que client.js).
- Manejador `MSG.REVOKED`: **self-wipe solo** si la firma valida contra `master` pineado y `sub === D.publickey` y `op === 'revoke'`. Distinguir `expired` (renovar) de `revoked` (wipe). Antes de borrar irreversible: bloquear acceso primero; conservar cache durable hasta confirmar que el último estado se subió (evitar perder cambios no sincronizados).
- IndexedDB siempre cache durable: escrituras offline nunca se pierden; reconciliación idempotente por `id+ts`.

---

Archivos load-bearing a tocar (rutas absolutas):
- `/mnt/sda1/Dotrino/dotrino-vault/src/vault.js` (handleEnroll reescrito + handleApprove + emitRevoke + scope mínimo)
- `/mnt/sda1/Dotrino/dotrino-vault/src/client.js` (prueba de posesión + validación estricta en enroll + MSG.REVOKED)
- `/mnt/sda1/Dotrino/dotrino-vault/src/ctl.js` (approve/reject, devices con deviceId, banner, solo-QR)
- `/mnt/sda1/Dotrino/dotrino-vault/src/daemon.js` (no persistir token, IPC de approve)
- `/mnt/sda1/Dotrino/dotrino-vault/src/protocol.js` → mover a `/mnt/sda1/Dotrino/dotrino-identity/vault/vault-protocol.js` (re-export)
- `/mnt/sda1/Dotrino/dotrino-identity/vault/capabilities.js` (deriveSAS, DEFAULT_DELEGATION_MS más corto)
- `/mnt/sda1/Dotrino/dotrino-identity/vault/core.js` (signData bifurcado, vaultPair/vaultUnpair, MSG.REVOKED self-wipe)
- `/mnt/sda1/Dotrino/dotrino-profile-app/src/main.js` (UX tres acciones + SAS)
- `/mnt/sda1/Dotrino/dotrino-store/store/` (`vault-backend.js`, `merge.js`, `D` no-extraíble, MSG.REVOKED)

El cambio que cierra el agujero de raíz es la **código del dispositivo tecleado en la bóveda antes de `signDelegation`** (paso 6-7) combinada con la **validación estricta de la cadena en el dispositivo** (paso 8): el token deja de ser credencial suficiente y la maestra solo firma para el `D` cuyo código tecleó el usuario. Todo lo demás es defensa en profundidad.