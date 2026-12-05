# La bóveda de contraseñas dentro del vault

> Estado: **cableado** (2026-08-26). Emparejamiento y permiso unificados con el resto del
> ecosistema el 2026-08-27. Al día con `@dotrino/passmanager` 0.5.1 el 2026-08-29: la
> aprobación es **solo para lo privado**, y guardar es `patch`. 15 tests propios, 278 en
> la suite del vault.
>
> ⚠️ **Agujero abierto (2026-09-17):** la `cek` de esta bóveda vive en `passwords.json` bajo
> la llave de la **máquina**, así que la mesa descifra y entrega con el perfil cerrado.
> Propuesta para cerrarlo, sin decidir:
> [`dotrino-passmanager/docs/sealed-passwords.md`](../../dotrino-passmanager/docs/sealed-passwords.md).

## Qué es

`dotrino-passmanager serve` (repo `dotrino-passmanager`) es la bóveda de contraseñas en
su versión mínima: bóveda propia, aprobación por consola, bitácora propia. Este módulo
es lo mismo **dentro del vault**, que ya tiene lo que allí había que improvisar:

| | En `passmanager serve` | En el vault |
|---|---|---|
| quién puede pedir | el **acta** (la misma pieza, `@dotrino/vault`) | el **acta** |
| aprobación | una pregunta en la consola | el **teléfono** (`caps +approve`) |
| bitácora | un `console.log` | `activity.log`, la misma de firmas y enrolamientos |

Las dos son bóvedas del ecosistema: los aparatos entran por el enrolamiento de siempre y
lo que cambia es la disponibilidad, no el modelo. La diferencia real del daemon es que
sigue encendido con el navegador cerrado.

El protocolo **no cambia**: un aparato pide una credencial por dominio y recibe esa
sola. `list` no existe en remoto.

## Cuándo se pide el visto bueno (2026-08-29)

Dos condiciones, y **las dos** tienen que darse:

1. que ese **aparato** no tenga el permiso `unattended` (desde el 2026-09-01 pedir aprobación
   es el defecto; `caps <ID> +unattended` se lo quita), que es la política
   del vault: se pide una vez y vale mientras el vault siga encendido;
2. y que lo que pide sea **privado** — una contraseña, un código de dos pasos, unas notas,
   una passkey, o un campo que el usuario marcó como privado.

Rellenar un dato público —tu nombre, tu correo— **no pregunta**, y **guardar tampoco**: al
guardar no sale nada de la bóveda. Pedir permiso para todo suena más seguro y es lo
contrario, porque se acaba dando al botón sin leer.

El segundo criterio no se decide aquí: se toma de `VaultResponder.wantsPrivate`, la misma
pieza que usan la bóveda de la pestaña y la que la extensión lleva dentro. Si cada bóveda
tuviera su idea de qué es privado, serían bóvedas distintas.

Dos cosas del protocolo lo hacen posible:

- **`get(id, { keys })`** devuelve solo los campos que se piden. Sin eso, rellenar un
  nombre sacaba la entrada entera —contraseña incluida— y por eso tenía que preguntar.
- **`patch(id, changes)`** fusiona **dentro** de la bóveda, así que actualizar una entrada
  ya no exige leerla antes. Eso, además de quitar la pregunta, quita un fallo: si la
  lectura previa no salía, la escritura de detrás dejaba la entrada a medias.

Con el gestor de registros de la extensión (2026-08-29) se le añadieron dos cosas más, y
las contesta esta bóveda igual que las otras dos:

- **`patch` con `removeFields`**, y un campo `{ label, private }` **sin `value`** que
  cambia solo la marca dejando el valor donde está. Es lo que permite quitarle lo privado
  a un dato sin que quien edita llegue a verlo.
- **`sites()`**: en qué dominios hay algo guardado y cuántas entradas en cada uno. Ni un
  id ni un nombre — el dominio ya viajaba en claro, porque es con lo que se empareja la
  página. **No es `list`**: de aquí no se llega a ninguna entrada, solo a saber por dónde
  buscarla.

## Cómo usarlo

```bash
dotrino-vault pair --scope passwords   # conectar el gestor, ya con su permiso
dotrino-vault caps <ID> +passwords     # o dárselo después a un aparato que ya está
dotrino-vault caps <ID> +unattended     # que NO pida el visto bueno (por defecto lo pide)
```

**No hay códigos que pegar.** El gestor se empareja como cualquier otro aparato:
invitación de la bóveda, seis caracteres que muestra el aparato y se teclean aquí, cert
firmado por la maestra y entrada en el acta.

El mostrador está **siempre** levantado (desde vaultd 0.196.0, 2026-12-05). Levantarlo no
crea ninguna llave. Un aparato sin el permiso recibe `denied` («este aparato no puede pedir
contraseñas») en vez de silencio: antes, con nadie con el permiso, el mostrador no existía,
el pedido no tenía respuesta y la extensión se quedaba en «sincronizando» o colgada al
guardar. La extensión enseña ese `denied` como «Tu bóveda no le da permiso a este aparato».
El log dice cuántos aparatos tienen el permiso cada vez que cambia
(`passwords: serving N device(s)` o `passwords: no device may ask yet`).

**Dar el permiso con la bóveda abierta basta** (vaultd 0.197.1). Al cambiar el acta (dar o
quitar `passwords`, enrolar, revocar) la bóveda rehace también las envolturas de las
contraseñas, y si nunca guardó una, estrena su llave en ese momento para los aparatos que
tienen el permiso. Antes solo lo hacía al desbloquear: un aparato que recibía el permiso con
la bóveda abierta veía «this device has no key for the profile password key» hasta cerrar y
volver a abrir el perfil.

### Comprobar que una contraseña está y se repartió (2026-11-23)

```bash
dotrino-vault passwords find npm             # en la TUI, pestaña Contraseñas
```

Busca por **parte** del sitio, del título o del usuario: `npm` encuentra lo guardado para
`www.npmjs.com`, y una URL sigue encontrando lo del dominio padre (`login.ejemplo.com/x`
encuentra lo de `ejemplo.com`). De cada coincidencia dice título, usuario y sitios, cuándo y
desde qué aparato se guardó, **qué aparatos pueden abrirla** y a cuáles con `passwords`
**les falta todavía** (se les reparte al abrir la bóveda). No enseña la contraseña. **Solo
lee**: no reenvuelve ni escribe nada en el almacén.

Pide la bóveda abierta. La bóveda guarda huellas, no dominios, y una huella solo casa con el
texto exacto: la extensión guarda el host tal cual (`www.npmjs.com`), así que buscar
`npmjs.com` por huella no lo encontraba (0.195.1). Para buscar un trozo, la bóveda abre con
la frase la **vista** de cada entrada (título, usuario, sitios; nunca un valor) y compara.

## Las cuatro piezas, y cómo quedaron

1. **Dónde viven las entradas.** `passwords.json` en el directorio del perfil, cifrado
   en reposo con `atRestFor(dir)` — el mismo patrón que `approval.json`. Los valores van
   además cifrados con la CEK, así que abrir el archivo tampoco enseña las contraseñas.
   Solo los **sitios** quedan en claro dentro: hacen falta para emparejar sin abrir nada.
2. **La llave (CEK).** Nace en el primer uso y vive en ese mismo archivo. Aquí no se
   envuelve a cada aparato, y no es un descuido: **ningún aparato abre la bóveda**, piden
   de a una y el vault responde.
3. **El permiso.** `memberCanReadSecrets` **no servía**: exige un `cn` y eso es para
   servicios, no para los aparatos del usuario. La primera versión salió del paso con una
   **lista de esta bóveda**, como `approval.json` — y eso resultó ser el error: quitar un
   aparato había que acordárselo en dos sitios, y el gestor acababa emparejándose por un
   camino propio para poder entrar en esa lista.

   Hoy es una **capacidad del acta**, `passwords` (scope `vault:passwords`), como
   `admin` o `approve`: se concede al emparejar o después, se quita sola, y revocar el
   aparato la retira con todo lo demás. Un solo registro y un solo acto.
4. **La aprobación en dos tiempos.** Un `Map` de `id → resolve` y una rama en
   `handleApproval` **antes** de `resultFor` (que asume un cajón y una `ek`). Con
   vencimiento propio: si nadie contesta en 5 min, la promesa se resuelve en «no» en vez
   de quedarse colgada.

Y una quinta que apareció al hacerlo: `isAllowed`/`encPubOf` del responder son
**síncronos** —se llaman por cada mensaje— así que el acta se lee en **caché refrescada
cada 5 s**, no con un `await` por mensaje. Revocar tarda eso en surtir efecto, no un
reinicio.

Y una sexta, que costó un rato encontrar: **el cliente del vault es uno solo y no sabía
abrir sobres.** El protocolo de la CA viaja en claro a propósito (un enrolamiento es
público hasta que hay cert), así que el cliente se creaba sin sellado — y las peticiones
del gestor, que sí van selladas, entraban y se tiraban sin una línea en el log. Se le
pone un adaptador de sellado (`updateConfig({ sealing })`) cuya marca es la del gestor y
solo la suya, para no tragarse el protocolo del vault. Hay un test que lo fija.

## Lo que no cambia

El protocolo. Un aparato pide una credencial por dominio y recibe esa sola; `list` no
existe en remoto, ni siquiera para la consola.
