# Plan: reescribir msks en Rust

Estado: **aprobado**. Implementación en curso en la rama `rust-rewrite`.

## 0. Decisiones tomadas (aprobación del usuario)

- Compatibilidad: API, config, esquema, formato age e imágenes iguales al original; sus tests sirven de conformidad.
- Datos: solo instalaciones nuevas; no se migran datos de un msks Python.
- Distros: Debian/Ubuntu primero; Fedora y NixOS entran en el alcance (fase 9).
- LLM: Anthropic y compatibles con OpenAI.
- macOS fuera. GUI al final.
- **Fase 7 (interceptor y política de red): decidido por el usuario.** Alcance = funcionalidad (msks + lo que aporta sbx), sin aplazar y sin sidecar Python. Se sigue el orden de fases hasta el final; la GUI es la última.

Decisiones de implementación (tomadas por el agente):

- BD: `rusqlite` síncrono tras un hilo/`spawn_blocking`. SQLite no gana nada con async y el esquema se reutiliza tal cual.
- GUI: `iced` (puro Rust, sin Qt). Se revisa al llegar a la fase 11.
- Ubicación del Python: repo git nuevo (sin historial del original). El Python vive en `reference/msks-python/` (ignorado por git) como referencia y banco de conformidad; la historia del repo antiguo, en `reference/original.git`.
- Crates creados por fase, no todos desde el principio: `msks-core`, `msks-vmm` y `msks-testkit` (doble de `cloud-hypervisor` para pruebas) en fases 0-1.
- Edición Rust 2024; sin `unsafe` salvo `setsid`/`kill` en el driver y la futura FFI de NFQUEUE.
- Las pruebas del driver usan un `fake-ch` propio más `qemu-img` y `mkfs.ext4` reales. La microvm del agente no tiene `/dev/kvm`; el arranque real de un guest solo se puede comprobar en el portátil del usuario.


Original: https://github.com/mcdonc/msks (Chris McDonough, MIT, v0.15.2, Python ≥3.14).
La reescritura conserva `LICENSE` (MIT, © 2026 Chris McDonough) y añade
un aviso de atribución en el README y en cada `Cargo.toml` (`license = "MIT"`).

Decisiones ya tomadas con el usuario:

- Plan por módulos y fases, no reescritura de golpe.
- Primero un núcleo mínimo: crear, arrancar y parar una microVM.
- macOS fuera de alcance.
- GUI en la última fase.

---

## 1. Mapa del original

Medido en `reference/msks-python/src/msks/msks` (líneas de Python, sin tests; los tests son otras ~155k).

| Módulo | Líneas | Qué hace | Depende de |
|---|---:|---|---|
| `spec/` | 1.8k | Vocabulario común: `VmSpec`, mounts, egress, tokens, proxies, versión. Hoja del grafo. | nada |
| `model/` | 2.9k | Modelos SQLAlchemy y operaciones: workspaces, secretos, tokens, consentimientos de egress, claves. | spec |
| `migrations/` | 1.3k | Alembic, 25 migraciones. | model |
| `persist.py`, `storage.py` | 1.2k | Acceso a la BD, cuotas y volúmenes por workspace. | model |
| `settings.py`, `config.py`, `configio.py` | 2.1k | Ajustes del demonio (env `MSKSD_*`), fichero de config, primer arranque. | spec |
| `identity.py` | 0.9k | Claves ssh del usuario/workspace. | — |
| `agecrypto.py`, `secretstore.py`, `secretcache.py` | 1.4k | Cifrado age a destinatarios ssh, almacén de secretos. | identity |
| `microvm/` | 2.8k | Driver: lanza cloud-hypervisor, API del VMM (`chapi`), consola serie, virtiofsd por share. | spec |
| `net/` | 5.0k | Tap por VM, tablas nftables, NAT, servidor DHCP, reenviador DNS, consumidor NFQUEUE, conntrack. | spec, consent |
| `consent/` | 0.9k | Coordinador de consentimiento de egress (allow/static/interactive, duraciones, deciders). | model |
| `interceptor/` | 2.0k | Proxy MITM transparente con **mitmproxy embebido**; intercambia sentinelas de secretos por valores; CA propia. | net, model |
| `llm/` | 2.2k | Router/proxy LLM (litellm + traducción Anthropic). Las claves API no entran en la VM. | model |
| `proxies.py`, `bridge.py` | 0.7k | Proxies TCP persistentes (-L / -R). El puente -L lo sostiene el **cliente** por ssh sobre websocket. | net |
| `imagestore/` | 1.4k | Importar archivos de imagen (tar, gz/bz2/xz), catálogo por hash. | spec |
| `events.py`, `hostshares.py`, `conformance*.py` | 1.4k | Bus de eventos, shares del host, chequeo de conformidad de imágenes. | — |
| `server/api/` | ~8k | API REST FastAPI + 3 websockets (events, console, forward), auth por token y por peer-cred. | todo lo anterior |
| `server/` resto | ~10k | `main`, TLS/CA, reload SIGHUP, watcher, `doctor`, `hostsetup` (debian/fedora/macos), helper setuid. | — |
| `client/cli` + `workspaces` + resto | ~14k | CLI `msks`: comandos, ssh/rsync por forward, rest, tablas, secretos, imágenes. | spec, identity |
| `client/tui/` | 13.1k | TUI Textual con navegación espacial, decider de consentimiento. | cli |
| `client/gui/` | 27.8k | GUI de escritorio en PySide6 (Qt). | cli |
| `nix/`, `bootstrap/` | — | Imágenes de guest (Debian/Fedora/NixOS), `virtiofsd-as.c`, scripts de instalación. | — |

Total app ≈ 104.5k líneas. **Casi 60 % es cliente** (GUI 27.8k + TUI 13k).
El demonio y todo lo que necesita la microVM es ~35k.

## 2. Binarios resultantes

Todo lo siguiente corre **dentro de `msksd`**, en un solo proceso (como hoy):
`proxies`, `interceptor` (mitmproxy embebido, un listener por tap), `llm`
(un listener por tap), DHCP, DNS, consumidor NFQUEUE, consent, API.
No hay procesos aparte, salvo los hijos que ya lo son:
`cloud-hypervisor` y un `virtiofsd` por share.

**Dentro del guest no corre nada de msks.** El guest recibe DHCP, DNS y una
CA instalada en la imagen. Todo lo demás (secretos, LLM, egress) va por la red
hacia el tap. Esto no cambia con Rust.

Workspace de Cargo propuesto (valida tu idea; con un ajuste):

```
msks-rs/
├─ crates/
│  ├─ msks-core      # lib: tipos de la API, spec, config, errores, identidad
│  ├─ msks-store     # lib: SQLite, migraciones, secretos (age), catálogo de imágenes
│  ├─ msks-vmm       # lib: driver cloud-hypervisor, virtiofsd, consola
│  ├─ msks-net       # lib: tap, nftables, DHCP, DNS, NFQUEUE, consent
│  ├─ msks-intercept # lib: MITM + sustitución de secretos
│  ├─ msks-llm       # lib: router LLM
│  ├─ msksd          # bin: demonio (API axum + subcomandos setup/doctor)
│  ├─ msks           # bin: CLI y TUI
│  ├─ msks-gui       # bin: GUI (última fase)
│  └─ virtiofsd-as   # bin pequeño: reemplaza el .c (solo si compensa)
└─ docs/ (se conserva la del original como referencia)
```

Ajustes sobre lo propuesto:

- Más de una librería: `msks-core` sola acabaría siendo un cajón de sastre y
  el demonio compila todo junto. Separar `vmm`, `net`, `intercept` y `llm`
  deja compilar y probar cada fase por separado.
- `msks term-popup` pasa a subcomando de `msks` (hoy es otro script).
- `msksd setup` (instalador de host) sí: sustituye a `msks-setup-debian/fedora-host`.
  El `.sh` de bootstrap (`bootstrap/`) se conserva porque corre antes de tener binarios.
- `msks-setup-macos-host` y `server/hostsetup_macos` se descartan.
- Regla del original que se conserva: el cliente no importa nada del demonio salvo
  `msks-core` (hoy `test_layering.py`). En Cargo se impone por dependencias de crate.

## 3. Crates principales

| Necesidad | Crate |
|---|---|
| Async | `tokio` |
| API HTTP/WS | `axum` + `axum-server` (rustls), `tokio-tungstenite` |
| TLS y CA propia | `rustls`, `rcgen` |
| BD | `rusqlite` o `sqlx` (SQLite); migraciones con `refinery` |
| Serde | `serde`, `serde_json`, `serde_yaml` |
| nftables | `nftables` (JSON de `nft -j`) o invocar `nft` |
| Tap/netlink | `rtnetlink`, `tun-tap` |
| DHCP / DNS | `dhcproto`, `hickory-proto` (parseo; el servidor es propio y pequeño) |
| NFQUEUE | `nfq` (libnetfilter_queue) o `nfqueue`; ver riesgos |
| MITM | `hyper`, `rustls`, `rcgen`; valorar `hudsucker` |
| age | `age` (soporta destinatarios ssh), reemplaza ~1k líneas propias |
| Claves ssh | `ssh-key` |
| cloud-hypervisor | cliente HTTP por socket unix (`hyper` + `hyperlocal`); API REST del VMM |
| CLI | `clap` |
| TUI | `ratatui` + `crossterm` |
| GUI (fase final) | `iced` o `slint`; Qt vía `cxx-qt` solo si hace falta reutilizar el diseño |
| ssh/rsync del cliente | invocar los binarios `ssh` y `rsync` (como hoy) |
| Tests | `cargo test`, `insta`, `assert_cmd` |

## 4. Qué se reutiliza tal cual

- **cloud-hypervisor** (binario del paquete, sin cambios; se habla con su API por socket).
- **virtiofsd** (paquete de la distro) y la lógica de `translate-uid/gid` de `fsdaemons.py`.
- **Imágenes de guest y Nix:** `nix/guest-*.nix`, `agent-toolchain.nix`, `image-archive.nix`
  y los scripts del guest se copian sin tocar. El formato de imagen no cambia.
- **`virtiofsd-as.c`** (helper setuid de 1 fichero): se conserva en C al principio;
  reescribirlo en Rust es opcional y de baja prioridad.
- **`bootstrap/*.sh`** y `pinned-sums`.
- **Docs** del original: son la especificación de referencia de comportamiento.
- **`devenv.nix` / `flake.nix`:** se adaptan a una toolchain Rust; el módulo NixOS
  (`nix/module.nix`) se reutiliza cambiando el paquete.

## 5. Compatibilidad con el original

Propuesta: **compatibilidad por contrato externo, no por interno.**

| Área | Propuesta | Se gana | Se pierde |
|---|---|---|---|
| **API REST/WS** | Mismos endpoints, JSON y códigos de cierre (4401/4404/4405/4501) | Puede usarse el cliente Python contra `msksd` Rust y al revés; sirve para pruebas de contraste | Hay que respetar rarezas del original |
| **Config / env** | Mismas claves `MSKSD_*` y mismo fichero | Cambio de demonio sin tocar la config | Ninguno relevante |
| **Imágenes y guest** | Idénticas | Sin reconstruir nada | — |
| **Disco de workspace** (overlay, volumen home) | Mismo layout | Un workspace existente arranca con el demonio Rust | Hay que replicar el layout exacto |
| **Base de datos SQLite** | Mismo esquema (migración 0025 como base) y se lee la tabla de versión de Alembic; el demonio Rust continúa desde ahí | Migración sin pérdida | Cada cambio de esquema futuro divergirá del original; se acepta |
| **Secretos (age)** | Mismo formato de fichero | Los secretos existentes se descifran | — |
| **LLM** | Solo subconjunto: OpenAI-compatible y Anthropic | Mucho menos código que litellm | Proveedores sin soporte directo se pierden |

Recomendación: contrato externo idéntico (API, config, BD, imágenes) y la
suite del original como **conjunto de pruebas de conformidad** contra `msksd`
(fases 1-3 con los tests de API de Python, que son ~155k líneas de especificación ejecutable).
El código interno no se porta línea a línea.

## 6. Fases

Cada fase termina con algo que se ejecuta y se comprueba. Entre fases se
corta con el usuario.

### Fase 0: andamiaje (corta)
- Workspace Cargo, CI local (`cargo fmt/clippy/test`), `rust-toolchain`, licencia y atribución.
- `msks-core` con `VmSpec`, ajustes, errores.
- Comprobación: compila; tests de (de)serialización contra fixtures JSON del original.

### Fase 1: núcleo mínimo — crear, arrancar y parar una microVM
- `msks-vmm`: preparar overlay raíz + volumen home, lanzar `cloud-hypervisor`,
  consultar estado, apagado ordenado, `kill`, limpieza, consola serie.
- `msksd` mínimo: sin API HTTP todavía; un subcomando de depuración o socket unix.
- Sin red (`egress: false`, que el original ya soporta), sin virtiofs, sin secretos.
- Comprobación: con `/dev/kvm` y una imagen del original, la VM arranca, se ve la
  consola con login y `stop` la apaga. Test de integración repetible.
- **Requisito:** `/dev/kvm` y cloud-hypervisor en esta microvm. Hay que verificar si
  la microvm de la mesa permite virtualización anidada. Si no, la comprobación
  real se hace en el equipo del usuario.

### Fase 2: persistencia y API
- `msks-store`: SQLite, esquema del original, tabla de versión.
- `msksd`: API `axum` (workspaces, images, health), auth por token Bearer + socket unix
  con peer-cred, TLS con CA propia.
- `msks` CLI: `create|start|stop|rm|ls|console`.
- Comprobación: el CLI Rust y el CLI Python manejan el mismo demonio; los tests de
  API del original pasan para estos endpoints.
- **Estado (hecho):** SQLite (`tokens`, `workspaces`), API axum por unix socket y
  HTTPS con CA propia, auth Bearer, CLI `msks` (`health|create|ls|info|start|stop|reset|rm|tokens`),
  tests e2e (`crates/msks/tests/e2e.rs`) contra `msksd` + `fake-ch`.
- **Diferido de la fase 2, con fase asignada:**
  - Fase 3: `image` en el create y catálogo de imágenes, `PUT`/`PATCH` de workspace,
    rename, clone, resize, import/export de `home`/`root`, `?owner=`, semilla cidata.
  - Fase 5: mounts (virtiofs) y `console` (websocket).
  - Fase 7: sellado de `alembic_version` (0025), cuando existan todas las tablas
    (`egress_consent` llega en la fase 6; `placeholders`, `secret_*` y `workspace_proxies`
    en las fases 5 y 7). No comprobado: el CLI
  Python contra el demonio Rust; el peer-cred por grupo del socket (requiere
  otro usuario/root).

### Fase 3: imágenes y volúmenes
- `imagestore`: importar archivos y URL de manifiesto, catálogo, verificación de hash.
- Cuotas y reporte de almacenamiento, clonado.
- Comprobación: importar la imagen publicada y arrancarla.

**Estado fase 3 (cerrada):** hecho y probado con `fake-ch` y herramientas reales (`qemu-img`, `mkfs.ext4`, `resize2fs`, `mkisofs`): catálogo e import de imágenes (archivo local; gz), storage, rename, PUT/PATCH 405, `?owner=`, clone, resize, GET/PUT de home y root, semilla cidata (clave, usuario, zona horaria, payload).
Queda fuera, asignado: URL como origen de imagen y zstd (fase 9); tests de xz/bz2 (fase 9); rebase del overlay importado sobre la base actual (hoy solo se acepta con la misma base; fase 9); comandos CLI para home/root (fase 5, con el cliente de streaming); renovación de la semilla y marcas `seed-ca.sha`/`seed-mounts.sha`, bloques CA, LLM y mounts de la semilla (fases 5, 7 y 8, vía el parámetro `extra` de `seed.rs`); eventos `image.changed`/`workspace.*` (fase 5).

### Fase 4: red del guest
- `msks-net`: tap, nftables por VM, NAT, DHCP, DNS (`host.msks`, `secretprobe.msks`).
- Modo `allow` primero.
- Comprobación: el guest hace `curl` al exterior; otro workspace no es alcanzable;
  el guest no ve los puertos del host.

**Estado fase 4 (modo `allow`, hecho; sin probar en KVM real):** `msks-net` con cálculo de direcciones (mismas derivaciones que el original), generación de nft (tabla base + tabla por VM, bloqueo de 53/853), `ip`/`nft` por proceso, servidor DHCP, códec y reenviador DNS (`host.msks`, `secretprobe.msks`) y `NetManager` (attach/detach), cableado en el driver (NIC con tap y MAC deterministas) y `MSKSD_EGRESS_*` en `NetSettings`. Probado: unit tests de todo, DHCP/DNS sobre sockets reales en loopback, `NetManager` con `ip`/`nft` falsos (incluye el rollback). No probado: tap/nft/bind de 67 y 53 reales (necesitan root; los cubre `scripts/real-vm-test.sh` dentro del contenedor, que ahora comprueba además la semilla cidata). «Otro workspace inalcanzable» lo da la regla `oifname tap drop` pero aún no hay test con dos VMs. Diferido: consentimiento (NFQUEUE, sets), interceptor y proxies en la tabla (fases 6-8); lectura de `/etc/resolv.conf` con stub `127.0.0.53` fuera del contenedor sin verificar.

### Fase 5: shares, proxies y acceso
- virtiofsd por share con la traducción de uid/gid; helper `virtiofsd-as`.
- Proxies persistentes (-L / -R) y `msks forward`, `ssh`, `rsync`.
- Websockets: events, console, forward.
- Comprobación: montar un directorio del host, `ssh` y `rsync` funcionando.

**Nota cidata:** el kernel de prueba de cloud-hypervisor no trae iso9660 (comprobado por el usuario); `real-vm-test.sh` lee el disco en crudo. Los kernels de las imágenes del original sí lo traen (`isofs` en `nix/guest-debian.nix`, `guest-fedora.nix`, `guest-nixos-configuration.nix`; docs/images.md), así que cloud-init monta la semilla allí.

**Estado fase 5 (hecha, sin probar en KVM real):** mounts (vocabulario, plan con `MSKSD_MOUNT_HOST_ROOTS`, virtiofsd y dispositivos `fs`, renovación de semilla por `seed-mounts.sha`, `POST /workspaces/{id}/mounts`, `mount_issues`); bus de eventos y `/events` (`msks events`); websockets `console` y `forward` (`msks console`, `msks forward` por stdio o `--listen`); proxies persistentes `-L/-R` (tabla `workspace_proxies`, API `/proxies`, listeners, admisión nft atómica en la cadena `ingress`, `msks proxy add/ls/rm`, eventos `proxy.*`); `GET /workspaces/{id}/ssh-key`, `msks ssh` y `msks rsync` (ssh/rsync del sistema con ProxyCommand `msks forward`, known_hosts propio que rota con `seed_epoch`; firma el agente ssh del operador o `MSKSC_IDENTITY_FILE`); `msks home|root export|import` con cliente en streaming. Probado: tests unitarios y e2e con fake-ch y con `ssh`/`rsync` falsos. No probado: virtiofsd real, montaje en el guest, `-R` con tap real, ssh real contra un guest. Diferido: carril `virtiofsd-as` (dueño distinto del uid del demonio; necesita un helper con privilegios, sin root aquí, fase 9); del `msks ssh` original no se portan el puente de agente (`-A` lo gestiona ssh), los pines de sesión ni los registros de sesiones TUI (fase 9/GUI); `disk_epoch` del ssh-key responde 0. Nota de memoria: los e2e de home no suben 2 GiB con curl en RAM; ejecutar los tests crate a crate con `CARGO_BUILD_JOBS=1`.

### Fase 6: consentimiento de egress
- NFQUEUE, modos `static` e `interactive`, duraciones, bus de eventos,
  decider de línea de comandos.
- Comprobación: un `curl` del guest queda retenido hasta el veredicto; allow/deny/timeout.

**Estado fase 6 (hecha, sin probar en kernel real):** tabla `egress_consent` (ciclo pending→allowed|denied|expired|revoked, duraciones, deduplicación, prune, etiquetas HMAC con `MSKSD_AUDIT_HMAC_KEY`); gramática de la lista permitida y `EgressPolicy` en `msks-core`; tabla nft por VM con sets `allows_any`/`allows_port` (static e interactive) y `rejects`/`rejects_flow` (interactive), regla `queue num N` sin `bypass` (cierra en fallo); cliente nfnetlink_queue crudo en Rust (sin libnetfilter_queue); puerta DNS (NXDOMAIN, LEARN con tope de TTL, memoria nombre↔IP, caché, retirada de pines en IP compartida); consumidor de flujos (caché de veredictos, duplicados en vuelo descartados, pin allow / reject, RST por flujo si la IP es compartida); `NetManager` con política por workspace, cola = `queue_base`+slice (se enlaza antes de que la cadena la referencie), `apply_policy` por intercambio atómico, `clear_consent_dest` con `conntrack -D`; motor en `msksd` (holds con timeout, memoria de sesión, registro de deciders por el websocket `/events` con el frame `egress.decider`, eventos `egress.request|resolved|rules`, reaping al arrancar, prune horario, fail-close al parar/borrar/cambiar de modo); API `GET /workspaces/{id}/egress`, `PUT …/egress/policy`, `GET|POST|DELETE …/egress/requests[/{rid}]`; CLI `msks egress show|mode|ls|decide|revoke|watch`. Probado: unit tests de cada pieza (nft como texto, mensajes netlink, puerta DNS, consumidor, motor con decider simulado) y e2e con fake-ch de la superficie de API/CLI (modo, lista, errores 400/404). No probado: nft real, bind real de NFQUEUE, conntrack, el flujo completo guest→cola→veredicto (necesitan root/KVM; `scripts/real-vm-test.sh` ahora lo comprueba con un guest en static y otro en interactive, sin ejecutar aún). Diferido: reaplicar pines `forever` por IP literal al arrancar (cubierto porque `hold` consulta antes el veredicto vigente en la BD); `retract` borra solo `allows_any` (no los pines por puerto); el aviso de «sin decider» no se muestra en la CLI.

**Estado fase 7 (hecha, sin probar con nft ni guest reales):** `msks-age` (age ssh-ed25519/ssh-rsa; descifra los fixtures del original); tablas y operaciones de secretos en `msks-store`; API `/secrets` (mint, list, renew, revoke, audit, pending, unlock, probe, coverage) con caché de plaintext (ventana `MSKSD_SECRET_STORE_UNLOCK_TIMEOUT_S`, modo sesión con 0) y barrido de caducidad; CLI `msks secret`; interceptor propio en `msksd` (`interceptor.rs`: hyper + rustls, un listener por tap en `tap_ip:interceptor_port`, destino por `SO_ORIGINAL_DST`, SNI leído del ClientHello sin consumirlo, gate por nombre con el orden del original, splice si ningún placeholder cubre el nombre, MITM con hojas ECDSA P-256 de `interceptor-ca.crt`, swap en cabeceras y query, `secret.swap|sighting`, 403/423/502 con los textos del original, 403 legible aunque el gate deniegue); armado por reconciliación (cada 5 s y al instante tras mint/renew/revoke/coverage/expiry) con `NetManager::apply_interception` (nft: redirect tcp 80/443, drop udp 443, input al puerto); sonda `secretprobe.msks` (HTTPS con CA propia en `probe_port`, basic auth `msks:msks`, responde `ok`); CA y bundle plegado en la semilla (`/etc/msks/interceptor-ca.crt`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, update-ca-certificates/update-ca-trust). Extensión sbx hecha: reglas HTTP de denegación `MSKSD_HTTP_DENY` (`[MÉTODO ]host[/ruta][?query]`, `*`/`**`), globales a todo el demonio, evaluadas en el proxy tras el gate; la regla que deniega va en el 403 y en el log. Probado: unit tests (SNI sobre un ClientHello real, dests, allowlist, reglas HTTP) y tests del proxy sobre sockets locales: swap en cabecera+query, 423 con caché fría, 403 en static, y HTTPS completo hasta la sonda (MITM, CA, swap, verificación ascendente); e2e de CLI con fake-ch. No probado: nft real (nat prerouting en tabla `inet`), `SO_ORIGINAL_DST` real, que el guest confíe en la CA (semilla en Alpine/Debian/Fedora), NFQUEUE. Diferido: HTTP/2, WebSocket/upgrades, swap en cuerpos (el original tampoco), reenvío de la auditoría al registrarse un decider, reglas HTTP por workspace/allow, inyección de cabecera por servicio, UDP/ICMP bloqueados con regla explícita y regla de localhost por puerto (la postura actual de la tabla nft sigue la política general), registro estructurado de la regla que decidió cada conexión (solo log), pines/probe CA persistente (se regenera en cada arranque).

### Fase 7: secretos e interceptor
- `age`, almacén de secretos, sentinelas.
- MITM transparente con CA propia, sustitución en el cable, sonda `secretprobe`.
- Comprobación: la VM nunca ve el valor; el servicio externo lo recibe; fail-closed con 502.

**Decisión (usuario): quiere un proxy cuyo resultado se parezca a las funciones de sbx (Docker Sandboxes) y de msks.** Descartadas la D (aplazar) y la C (sidecar Python). `mitmproxy_rs` no sirve (solo trae WireGuard y redirección local; `publish = false`).

**Elección: proxy propio (opción B): hyper + rustls + rcgen + tokio.** Motivo: el modo transparente (destino por `SO_ORIGINAL_DST`/nft, SNI leído del ClientHello, listener por tap) obliga a rehacer el bucle de aceptación aunque se usara `hudsucker`, que además solo hace proxy explícito por `CONNECT`. Con piezas propias se controla el TCP no HTTP, el DNS y la política en un solo motor. Riesgos conocidos: HTTP/2, longitud de respuestas sin marco, upgrades (websocket) y el coste (~3-5 semanas).

**Tabla de funciones** (sbx según su documentación: docs.docker.com/ai/sandboxes/security, .../configuration/credentials y .../ai/governance/local/network-rules; leída. «Sintaxis de reglas» enlazada en esas páginas no la pude abrir: lo de `*`/`**` sale de los ejemplos y de lo que dijo el usuario, a confirmar). ★ = sbx lo tiene y msks no: se añade como extensión; msks conserva su API y su config tal cual.

| Función | msks (original) | sbx | Qué haremos |
|---|---|---|---|
| Postura por defecto | Modo por workspace: `allow`, `static`, `interactive` | Denegar por defecto (presets Open/Balanced/Locked Down) | Mantener los modos de msks; ★ preset «locked-down» como modo nuevo de ajustes (deny + aprobación) |
| Reglas por dominio | Lista permitida por workspace (nombre exacto o sufijo con punto) | allow/deny por host; comodines `*` y `**`; puerto en la regla | Conservar la lista de msks; ★ añadir comodines `*` (una etiqueta) y `**` (cualquiera), reglas deny con precedencia sobre allow, y puerto |
| Reglas por IP/CIDR | Especificaciones de dirección contra el destino original | IP y CIDR | Conservar |
| Alcance de reglas | Por workspace | Globales o por sandbox | ★ reglas globales además de las del workspace |
| Reglas HTTP (método, ruta, query) | No | `--method`, `--path`, `--query` | ★ Evaluar en el proxy (solo donde se descifra); deny de ruta sobre allow de host |
| Consentimiento ante lo no cubierto | `interactive`: retiene el flujo hasta el veredicto (decider) | Bloquea y pide aprobación al usuario | Conservar (fase 6) |
| Inyección de credenciales | Placeholders `age`: sustituye sentinela por secreto en cabeceras y query, solo hacia el allowlist del placeholder; sin cuerpos | Sentinela en la VM; el proxy pone el valor real solo hacia dominios permitidos | Conservar; ★ opción de inyectar la cabecera de autenticación por servicio (el guest ve solo el marcador) |
| Descifrado selectivo | Solo destinos cubiertos por un placeholder; el resto se retransmite sin descifrar (splice) | Proxy HTTP/HTTPS con CA propia | Conservar el splice; CA propia ya existe |
| Fronting de dominio | Host pinado al SNI | — | Conservar |
| TCP no HTTP | Consentimiento por NFQUEUE (nombre aprendido por DNS) | Reenvío transparente sujeto a política (p. ej. SSH con puerto) | Conservar NFQUEUE; ★ reglas con puerto aplicadas a TCP no HTTP también en el proxy |
| DNS | Reenviador propio por tap; NXDOMAIN fuera del allowlist en `static` | Resolutor interno que aplica la política | Conservar; ★ aplicar comodines y deny también al DNS |
| UDP | Se cortan 443/UDP (QUIC) solo con el workspace armado; el resto sigue la política general | Bloqueado salvo opción experimental con regla | ★ UDP bloqueado por defecto con regla explícita para permitirlo (fase 6/7) |
| ICMP | Sin regla propia documentada | Bloqueado siempre | ★ Bloquear ICMP saliente por defecto |
| Localhost del host | El guest no ve puertos del host (input solo DHCP/DNS); `host.msks` | Bloqueado salvo regla (`localhost:<puerto>`) | Conservar y ★ regla explícita por puerto para abrirlo |
| Aislamiento entre VM | nftables por VM | Sin comunicación directa entre sandboxes | Conservar |
| Log y auditoría | Eventos (`secret.sighting`, egress) | `policy log` con regla y motivo | Conservar eventos; ★ registro de la regla que decidió cada conexión |
| Proxy ascendente | NAT directo | Respeta el proxy del sistema | ★ Fase 9, opcional (HTTP/SOCKS) |

Orden de trabajo de la fase 7: (1) motor de política común (reglas, comodines, precedencia) usado por DNS, NFQUEUE y proxy; (2) proxy transparente con splice y descifrado selectivo; (3) sustitución de sentinelas; (4) extensiones de sbx (reglas HTTP, globales, puertos, UDP/ICMP, localhost). Lo que dependa de root, KVM o red real se prueba con tests de unidad y red simulada, y se declara el resto como sin probar.

**Estado fase 8 (hecha, sin probar en guest ni contra proveedores reales):** `crates/msksd/src/llm.rs`: lista de modelos (`llm_models` YAML o `MSKSD_LLM_MODELS` con la gramática del original: `provider/model:api_base:api_key`, marcadores `file:`/`cmd:`, dicts con claves kebab/snake y `params`, bases por defecto de los proveedores conocidos, modo passthrough `*`); un listener por tap en `tap_ip:MSKSD_LLM_PORT` (8770), sin superficie si la lista está vacía; rutas `GET /v1/models`, `POST /v1/chat/completions`, `/v1/embeddings` (entradas estilo OpenAI, `Authorization: Bearer`) y `POST /v1/messages` (entradas Anthropic, `x-api-key`, `anthropic-version` 2023-06-01 por defecto, `anthropic-beta` reenviado); el modelo lógico se reescribe al id del proveedor y un nombre desconocido cae a la primera entrada; el guest no ve nunca la clave y la conexión ascendente la hace el demonio (independiente del egress); nft admite el puerto solo desde el guest hacia su tap; la semilla escribe `/etc/profile.d/msks-llm.sh` (`MSKSWS_BASE_URL` desde la puerta de enlace, `MSKSWS_API_KEY` marcador). Probado: gramática y parseo, y el proxy contra un upstream local (clave, reescritura de modelo, x-api-key, rechazo de forma equivocada, lista de modelos), regla nft. No probado: TLS contra proveedores reales, streaming SSE real (se reenvía el cuerpo en streaming por hyper, sin test), el guest. Diferido: traducción OpenAI↔Messages (LiteLLM) —una entrada Anthropic solo sirve `/v1/messages` y una OpenAI solo `/v1/chat/completions`—, `rpm` por entrada, recarga por SIGHUP (fase 9), tokens por workspace (el original identifica por tap, igual aquí).

### Fase 8: proxy LLM
- Router OpenAI-compatible y Anthropic, tokens por workspace.
- Comprobación: un harness del guest llama al LLM sin tener la clave.

**Estado fase 9 (hecha, sin probar en un host real):** `crates/msksd/src/host.rs`: `msksd doctor` (filas ✓/⚠/✗ con pistas apt/dnf, código de salida ≠0 con errores) y `msksd setup` (`--dry-run`, `--uplink`, `--root` para preparar un árbol; usuario `msksd`, grupo `msks`, unidad, sysctl, módulos, config que se conserva, descarga de cloud-hypervisor con sha256; `--uninstall`); en NixOS `setup` solo remite al módulo. SIGHUP relee la config y cambia la lista de modelos LLM (`Llm::set_models`; el resto de ajustes sigue pidiendo reinicio). `dist/msksd.service` y `dist/nixos/module.nix`. Probado: tests de `host::` con un host falso y modo `--root`, doctor y `setup --dry-run` con el binario, test de `set_models`. No probado: `setup` real (root, apt, systemctl), Fedora, el módulo NixOS (sin `nix`; escrito a ciegas), que SIGHUP llegue desde systemd. Diferido: importar imágenes por URL/zstd, tests xz/bz2, rebase del overlay, `virtiofsd-as`, reglas por distro, proxy ascendente HTTP/SOCKS, recarga en caliente de reglas de egress.

### Fase 9: operación del host
- `msksd setup` (Debian/Fedora), `msksd doctor`, unidad systemd, recarga SIGHUP,
  módulo NixOS.
- Comprobación: instalación limpia en Debian.

**Estado fase 10 (hecha, sin probar en terminal real ni contra un demonio vivo):** `msks tui` (`crates/msks/src/tui.rs`, `ratatui` 0.29 + `crossterm`): pestañas Workspaces, Secrets, Images y Egress (reglas del workspace seleccionado en JSON), refresco cada 3 s, `s`/`x` arrancan y paran el workspace, `r` refresca, ←/→/Tab cambian de pestaña, ↑/↓ seleccionan, `q`/Esc salen siempre (un solo foco, sin trampas). Probado: filas por pestaña, navegación (ciclo de pestañas, pestañas vacías, salida) y render con `TestBackend`. No probado: el bucle con terminal real y la API viva. Diferido: panel de decider (consentimiento pendiente: allow/deny interactivo), acciones sobre secretos, crear workspaces, terminales embebidas.

### Fase 10: TUI
- `ratatui`: árbol de workspaces, secretos, imágenes, decider. Navegación espacial
  (sin trampas de foco), como exige `AGENTS.md` del original.

**Estado fase 11 (EN CURSO, compila y arranca):** decisión: GUI con `iced` 0.13 (renderer `tiny-skia`, sin wgpu, para gastar menos memoria) como feature opcional `gui` de la crate `msks` (`msks gui`), reutilizando `Client` y `tui::rows_from_json`. Hecho: `crates/msks/Cargo.toml` (dependencia opcional `iced` + feature `gui`), `crates/msks/src/gui.rs` (pestañas, lista, Start/Stop, refresco cada 3 s, 3 tests), `mod gui` y subcomando `Gui` con `#[cfg(feature = "gui")]`. `main` ya no es `#[tokio::main]`: crea el runtime a mano y `msks gui` se lanza antes, porque iced ocupa el hilo principal y trae su propio runtime tokio. Arreglado: la pestaña Egress no cargaba nunca (el workspace salía de la selección de la pestaña 0, que se borra al cambiar de pestaña); ahora se guarda el id del workspace seleccionado. Probado: `cargo clippy`/`cargo test -p msks --features gui` limpios; en X11 (Xvfb, con `libX11`/`libXcursor`/`libXrandr`/`libXi`/`libxkbcommon` en `LD_LIBRARY_PATH`) contra `msksd` + `fake-ch` con 3 workspaces: la lista se ve, seleccionar + Start pasa el workspace a `running` en el demonio, Egress muestra las reglas del seleccionado. No probado: Wayland, un escritorio real. Panel decider hecho: con un workspace seleccionado la ventana abre `/events`, se registra como decider (`egress.decider`; sin decider el demonio deniega al instante) y reconecta cada 3 s si se pierde; las peticiones retenidas salen en una banda sobre las pestañas con «Allow once», «Allow 15m», «Allow forever» y «Deny» (`POST …/egress/requests/{id}`); `egress.resolved` las quita. El resultado de una acción (ok o error) se queda hasta la siguiente acción; un error de carga se borra con la siguiente carga buena. La pestaña Egress es texto monoespaciado. Probado: tests de unidad (frames → mensajes, deduplicación de la repetición, estado) y en Xvfb que el decider se conecta sin rechazo, Start, «start ok» y el error 503 siguen visibles tras el refresco. No probado: una retención real (necesita NFQUEUE/tap, root y KVM). Página de secretos hecha: lista con alcance/nombre, destinos, caducidad y `locked`/`open` (selección por id, se mantiene al reordenar y se suelta si el secreto desaparece); Renew con TTL en segundos; Revoke pide confirmación; formulario Mint (nombre, destinos separados por coma o espacio, TTL opcional, valor oculto, «solo el workspace seleccionado») que valida antes de enviar, borra el valor tras acuñar y muestra el sentinela una vez con botón Copy. Probado: tests de unidad (cuerpo del mint y sus errores, filas, selección, confirmación, sentinela) y en Xvfb contra `msksd` + `fake-ch`: mint con TTL, renew 7200 s (caducidad = ahora + 2 h en `msks secret ls`) y revoke confirmado (desaparece en el demonio). No probado: el botón Copy (portapapeles X11). También: la columna de secretos de la TUI leía `unlocked`, que la API no devuelve; ahora lee `locked`. Unlock hecho: botón «Unlock…» en la pestaña de secretos, el mismo flujo que `msks secret unlock` (la lógica de descifrado sale a `secret::open_pending`, compartida con la CLI): primero `GET /secrets/pending` (si nada está bloqueado no lee la clave), luego la clave de `MSKSC_IDENTITY_FILE`; si está cifrada, la ventana pide la frase en un campo oculto (con foco), que se borra tras cada intento, al cancelar o al cambiar de pestaña; el descifrado corre en `spawn_blocking` (el KDF de la clave) y sube los valores con `POST /secrets/unlock`. La línea de estado nombra lo abierto, lo que sigue bloqueado (no es de esta clave) y lo ilegible (re-acuñar). Probado: tests de unidad (`open_pending` con claves de `ssh-keygen`: propia, ajena, ciphertext roto, fila ya abierta, frase mala y buena; línea de estado; limpieza de la frase) y en Xvfb contra `msksd` + `fake-ch` con ventana de desbloqueo de 5 s y clave ed25519 cifrada: frase mala → «the private key's passphrase is wrong», frase buena → `*/GH` pasa de `locked` a `open` en la GUI y en `msks secret ls`, evento `secret.unlock` en el demonio. Desbloqueo automático hecho (como el original): al arrancar la ventana lanza el mismo flujo; calla si no hay nada bloqueado o no hay `MSKSC_IDENTITY_FILE`, pide la frase como mucho una vez por sesión (después lo dice en la línea de estado y solo «Unlock…» vuelve a preguntar) y, si el demonio no responde, se reintenta una vez con la siguiente carga buena. Un solo desbloqueo en vuelo a la vez. El aviso de la frase pasa a una banda sobre las pestañas (el automático pregunta desde cualquier pestaña), así que cambiar de pestaña ya no lo borra; se borra tras cada intento y al cancelar. Probado: tests de unidad (silencio, una sola pregunta, el botón vuelve a preguntar, reintento único tras caída) y en Xvfb contra `msksd` + `fake-ch`: clave sin frase → abre su secreto sin aviso (cubre lo que faltaba); clave cifrada → aviso en la pestaña Workspaces, frase → `open`; GUI arrancada con el demonio parado → al levantarlo desbloquea sola. Coverage hecha: la pestaña Workspaces muestra la cobertura de secretos de cada workspace (`secrets: all`: también toma los placeholders de todo el demonio; `secrets: scoped`: solo los acuñados para él) y un botón la cambia en el seleccionado («Only scoped secrets» / «Take all secrets», `PUT /workspaces/{id}/secret-coverage`, lo mismo que `msks secret coverage`); sin selección el botón está desactivado. Probado: tests de unidad (filas con la cobertura, `all` por defecto, el id sigue siendo la última columna al seleccionar) y en Xvfb contra `msksd` + `fake-ch` con dos workspaces: alpha pasa a `scoped` y vuelve a `all` en la GUI y en el demonio, beta no cambia. Imágenes hechas (el catálogo local): la pestaña Images lista ref, `default`, prefijo de 12 del hash y fecha de import (UTC al minuto), ordenada por ref y, dentro de un ref, la importación más nueva primero (el orden de la GUI Python); selección por hash completo; «Make default» (`POST /images/default` con el hash; si ya lo es, lo dice sin llamar), «Remove» pide confirmación (`DELETE /images/{hash}`; un 409 «workspace … boots this image» sale en la línea de estado y la selección se mantiene) e «Import» con una ruta que lea el demonio (`POST /images`, como `msks image import`; uno a la vez; la ruta se borra al importar). La GUI Python importa solo desde el canal publicado; el demonio Rust aún no acepta URL (fase 9), así que el grupo publicado queda diferido. También: la fila de imágenes de la TUI leía `size` e `id`, que la API no devuelve; ahora muestra ref, `default` y prefijo del hash. Probado: tests de unidad (orden y celdas, acciones sin selección, confirmación, imagen borrada fuera, ruta vacía; fila de la TUI) y en Xvfb contra `msksd` + `fake-ch` con dos archivos sintéticos: import por la GUI, default pasa a deb:12 en el demonio, remove confirmado de alp:1.0, y remove de deb:12 con un workspace encima → 409 visible y selección intacta. Terminal hecha (primer paso): pestaña Terminal que abre `msks ssh <workspace>` (este mismo binario, como la GUI Python) en un pty dentro de la ventana; `crates/msks/src/guiterm.rs`: `alacritty_terminal` 0.25 guarda la pantalla y su bucle de eventos lleva el pty; se dibuja en un `canvas` de iced (feature `canvas`, sigue `tiny-skia`, sin wgpu; se descartó `iced_term` porque activa wgpu), una celda = un glifo con avance fijo (14 px, celda 8,4×18), 256 colores + truecolor, negrita, subrayado, inverso, cursor; `TERM=xterm-256color`, `COLORTERM=truecolor`; el tamaño del grid sigue al canvas (resize al pty); teclas → bytes (Ctrl+letra, Alt, flechas en modo app, F1–F12, PgUp/PgDn…), Ctrl+Shift+V pega (bracketed paste si el programa lo pide). Una terminal a la vez; Close cuelga al hijo; al salir el hijo queda la última pantalla y lo dice la línea de estado. Probado: tests de unidad (teclas, pegado, paleta; un hijo real en el pty: salida, entrada, tamaño y TERM) y en Xvfb contra `msksd` + `fake-ch` con un `ssh` falso en el PATH que abre bash local (la cadena GUI → `msks ssh` → pty es la real; los argumentos de ssh salen bien): eco, colores, negrita, Ctrl+C, historial con ↑, `less` con PgDn, redimensionar la ventana (stty size pasa de 35×119 a 20×80) y `exit`. No probado: una VM real (necesita KVM), pegar (portapapeles X11). Pendiente: scrollback con la rueda, selección y copia, ratón, varias terminales (pestañas), métricas de la fuente reales.

### Fase 11: GUI (la última)
- Elección de toolkit según lo que pida el usuario.
- Páginas de workspaces, secretos, imágenes, decider y terminales.

## 7. Qué queda fuera (por ahora)

- macOS: Lima, `hostsetup_macos`, `msks-setup-macos-host`.
- La capa de empaquetado Python (wheel, alembic, hatch).
- Proveedores LLM más allá de los dos soportados.
- Infraestructura interna del original: gates de grafo de imports, complexity,
  jscpd. En Rust se sustituyen por `clippy`, `cargo deny` y la estructura de crates.
- Dictado (`server/assets/dictation`), screenshots y la ficha de agente
  (`agentcard.py`, `screenshot*.py`): se decide después de la fase 9.

## 8. Riesgos

1. **Interceptor (fase 7), el mayor.** El original usa mitmproxy 12 embebido y
   depende de sus internos. En Rust no hay equivalente. Hay que construir un MITM
   transparente con `hyper`+`rustls`+`rcgen` (HTTP/1.1 y HTTP/2, websockets, hojas de
   certificado al vuelo). Es viable, pero es la pieza que más se subestima.
2. **NFQUEUE.** El original lleva un binding propio sobre `libnetfilter_queue`
   (`nfqbind.py`, 354 líneas). Los crates Rust son menos usados; puede hacer falta un
   binding mínimo con `libloading`. Debe cumplir el requisito de solo `CAP_NET_ADMIN`.
3. **Cobertura de comportamiento.** Hay mucha lógica con parches por incidencias
   (más de 1.450 issues/PRs). La conformidad contra los tests Python se vuelve la
   red de seguridad; sin ella hay que redescubrir los casos esquina.
4. **Pruebas reales.** Exigen KVM, tap, nftables y capacidades. La microvm de esta
   mesa quizá no las permita. Puede que solo se compruebe por completo en el equipo del usuario.
5. **GUI.** 27.8k líneas de Qt. El toolkit Rust elegido decide cuánto se parece al original.
6. **Mantener el paso.** El original sigue vivo y cambia cada día. Hay que fijar una
   versión de referencia (`v0.15.2` o el commit actual) y no perseguirla.
7. **LLM.** litellm cubre decenas de proveedores. Con solo dos, algunos usuarios del original no migran.
8. **Licencia.** MIT exige conservar el aviso. Se conserva `LICENSE`; si se copian
   ficheros Nix o scripts, mantener su cabecera.

## 9. Preguntas abiertas para el usuario

1. **Compatibilidad:** ¿contrato externo idéntico (API, BD, imágenes) como propone la sección 5, o prefieres libertad de diseño y romper compatibilidad?
2. **Convivencia:** ¿el demonio Rust debe poder reemplazar al Python sobre los mismos datos (BD y discos de workspace), o basta con instalaciones nuevas?
3. **Hardware de prueba:** ¿tienes un equipo Linux con `/dev/kvm` donde probar las fases 1 y siguientes? ¿Esta microvm admite KVM anidado?
4. **Interceptor:** resuelta: alcance completo, proxy propio (ver fase 7).
5. **LLM:** ¿bastan OpenAI-compatible y Anthropic?
6. **Distros:** ¿solo Debian primero (Fedora y NixOS después)?
7. **GUI:** ¿Qt (más fiel al original) o un toolkit Rust nativo como `iced`/`slint`?
8. **BD:** ¿`rusqlite` síncrono (más simple) o `sqlx` asíncrono?
9. **Nombre y ubicación:** ¿el código Rust va en esta misma carpeta junto al Python original o se mueve el Python a `reference/`?
10. **Fase 0:** ¿empiezo por el andamiaje y la fase 1 en cuanto apruebes?
