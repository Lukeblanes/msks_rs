# Plan: reescribir msks en Rust

Estado: **aprobado**. Implementación en curso en la rama `rust-rewrite`.

## 0. Decisiones tomadas (aprobación del usuario)

- Compatibilidad: API, config, esquema, formato age e imágenes iguales al original; sus tests sirven de conformidad.
- Datos: solo instalaciones nuevas; no se migran datos de un msks Python.
- Distros: Debian/Ubuntu primero; Fedora y NixOS entran en el alcance (fase 9).
- LLM: Anthropic y compatibles con OpenAI.
- macOS fuera. GUI al final.
- **Fase 7 (interceptor): parada obligatoria.** Antes de implementarla se presentan al usuario las opciones de alcance y su coste. El punto de parada del trabajo autónomo es el final de la fase 6.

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

### Fase 4: red del guest
- `msks-net`: tap, nftables por VM, NAT, DHCP, DNS (`host.msks`, `secretprobe.msks`).
- Modo `allow` primero.
- Comprobación: el guest hace `curl` al exterior; otro workspace no es alcanzable;
  el guest no ve los puertos del host.

### Fase 5: shares, proxies y acceso
- virtiofsd por share con la traducción de uid/gid; helper `virtiofsd-as`.
- Proxies persistentes (-L / -R) y `msks forward`, `ssh`, `rsync`.
- Websockets: events, console, forward.
- Comprobación: montar un directorio del host, `ssh` y `rsync` funcionando.

### Fase 6: consentimiento de egress
- NFQUEUE, modos `static` e `interactive`, duraciones, bus de eventos,
  decider de línea de comandos.
- Comprobación: un `curl` del guest queda retenido hasta el veredicto; allow/deny/timeout.

### Fase 7: secretos e interceptor
- `age`, almacén de secretos, sentinelas.
- MITM transparente con CA propia, sustitución en el cable, sonda `secretprobe`.
- Comprobación: la VM nunca ve el valor; el servicio externo lo recibe; fail-closed con 502.

**Opciones de alcance del interceptor (decide el usuario; sin implementar).**

Qué usa el original de mitmproxy (`interceptor/engine.py`, 1,9k líneas Python en total): un `Master` embebido con un addon; modo *transparent* con un listener por tap (el workspace se deduce de la dirección de escucha); hooks `tls_clienthello`, `tls_start_client`, `server_connect`, `request`, `response`; contexto TLS del cliente con la lista de cifrados por defecto de mitmproxy; CA propia; HTTP/1 y HTTP/2, con cuidado en la longitud de respuestas sin marco; sustitución de sentinelas en cabeceras y query; destino fijado al nombre verificado por SNI; fail-closed con 502.

Candidatos (comprobado: README/Cargo.toml de mitmproxy_rs y `cargo info`; el resto es lectura de la API, no probado):
- **`mitmproxy_rs` (propuesta del usuario): no sirve como proxy.** Son las piezas Rust del mitmproxy Python: modo WireGuard, redirección local macOS/Windows/Linux (eBPF), content views y resaltado, más los bindings PyO3. No contiene el proxy HTTP/TLS, que sigue en Python. Todo el workspace es `publish = false` (licencia MIT, 0.13.0-dev); el crate `mitmproxy` de crates.io es un placeholder reservado (0.0.1). Habría que depender por git y no aporta lo que falta. Solo tendría sentido el modo WireGuard, que no es el diseño del original (tap + nft).
- **A. `hudsucker` 0.25 (MIT/Apache).** Proxy MITM sobre hyper + rustls + rcgen, con hooks `handle_request`/`handle_response`/`handle_websocket`, `should_intercept_tls(client_hello)` y CA generada con rcgen. Es un proxy explícito, guiado por `CONNECT`; no tiene modo transparente. Haría falta nuestro propio bucle de aceptación (destino original por `SO_ORIGINAL_DST`/nft, lectura del SNI, listener por tap) alimentando su pipeline, o parchearlo. Coste estimado: medio (~2-3 semanas), con riesgo en HTTP/2 y en reemplazar el TLS por destino.
- **B. hyper + rustls + rcgen propios.** Listener transparente por tap, `LazyConfigAcceptor` para ver el ClientHello (SNI/ALPN), hoja firmada al vuelo con la CA, cliente `hyper-rustls` hacia el upstream con el SNI verificado, hooks propios. Control total y mismas piezas que ya usa el daemon. Coste: más alto (~3-5 semanas) y mantener el código HTTP/2, la longitud de las respuestas y los upgrades.
- **C. Sidecar mitmproxy Python.** Mantener el addon actual en un proceso aparte y hablar con él por socket. Casi sin coste y 100 % compatible, pero el demonio deja de ser solo Rust (rompe el objetivo de la reescritura).
- **D. Aplazar.** Fases 8-9 sin interceptor; secretos con `age` sin sustitución en el cable.

Recomendación: B si se quiere control y compatibilidad total del comportamiento; A si se prioriza ahorrar tiempo y se acepta adaptar el modo transparente. Ninguna se implementa sin decisión del usuario.

### Fase 8: proxy LLM
- Router OpenAI-compatible y Anthropic, tokens por workspace.
- Comprobación: un harness del guest llama al LLM sin tener la clave.

### Fase 9: operación del host
- `msksd setup` (Debian/Fedora), `msksd doctor`, unidad systemd, recarga SIGHUP,
  módulo NixOS.
- Comprobación: instalación limpia en Debian.

### Fase 10: TUI
- `ratatui`: árbol de workspaces, secretos, imágenes, decider. Navegación espacial
  (sin trampas de foco), como exige `AGENTS.md` del original.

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
4. **Interceptor:** ¿se mantiene el alcance completo (sustitución de secretos en HTTPS) o se aplaza hasta tener lo demás?
5. **LLM:** ¿bastan OpenAI-compatible y Anthropic?
6. **Distros:** ¿solo Debian primero (Fedora y NixOS después)?
7. **GUI:** ¿Qt (más fiel al original) o un toolkit Rust nativo como `iced`/`slint`?
8. **BD:** ¿`rusqlite` síncrono (más simple) o `sqlx` asíncrono?
9. **Nombre y ubicación:** ¿el código Rust va en esta misma carpeta junto al Python original o se mueve el Python a `reference/`?
10. **Fase 0:** ¿empiezo por el andamiaje y la fase 1 en cuanto apruebes?
