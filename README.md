# msks-rs

Microvm workspace daemon, written in Rust. It runs development workspaces
(for example AI coding agents) as [cloud-hypervisor](https://www.cloud-hypervisor.org/)
microVMs.

msks-rs is **based on [msks](https://github.com/mcdonc/msks)** by Chris
McDonough (MIT). It re-implements that project's daemon, API, configuration
and image format in Rust. The original's documentation
(<https://mcdonc.github.io/msks>) is the behavioural specification, and its
test-suite serves as a conformance reference. This is a separate project and
is not affiliated with the original.

Status: work in progress. See [PLAN-RUST.md](PLAN-RUST.md) for the phases,
decisions and what is done.

## Layout

| crate | purpose |
| --- | --- |
| `msks-core` | VM spec, settings, YAML config, errors |
| `msks-vmm` | cloud-hypervisor driver |
| `msks-store` | SQLite catalog (tokens, workspaces) |
| `msks-testkit` | `fake-ch`, a fake cloud-hypervisor, and lifecycle tests |
| `msksd` | the daemon (API over unix socket and HTTPS) |
| `msks` | command-line client |

## Build and test

```
cargo build --workspace
cargo test --workspace      # needs qemu-img and mkfs.ext4
```

A real-VM check (KVM required) is in [`scripts/real-vm-test.sh`](scripts/real-vm-test.sh).

## License

[MIT](LICENSE). The copyright notice of the original author is kept, and the
new project's line is added below it.
