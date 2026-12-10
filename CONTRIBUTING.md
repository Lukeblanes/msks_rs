# Contributing

- Contributions are accepted under the MIT license of this repository.
- Keep the copyright lines in `LICENSE`. Code or text that is copied or
  derived from the original [msks](https://github.com/mcdonc/msks)
  (Chris McDonough, MIT) keeps that attribution; say in the commit message
  which original file it comes from.
- The original Python sources are not part of this repository. To use them as
  a reference, clone the original into `reference/` (ignored by git).
- Before sending changes: `cargo fmt --all`, `cargo clippy --workspace --all-targets`
  and `cargo test --workspace` must pass.
