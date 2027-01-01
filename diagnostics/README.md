# Android process status diagnostics

This independent diagnostic shares the read-only status.get implementation in
src/chiribana_status.rs with the module provider. It reports process names
using pidof. A missing process name does not establish hardware or service health.
The diagnostic does not manage keys, install services or modify Android configuration.

From the repository root with the Chiribana SDK checkout available, run

```sh
cargo build --release --manifest-path diagnostics/Cargo.toml --target aarch64-linux-android --target x86_64-linux-android
```

The independent Android workspace needs the SDK in Chiribana-API-release/crates/native-sdk.
For a temporary test stage the binary as bin/cmk-status alongside chiribana.json
in an isolated cmk_status module directory. The only supported request is
`cmk-status status get`. The executable is not a flashable module.
The default production ABI remains arm64-v8a.

This is a derivative diagnostic using code from CustomMyKeymint.
Copyright 2025, 2026 James Clef <qwq233@qwq2333.top>.
See LICENSE.md and LICENSE-2 in the repository root.
