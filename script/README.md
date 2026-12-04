# xRouter Utility & Release Scripts

- `build.sh`: Builds the release `xrouter` binary via Cargo and copies it to `bin/xrouter-<os>-<arch>-<version>` (forwards extra Cargo flags such as `--offline`).
- `check.sh`: Runs `cargo clippy --all-targets -- -D warnings` and `cargo test` (supports `--fmt` to enforce `cargo fmt --all -- --check`, `--lib` for unit-only tests, and forwards extra Cargo flags).
- `test.sh`: Builds (or uses `$XROUTER_BIN`), validates `script/debugrc` and `script/httprc` with `xrouter check`, launches temporary upstream/downstream instances, and verifies `/pac` (pass `--live` for an external HTTPS curl check).
- `set-version.sh`: Updates the `[package]` version in `Cargo.toml` and the version banners in `README.md` and `README-en.md`.
- `install-service.sh`: Installs `xrouter` and configures a Linux `systemd` service (`xrouter.service`) with `/etc/xrouter/rc`.
- `debugrc` / `httprc`: Sample upstream SOCKS5 and downstream HTTP proxy configs used by `test.sh`.
