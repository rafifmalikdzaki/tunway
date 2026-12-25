.PHONY: setup doctor init check fmt fmt-check lint test test-integration dev gui-install gui-dev gui-build gui-check clean

setup:
	cargo check --workspace
	@if [ -f apps/gui/package.json ]; then pnpm --dir apps/gui install; fi
	cargo run -p vpnproxy-cli -- doctor

doctor:
	cargo run -p vpnproxy-cli -- doctor

init:
	cargo run -p vpnproxy-cli -- init

check:
	cargo check --workspace --all-targets

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

test-integration:
	cargo test --workspace -- --ignored

dev:
	cargo run -p vpnproxy-cli -- daemon

gui-install:
	pnpm --dir apps/gui install

gui-dev:
	pnpm --dir apps/gui tauri dev

gui-build:
	pnpm --dir apps/gui tauri build

gui-check:
	pnpm --dir apps/gui build
	cargo check --manifest-path apps/gui/src-tauri/Cargo.toml

clean:
	cargo clean
