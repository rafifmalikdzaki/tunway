.PHONY: setup doctor init install check fmt fmt-check lint test test-integration dev gui-install gui-dev gui-build gui-check clean

setup:
	cargo check --workspace
	@if [ -f apps/gui/package.json ]; then pnpm --dir apps/gui install; fi
	cargo run -p tunway-cli -- doctor

doctor:
	cargo run -p tunway-cli -- doctor

init:
	cargo run -p tunway-cli -- init

install:
	cargo install --path crates/tunway-cli --locked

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
	cargo run -p tunway-cli -- daemon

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
