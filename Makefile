.PHONY: build test install-local

build:
	cargo build --release

test:
	cargo test

install-local: build
	install -Dm755 target/release/mailctl $(HOME)/.local/bin/mailctl
