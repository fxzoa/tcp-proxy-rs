APP := tcp-proxy-rs

.PHONY: build test clippy fmt run clean

build:
	cargo build --release

test:
	cargo test

clippy:
	cargo clippy --all-targets

fmt:
	cargo fmt

run:
	cargo run

clean:
	cargo clean
