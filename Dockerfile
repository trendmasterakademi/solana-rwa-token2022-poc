# Reproducible verifiable build environment compatible with solana-verify
FROM backpackapp/build:v0.31.1

WORKDIR /workspace
COPY Cargo.toml Anchor.toml rust-toolchain.toml ./
COPY crates ./crates
COPY programs ./programs

RUN anchor build --verifiable
