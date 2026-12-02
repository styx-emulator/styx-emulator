FROM python:3.14-trixie@sha256:df8717a40a768f76b449c533b4ac1971d07dc922ea3da7104132d13d1a8683e3
COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /usr/local/bin/uv

LABEL org.opencontainers.image.source=https://github.com/styx-emulator/styx-emulator
LABEL org.opencontainers.image.description="CI container for the Styx Emulator"
LABEL org.opencontainers.image.licenses=BSD-2-Clause

ENV DEBIAN_FRONTEND=noninteractive

ARG RUST_VERSION
ENV RUST_VERSION=${RUST_VERSION}

ADD ./requirements.txt /tmp/requirements.txt

RUN apt-get update -yqq \
    && apt-get install -yqq --no-install-recommends \
    curl \
    ninja-build \
    direnv \
    build-essential \
    cmake \
    wget \
    clang \
    libclang-dev \
    valgrind \
    gdb-multiarch \
    protobuf-compiler \
    libprotobuf-dev \
    device-tree-compiler
RUN uv pip install --system --no-cache -r /tmp/requirements.txt
RUN curl -fsSL https://get.docker.com | sh

RUN curl https://sh.rustup.rs -sSf | sh -s -- -y --default-toolchain ${RUST_VERSION} \
    && . ~/.cargo/env \
    && rustup toolchain install nightly --component miri,rust-src,llvm-tools-preview \
    && rustup component add llvm-tools-preview
ENV PATH="/root/.cargo/bin:${PATH}"
RUN cargo install --force --locked \
    cargo-llvm-cov@0.6.16 \
    cargo-valgrind@2.2.1 \
    cargo-nextest@0.9.88 \
    cargo-hakari@0.9.35 \
    cargo-udeps@0.1.57 \
    taplo-cli@0.9.3 \
    maturin@1.8.3 \
    just@1.38.0

# purge all the caches
RUN rm -rf /var/lib/apt/lists/* \
    && rm -rf ~/.cargo/{.crates*,*cache*,registry}
