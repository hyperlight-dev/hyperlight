## Dockerfile for devcontainer

FROM mcr.microsoft.com/devcontainers/base:trixie AS base

ARG USER=vscode
ARG GROUP=vscode

ENV HOME="/home/${USER}"
ENV PATH="$HOME/.cargo/bin:$PATH"

# Install dependencies
RUN apt-get update \
    && apt-get -y install \
        build-essential \
        cmake \
        curl \
        gdb \
        git \
        gnupg \
        gnuplot \
        lsb-release \
        make \
        sudo \
        wget \
        musl-tools

ARG LLVM_VERSION=23

# Install llvm
RUN wget https://apt.llvm.org/llvm.sh \
    && chmod +x ./llvm.sh         \
    && sudo ./llvm.sh ${LLVM_VERSION} clang clang-tools-extra      \
    && sudo ln -s /usr/lib/llvm-${LLVM_VERSION}/bin/ld.lld /usr/bin/ld.lld     \
    && sudo ln -s /usr/lib/llvm-${LLVM_VERSION}/bin/clang /usr/bin/clang

FROM base AS dev

# Make sure the devcontainer user has sudo access
RUN chown -R "${USER}:${GROUP}" /home/${USER} \
    && echo "${USER} ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

# Persist bash hystory
RUN SNIPPET="export PROMPT_COMMAND='history -a' && export HISTFILE=/commandhistory/.bash_history" \
    && mkdir /commandhistory \
    && touch /commandhistory/.bash_history \
    && chown -R "${USER}" /commandhistory \
    && echo "$SNIPPET" >> "/home/${USER}/.bashrc"

USER $USER

ARG RUST_TOOLCHAIN=1.99.1
ARG GUEST_RUST_TOOLCHAIN=1.94.1
ARG TARGETARCH

# Install rust
RUN case "${TARGETARCH}" in \
        amd64) RUST_ARCH=x86_64 ;; \
        arm64) RUST_ARCH=aarch64 ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
    && rustup default ${RUST_TOOLCHAIN} \
    && rustup target add ${RUST_ARCH}-unknown-linux-gnu ${RUST_ARCH}-unknown-linux-musl --toolchain ${RUST_TOOLCHAIN} \
    && rustup toolchain install ${GUEST_RUST_TOOLCHAIN} --component clippy,rust-src --target ${RUST_ARCH}-unknown-none \
    && rustup toolchain add nightly-2026-09-22 \
    && cargo install just \
    && cargo install cross --locked --version 0.2.5
