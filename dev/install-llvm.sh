#!/usr/bin/env bash
set -euo pipefail

LLVM_VERSION="23.1.7"
LLVM_PREFIX=/opt/llvm

case "$(uname -m)" in
    x86_64)
        LLVM_ARCH=X64
        LLVM_SHA256="18d3b71c62d87d2593e10fb8043b2c7484f3467fd2628c0055ff4629bfe48d78"
        ;;
    aarch64)
        LLVM_ARCH=ARM64
        LLVM_SHA256="66cef051e42dd9b131130495079886549a51c6c03766636a7ec3d505c04ff153"
        ;;
    *)
        echo "error: LLVM binaries support only x86_64 and aarch64" >&2
        exit 1
        ;;
esac

LLVM_TEMP=$(mktemp -d)
trap 'rm -rf -- "$LLVM_TEMP"' EXIT

LLVM_ARCHIVE="LLVM-${LLVM_VERSION}-Linux-${LLVM_ARCH}.tar.xz"
LLVM_URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-${LLVM_VERSION}/${LLVM_ARCHIVE}"
curl --proto '=https' --tlsv1.2 --retry 10 --retry-connrefused --location --silent --show-error --fail \
    "$LLVM_URL" -o "$LLVM_TEMP/llvm.tar.xz"
echo "$LLVM_SHA256  $LLVM_TEMP/llvm.tar.xz" | sha256sum --check --strict

sudo mkdir -p "$LLVM_PREFIX" /usr/local/bin
sudo tar -xJf "$LLVM_TEMP/llvm.tar.xz" -C "$LLVM_PREFIX" --strip-components=1

for tool in clang clang++ clang-format clang-tidy clangd ld.lld lld llvm-ar llvm-config llvm-objcopy llvm-objdump llvm-readelf; do
    sudo ln -sfn "$LLVM_PREFIX/bin/$tool" "/usr/local/bin/$tool"
done

printf 'LLVM %s installed in %s\n' "$LLVM_VERSION" "$LLVM_PREFIX"
