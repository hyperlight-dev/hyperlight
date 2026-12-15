 
# Getting Started with Hyperlight

This guide covers everything you need to start using Hyperlight in your own project.

## Prerequisites to run Hyperlight

These are the minimum requirements to use Hyperlight as a library in your own project.

- **A supported hypervisor:**
  - Linux: [KVM](https://help.ubuntu.com/community/KVM/Installation) or Microsoft Hypervisor (MSHV)
  - Windows: [Windows Hypervisor Platform](https://docs.microsoft.com/en-us/virtualization/api/#windows-hypervisor-platform) (WHP)
- **[Rust](https://www.rust-lang.org/tools/install)**, installed via `rustup`.
- **Platform build tools** (provides the C linker required by Rust):
  - Ubuntu/Debian: `sudo apt install build-essential`
  - Azure Linux: `sudo dnf install build-essential`
  - Windows: Visual Studio Build Tools with the C++ workload and the Windows SDK. `rustup` prompts you to install them if missing.

### Building guest binaries

If you're writing Hyperlight guest programs (not just using the host library), you'll also need:

- **Clang/LLVM** (see [platform-specific instructions](#platform-specific-setup) below)
- **[cargo-hyperlight](https://github.com/hyperlight-dev/cargo-hyperlight)** - install via `cargo install --locked cargo-hyperlight`

## Platform-specific setup

### Windows

Requires Windows 11 Pro/Enterprise/Education or Windows Server 2025 or later.

1. Enable the Windows Hypervisor Platform (requires a reboot):

    ```powershell
    Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart
    ```

2. If building guest binaries, install Clang/LLVM via the Visual Studio installer (installed by `rustup`):

    ```powershell
    $vsPath = & "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe" -property installationPath
    & "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vs_installer.exe" modify `
        --installPath $vsPath `
        --add Microsoft.VisualStudio.Component.VC.Llvm.Clang `
        --quiet --norestart
    ```

### Ubuntu / Debian

1. Install build tools:

    ```sh
    sudo apt install build-essential
    ```

2. Ensure KVM is available and your user has access:

    ```sh
    ls -l /dev/kvm
    # If needed, add yourself to the kvm group:
    sudo usermod -aG kvm $USER
    ```

    For more details, see the [KVM installation guide](https://help.ubuntu.com/community/KVM/Installation).

3. If building guest binaries, install LLVM/Clang:

    ```sh
    wget https://apt.llvm.org/llvm.sh
    chmod +x llvm.sh
    sudo ./llvm.sh 23
    ```

    The LLVM binaries are installed to `/usr/lib/llvm-23/bin/`. You may want to add this to your PATH:

    ```sh
    echo 'export PATH=/usr/lib/llvm-23/bin:$PATH' >> ~/.bashrc
    source ~/.bashrc
    ```

### Azure Linux

1. Install build tools:

    ```sh
    sudo dnf install build-essential
    ```

2. Ensure mshv is available (`/dev/mshv`).

3. If building guest binaries, install clang:

```bash
        LLVM_VERSION="23.1.7"  
        # x86_64 
        case "$(uname -m)" in
        x86_64) LLVM_ARCH=X64; LLVM_SHA256="18d3b71c62d87d2593e10fb8043b2c7484f3467fd2628c0055ff4629bfe48d78" ;;
        aarch64) LLVM_ARCH=ARM64; LLVM_SHA256="66cef051e42dd9b131130495079886549a51c6c03766636a7ec3d505c04ff153" ;;
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
        esac
        
        LLVM_PREFIX=/opt/llvm
        export LIBCLANG_PATH="$LLVM_PREFIX/lib"
        LLVM_TEMP=$(mktemp -d)
        LLVM_ARCHIVE="LLVM-${LLVM_VERSION}-Linux-${LLVM_ARCH}.tar.xz"
        LLVM_URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-${LLVM_VERSION}/${LLVM_ARCHIVE}"
        curl --proto '=https' --tlsv1.2 --retry 10 --retry-connrefused --location --silent --show-error --fail \
        "$LLVM_URL" -o "$LLVM_TEMP/llvm.tar.xz"
        echo "$LLVM_SHA256  $LLVM_TEMP/llvm.tar.xz" | sha256sum --check --strict
        sudo mkdir -p "$LLVM_PREFIX"
        sudo tar -xJf "$LLVM_TEMP/llvm.tar.xz" -C "$LLVM_PREFIX" --strip-components=1
        
        for tool in clang clang++ clang-format clang-tidy clangd ld.lld lld llvm-ar llvm-config llvm-objcopy llvm-objdump llvm-readelf; do
        sudo ln -sfn "$LLVM_PREFIX/bin/$tool" "/usr/local/bin/$tool"
        if [[ "$tool" != lld ]]; then
            "$LLVM_PREFIX/bin/$tool" --version
        fi
        done  
        rm -rf "$LLVM_TEMP
   ```
            

### WSL2

Follow the Ubuntu/Debian instructions above inside your WSL2 instance. WSL2 uses KVM.
See [install WSL](https://learn.microsoft.com/en-us/windows/wsl/install) for setup instructions.

## Quick start

The easiest way to get started is to use the `cargo hyperlight new` command. This creates a ready-to-build project with both a host application and a guest binary:

```sh
cargo install --locked cargo-hyperlight
cargo hyperlight new my-project
```

Build and run:

```sh
cd my-project/guest && cargo hyperlight build
cd ../host && cargo run
```

You should see:

```text
Hello, World! Today is Monday.
2 + 3 = 5
count = 1
count = 2
count = 3
count after restore = 1
```

> **Note:** If you modify the guest code, remember to rebuild it with `cargo hyperlight build` before running the host again. The host loads the guest binary from disk, so changes won't take effect until the guest is recompiled.

## Troubleshooting

If you get `Error: NoHypervisorFound`, check that your hypervisor device exists and is accessible:

**Linux:**

```sh
ls -l /dev/kvm
ls -l /dev/mshv
```

Verify your user is in the owning group with `groups`. If not, add yourself (e.g., `sudo usermod -aG kvm $USER`) and log out/in.

**Windows** (Admin PowerShell):

```powershell
Get-WindowsOptionalFeature -Online | Where-Object {$_.FeatureName -match 'Hyper-V|HypervisorPlatform|VirtualMachinePlatform'} | Format-Table
```

For additional debugging tips, see [How to build a Hyperlight guest binary](./how-to-build-a-hyperlight-guest-binary.md).

## Or use a codespace

Skip all setup and use a preconfigured environment:

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/hyperlight-dev/hyperlight)
