---
lang: en
alt_url: /th/download
title: Download
---

# Download Isurus

[Get the latest release on GitHub](https://github.com/benthica/isurus/releases/latest) or [try the browser playground](./playground). Choose the archive for your system from **Assets**.

| System | Archive |
| --- | --- |
| Windows x64 | `isurus-windows-x86_64.zip` |
| macOS Apple silicon | `isurus-macos-arm64.tar.gz` |
| macOS Intel | `isurus-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `isurus-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `isurus-linux-arm64.tar.gz` |

Compare the archive's SHA-256 digest with the matching entry in **SHA256SUMS**. Use `Get-FileHash` in PowerShell, `shasum -a 256` on macOS or `sha256sum` on Linux.

Extract the archive and add the directory containing `isurus` or `isurus.exe` to your PATH. Open a fresh terminal in the extracted folder.

```sh
isurus --version
isurus check hello.isr
isurus run hello.isr
```

**Native builds** need a C compiler. Install GCC or Clang on Linux, Xcode Command Line Tools on macOS, or Clang or Zig on Windows. Set `CC` to select a compiler executable. The runtime is included in Isurus.

## One-line installers

The [`benthica/setup-isurus`](https://github.com/benthica/setup-isurus) scripts install the latest release (3.3.0 at the time of writing) and check the download against its published SHA-256 checksum.

macOS and Linux (installs to `~/.local/bin`; add it to your PATH if it isn't there):

```sh
curl -fsSL https://raw.githubusercontent.com/benthica/setup-isurus/main/install.sh | sh
```

Windows x64, in PowerShell (installs to `%LOCALAPPDATA%\Programs\isurus` and adds it to your user PATH):

```powershell
irm https://raw.githubusercontent.com/benthica/setup-isurus/main/install.ps1 | iex
```

## Build from source with Cargo

Isurus is not published on crates.io. With Rust and Git installed, build the 3.3.0 tag from GitHub:

```sh
cargo install --locked --git https://github.com/benthica/isurus --tag v3.3.0 isurus
```

## GitHub Actions

Pin the action to this commit. The `v1` tag is older and cannot install 3.3.0.

```yaml
- uses: benthica/setup-isurus@2e74ff0d5298aa0c33d4b4d3bab0555cb6389bef
  with:
    version: v3.3.0
```

## Homebrew and Scoop

The [Homebrew tap](https://github.com/benthica/homebrew-tap) works on macOS and Linux:

```sh
brew install benthica/tap/isurus
```

The [Scoop bucket](https://github.com/benthica/scoop-bucket) works on Windows x64:

```powershell
scoop bucket add benthica https://github.com/benthica/scoop-bucket
scoop install isurus
```

Neither installs a C compiler.

## WinGet on Windows x64

Isurus is not in the WinGet catalog yet, so `winget install` does not find it. The `3.3.0` manifest lives under `packaging/winget/3.3.0/` and is validated in CI.

## Visual Studio Code

Download the [Isurus extension](https://github.com/benthica/isurus/releases/download/v3.3.0/isurus-lang-3.3.0.vsix) and compare its digest with the [VSIX checksum](https://github.com/benthica/isurus/releases/download/v3.3.0/isurus-lang-3.3.0.vsix.sha256). From the download directory, run the following command or select **Extensions → Install from VSIX** in VS Code.

```sh
code --install-extension isurus-lang-3.3.0.vsix
```

Open a `.isr` file for highlighting and snippets. Install the compiler separately for diagnostics, hover, F12 and formatting. In a trusted workspace, set `isurus.executablePath` to the absolute executable path if Isurus is outside PATH. Run **Isurus: Restart Language Server**, then try **Isurus: Check Current File** or **Isurus: Audit Current File**.

[Create your first project](./getting-started)
