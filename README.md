# GOGCheck

A **Windows (.NET 10) desktop application** (`GogCheck.Wpf`) and reusable library (`GogCheck.Core`) for verifying GOG offline installer collections — checking native digital signatures, `.bin` MD5 checksums, and optional Inno Setup / RAR archive integrity — alongside the original cross-platform Bash script (`gogcheck`) kept as a reference oracle.

## Table of Contents
- [GogCheck.Wpf (Windows Desktop App)](#gogcheckwpf-windows-desktop-app)
  - [Requirements](#requirements)
  - [Features & Options](#features--options)
  - [Differences vs. the Bash Script](#differences-vs-the-bash-script)
  - [Building & Testing from Source](#building--testing-from-source)
- [Original Bash Script (`gogcheck`)](#original-bash-script-gogcheck)
  - [Usage & Options](#usage--options)
  - [Modify Script Variables](#modify-script-variables)
  - [`makecertfile`](#makecertfile)
  - [Running the Bash Script on Windows](#running-the-bash-script-on-windows)
  - [Advanced Workflows](#advanced-workflows)
- [Q&A](#qa)

---

## GogCheck.Wpf (Windows Desktop App)

Download the latest framework-dependent ZIP from the [**Releases**](https://github.com/Dr4w/gogcheck/releases) page, extract it, and launch `GogCheck.Wpf.exe`.

### Requirements
- **Windows 10/11**
- **[.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0)**
- **`innoextract.exe` 1.9** (zlib license) is bundled inside `tools\innoextract.exe` (lookup order: bundled copy → `PATH`).
- **Optional external tool**:
  - [`unrar.exe`](https://www.rarlab.com/rar_add.htm) (to let `innoextract` test RAR archives; configured under **Advanced** and saved automatically in `%AppData%\GogCheck\settings.json` along with UI options)

### Features & Options
- **Native signature verification** via Windows `WinVerifyTrust` (`wintrust.dll` + `crypt32.dll`), fail-closed, with no `osslsigncode` or CA bundle required.
- **Drag-and-drop** support for individual `.exe` files or folders.
- **Immediate cancellation** via the **Stop** button (`CancellationToken` propagated through 1 MiB chunked MD5 reads and `process.Kill(entireProcessTree: true)` on `innoextract.exe`).
- **Results `DataGrid`**, detailed inspection panel, and export to **`TXT`**, **`CSV`** (RFC 4180), and **`JSON`**.
- **System theme support** (`ThemeMode="System"`, following Windows Light/Dark mode).

Mapping to the original CLI flags:
- `-s` → **Signature (WinVerifyTrust)**
- `-b` / `-B` → **.bin MD5** / **Skip .bin MD5 (-B)**
- `-i` / `-I` → **Inno Setup (-i)** / **Skip extract (-I)**
- `-R` → **RAR extract (`--gog`)** (unchecked = disabled)
- `-f` → **All `.exe` (-f)**
- `-r` → **Recursive (-r)**

### Differences vs. the Bash Script

| Aspect | `GogCheck.Wpf` / `GogCheck.Core` | Bash script (`gogcheck`) |
| --- | --- | --- |
| Signature check | **Native Windows `WinVerifyTrust`** (`wintrust.dll` + `crypt32.dll`), fail-closed, no CA bundle | `osslsigncode` + `certfile` / `makecertfile` |
| Signer identity | X.500 `O=` (`2.5.4.10`) parsing with normalized exact match (`GOG Sp. z o.o.`, `GOG sp. z o.o`, `GOG Limited`) | First `Subject:` line |
| Shell / Dependencies | No POSIX shell; only optional `innoextract.exe` / `unrar.exe` for Inno/RAR checks | Git Bash / Cygwin / WSL + `tac`, `md5sum`, `file`, `curl`, `perl` |
| Execution order | Sequential by default (`MaxDegreeOfParallelism = 1`) | Sequential (`sort -z`) |
| Cancellation | **Stop** button (`CancellationToken` → MD5 + kills `innoextract`) | `Ctrl+C` (`SIGINT`) |
| Output | `DataGrid` + details panel + `TXT` / `CSV` / `JSON` export | ANSI terminal text, `-c` / `-1` / `-S` |
| Theme | `ThemeMode="System"` (Windows Light/Dark) | Terminal |
| Distribution | Framework-dependent ZIP (`AnyCPU`), `.NET 10 Desktop Runtime` | Script + external dependencies |

### Building & Testing from Source

```powershell
# Run the unit test suite (GogCheck.Core.Tests)
dotnet test GogCheck.sln --nologo

# Build the solution in Release mode
dotnet build GogCheck.sln -c Release --nologo

# Publish the framework-dependent WPF app
dotnet publish src/GogCheck.Wpf/GogCheck.Wpf.csproj -c Release -o publish/GogCheck.Wpf --no-self-contained --nologo
```

---

## Original Bash Script (`gogcheck`)

The original Bash script (`gogcheck` and `makecertfile`) is kept in the repository as a reference oracle for scripting and parity testing.

### Usage & Options
Usage: `gogcheck [options] [file/directory ...]`  
Accepts multiple `.exe` files and directories as arguments. If no files or directories are specified, the current directory is used. If neither `-s`, `-b`/`-B`, nor `-i`/`-I` is specified, all checks are run.

```
  -b  Enable bin files check
  -B  Same as -b, but disable checksum calculation
  -c  Compact mode: all output but filenames and results is suppressed
  -1  Same as -c
  -C  Disable colors
  -f  Force checks on all exe files (not just setup_*.exe and patch_*.exe)
  -h  Display this help
  -i  Enable Inno Setup check
  -I  Same as -i, but disable test-extracting
  -r  Traverse directories recursively
  -R  Disable RAR test-extracting
  -s  Enable exe digital signature verification
  -S  Silent mode: all output is suppressed; only the 1st exe file is checked
      (Used for exit code checks)
  --  Anything following this is considered a file/directory
```

The script runs 3 functions in order:
1. `sigcheck`: checks `.exe` files for valid digital signatures.
2. `bincheck`: checks if `.bin` files' checksums (embedded in the `.exe`) are valid.
3. `innocheck`: test-extracts game files from both `.exe` and `.bin` files and verifies their checksums.

Required programs:
- [osslsigncode](https://github.com/mtrojnar/osslsigncode)
- [innoextract](https://github.com/dscharrer/innoextract) (at least version 1.5 for RAR support)

Optional:
- [unrar](https://www.rarlab.com/rar_add.htm) to let `innoextract` test RAR archives

### Modify Script Variables
To specify a Certificate Authority (CA) file (see [`makecertfile`](#makecertfile)) or override default program names, edit the `USER VARIABLES` section or pass them as command-line prefixes:

```bash
certfile=/etc/ssl/certs/ca-certificates.crt osslsigncode_binary=/usr/local/bin/osslsc_2.7 innoextract_binary=inno_1.9 unrar_directory=~/bin gogcheck ...
```

### `makecertfile`
New GOG installers may be signed by certificates missing from your local CA bundle, causing `unable to get local issuer certificate` / `PKCS7_verify error` in `osslsigncode`.  
`makecertfile` downloads Mozilla's certificate list and runs `mk-ca-bundle.pl` from the cURL GitHub repository to generate an updated CA bundle:

```bash
makecertfile OUTPUT_FILENAME
```

Required: [cURL](https://github.com/curl/curl), [Perl](https://github.com/Perl/perl5). Optional: `sha256sum` to verify `mk-ca-bundle.pl`'s integrity.

### Running the Bash Script on Windows
The Bash script works with [Cygwin](https://www.cygwin.com), [Git Bash](https://gitforwindows.org), or [WSL](https://docs.microsoft.com/en-us/windows/wsl):

```bash
sudo apt install osslsigncode innoextract unrar curl perl coreutils
chmod +x gogcheck makecertfile
```

### Advanced Workflows

**Quick Security Audit** (signatures only, skips `.bin` checksums and extraction):
```bash
./gogcheck -s -c /path/to/installers/*
```

**Multi-Threaded Scanning** (recommended on SSDs only):
```bash
find /path/to/installers -maxdepth 1 -type f -iname 'setup_*.exe' -print0 \
  | xargs -0 -r -P 8 -n 1 ./gogcheck -c
```

---

## Q&A

**What does it mean if `sigcheck`'s output goes green?**  
It means the string is known to the Bash script's pre-made list of known-legit strings. It is purely for visual convenience and does not affect `osslsigncode`'s verification result.

**Is RAR support required?**  
Because `innoextract` does not know checksums for files stored inside RAR `.bin` files (unlike Inno Setup `.bin` files), the full verification chain breaks at the final stage. You can still let `innoextract` use `unrar`/`unar` to check for regular CRC errors.

---
Upstream Bash script: [hippie68/gogcheck](https://github.com/hippie68/gogcheck)
