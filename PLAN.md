# Piano `GogCheck` (Windows / .NET 10)

## Architettura confermata

| Aspetto | Script Bash (`gogcheck`) | App Windows (`GogCheck.Core` + `GogCheck.Wpf`) |
| --- | --- | --- |
| Verifica firma | Script legacy (usa dipendenze esterne Linux/POSIX) | **Solo `WinVerifyTrust` nativo Windows** (`wintrust.dll` + `crypt32.dll`), fail-closed, nessun bundle CA |
| Identità firmatario | Controllo stringa sulla prima riga `Subject:` | Parsing X.500 `O=` (`2.5.4.10`) con confronto esatto normalizzato sui nomi organizzazione GOG noti |
| Verifica `.bin` | `tac` + `grep` + `md5sum` | Scanner inverso in streaming per `#GOGCRCSTRING` + `System.Security.Cryptography.MD5` |
| Estrazione Inno / RAR | `innoextract` + `unrar`/`unar` + `file` | Da integrare nella Fase 2 (`innoextract.exe`, opzionale `unrar.exe`) |
| Ordine scansione | Sequenziale (`sort -z`) | Sequenziale di default (`MaxDegreeOfParallelism = 1`, ordinamento deterministico) |
| Distribuzione | Script + dipendenze shell | ZIP framework-dependent AnyCPU (richiede Windows 10/11 + .NET 10 Desktop Runtime) |

> **Nota:** lo script Bash `gogcheck` resta nel repository come riferimento/oracle per il confronto dei risultati e per l'uso da scripting. La versione Windows non richiede Git Bash, Cygwin, WSL, `curl`, `perl`, `tac`, `md5sum`, `file` né file PEM/bundle CA.

---

## Stato delle fasi

### Fase 0 — Gate di fattibilità (completata — commit `db8d256`)
- Test su 5 casi reali con `phase0/verify-wintrust.ps1`:
  1. `setup_pinball_spire_1.02.04_release_(64bit)_(85945).exe` → `0x00000000 (ERROR_SUCCESS)`, `OK_GOG` (timestamp Authenticode `2025-10-21 02:34:31 UTC`).
  2. `setup_pinball_spire_..._1byte.exe` → `0x80096010 (TRUST_E_BAD_DIGEST)`, `SIGNATURE_INVALID`.
  3. `setup_beneath_a_steel_sky_1.0_(20270).exe` → `0x00000000 (ERROR_SUCCESS)`, `OK_GOG` (timestamp Authenticode `2018-04-25 08:06:49 UTC`).
  4. `setup_beneath_a_steel_sky_..._1byte.exe` → `0x80096010 (TRUST_E_BAD_DIGEST)`, `SIGNATURE_INVALID`.
  5. `msedge.exe` → `0x00000000 (ERROR_SUCCESS)`, `VALID_NON_GOG` (timestamp RFC 3161 `2026-12-20 20:26:41 UTC`).
- Rimossa la gestione manuale del bundle CA e il relativo script.

### Fase 1 — `GogCheck.Core` + CLI + test xUnit (completata e verificata)
- Compilazione pulita con .NET SDK `10.0.405` (`0 avvisi, 0 errori`, `TreatWarningsAsErrors=true`, `System.Security.Cryptography.Pkcs` aggiornato a `11.0.1`).
- Suite xUnit: **58/58 test superati**.
- Smoke test `GogCheck.Cli` su file reali:
  - `setup_pinball_spire_1.02.04_release_(64bit)_(85945).exe` → `ValidGog` (`0x00000000`), `GOG  sp. z o.o`, `2025-10-21 02:34:31 UTC`.
  - `setup_beneath_a_steel_sky_1.0_(20270).exe` → `ValidGog` (`0x00000000`), `GOG Sp. z o.o.`, `2018-04-25 08:06:49 UTC`.
  - `msedge.exe` → `ValidNonGog` (`0x00000000`), `Microsoft Corporation`, exit code `1`.
- Solution `GogCheck.sln` con tre progetti `net10.0`:
  - `src/GogCheck.Core`:
    - `WinVerifyTrustVerifier` (`wintrust.dll` + `crypt32.dll`, `CMSG_ENCODED_MESSAGE`, timestamp Authenticode / RFC 3161 / SignerInfo, classificazione fail-closed: solo `ERROR_SUCCESS` con organizzazione GOG è `ValidGog`; offline/revoca incompleta → `IncompleteVerification`).
    - `GogSignerMatcher` (parsing X.500 `2.5.4.10`, confronto esatto normalizzato su `GOG Sp. z o.o.`, `GOG sp. z o.o`, `GOG Limited`, fail-closed su DN ambigui/non parsabili o spoofing in `CN`/`OU`).
    - `BinChecksumVerifier` (ricerca inversa in streaming di `#GOGCRCSTRING` con overlap tra chunk, mappatura per numero parte `-N.bin`, estensione `.exe` case-insensitive, gestione `-B`, errori lettura MD5, conteggio/file inattesi, dati malformati).
    - `FileDiscovery` + `GogCheckRunner` (scansione sequenziale `MaxDegreeOfParallelism = 1`).
  - `src/GogCheck.Cli`: CLI minima (`-s`, `-b`, `-B`, `-f`, `-r`, `-c`/`-1`, `-h`, `--`) per provare `GogCheck.Core`.
  - `tests/GogCheck.Core.Tests`: test xUnit inclusi i casi di regressione di `a203355` (issue #21 anti-spoofing, mappatura per numero parte `.bin`, `.EXE` maiuscolo, `-B`, errori lettura MD5, chunk boundary `#GOGCRCSTRING`, classificazione fail-closed offline).
- Fuori ambito in Fase 1: WPF e `innoextract`.

### Fase 2 — `innoextract` / RAR opzionale (completata e verificata)
- `src/GogCheck.Core/RarDetector.cs`: rilevamento RAR4/RAR5 tramite magic bytes senza dipendere dal comando `file`.
- `src/GogCheck.Core/InnoSetupVerifier.cs`: probe (`--info`), listing (`--list-sizes --list-checksums --silent`), parsing checksum `SHA-1`/`MD5`, fail su stdout vuoto o conteggi discordanti (parità con `a203355`), test-extract opzionale (`--test`, con `--gog` solo se `unrar`/`unar` presente e abilitato), `unrarDirectory` iniettato nel solo `PATH` del processo figlio.
- `src/GogCheck.Core/GogCheckRunner.cs` e `src/GogCheck.Cli/Program.cs`: aggiunte opzioni `-i`, `-I`, `-R`, `--innoextract PATH`, `--unrar-dir PATH` (se non viene passato alcun flag di controllo, la CLI esegue tutti e 3 i controlli).
- `tests/GogCheck.Core.Tests/InnoSetupVerifierTests.cs`: **70/70 test xUnit superati** (`0 avvisi, 0 errori`).
- Smoke test reali con `innoextract 1.9`:
  - `setup_beneath_a_steel_sky_1.0_(20270).exe` → `145 files (112.87 MiB), 145 checksums (105 SHA-1, 40 MD5)`, `Extraction successful.` (exit code `0`).
  - `setup_the_elder_scrolls_iv_oblivion_goty_1.2.0416_gog_v4_(95015).exe` → `505 files (5704.78 MiB), 505 checksums (259 SHA-1, 246 MD5)`, `Extraction successful.` (exit code `0`, 33 s).

### Fase 3 — `GogCheck.Wpf` e rilascio (completata e verificata)
- `src/GogCheck.Core`:
  - `CancellationToken` propagato a `GogCheckRunner`, `BinChecksumVerifier` (MD5 incrementale a chunk) e `InnoSetupVerifier` / `DefaultProcessRunner` (`process.Kill(entireProcessTree: true)`).
  - `ResultExporter` per export `TXT`, `CSV` (RFC 4180) e `JSON` (`System.Text.Json`) con test xUnit in `tests/GogCheck.Core.Tests/ResultExporterTests.cs`.
- `src/GogCheck.Wpf`: app WPF MVVM (`net10.0-windows`, `ThemeMode="System"`, `INotifyPropertyChanged`/`RelayCommand` interni senza NuGet aggiuntivi, drag-and-drop, `DataGrid`, pannello dettagli, pulsante **Stop**, export `TXT`/`CSV`/`JSON`).
- Nessun controllo custom del runtime .NET (gestito dall'apphost generato da `dotnet publish`).
- Documentazione aggiornata nel `README.md` con tabella differenze e mappatura opzioni (`-s`, `-b`/`-B`, `-i`/`-I`, `-f`, `-r`, `-R`).
