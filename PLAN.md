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

### Fase 2 — `innoextract` / RAR opzionale (da fare)
- Integrazione di `innoextract.exe` per probe, listing size/checksum e test-extract.
- Rilevamento archivi RAR senza dipendere dal comando `file`, supporto opzionale a `unrar.exe`.
- Test xUnit sui parser output di `innoextract`.

### Fase 3 — `GogCheck.Wpf` e rilascio (da fare)
- App WPF MVVM su .NET 10 (`DataGrid`, export TXT/CSV/JSON, scansione sequenziale di default).
- Nessun controllo runtime custom (gestito dall'apphost .NET).
- Pubblicazione ZIP framework-dependent `AnyCPU` e sezione dedicata nel `README.md` con le differenze rispetto allo script Bash (inclusa la mappatura opzioni `-s`, `-b`/`-B`, `-i`/`-I`, `-f`, `-r`, `-R`).
