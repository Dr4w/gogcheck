using System.Globalization;
using GogCheck.Core;

var checkSignatures = false;
var checkBinaries = false;
var disableBinChecksum = false;
var checkInnoSetup = false;
var disableInnoExtracting = false;
var enableRarExtraction = true;
string? innoExtractPath = null;
string? unrarDirectory = null;
var allExecutables = false;
var recursive = false;
var compact = false;
var inputs = new List<string>();
var endOfOptions = false;

for (var i = 0; i < args.Length; i++)
{
    var arg = args[i];
    if (!endOfOptions && arg == "--")
    {
        endOfOptions = true;
        continue;
    }

    if (!endOfOptions && (arg is "-h" or "--help"))
    {
        PrintUsage();
        return 0;
    }

    if (!endOfOptions && arg == "--innoextract" && i + 1 < args.Length)
    {
        innoExtractPath = args[++i];
        continue;
    }

    if (!endOfOptions && arg == "--unrar-dir" && i + 1 < args.Length)
    {
        unrarDirectory = args[++i];
        continue;
    }

    if (!endOfOptions && arg.StartsWith('-') && arg.Length > 1)
    {
        foreach (var ch in arg[1..])
        {
            switch (ch)
            {
                case 's': checkSignatures = true; break;
                case 'b': checkBinaries = true; break;
                case 'B': checkBinaries = true; disableBinChecksum = true; break;
                case 'i': checkInnoSetup = true; break;
                case 'I': checkInnoSetup = true; disableInnoExtracting = true; break;
                case 'R': enableRarExtraction = false; break;
                case 'f':
                case 'F': allExecutables = true; break;
                case 'r': recursive = true; break;
                case 'c':
                case '1': compact = true; break;
                default:
                    Console.Error.WriteLine($"Invalid option: '-{ch}'");
                    PrintUsage();
                    return 1;
            }
        }

        continue;
    }

    inputs.Add(arg);
}

if (inputs.Count == 0)
{
    inputs.Add(".");
}

if (!checkSignatures && !checkBinaries && !checkInnoSetup)
{
    checkSignatures = true;
    checkBinaries = true;
    checkInnoSetup = true;
}

var options = new ScanOptions
{
    CheckSignatures = checkSignatures,
    CheckBinaries = checkBinaries,
    DisableBinChecksumCalculation = disableBinChecksum,
    CheckInnoSetup = checkInnoSetup,
    DisableInnoExtracting = disableInnoExtracting,
    EnableRarExtraction = enableRarExtraction,
    InnoExtractPath = innoExtractPath,
    UnrarDirectory = unrarDirectory,
    AllExecutables = allExecutables,
    Recursive = recursive,
    MaxDegreeOfParallelism = 1
};

var runner = new GogCheckRunner();
var errors = new List<string>();
var rarFiles = new List<string>();

var result = runner.Scan(inputs, options, (index, fileResult) =>
{
    if (compact)
    {
        Console.WriteLine($"[{index}] {fileResult.FilePath} {(fileResult.IsOk ? "OK" : "Error")}");
    }
    else
    {
        Console.WriteLine($"[{index}] {fileResult.FilePath}");
        if (fileResult.Signature is { } sig)
        {
            Console.WriteLine($"  Signature: {sig.Status} (0x{sig.HResult:X8} {sig.HResultName})");
            if (sig.SignerOrganization is not null)
            {
                Console.WriteLine($"  Organization: {sig.SignerOrganization} (GOG={sig.IsGogSigner})");
            }
            else if (sig.SignerSubject is not null)
            {
                Console.WriteLine($"  Subject: {sig.SignerSubject} (GOG={sig.IsGogSigner})");
            }

            if (sig.TimestampUtc is { } ts)
            {
                Console.WriteLine($"  Timestamp: {ts:yyyy-MM-dd HH:mm:ss} UTC ({sig.TimestampKind})");
            }

            if (sig.ErrorMessage is not null)
            {
                Console.WriteLine($"  Error: {sig.ErrorMessage}");
            }
        }

        if (fileResult.Binaries is { } bin)
        {
            Console.WriteLine($"  Binaries: {bin.Status} (expected={bin.ExpectedCount}, found={bin.FoundCount})");
            foreach (var f in bin.Files)
            {
                var detail = f.Status switch
                {
                    BinFileStatus.Ok => $"OK ({f.ActualMd5})",
                    BinFileStatus.FoundSkipped => "Found (checksum skipped)",
                    BinFileStatus.Mismatch => $"MISMATCH (actual={f.ActualMd5}, expected={f.ExpectedMd5})",
                    BinFileStatus.ReadError => $"READ ERROR ({f.ErrorMessage})",
                    _ => "Unexpected"
                };
                Console.WriteLine($"    {f.FileName}: {detail}");
            }

            if (bin.ErrorMessage is not null)
            {
                Console.WriteLine($"  Bin error: {bin.ErrorMessage}");
            }
        }

        if (fileResult.InnoSetup is { } inno)
        {
            Console.WriteLine($"  InnoSetup: {inno.Status}");
            if (inno.Summary is { } s)
            {
                var mib = (s.TotalBytes / 1048576.0).ToString("F2", CultureInfo.InvariantCulture);
                Console.WriteLine($"    {s.FileCount} files ({mib} MiB), {s.ChecksumCount} checksums ({s.Sha1Count} SHA-1, {s.Md5Count} MD5)");
            }

            if (inno.IsRarArchive)
            {
                Console.WriteLine(inno.RarExtractionEnabled
                    ? "    RAR format detected (RAR extraction enabled)."
                    : "    RAR format detected (RAR extraction disabled).");
            }

            if (inno.ExtractionAttempted && inno.IsOk)
            {
                Console.WriteLine("    Extraction successful.");
            }

            if (inno.ErrorMessage is not null)
            {
                Console.WriteLine($"    Inno error: {inno.ErrorMessage}");
            }
        }

        Console.WriteLine();
    }

    if (fileResult.InnoSetup?.IsRarArchive == true)
    {
        rarFiles.Add(fileResult.FilePath);
    }

    if (!fileResult.IsOk)
    {
        foreach (var reason in fileResult.ErrorReasons)
        {
            errors.Add($"[{index}] {fileResult.FilePath} ({reason})");
        }
    }
});

if (result.CheckedCount == 0)
{
    Console.Error.WriteLine("No matching .exe files found.");
    return 1;
}

if (compact)
{
    Console.WriteLine();
}

Console.WriteLine($"{result.CheckedCount} {(result.CheckedCount == 1 ? "file" : "files")} checked, {result.ErrorCount} {(result.ErrorCount == 1 ? "error" : "errors")}");

if (rarFiles.Count > 0)
{
    Console.WriteLine();
    Console.WriteLine(enableRarExtraction ? "Files with RAR archive .bin files:" : "Files with (untested) RAR archive .bin files:");
    foreach (var rf in rarFiles)
    {
        Console.WriteLine(rf);
    }
}

if (errors.Count > 0)
{
    Console.WriteLine();
    Console.WriteLine("Files that produced errors:");
    foreach (var e in errors)
    {
        Console.WriteLine(e);
    }
}

return result.IsOk ? 0 : 1;

static void PrintUsage()
{
    Console.WriteLine("""
        Usage: GogCheck.Cli [options] [file/directory ...]

        CLI runner for GogCheck.Core (WinVerifyTrust + .bin MD5 + innoextract).
        If no files or directories are specified, the current directory is used.
        If neither -s, -b/-B, nor -i/-I is specified, all three checks are run.

        Options:
          -s                 Enable digital signature check (WinVerifyTrust, fail-closed, exact GOG O= check)
          -b                 Enable .bin MD5 checksum check
          -B                 Same as -b, but skip MD5 calculation
          -i                 Enable Inno Setup check (innoextract)
          -I                 Same as -i, but skip test-extracting
          -R                 Disable RAR test-extracting (--gog)
          --innoextract PATH Path to innoextract executable
          --unrar-dir PATH   Directory containing unrar/unar executable
          -f                 Check all .exe files (not just setup_*.exe and patch_*.exe)
          -r                 Traverse directories recursively
          -c, -1             Compact output
          -h                 Display this help
          --                 Treat all remaining arguments as files/directories
        """);
}
