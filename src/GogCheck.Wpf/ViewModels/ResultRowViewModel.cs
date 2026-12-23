using System.Globalization;
using System.IO;
using System.Text;
using GogCheck.Core;

namespace GogCheck.Wpf.ViewModels;

public sealed class ResultRowViewModel
{
    public ResultRowViewModel(int index, FileCheckResult result)
    {
        Index = index;
        Result = result;
        FileName = Path.GetFileName(result.FilePath);
        FilePath = result.FilePath;
        Overall = result.IsOk ? "OK" : "Error";
        SignatureText = result.Signature?.Status.ToString() ?? "—";
        Organization = result.Signature?.SignerOrganization ?? result.Signature?.SignerSubject ?? "—";
        TimestampText = result.Signature?.TimestampUtc?.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture) ?? "—";
        BinariesText = result.Binaries is { } b
            ? $"{b.Status} ({b.FoundCount}/{b.ExpectedCount})"
            : "—";
        InnoSetupText = result.InnoSetup is { } inno
            ? inno.IsRarArchive ? $"{inno.Status} [RAR]" : inno.Status.ToString()
            : "—";
        ErrorsText = result.IsOk ? string.Empty : string.Join("; ", result.ErrorReasons);
        DetailsText = BuildDetails(result);
    }

    public int Index { get; }
    public FileCheckResult Result { get; }
    public string FileName { get; }
    public string FilePath { get; }
    public string Overall { get; }
    public bool IsOk => Result.IsOk;
    public string SignatureText { get; }
    public string Organization { get; }
    public string TimestampText { get; }
    public string BinariesText { get; }
    public string InnoSetupText { get; }
    public string ErrorsText { get; }
    public string DetailsText { get; }

    private static string BuildDetails(FileCheckResult result)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"File: {result.FilePath}");
        sb.AppendLine($"Overall: {(result.IsOk ? "OK" : "ERROR")}");

        if (result.Signature is { } sig)
        {
            sb.AppendLine();
            sb.AppendLine($"[Signature] {sig.Status}");
            sb.AppendLine($"  HRESULT: 0x{sig.HResult:X8} ({sig.HResultName})");
            if (sig.SignerSubject is not null)
            {
                sb.AppendLine($"  Subject: {sig.SignerSubject}");
            }

            if (sig.SignerOrganization is not null)
            {
                sb.AppendLine($"  Organization: {sig.SignerOrganization} (GOG={sig.IsGogSigner})");
            }

            if (sig.TimestampUtc is { } ts)
            {
                sb.AppendLine($"  Timestamp: {ts.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} UTC ({sig.TimestampKind})");
            }

            if (sig.ErrorMessage is not null)
            {
                sb.AppendLine($"  Error: {sig.ErrorMessage}");
            }
        }

        if (result.Binaries is { } bin)
        {
            sb.AppendLine();
            sb.AppendLine($"[Binaries] {bin.Status} (expected={bin.ExpectedCount}, found={bin.FoundCount})");
            foreach (var f in bin.Files)
            {
                var line = f.Status switch
                {
                    BinFileStatus.Ok => $"OK ({f.ActualMd5})",
                    BinFileStatus.FoundSkipped => "Found (checksum skipped)",
                    BinFileStatus.Mismatch => $"MISMATCH (actual={f.ActualMd5}, expected={f.ExpectedMd5})",
                    BinFileStatus.ReadError => $"READ ERROR ({f.ErrorMessage})",
                    _ => "Unexpected"
                };
                sb.AppendLine($"  {f.FileName}: {line}");
            }

            if (bin.ErrorMessage is not null)
            {
                sb.AppendLine($"  Error: {bin.ErrorMessage}");
            }
        }

        if (result.InnoSetup is { } inno)
        {
            sb.AppendLine();
            sb.AppendLine($"[InnoSetup] {inno.Status}");
            if (inno.Summary is { } s)
            {
                var mib = (s.TotalBytes / 1048576.0).ToString("F2", CultureInfo.InvariantCulture);
                sb.AppendLine($"  {s.FileCount} files ({mib} MiB), {s.ChecksumCount} checksums ({s.Sha1Count} SHA-1, {s.Md5Count} MD5)");
            }

            if (inno.IsRarArchive)
            {
                sb.AppendLine(inno.RarExtractionEnabled
                    ? "  RAR format detected (RAR extraction enabled)."
                    : "  RAR format detected (RAR extraction disabled).");
            }

            if (inno.ExtractionAttempted && inno.IsOk)
            {
                sb.AppendLine("  Extraction successful.");
            }

            if (inno.ErrorMessage is not null)
            {
                sb.AppendLine($"  Error: {inno.ErrorMessage}");
            }
        }

        if (!result.IsOk)
        {
            sb.AppendLine();
            sb.AppendLine("[Reasons]");
            foreach (var reason in result.ErrorReasons)
            {
                sb.AppendLine($"  - {reason}");
            }
        }

        return sb.ToString();
    }
}
