using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace GogCheck.Core;

public enum ExportFormat
{
    Text,
    Csv,
    Json
}

public static class ResultExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string Export(IEnumerable<FileCheckResult> results, ExportFormat format)
    {
        ArgumentNullException.ThrowIfNull(results);
        var list = results as IReadOnlyList<FileCheckResult> ?? results.ToList();

        return format switch
        {
            ExportFormat.Text => ExportText(list),
            ExportFormat.Csv => ExportCsv(list),
            ExportFormat.Json => ExportJson(list),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unsupported export format.")
        };
    }

    public static string ExportText(IReadOnlyList<FileCheckResult> results)
    {
        var sb = new StringBuilder();
        var errorCount = 0;

        for (var i = 0; i < results.Count; i++)
        {
            var r = results[i];
            if (!r.IsOk)
            {
                errorCount++;
            }

            sb.AppendLine($"[{i + 1}] {r.FilePath} - {(r.IsOk ? "OK" : "ERROR")}");

            if (r.Signature is { } sig)
            {
                sb.AppendLine($"  Signature: {sig.Status} (0x{sig.HResult:X8} {sig.HResultName})");
                if (sig.SignerOrganization is not null)
                {
                    sb.AppendLine($"  Organization: {sig.SignerOrganization} (GOG={sig.IsGogSigner})");
                }
                else if (sig.SignerSubject is not null)
                {
                    sb.AppendLine($"  Subject: {sig.SignerSubject} (GOG={sig.IsGogSigner})");
                }

                if (sig.TimestampUtc is { } ts)
                {
                    sb.AppendLine($"  Timestamp: {ts.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} UTC ({sig.TimestampKind})");
                }
            }

            if (r.Binaries is { } bin)
            {
                sb.AppendLine($"  Binaries: {bin.Status} (expected={bin.ExpectedCount}, found={bin.FoundCount})");
                foreach (var bf in bin.Files)
                {
                    sb.AppendLine($"    {bf.FileName}: {bf.Status}" +
                                  (bf.ActualMd5 is not null ? $" ({bf.ActualMd5})" : string.Empty));
                }
            }

            if (r.InnoSetup is { } inno)
            {
                sb.AppendLine($"  InnoSetup: {inno.Status}" +
                              (inno.IsRarArchive ? " [RAR]" : string.Empty));
                if (inno.Summary is { } s)
                {
                    var mib = (s.TotalBytes / 1048576.0).ToString("F2", CultureInfo.InvariantCulture);
                    sb.AppendLine($"    {s.FileCount} files ({mib} MiB), {s.ChecksumCount} checksums ({s.Sha1Count} SHA-1, {s.Md5Count} MD5)");
                }
            }

            if (!r.IsOk)
            {
                foreach (var reason in r.ErrorReasons)
                {
                    sb.AppendLine($"  Reason: {reason}");
                }
            }

            sb.AppendLine();
        }

        sb.AppendLine($"{results.Count} {(results.Count == 1 ? "file" : "files")} checked, {errorCount} {(errorCount == 1 ? "error" : "errors")}");
        return sb.ToString();
    }

    public static string ExportCsv(IReadOnlyList<FileCheckResult> results)
    {
        var sb = new StringBuilder();
        sb.AppendLine("FilePath,Overall,SignatureStatus,HResult,SignerOrganization,IsGogSigner,TimestampUtc,BinStatus,BinExpected,BinFound,InnoStatus,InnoFileCount,InnoIsRar,Errors");

        foreach (var r in results)
        {
            var sig = r.Signature;
            var bin = r.Binaries;
            var inno = r.InnoSetup;

            string[] fields =
            [
                r.FilePath,
                r.IsOk ? "OK" : "ERROR",
                sig?.Status.ToString() ?? string.Empty,
                sig is not null ? $"0x{sig.HResult:X8}" : string.Empty,
                sig?.SignerOrganization ?? string.Empty,
                sig is not null ? (sig.IsGogSigner ? "true" : "false") : string.Empty,
                sig?.TimestampUtc?.ToString("O", CultureInfo.InvariantCulture) ?? string.Empty,
                bin?.Status.ToString() ?? string.Empty,
                bin?.ExpectedCount.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                bin?.FoundCount.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                inno?.Status.ToString() ?? string.Empty,
                inno?.Summary?.FileCount.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                inno is not null ? (inno.IsRarArchive ? "true" : "false") : string.Empty,
                string.Join("; ", r.ErrorReasons)
            ];

            sb.AppendLine(string.Join(',', fields.Select(EscapeCsvField)));
        }

        return sb.ToString();
    }

    public static string ExportJson(IReadOnlyList<FileCheckResult> results)
    {
        var payload = new
        {
            checkedCount = results.Count,
            errorCount = results.Count(r => !r.IsOk),
            files = results
        };
        return JsonSerializer.Serialize(payload, JsonOptions);
    }

    private static string EscapeCsvField(string value)
    {
        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
        {
            return $"\"{value.Replace("\"", "\"\"")}\"";
        }

        return value;
    }
}
