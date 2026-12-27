namespace GogCheck.Core;

public sealed record ScanOptions
{
    public bool CheckSignatures { get; init; } = true;
    public bool CheckBinaries { get; init; } = true;
    public bool DisableBinChecksumCalculation { get; init; }
    public bool CheckInnoSetup { get; init; }
    public bool DisableInnoExtracting { get; init; }
    public bool EnableRarExtraction { get; init; } = true;
    public string? InnoExtractPath { get; init; }
    public string? UnrarDirectory { get; init; }
    public bool AllExecutables { get; init; }
    public bool Recursive { get; init; }
    public int MaxDegreeOfParallelism { get; init; } = 1;
}

public enum SignatureStatus
{
    ValidGog,
    ValidNonGog,
    NoSignature,
    InvalidSignature,
    IncompleteVerification,
    Error
}

public enum TimestampKind
{
    None,
    AuthenticodeCounterSigner,
    Rfc3161,
    SignerInfoSigningTime
}

public sealed record SignatureCheckResult
{
    public required SignatureStatus Status { get; init; }
    public uint HResult { get; init; }
    public string HResultName { get; init; } = string.Empty;
    public string? SignerSubject { get; init; }
    public string? SignerOrganization { get; init; }
    public bool IsGogSigner { get; init; }
    public DateTimeOffset? TimestampUtc { get; init; }
    public TimestampKind TimestampKind { get; init; }
    public string? ErrorMessage { get; init; }

    public bool IsOk => Status == SignatureStatus.ValidGog;
}

public enum BinCheckStatus
{
    Ok,
    ChecksumsMissingNoBinFiles,
    ChecksumsMissingWithBinFiles,
    UnexpectedBinFilesPresent,
    WrongBinFileCount,
    BinVerificationFailed,
    MalformedChecksumData
}

public enum BinFileStatus
{
    Ok,
    FoundSkipped,
    Mismatch,
    ReadError,
    Unexpected
}

public sealed record BinFileResult
{
    public required string FilePath { get; init; }
    public required string FileName { get; init; }
    public int? PartNumber { get; init; }
    public string? ExpectedMd5 { get; init; }
    public string? ActualMd5 { get; init; }
    public required BinFileStatus Status { get; init; }
    public string? ErrorMessage { get; init; }
}

public sealed record BinCheckResult
{
    public required BinCheckStatus Status { get; init; }
    public int ExpectedCount { get; init; }
    public int FoundCount { get; init; }
    public IReadOnlyList<string> ExpectedChecksums { get; init; } = [];
    public IReadOnlyList<BinFileResult> Files { get; init; } = [];
    public string? ErrorMessage { get; init; }

    public bool IsOk => Status == BinCheckStatus.Ok;
}

public enum InnoCheckStatus
{
    Ok,
    ToolNotFound,
    ProbeFailed,
    ListFailed,
    ChecksumCountMismatch,
    ExtractionFailed
}

public sealed record InnoListSummary
{
    public int FileCount { get; init; }
    public long TotalBytes { get; init; }
    public int Sha1Count { get; init; }
    public int Md5Count { get; init; }
    public int ChecksumCount => Sha1Count + Md5Count;
}

public sealed record InnoCheckResult
{
    public required InnoCheckStatus Status { get; init; }
    public InnoListSummary? Summary { get; init; }
    public bool IsRarArchive { get; init; }
    public bool ExtractionAttempted { get; init; }
    public bool RarExtractionEnabled { get; init; }
    public string? ErrorMessage { get; init; }

    public bool IsOk => Status == InnoCheckStatus.Ok;
}

public sealed record FileCheckResult
{
    public required string FilePath { get; init; }
    public SignatureCheckResult? Signature { get; init; }
    public BinCheckResult? Binaries { get; init; }
    public InnoCheckResult? InnoSetup { get; init; }

    public bool IsOk =>
        (Signature is null || Signature.IsOk) &&
        (Binaries is null || Binaries.IsOk) &&
        (InnoSetup is null || InnoSetup.IsOk);

    public IReadOnlyList<string> ErrorReasons
    {
        get
        {
            var reasons = new List<string>();
            if (Signature is not null && !Signature.IsOk)
            {
                reasons.Add(Signature.Status switch
                {
                    SignatureStatus.NoSignature => "no digital signature found",
                    SignatureStatus.ValidNonGog => "digital signature not from GOG",
                    SignatureStatus.IncompleteVerification => "signature verification incomplete (offline or revocation check failed)",
                    SignatureStatus.InvalidSignature => $"digital signature error (0x{Signature.HResult:X8} {Signature.HResultName})",
                    _ => Signature.ErrorMessage ?? "digital signature error"
                });
            }

            if (Binaries is not null && !Binaries.IsOk)
            {
                foreach (var file in Binaries.Files)
                {
                    if (file.Status == BinFileStatus.Mismatch)
                    {
                        reasons.Add($"{file.FileName}: wrong checksum");
                    }
                    else if (file.Status == BinFileStatus.ReadError)
                    {
                        reasons.Add($"{file.FileName}: md5 read failed");
                    }
                }

                switch (Binaries.Status)
                {
                    case BinCheckStatus.ChecksumsMissingNoBinFiles:
                        reasons.Add("not a GOG installer?");
                        break;
                    case BinCheckStatus.ChecksumsMissingWithBinFiles:
                        reasons.Add(".bin checksums missing");
                        break;
                    case BinCheckStatus.UnexpectedBinFilesPresent:
                        reasons.Add(".bin files exist that shouldn't");
                        break;
                    case BinCheckStatus.WrongBinFileCount:
                        reasons.Add("wrong number of .bin files");
                        break;
                    case BinCheckStatus.MalformedChecksumData:
                        reasons.Add("malformed .bin checksum data");
                        break;
                }
            }

            if (InnoSetup is not null && !InnoSetup.IsOk)
            {
                reasons.Add(InnoSetup.Status switch
                {
                    InnoCheckStatus.ToolNotFound => "innoextract binary not found",
                    InnoCheckStatus.ProbeFailed => "innoextract file probing",
                    InnoCheckStatus.ListFailed => "innoextract file listing",
                    InnoCheckStatus.ChecksumCountMismatch => "innoextract checksum info",
                    InnoCheckStatus.ExtractionFailed => "innoextract extraction",
                    _ => InnoSetup.ErrorMessage ?? "innoextract error"
                });
            }

            return reasons;
        }
    }
}

public sealed record ScanProgress
{
    public int FileIndex { get; init; }
    public int TotalFiles { get; init; }
    public string FileName { get; init; } = string.Empty;
    public required string Stage { get; init; }
    public double? Percent { get; init; }
}

public sealed record ScanResult
{
    public required IReadOnlyList<FileCheckResult> Files { get; init; }
    public int CheckedCount => Files.Count;
    public int ErrorCount => Files.Count(f => !f.IsOk);
    public bool IsOk => CheckedCount > 0 && ErrorCount == 0;
}
