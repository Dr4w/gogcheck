using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace GogCheck.Core;

public interface IBinChecksumVerifier
{
    BinCheckResult Verify(
        string exePath,
        bool disableChecksumCalculation = false,
        CancellationToken cancellationToken = default,
        IProgress<ScanProgress>? progress = null,
        int fileIndex = 1,
        int totalFiles = 1);
}

public sealed partial class BinChecksumVerifier : IBinChecksumVerifier
{
    private const string Marker = "#GOGCRCSTRING";
    private const int DefaultChunkSize = 1024 * 1024;
    private const int MaxPrefixLength = 16 * 1024;

    private readonly int _chunkSize;

    public BinChecksumVerifier(int chunkSize = DefaultChunkSize)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(chunkSize, Marker.Length);
        _chunkSize = chunkSize;
    }

    public BinCheckResult Verify(
        string exePath,
        bool disableChecksumCalculation = false,
        CancellationToken cancellationToken = default,
        IProgress<ScanProgress>? progress = null,
        int fileIndex = 1,
        int totalFiles = 1)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);
        cancellationToken.ThrowIfCancellationRequested();

        var fullExePath = Path.GetFullPath(exePath);
        var directory = Path.GetDirectoryName(fullExePath) ?? Directory.GetCurrentDirectory();
        var fileName = Path.GetFileName(fullExePath);
        var baseName = StripExeExtension(fileName);

        var matchingBins = FindMatchingBinFiles(directory, baseName);
        var rawPrefix = FindLastGogCrcStringPrefix(fullExePath, _chunkSize, cancellationToken);

        if (rawPrefix is null)
        {
            if (matchingBins.Count > 0)
            {
                return new BinCheckResult
                {
                    Status = BinCheckStatus.ChecksumsMissingWithBinFiles,
                    FoundCount = matchingBins.Count,
                    Files = matchingBins.Select(b => new BinFileResult
                    {
                        FilePath = b,
                        FileName = Path.GetFileName(b),
                        Status = BinFileStatus.Unexpected
                    }).ToList(),
                    ErrorMessage = "Without checksums, cannot verify the .bin file(s)."
                };
            }

            return new BinCheckResult
            {
                Status = BinCheckStatus.ChecksumsMissingNoBinFiles,
                ErrorMessage = "No .bin file checksums or matching .bin files found."
            };
        }

        if (rawPrefix.Length < 2 || !char.IsAsciiDigit(rawPrefix[^1]) || !char.IsAsciiDigit(rawPrefix[^2]))
        {
            return new BinCheckResult
            {
                Status = BinCheckStatus.MalformedChecksumData,
                FoundCount = matchingBins.Count,
                ErrorMessage = "Malformed #GOGCRCSTRING multiplier."
            };
        }

        var expectedCount = (rawPrefix[^2] - '0') * 10 + (rawPrefix[^1] - '0');
        if (expectedCount == 0)
        {
            if (matchingBins.Count > 0)
            {
                return new BinCheckResult
                {
                    Status = BinCheckStatus.UnexpectedBinFilesPresent,
                    ExpectedCount = 0,
                    FoundCount = matchingBins.Count,
                    Files = matchingBins.Select(b => new BinFileResult
                    {
                        FilePath = b,
                        FileName = Path.GetFileName(b),
                        Status = BinFileStatus.Unexpected
                    }).ToList(),
                    ErrorMessage = "Installer claims to have 0 .bin files, but matching .bin file(s) exist."
                };
            }

            return new BinCheckResult
            {
                Status = BinCheckStatus.Ok,
                ExpectedCount = 0,
                FoundCount = 0
            };
        }

        var hashesSection = rawPrefix[..^2].ToLowerInvariant();
        var requiredLength = expectedCount * 32;
        if (hashesSection.Length < requiredLength)
        {
            return new BinCheckResult
            {
                Status = BinCheckStatus.MalformedChecksumData,
                ExpectedCount = expectedCount,
                FoundCount = matchingBins.Count,
                ErrorMessage = $"Expected {requiredLength} hex characters for {expectedCount} .bin file(s), found {hashesSection.Length}."
            };
        }

        var md5Hashes = hashesSection[^requiredLength..];
        var expectedChecksums = new List<string>(expectedCount);
        for (var i = 0; i < expectedCount; i++)
        {
            expectedChecksums.Add(md5Hashes.Substring(i * 32, 32));
        }

        var results = new List<BinFileResult>(matchingBins.Count);
        var hasVerificationFailure = false;
        var checksumIndex = 0;
        var totalBinsToHash = disableChecksumCalculation ? 0 : matchingBins.Count;

        foreach (var binPath in matchingBins)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var binFileName = Path.GetFileName(binPath);
            var partToken = ExtractPartToken(binFileName, baseName);

            if (partToken is null ||
                !DigitsOnlyRegex().IsMatch(partToken) ||
                !int.TryParse(partToken, out var partNumber) ||
                partNumber < 1 ||
                partNumber > expectedCount)
            {
                results.Add(new BinFileResult
                {
                    FilePath = binPath,
                    FileName = binFileName,
                    Status = BinFileStatus.Unexpected
                });
                continue;
            }

            var expectedMd5 = expectedChecksums[partNumber - 1];
            if (disableChecksumCalculation)
            {
                progress?.Report(new ScanProgress
                {
                    FileIndex = fileIndex,
                    TotalFiles = totalFiles,
                    FileName = fileName,
                    Stage = $"Checking .bin presence ({binFileName})...",
                    Percent = null
                });
                results.Add(new BinFileResult
                {
                    FilePath = binPath,
                    FileName = binFileName,
                    PartNumber = partNumber,
                    ExpectedMd5 = expectedMd5,
                    Status = BinFileStatus.FoundSkipped
                });
                continue;
            }

            checksumIndex++;
            var stageLabel = totalBinsToHash > 1
                ? $"Checking .bin MD5 ({checksumIndex}/{totalBinsToHash})"
                : "Checking .bin MD5";

            try
            {
                var actualMd5 = ComputeMd5Cancellable(binPath, fileName, stageLabel, fileIndex, totalFiles, progress, cancellationToken);
                var ok = string.Equals(actualMd5, expectedMd5, StringComparison.OrdinalIgnoreCase);
                if (!ok)
                {
                    hasVerificationFailure = true;
                }

                results.Add(new BinFileResult
                {
                    FilePath = binPath,
                    FileName = binFileName,
                    PartNumber = partNumber,
                    ExpectedMd5 = expectedMd5,
                    ActualMd5 = actualMd5,
                    Status = ok ? BinFileStatus.Ok : BinFileStatus.Mismatch
                });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                hasVerificationFailure = true;
                results.Add(new BinFileResult
                {
                    FilePath = binPath,
                    FileName = binFileName,
                    PartNumber = partNumber,
                    ExpectedMd5 = expectedMd5,
                    Status = BinFileStatus.ReadError,
                    ErrorMessage = ex.Message
                });
            }
        }

        var status = BinCheckStatus.Ok;
        if (hasVerificationFailure)
        {
            status = BinCheckStatus.BinVerificationFailed;
        }
        else if (matchingBins.Count != expectedCount)
        {
            status = BinCheckStatus.WrongBinFileCount;
        }

        return new BinCheckResult
        {
            Status = status,
            ExpectedCount = expectedCount,
            FoundCount = matchingBins.Count,
            ExpectedChecksums = expectedChecksums,
            Files = results,
            ErrorMessage = status == BinCheckStatus.WrongBinFileCount
                ? $"Expected {expectedCount} .bin file(s), found {matchingBins.Count}."
                : null
        };
    }

    public static string StripExeExtension(string fileName) =>
        fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? fileName[..^4]
            : fileName;

    public static string? FindLastGogCrcStringPrefix(string filePath, int chunkSize = DefaultChunkSize, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(chunkSize, Marker.Length);

        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var markerOffset = FindLastMarkerOffset(stream, chunkSize, cancellationToken);
        if (markerOffset < 0)
        {
            return null;
        }

        return ReadAlphanumericPrefixBefore(stream, markerOffset, cancellationToken);
    }

    private static string ComputeMd5Cancellable(
        string filePath,
        string exeFileName,
        string stageLabel,
        int fileIndex,
        int totalFiles,
        IProgress<ScanProgress>? progress,
        CancellationToken cancellationToken)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1024 * 1024);
        var totalBytes = stream.Length;
        long bytesReadTotal = 0;
        var lastReportedPercent = -1;
        var lastReportTimestamp = 0L;
        var throttleTicks = Stopwatch.Frequency / 10; // ~100 ms

        progress?.Report(new ScanProgress
        {
            FileIndex = fileIndex,
            TotalFiles = totalFiles,
            FileName = exeFileName,
            Stage = stageLabel,
            Percent = totalBytes > 0 ? 0.0 : 100.0
        });

        var buffer = new byte[1024 * 1024];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var read = stream.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                break;
            }

            hasher.AppendData(buffer, 0, read);
            bytesReadTotal += read;

            if (progress is not null && totalBytes > 0)
            {
                var pct = Math.Clamp(bytesReadTotal * 100.0 / totalBytes, 0.0, 100.0);
                var wholePct = (int)pct;
                var now = Stopwatch.GetTimestamp();
                if (wholePct != lastReportedPercent || now - lastReportTimestamp >= throttleTicks)
                {
                    lastReportedPercent = wholePct;
                    lastReportTimestamp = now;
                    progress.Report(new ScanProgress
                    {
                        FileIndex = fileIndex,
                        TotalFiles = totalFiles,
                        FileName = exeFileName,
                        Stage = stageLabel,
                        Percent = pct
                    });
                }
            }
        }

        progress?.Report(new ScanProgress
        {
            FileIndex = fileIndex,
            TotalFiles = totalFiles,
            FileName = exeFileName,
            Stage = stageLabel,
            Percent = 100.0
        });

        return Convert.ToHexStringLower(hasher.GetHashAndReset());
    }

    private static long FindLastMarkerOffset(FileStream stream, int chunkSize, CancellationToken cancellationToken)
    {
        var markerBytes = Encoding.ASCII.GetBytes(Marker);
        var overlap = markerBytes.Length - 1;
        var position = stream.Length;
        byte[]? tail = null;

        while (position > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var readSize = (int)Math.Min(chunkSize, position);
            position -= readSize;
            stream.Position = position;

            var buffer = new byte[readSize + (tail?.Length ?? 0)];
            var totalRead = 0;
            while (totalRead < readSize)
            {
                var read = stream.Read(buffer, totalRead, readSize - totalRead);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
            }

            if (tail is not null)
            {
                Buffer.BlockCopy(tail, 0, buffer, totalRead, tail.Length);
            }

            var totalLength = totalRead + (tail?.Length ?? 0);
            var index = LastIndexOfAsciiIgnoreCase(buffer.AsSpan(0, totalLength), markerBytes);
            if (index >= 0)
            {
                return position + index;
            }

            var nextTailLength = Math.Min(overlap, totalLength);
            tail = new byte[nextTailLength];
            Buffer.BlockCopy(buffer, 0, tail, 0, nextTailLength);
        }

        return -1;
    }

    private static int LastIndexOfAsciiIgnoreCase(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
    {
        for (var i = haystack.Length - needle.Length; i >= 0; i--)
        {
            var matched = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (ToUpperAscii(haystack[i + j]) != needle[j])
                {
                    matched = false;
                    break;
                }
            }

            if (matched)
            {
                return i;
            }
        }

        return -1;
    }

    private static byte ToUpperAscii(byte b) =>
        b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;

    private static string ReadAlphanumericPrefixBefore(FileStream stream, long markerOffset, CancellationToken cancellationToken)
    {
        var collected = new List<byte>();
        var position = markerOffset;
        var buffer = new byte[Math.Min(4096, MaxPrefixLength)];

        while (position > 0 && collected.Count < MaxPrefixLength)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var readSize = (int)Math.Min(buffer.Length, position);
            position -= readSize;
            stream.Position = position;

            var totalRead = 0;
            while (totalRead < readSize)
            {
                var read = stream.Read(buffer, totalRead, readSize - totalRead);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
            }

            var done = false;
            for (var i = totalRead - 1; i >= 0; i--)
            {
                var b = buffer[i];
                if (IsAsciiAlphaNumeric(b))
                {
                    collected.Add(b);
                    if (collected.Count >= MaxPrefixLength)
                    {
                        done = true;
                        break;
                    }
                }
                else
                {
                    done = true;
                    break;
                }
            }

            if (done)
            {
                break;
            }
        }

        collected.Reverse();
        return Encoding.ASCII.GetString(collected.ToArray());
    }

    private static bool IsAsciiAlphaNumeric(byte b) =>
        b is (>= (byte)'0' and <= (byte)'9')
            or (>= (byte)'A' and <= (byte)'Z')
            or (>= (byte)'a' and <= (byte)'z');

    private static List<string> FindMatchingBinFiles(string directory, string baseName)
    {
        if (!Directory.Exists(directory))
        {
            return [];
        }

        var prefix = baseName + "-";
        return Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly)
            .Where(path =>
            {
                var name = Path.GetFileName(path);
                return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
                       name.EndsWith(".bin", StringComparison.OrdinalIgnoreCase);
            })
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToList();
    }

    private static string? ExtractPartToken(string binFileName, string baseName)
    {
        var prefix = baseName + "-";
        if (!binFileName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            !binFileName.EndsWith(".bin", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var innerLength = binFileName.Length - prefix.Length - 4;
        return innerLength >= 0 ? binFileName.Substring(prefix.Length, innerLength) : null;
    }

    [GeneratedRegex(@"^[0-9]+$")]
    private static partial Regex DigitsOnlyRegex();
}
