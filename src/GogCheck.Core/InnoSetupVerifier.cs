using System.Diagnostics;
using System.Globalization;

namespace GogCheck.Core;

public sealed record ProcessExecutionResult(int ExitCode, string StandardOutput, string StandardError);

public interface IProcessRunner
{
    ProcessExecutionResult Run(
        string fileName,
        IReadOnlyList<string> arguments,
        string? prependToPath = null,
        CancellationToken cancellationToken = default);
}

public sealed class DefaultProcessRunner : IProcessRunner
{
    public ProcessExecutionResult Run(
        string fileName,
        IReadOnlyList<string> arguments,
        string? prependToPath = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        foreach (var arg in arguments)
        {
            startInfo.ArgumentList.Add(arg);
        }

        if (!string.IsNullOrWhiteSpace(prependToPath))
        {
            var currentPath = startInfo.Environment.TryGetValue("PATH", out var existing) && existing is not null
                ? existing
                : Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            startInfo.Environment["PATH"] = string.IsNullOrEmpty(currentPath)
                ? prependToPath
                : $"{prependToPath}{Path.PathSeparator}{currentPath}";
        }

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Failed to start process '{fileName}'.");

        var stdoutTask = process.StandardOutput.ReadToEndAsync(CancellationToken.None);
        var stderrTask = process.StandardError.ReadToEndAsync(CancellationToken.None);

        try
        {
            process.WaitForExitAsync(cancellationToken).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Best-effort process cleanup on cancellation.
            }

            throw;
        }

        return new ProcessExecutionResult(process.ExitCode, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
    }
}

public interface IInnoSetupVerifier
{
    InnoCheckResult Verify(
        string exePath,
        ScanOptions options,
        CancellationToken cancellationToken = default,
        IProgress<ScanProgress>? progress = null,
        int fileIndex = 1,
        int totalFiles = 1);
}

public sealed class InnoSetupVerifier : IInnoSetupVerifier
{
    private readonly IProcessRunner _processRunner;
    private readonly Func<string, string?> _executableLocator;
    private readonly string _baseDirectory;

    public InnoSetupVerifier(
        IProcessRunner? processRunner = null,
        Func<string, string?>? executableLocator = null,
        string? baseDirectory = null)
    {
        _processRunner = processRunner ?? new DefaultProcessRunner();
        _executableLocator = executableLocator ?? FindExecutableOnPath;
        _baseDirectory = string.IsNullOrWhiteSpace(baseDirectory)
            ? AppContext.BaseDirectory
            : baseDirectory;
    }

    public InnoCheckResult Verify(
        string exePath,
        ScanOptions options,
        CancellationToken cancellationToken = default,
        IProgress<ScanProgress>? progress = null,
        int fileIndex = 1,
        int totalFiles = 1)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);
        ArgumentNullException.ThrowIfNull(options);
        cancellationToken.ThrowIfCancellationRequested();

        var innoExtractExe = ResolveInnoExtract(options.InnoExtractPath);
        if (innoExtractExe is null)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ToolNotFound,
                ErrorMessage = "innoextract binary not found."
            };
        }

        var fullExePath = Path.GetFullPath(exePath);
        var exeFileName = Path.GetFileName(fullExePath);
        var directory = Path.GetDirectoryName(fullExePath) ?? Directory.GetCurrentDirectory();
        var baseName = BinChecksumVerifier.StripExeExtension(exeFileName);
        var firstBinPath = Path.Combine(directory, $"{baseName}-1.bin");
        var isRarArchive = RarDetector.IsRarArchive(firstBinPath);

        // 1. Probe installer
        progress?.Report(new ScanProgress
        {
            FileIndex = fileIndex,
            TotalFiles = totalFiles,
            FileName = exeFileName,
            Stage = "Probing Inno Setup...",
            Percent = null
        });
        ProcessExecutionResult probeResult;
        try
        {
            probeResult = _processRunner.Run(innoExtractExe, ["--info", fullExePath], options.UnrarDirectory, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ProbeFailed,
                IsRarArchive = isRarArchive,
                ErrorMessage = ex.Message
            };
        }

        if (probeResult.ExitCode != 0)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ProbeFailed,
                IsRarArchive = isRarArchive,
                ErrorMessage = FirstNonEmpty(probeResult.StandardError, "innoextract reported errors while probing the file.")
            };
        }

        // 2. List file sizes and checksums
        progress?.Report(new ScanProgress
        {
            FileIndex = fileIndex,
            TotalFiles = totalFiles,
            FileName = exeFileName,
            Stage = "Listing Inno Setup contents...",
            Percent = null
        });
        ProcessExecutionResult listResult;
        try
        {
            listResult = _processRunner.Run(
                innoExtractExe,
                ["--list-sizes", "--list-checksums", "--silent", fullExePath],
                options.UnrarDirectory,
                cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ListFailed,
                IsRarArchive = isRarArchive,
                ErrorMessage = ex.Message
            };
        }

        if (listResult.ExitCode != 0 || string.IsNullOrWhiteSpace(listResult.StandardOutput))
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ListFailed,
                IsRarArchive = isRarArchive,
                ErrorMessage = FirstNonEmpty(listResult.StandardError, "innoextract reported errors while listing files.")
            };
        }

        var summary = ParseListOutput(listResult.StandardOutput);
        if (summary.FileCount != summary.ChecksumCount)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ChecksumCountMismatch,
                Summary = summary,
                IsRarArchive = isRarArchive,
                ErrorMessage = $"Numbers of files ({summary.FileCount}) and checksums ({summary.ChecksumCount}) differ."
            };
        }

        // 3. Optional test-extraction
        if (options.DisableInnoExtracting)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.Ok,
                Summary = summary,
                IsRarArchive = isRarArchive,
                ExtractionAttempted = false,
                RarExtractionEnabled = false
            };
        }

        var useGogRarOption = options.EnableRarExtraction && IsUnrarAvailable(options.UnrarDirectory);
        var extractArgs = new List<string>(5);
        if (useGogRarOption)
        {
            extractArgs.Add("--gog");
        }

        extractArgs.Add("--test");
        extractArgs.Add("--silent");
        extractArgs.Add("--progress=1");
        extractArgs.Add(fullExePath);

        progress?.Report(new ScanProgress
        {
            FileIndex = fileIndex,
            TotalFiles = totalFiles,
            FileName = exeFileName,
            Stage = isRarArchive && useGogRarOption
                ? "Testing Inno Setup & RAR CRC..."
                : "Extracting Inno Setup...",
            Percent = null
        });

        ProcessExecutionResult extractResult;
        try
        {
            extractResult = _processRunner.Run(innoExtractExe, extractArgs, options.UnrarDirectory, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ExtractionFailed,
                Summary = summary,
                IsRarArchive = isRarArchive,
                ExtractionAttempted = true,
                RarExtractionEnabled = useGogRarOption,
                ErrorMessage = ex.Message
            };
        }

        if (extractResult.ExitCode != 0)
        {
            return new InnoCheckResult
            {
                Status = InnoCheckStatus.ExtractionFailed,
                Summary = summary,
                IsRarArchive = isRarArchive,
                ExtractionAttempted = true,
                RarExtractionEnabled = useGogRarOption,
                ErrorMessage = FirstNonEmpty(extractResult.StandardError, "innoextract reported errors during test extraction.")
            };
        }

        return new InnoCheckResult
        {
            Status = InnoCheckStatus.Ok,
            Summary = summary,
            IsRarArchive = isRarArchive,
            ExtractionAttempted = true,
            RarExtractionEnabled = useGogRarOption
        };
    }

    public static InnoListSummary ParseListOutput(string output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return new InnoListSummary();
        }

        var fileCount = 0;
        long totalBytes = 0;
        var sha1Count = 0;
        var md5Count = 0;

        foreach (var rawLine in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            var parts = trimmed.Split([' ', '\t'], 4, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var size))
            {
                continue;
            }

            totalBytes += size;
            fileCount++;

            if (string.Equals(parts[1], "SHA-1", StringComparison.OrdinalIgnoreCase))
            {
                sha1Count++;
            }
            else if (string.Equals(parts[1], "MD5", StringComparison.OrdinalIgnoreCase))
            {
                md5Count++;
            }
        }

        return new InnoListSummary
        {
            FileCount = fileCount,
            TotalBytes = totalBytes,
            Sha1Count = sha1Count,
            Md5Count = md5Count
        };
    }

    public string? ResolveInnoExtract(string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            return File.Exists(configuredPath) ? Path.GetFullPath(configuredPath) : null;
        }

        // Prefer bundled binary next to the application executable before falling back to PATH.
        var bundledToolsPath = Path.Combine(_baseDirectory, "tools", "innoextract.exe");
        if (File.Exists(bundledToolsPath))
        {
            return bundledToolsPath;
        }

        var bundledRootPath = Path.Combine(_baseDirectory, "innoextract.exe");
        if (File.Exists(bundledRootPath))
        {
            return bundledRootPath;
        }

        return _executableLocator("innoextract");
    }

    private bool IsUnrarAvailable(string? unrarDirectory)
    {
        if (!string.IsNullOrWhiteSpace(unrarDirectory))
        {
            foreach (var name in new[] { "unrar.exe", "unrar", "unar.exe", "unar" })
            {
                if (File.Exists(Path.Combine(unrarDirectory, name)))
                {
                    return true;
                }
            }
        }

        return _executableLocator("unrar") is not null || _executableLocator("unar") is not null;
    }

    private static string? FindExecutableOnPath(string name)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return null;
        }

        var extensions = OperatingSystem.IsWindows() && !Path.HasExtension(name)
            ? new[] { ".exe", ".cmd", ".bat", string.Empty }
            : [string.Empty];

        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            foreach (var ext in extensions)
            {
                var candidate = Path.Combine(dir, name + ext);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    private static string FirstNonEmpty(string value, string fallback) =>
        string.IsNullOrWhiteSpace(value) ? fallback : value.Trim();
}
