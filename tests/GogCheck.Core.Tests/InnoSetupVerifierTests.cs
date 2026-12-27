using GogCheck.Core;
using Xunit;

namespace GogCheck.Core.Tests;

public sealed class InnoSetupVerifierTests : IDisposable
{
    private readonly string _tempDir;

    public InnoSetupVerifierTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "gogcheck-inno-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup issues on Windows.
        }
    }

    [Fact]
    public void ParseListOutput_MixedChecksumsAndSpacesInPaths_ParsesAccurately()
    {
        var output = "1024 MD5 d41d8cd98f00b204e9800998ecf8427e dir\\file with spaces.txt\r\n" +
                     "2048 SHA-1 da39a3ee5e6b4b0d3255bfef95601890afd80709 game.exe\n" +
                     "\n" +
                     "header line ignored\n";

        var summary = InnoSetupVerifier.ParseListOutput(output);

        Assert.Equal(2, summary.FileCount);
        Assert.Equal(3072, summary.TotalBytes);
        Assert.Equal(1, summary.Md5Count);
        Assert.Equal(1, summary.Sha1Count);
        Assert.Equal(2, summary.ChecksumCount);
    }

    [Fact]
    public void ParseListOutput_MissingChecksumColumn_CountMismatchDetected()
    {
        var output = "100 UNKNOWN abcdef file1.dat\n" +
                     "200 MD5 d41d8cd98f00b204e9800998ecf8427e file2.dat\n";

        var summary = InnoSetupVerifier.ParseListOutput(output);

        Assert.Equal(2, summary.FileCount);
        Assert.Equal(1, summary.ChecksumCount);
    }

    [Fact]
    public void RarDetector_RecognizesRar4AndRar5AndRejectsOthers()
    {
        Assert.True(RarDetector.IsRarHeader([0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xFF]));
        Assert.True(RarDetector.IsRarHeader([0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]));
        Assert.False(RarDetector.IsRarHeader([0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]));
        Assert.False(RarDetector.IsRarHeader([0x52, 0x61, 0x72]));
        Assert.False(RarDetector.IsRarArchive(Path.Combine(_tempDir, "missing-1.bin")));
    }

    [Fact]
    public void Verify_ToolNotFound_ReturnsToolNotFound()
    {
        var exe = CreateFile("setup_game.exe", []);
        var verifier = new InnoSetupVerifier(new FakeProcessRunner(), _ => null);

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true });

        Assert.False(result.IsOk);
        Assert.Equal(InnoCheckStatus.ToolNotFound, result.Status);
    }

    [Fact]
    public void Verify_HappyPath_RunsProbeListAndTestExtract()
    {
        var exe = CreateFile("setup_game.exe", []);
        var runner = new FakeProcessRunner(
            new ProcessExecutionResult(0, "info ok", ""),
            new ProcessExecutionResult(0, "100 MD5 d41d8cd98f00b204e9800998ecf8427e a.txt\n", ""),
            new ProcessExecutionResult(0, "ok", ""));
        var verifier = new InnoSetupVerifier(runner, name => name == "innoextract" ? "innoextract.exe" : null);

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true });

        Assert.True(result.IsOk);
        Assert.True(result.ExtractionAttempted);
        Assert.False(result.IsRarArchive);
        Assert.False(result.RarExtractionEnabled);
        Assert.Equal(3, runner.Calls.Count);
        Assert.Equal(["--info", exe], runner.Calls[0].Arguments);
        Assert.Equal(["--list-sizes", "--list-checksums", "--silent", exe], runner.Calls[1].Arguments);
        Assert.Equal(["--test", "--silent", "--progress=1", exe], runner.Calls[2].Arguments);
    }

    [Fact]
    public void Verify_ProbeFails_StopsEarly()
    {
        var exe = CreateFile("setup_bad.exe", []);
        var runner = new FakeProcessRunner(new ProcessExecutionResult(1, "", "not an Inno Setup installer"));
        var verifier = new InnoSetupVerifier(runner, _ => "innoextract.exe");

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true });

        Assert.False(result.IsOk);
        Assert.Equal(InnoCheckStatus.ProbeFailed, result.Status);
        Assert.Single(runner.Calls);
    }

    [Fact]
    public void Verify_ListReturnsEmptyStdoutWithExitZero_ReturnsListFailed()
    {
        // Regression test for gogcheck commit a203355.
        var exe = CreateFile("setup_empty_list.exe", []);
        var runner = new FakeProcessRunner(
            new ProcessExecutionResult(0, "info", ""),
            new ProcessExecutionResult(0, "   \r\n", ""));
        var verifier = new InnoSetupVerifier(runner, _ => "innoextract.exe");

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true });

        Assert.False(result.IsOk);
        Assert.Equal(InnoCheckStatus.ListFailed, result.Status);
        Assert.Equal(2, runner.Calls.Count);
    }

    [Fact]
    public void Verify_ChecksumCountMismatch_ReturnsMismatch()
    {
        var exe = CreateFile("setup_mismatch.exe", []);
        var runner = new FakeProcessRunner(
            new ProcessExecutionResult(0, "info", ""),
            new ProcessExecutionResult(0, "100 MD5 d41d8cd98f00b204e9800998ecf8427e a.txt\n200 NONE x b.txt\n", ""));
        var verifier = new InnoSetupVerifier(runner, _ => "innoextract.exe");

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true });

        Assert.False(result.IsOk);
        Assert.Equal(InnoCheckStatus.ChecksumCountMismatch, result.Status);
        Assert.NotNull(result.Summary);
        Assert.Equal(2, result.Summary.FileCount);
        Assert.Equal(1, result.Summary.ChecksumCount);
    }

    [Fact]
    public void Verify_DisableExtracting_SkipsTestCommand()
    {
        var exe = CreateFile("setup_noextract.exe", []);
        var runner = new FakeProcessRunner(
            new ProcessExecutionResult(0, "info", ""),
            new ProcessExecutionResult(0, "50 SHA-1 da39a3ee5e6b4b0d3255bfef95601890afd80709 a.txt\n", ""));
        var verifier = new InnoSetupVerifier(runner, _ => "innoextract.exe");

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true, DisableInnoExtracting = true });

        Assert.True(result.IsOk);
        Assert.False(result.ExtractionAttempted);
        Assert.Equal(2, runner.Calls.Count);
    }

    [Fact]
    public void Verify_ExtractionFails_ReturnsExtractionFailed()
    {
        var exe = CreateFile("setup_corrupt.exe", []);
        var runner = new FakeProcessRunner(
            new ProcessExecutionResult(0, "info", ""),
            new ProcessExecutionResult(0, "50 MD5 d41d8cd98f00b204e9800998ecf8427e a.txt\n", ""),
            new ProcessExecutionResult(1, "", "corrupted archive"));
        var verifier = new InnoSetupVerifier(runner, _ => "innoextract.exe");

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true });

        Assert.False(result.IsOk);
        Assert.Equal(InnoCheckStatus.ExtractionFailed, result.Status);
        Assert.True(result.ExtractionAttempted);
    }

    [Fact]
    public void Verify_RarArchiveWithUnrar_PassesGogFlagAndPrependsPath()
    {
        var exe = CreateFile("setup_rar.exe", []);
        CreateFile("setup_rar-1.bin", [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00, 0x00]);
        var unrarDir = Path.Combine(_tempDir, "unrar");
        Directory.CreateDirectory(unrarDir);
        CreateFile(Path.Combine("unrar", "unrar.exe"), []);

        var runner = new FakeProcessRunner(
            new ProcessExecutionResult(0, "info", ""),
            new ProcessExecutionResult(0, "50 MD5 d41d8cd98f00b204e9800998ecf8427e a.txt\n", ""),
            new ProcessExecutionResult(0, "ok", ""));
        var verifier = new InnoSetupVerifier(runner, name => name == "innoextract" ? "innoextract.exe" : null);

        var result = verifier.Verify(exe, new ScanOptions
        {
            CheckInnoSetup = true,
            EnableRarExtraction = true,
            UnrarDirectory = unrarDir
        });

        Assert.True(result.IsOk);
        Assert.True(result.IsRarArchive);
        Assert.True(result.RarExtractionEnabled);
        Assert.Equal(["--gog", "--test", "--silent", "--progress=1", exe], runner.Calls[2].Arguments);
        Assert.Equal(unrarDir, runner.Calls[2].PrependToPath);
    }

    [Fact]
    public void Verify_RarArchiveWithExtractionDisabled_OmitsGogFlag()
    {
        var exe = CreateFile("setup_rar_disabled.exe", []);
        CreateFile("setup_rar_disabled-1.bin", [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0x00]);
        var runner = new FakeProcessRunner(
            new ProcessExecutionResult(0, "info", ""),
            new ProcessExecutionResult(0, "50 MD5 d41d8cd98f00b204e9800998ecf8427e a.txt\n", ""),
            new ProcessExecutionResult(0, "ok", ""));
        var verifier = new InnoSetupVerifier(runner, _ => "innoextract.exe");

        var result = verifier.Verify(exe, new ScanOptions { CheckInnoSetup = true, EnableRarExtraction = false });

        Assert.True(result.IsOk);
        Assert.True(result.IsRarArchive);
        Assert.False(result.RarExtractionEnabled);
        Assert.Equal(["--test", "--silent", "--progress=1", exe], runner.Calls[2].Arguments);
    }

    [Fact]
    public void ResolveInnoExtract_RespectsOverrideThenBundledThenPath()
    {
        var baseDir = Path.Combine(_tempDir, "app");
        var toolsDir = Path.Combine(baseDir, "tools");
        Directory.CreateDirectory(toolsDir);

        var overrideExe = CreateFile("override-innoextract.exe", []);
        var bundledExe = Path.Combine(toolsDir, "innoextract.exe");
        File.WriteAllBytes(bundledExe, []);
        var pathExe = CreateFile("path-innoextract.exe", []);

        var verifier = new InnoSetupVerifier(
            new FakeProcessRunner(),
            name => name == "innoextract" ? pathExe : null,
            baseDir);

        // 1. Explicit override wins over bundled and PATH.
        Assert.Equal(overrideExe, verifier.ResolveInnoExtract(overrideExe));

        // 2. Non-existent explicit override returns null (never silently falls back).
        Assert.Null(verifier.ResolveInnoExtract(Path.Combine(_tempDir, "missing.exe")));

        // 3. Bundled tools/innoextract.exe wins over PATH.
        Assert.Equal(bundledExe, verifier.ResolveInnoExtract(null));

        // 4. Fallback to PATH when bundled binary is absent.
        File.Delete(bundledExe);
        Assert.Equal(pathExe, verifier.ResolveInnoExtract(null));
    }

    private string CreateFile(string relativePath, byte[] bytes)
    {
        var path = Path.Combine(_tempDir, relativePath);
        File.WriteAllBytes(path, bytes);
        return Path.GetFullPath(path);
    }

    private sealed class FakeProcessRunner(params ProcessExecutionResult[] responses) : IProcessRunner
    {
        private readonly Queue<ProcessExecutionResult> _responses = new(responses);

        public List<(string FileName, IReadOnlyList<string> Arguments, string? PrependToPath)> Calls { get; } = [];

        public ProcessExecutionResult Run(
            string fileName,
            IReadOnlyList<string> arguments,
            string? prependToPath = null,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Calls.Add((fileName, arguments, prependToPath));
            return _responses.Count > 0
                ? _responses.Dequeue()
                : new ProcessExecutionResult(0, string.Empty, string.Empty);
        }
    }
}
