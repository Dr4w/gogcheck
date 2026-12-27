using GogCheck.Core;
using Xunit;

namespace GogCheck.Core.Tests;

public sealed class FileDiscoveryAndRunnerTests : IDisposable
{
    private readonly string _tempDir;

    public FileDiscoveryAndRunnerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "gogcheck-discovery-" + Guid.NewGuid().ToString("N"));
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
    public void DiscoverExecutables_FiltersByPrefixAndRespectsRecursion()
    {
        var subDir = Path.Combine(_tempDir, "sub");
        Directory.CreateDirectory(subDir);

        var setup = Touch(Path.Combine(_tempDir, "setup_b.exe"));
        var patch = Touch(Path.Combine(_tempDir, "patch_a.EXE"));
        var other = Touch(Path.Combine(_tempDir, "helper.exe"));
        var nested = Touch(Path.Combine(subDir, "setup_nested.exe"));

        var defaultFiles = FileDiscovery.DiscoverExecutables([_tempDir], new ScanOptions());
        Assert.Equal([patch, setup], defaultFiles);

        var allTop = FileDiscovery.DiscoverExecutables([_tempDir], new ScanOptions { AllExecutables = true });
        Assert.Equal([other, patch, setup], allTop);

        var recursive = FileDiscovery.DiscoverExecutables([_tempDir], new ScanOptions { Recursive = true });
        Assert.Equal([patch, setup, nested], recursive);
    }

    [Fact]
    public void Scan_AggregatesSignatureAndBinaryResults()
    {
        var exe = Touch(Path.Combine(_tempDir, "setup_game.exe"));
        var runner = new GogCheckRunner(
            new StubSignatureVerifier(new SignatureCheckResult
            {
                Status = SignatureStatus.ValidNonGog,
                HResult = WinVerifyTrustVerifier.ErrorSuccess,
                HResultName = "ERROR_SUCCESS",
                SignerOrganization = "Microsoft Corporation",
                IsGogSigner = false
            }),
            new StubBinVerifier(new BinCheckResult
            {
                Status = BinCheckStatus.Ok,
                ExpectedCount = 0,
                FoundCount = 0
            }));

        var result = runner.Scan([exe], new ScanOptions());

        Assert.Equal(1, result.CheckedCount);
        Assert.Equal(1, result.ErrorCount);
        Assert.False(result.IsOk);
        Assert.Contains("digital signature not from GOG", result.Files[0].ErrorReasons);
    }

    private static string Touch(string path)
    {
        File.WriteAllBytes(path, []);
        return Path.GetFullPath(path);
    }

    private sealed class StubSignatureVerifier(SignatureCheckResult result) : ISignatureVerifier
    {
        public SignatureCheckResult Verify(string filePath) => result;
    }

    private sealed class StubBinVerifier(BinCheckResult result) : IBinChecksumVerifier
    {
        public BinCheckResult Verify(
            string exePath,
            bool disableChecksumCalculation = false,
            CancellationToken cancellationToken = default,
            IProgress<ScanProgress>? progress = null,
            int fileIndex = 1,
            int totalFiles = 1) => result;
    }
}
