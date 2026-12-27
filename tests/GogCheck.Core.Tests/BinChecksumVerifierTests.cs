using System.Security.Cryptography;
using System.Text;
using GogCheck.Core;
using Xunit;

namespace GogCheck.Core.Tests;

public sealed class BinChecksumVerifierTests : IDisposable
{
    private readonly string _tempDir;

    public BinChecksumVerifierTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "gogcheck-tests-" + Guid.NewGuid().ToString("N"));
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
    public void Verify_ZeroExpectedNoBinFiles_ReturnsOk()
    {
        var exe = CreateExe("setup_zero.exe", "padding-00#GOGCRCSTRING");
        var result = new BinChecksumVerifier().Verify(exe);

        Assert.True(result.IsOk);
        Assert.Equal(BinCheckStatus.Ok, result.Status);
        Assert.Equal(0, result.ExpectedCount);
        Assert.Equal(0, result.FoundCount);
    }

    [Fact]
    public void Verify_ZeroExpectedWithBinFiles_ReturnsUnexpectedBinFilesPresent()
    {
        var exe = CreateExe("setup_zero_extra.exe", "00#GOGCRCSTRING");
        CreateBin("setup_zero_extra-1.bin", "data");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.UnexpectedBinFilesPresent, result.Status);
        Assert.Equal(1, result.FoundCount);
    }

    [Fact]
    public void Verify_MissingMarkerNoBinFiles_ReturnsChecksumsMissingNoBinFiles()
    {
        var exe = CreateExe("setup_no_marker.exe", "plain exe content");
        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.ChecksumsMissingNoBinFiles, result.Status);
    }

    [Fact]
    public void Verify_MissingMarkerWithBinFiles_ReturnsChecksumsMissingWithBinFiles()
    {
        var exe = CreateExe("setup_no_marker_bins.exe", "plain exe content");
        CreateBin("setup_no_marker_bins-1.bin", "data");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.ChecksumsMissingWithBinFiles, result.Status);
        Assert.Equal(1, result.FoundCount);
    }

    [Fact]
    public void Verify_TwoValidBinFiles_ReturnsOk()
    {
        var hash1 = ComputeMd5("part-one");
        var hash2 = ComputeMd5("part-two");
        var exe = CreateExe("setup_two.exe", $"prefix|{hash1}{hash2}02#GOGCRCSTRING|trailer");
        CreateBin("setup_two-1.bin", "part-one");
        CreateBin("setup_two-2.bin", "part-two");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.True(result.IsOk);
        Assert.Equal(2, result.ExpectedCount);
        Assert.Equal(2, result.FoundCount);
        Assert.All(result.Files, f => Assert.Equal(BinFileStatus.Ok, f.Status));
    }

    [Fact]
    public void Verify_MapsChecksumByPartNumber_NotByEnumerationOrder()
    {
        // Regression test for gogcheck commit a203355:
        // When only -2.bin is present, it must be checked against checksum #2 (not #1).
        var hash1 = ComputeMd5("part-one");
        var hash2 = ComputeMd5("part-two");
        var exe = CreateExe("setup_part2.exe", $"{hash1}{hash2}02#GOGCRCSTRING");
        CreateBin("setup_part2-2.bin", "part-two");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.WrongBinFileCount, result.Status);
        var bin2 = Assert.Single(result.Files);
        Assert.Equal(2, bin2.PartNumber);
        Assert.Equal(hash2, bin2.ExpectedMd5);
        Assert.Equal(BinFileStatus.Ok, bin2.Status);
    }

    [Fact]
    public void Verify_CaseInsensitiveExeExtensionAndMarkerAndHashes_ReturnsOk()
    {
        var hash = ComputeMd5("payload").ToUpperInvariant();
        var exe = CreateExe("SETUP_UPPER.EXE", $"junk|{hash}01#gogcrcstring|end");
        CreateBin("SETUP_UPPER-1.bin", "payload");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.True(result.IsOk);
        var bin = Assert.Single(result.Files);
        Assert.Equal(BinFileStatus.Ok, bin.Status);
    }

    [Fact]
    public void Verify_MarkerStraddlingChunkBoundary_ReturnsOk()
    {
        var hash = ComputeMd5("boundary-data");
        // Small chunk size (16 bytes) forces #GOGCRCSTRING and prefix to straddle chunk boundaries.
        var payload = new string('X', 20) + hash + "01#GOGCRCSTRING" + new string('Y', 19);
        var exe = CreateExe("setup_boundary.exe", payload);
        CreateBin("setup_boundary-1.bin", "boundary-data");

        var result = new BinChecksumVerifier(chunkSize: 16).Verify(exe);

        Assert.True(result.IsOk);
        var bin = Assert.Single(result.Files);
        Assert.Equal(BinFileStatus.Ok, bin.Status);
    }

    [Fact]
    public void Verify_MultipleMarkers_UsesLastMarker()
    {
        var wrongHash = ComputeMd5("old");
        var rightHash = ComputeMd5("new");
        var exe = CreateExe("setup_last.exe", $"{wrongHash}01#GOGCRCSTRING|{rightHash}01#GOGCRCSTRING");
        CreateBin("setup_last-1.bin", "new");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.True(result.IsOk);
    }

    [Fact]
    public void Verify_WrongChecksum_ReturnsBinVerificationFailed()
    {
        var expectedHash = ComputeMd5("expected");
        var exe = CreateExe("setup_bad.exe", $"{expectedHash}01#GOGCRCSTRING");
        CreateBin("setup_bad-1.bin", "corrupted");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.BinVerificationFailed, result.Status);
        var bin = Assert.Single(result.Files);
        Assert.Equal(BinFileStatus.Mismatch, bin.Status);
        Assert.Equal(expectedHash, bin.ExpectedMd5);
        Assert.Equal(ComputeMd5("corrupted"), bin.ActualMd5);
    }

    [Fact]
    public void Verify_DisableChecksumCalculation_SkipsMd5Check()
    {
        // Regression test for -B flag: must skip MD5 calculation while validating presence & count.
        var expectedHash = ComputeMd5("expected");
        var exe = CreateExe("setup_skip.exe", $"{expectedHash}01#GOGCRCSTRING");
        CreateBin("setup_skip-1.bin", "different-content");

        var result = new BinChecksumVerifier().Verify(exe, disableChecksumCalculation: true);

        Assert.True(result.IsOk);
        var bin = Assert.Single(result.Files);
        Assert.Equal(BinFileStatus.FoundSkipped, bin.Status);
        Assert.Null(bin.ActualMd5);
    }

    [Fact]
    public void Verify_LockedBinFile_ReportsReadErrorAndFails()
    {
        // Regression test for gogcheck commit a203355: md5 read failures must fail cleanly.
        var expectedHash = ComputeMd5("content");
        var exe = CreateExe("setup_locked.exe", $"{expectedHash}01#GOGCRCSTRING");
        var binPath = CreateBin("setup_locked-1.bin", "content");

        using var lockStream = new FileStream(binPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.BinVerificationFailed, result.Status);
        var bin = Assert.Single(result.Files);
        Assert.Equal(BinFileStatus.ReadError, bin.Status);
    }

    [Fact]
    public void Verify_UnexpectedBinPartName_MarkedUnexpected()
    {
        var hash = ComputeMd5("part1");
        var exe = CreateExe("setup_unexp.exe", $"{hash}01#GOGCRCSTRING");
        CreateBin("setup_unexp-1.bin", "part1");
        CreateBin("setup_unexp-extra.bin", "junk");

        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.WrongBinFileCount, result.Status);
        Assert.Contains(result.Files, f => f.FileName == "setup_unexp-extra.bin" && f.Status == BinFileStatus.Unexpected);
    }

    [Fact]
    public void Verify_TruncatedHashSection_ReturnsMalformedChecksumData()
    {
        var exe = CreateExe("setup_trunc.exe", "abc12302#GOGCRCSTRING");
        var result = new BinChecksumVerifier().Verify(exe);

        Assert.False(result.IsOk);
        Assert.Equal(BinCheckStatus.MalformedChecksumData, result.Status);
    }

    [Fact]
    public void Verify_ReportsMd5ProgressFromZeroToHundred()
    {
        var hash = ComputeMd5("progress-payload");
        var exe = CreateExe("setup_progress.exe", $"{hash}01#GOGCRCSTRING");
        CreateBin("setup_progress-1.bin", "progress-payload");

        var reports = new List<ScanProgress>();
        var progress = new InlineProgress(reports);

        var result = new BinChecksumVerifier().Verify(exe, progress: progress, fileIndex: 1, totalFiles: 1);

        Assert.True(result.IsOk);
        Assert.NotEmpty(reports);
        Assert.Contains(reports, r => r.Percent == 0.0);
        Assert.Contains(reports, r => r.Percent == 100.0);
        Assert.All(reports, r =>
        {
            Assert.Equal(1, r.FileIndex);
            Assert.Equal(1, r.TotalFiles);
            Assert.Equal("setup_progress.exe", r.FileName);
            Assert.Contains(".bin MD5", r.Stage);
        });
    }

    private sealed class InlineProgress(List<ScanProgress> reports) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => reports.Add(value);
    }

    private string CreateExe(string name, string content)
    {
        var path = Path.Combine(_tempDir, name);
        File.WriteAllText(path, content, Encoding.ASCII);
        return path;
    }

    private string CreateBin(string name, string content)
    {
        var path = Path.Combine(_tempDir, name);
        File.WriteAllText(path, content, Encoding.ASCII);
        return path;
    }

    private static string ComputeMd5(string content) =>
        Convert.ToHexStringLower(MD5.HashData(Encoding.ASCII.GetBytes(content)));
}
