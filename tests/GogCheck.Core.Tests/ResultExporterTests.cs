using System.Text.Json;
using GogCheck.Core;
using Xunit;

namespace GogCheck.Core.Tests;

public sealed class ResultExporterTests
{
    private static IReadOnlyList<FileCheckResult> CreateSampleResults() =>
    [
        new FileCheckResult
        {
            FilePath = @"C:\Games\setup_ok.exe",
            Signature = new SignatureCheckResult
            {
                Status = SignatureStatus.ValidGog,
                HResult = WinVerifyTrustVerifier.ErrorSuccess,
                HResultName = "ERROR_SUCCESS",
                SignerOrganization = "GOG Sp. z o.o.",
                IsGogSigner = true,
                TimestampUtc = new DateTimeOffset(2025, 10, 21, 2, 34, 31, TimeSpan.Zero),
                TimestampKind = TimestampKind.AuthenticodeCounterSigner
            },
            Binaries = new BinCheckResult
            {
                Status = BinCheckStatus.Ok,
                ExpectedCount = 1,
                FoundCount = 1,
                Files =
                [
                    new BinFileResult
                    {
                        FilePath = @"C:\Games\setup_ok-1.bin",
                        FileName = "setup_ok-1.bin",
                        PartNumber = 1,
                        ExpectedMd5 = "abc",
                        ActualMd5 = "abc",
                        Status = BinFileStatus.Ok
                    }
                ]
            },
            InnoSetup = new InnoCheckResult
            {
                Status = InnoCheckStatus.Ok,
                Summary = new InnoListSummary
                {
                    FileCount = 10,
                    TotalBytes = 1048576,
                    Sha1Count = 6,
                    Md5Count = 4
                },
                ExtractionAttempted = true
            }
        },
        new FileCheckResult
        {
            FilePath = @"C:\Games, ""Quoted""\setup_bad.exe",
            Signature = new SignatureCheckResult
            {
                Status = SignatureStatus.ValidNonGog,
                HResult = WinVerifyTrustVerifier.ErrorSuccess,
                HResultName = "ERROR_SUCCESS",
                SignerOrganization = "Other, Inc.",
                IsGogSigner = false
            }
        }
    ];

    [Fact]
    public void ExportText_IncludesSummaryAndErrorReasons()
    {
        var text = ResultExporter.Export(CreateSampleResults(), ExportFormat.Text);

        Assert.Contains("setup_ok.exe - OK", text);
        Assert.Contains("2025-10-21 02:34:31 UTC", text);
        Assert.Contains("digital signature not from GOG", text);
        Assert.Contains("2 files checked, 1 error", text);
    }

    [Fact]
    public void ExportCsv_EscapesCommasAndQuotesProperly()
    {
        var csv = ResultExporter.Export(CreateSampleResults(), ExportFormat.Csv);
        var lines = csv.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal(3, lines.Length);
        Assert.StartsWith("FilePath,Overall,SignatureStatus", lines[0]);
        Assert.Contains("ValidGog,0x00000000,GOG Sp. z o.o.,true", lines[1]);
        Assert.Contains("\"C:\\Games, \"\"Quoted\"\"\\setup_bad.exe\"", lines[2]);
        Assert.Contains("\"Other, Inc.\"", lines[2]);
    }

    [Fact]
    public void ExportJson_ProducesValidStructuredJson()
    {
        var json = ResultExporter.Export(CreateSampleResults(), ExportFormat.Json);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.Equal(2, root.GetProperty("checkedCount").GetInt32());
        Assert.Equal(1, root.GetProperty("errorCount").GetInt32());
        var first = root.GetProperty("files")[0];
        Assert.Equal("ValidGog", first.GetProperty("Signature").GetProperty("Status").GetString());
        Assert.Equal("Ok", first.GetProperty("InnoSetup").GetProperty("Status").GetString());
    }

    [Fact]
    public void Scan_WithPreCancelledToken_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var runner = new GogCheckRunner();
        Assert.Throws<OperationCanceledException>(() =>
            runner.Scan([Path.GetTempPath()], new ScanOptions(), cancellationToken: cts.Token));
    }

    [Fact]
    public void BinChecksumVerifier_WithPreCancelledToken_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var verifier = new BinChecksumVerifier();
        Assert.Throws<OperationCanceledException>(() =>
            verifier.Verify(Path.Combine(Path.GetTempPath(), "setup_dummy.exe"), cancellationToken: cts.Token));
    }

    [Fact]
    public void InnoSetupVerifier_WithPreCancelledToken_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var verifier = new InnoSetupVerifier();
        Assert.Throws<OperationCanceledException>(() =>
            verifier.Verify(Path.Combine(Path.GetTempPath(), "setup_dummy.exe"), new ScanOptions { CheckInnoSetup = true }, cts.Token));
    }
}
