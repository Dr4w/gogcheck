namespace GogCheck.Core;

public sealed class GogCheckRunner
{
    private readonly ISignatureVerifier _signatureVerifier;
    private readonly IBinChecksumVerifier _binChecksumVerifier;
    private readonly IInnoSetupVerifier _innoSetupVerifier;

    public GogCheckRunner(
        ISignatureVerifier? signatureVerifier = null,
        IBinChecksumVerifier? binChecksumVerifier = null,
        IInnoSetupVerifier? innoSetupVerifier = null)
    {
        _signatureVerifier = signatureVerifier ?? new WinVerifyTrustVerifier();
        _binChecksumVerifier = binChecksumVerifier ?? new BinChecksumVerifier();
        _innoSetupVerifier = innoSetupVerifier ?? new InnoSetupVerifier();
    }

    public FileCheckResult CheckFile(string filePath, ScanOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentNullException.ThrowIfNull(options);
        cancellationToken.ThrowIfCancellationRequested();

        SignatureCheckResult? sig = options.CheckSignatures
            ? _signatureVerifier.Verify(filePath)
            : null;

        cancellationToken.ThrowIfCancellationRequested();

        BinCheckResult? bin = options.CheckBinaries
            ? _binChecksumVerifier.Verify(filePath, options.DisableBinChecksumCalculation, cancellationToken)
            : null;

        cancellationToken.ThrowIfCancellationRequested();

        InnoCheckResult? inno = options.CheckInnoSetup
            ? _innoSetupVerifier.Verify(filePath, options, cancellationToken)
            : null;

        return new FileCheckResult
        {
            FilePath = filePath,
            Signature = sig,
            Binaries = bin,
            InnoSetup = inno
        };
    }

    public ScanResult Scan(
        IEnumerable<string> inputs,
        ScanOptions options,
        Action<int, FileCheckResult>? onFileCompleted = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        ArgumentNullException.ThrowIfNull(options);
        cancellationToken.ThrowIfCancellationRequested();

        var files = FileDiscovery.DiscoverExecutables(inputs, options);
        var results = new List<FileCheckResult>(files.Count);

        // Sequential by default (MaxDegreeOfParallelism = 1) for parity with gogcheck.
        for (var i = 0; i < files.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = CheckFile(files[i], options, cancellationToken);
            results.Add(result);
            onFileCompleted?.Invoke(i + 1, result);
        }

        return new ScanResult
        {
            Files = results
        };
    }
}
