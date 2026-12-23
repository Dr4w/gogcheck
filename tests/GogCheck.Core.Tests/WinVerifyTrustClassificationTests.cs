using GogCheck.Core;
using Xunit;

namespace GogCheck.Core.Tests;

public sealed class WinVerifyTrustClassificationTests
{
    [Fact]
    public void ClassifyResult_ErrorSuccessWithGog_ReturnsValidGog()
    {
        Assert.Equal(
            SignatureStatus.ValidGog,
            WinVerifyTrustVerifier.ClassifyResult(WinVerifyTrustVerifier.ErrorSuccess, isGogSigner: true));
    }

    [Fact]
    public void ClassifyResult_ErrorSuccessWithoutGog_ReturnsValidNonGog()
    {
        Assert.Equal(
            SignatureStatus.ValidNonGog,
            WinVerifyTrustVerifier.ClassifyResult(WinVerifyTrustVerifier.ErrorSuccess, isGogSigner: false));
    }

    [Fact]
    public void ClassifyResult_NoSignature_ReturnsNoSignature()
    {
        Assert.Equal(
            SignatureStatus.NoSignature,
            WinVerifyTrustVerifier.ClassifyResult(WinVerifyTrustVerifier.TrustENoSignature, isGogSigner: false));
    }

    [Theory]
    [InlineData(WinVerifyTrustVerifier.CryptERevocationOffline)]
    [InlineData(WinVerifyTrustVerifier.CertERevocationFailure)]
    [InlineData(WinVerifyTrustVerifier.CryptENoRevocationCheck)]
    public void ClassifyResult_OfflineOrIncompleteRevocation_NeverReturnsOk(uint hResult)
    {
        var status = WinVerifyTrustVerifier.ClassifyResult(hResult, isGogSigner: true);
        Assert.Equal(SignatureStatus.IncompleteVerification, status);
        Assert.NotEqual(SignatureStatus.ValidGog, status);
    }

    [Theory]
    [InlineData(WinVerifyTrustVerifier.TrustEBadDigest)]
    [InlineData(WinVerifyTrustVerifier.CertEExpired)]
    [InlineData(WinVerifyTrustVerifier.CertEUntrustedRoot)]
    [InlineData(WinVerifyTrustVerifier.CertEChaining)]
    [InlineData(WinVerifyTrustVerifier.CertERevoked)]
    [InlineData(WinVerifyTrustVerifier.TrustEExplicitDistrust)]
    [InlineData(0x800B9999u)]
    public void ClassifyResult_AnyOtherFailure_NeverReturnsOk(uint hResult)
    {
        var status = WinVerifyTrustVerifier.ClassifyResult(hResult, isGogSigner: true);
        Assert.Equal(SignatureStatus.InvalidSignature, status);
        Assert.NotEqual(SignatureStatus.ValidGog, status);
    }
}
