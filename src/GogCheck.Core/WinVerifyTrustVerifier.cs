using System.Runtime.InteropServices;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace GogCheck.Core;

public interface ISignatureVerifier
{
    SignatureCheckResult Verify(string filePath);
}

public sealed class WinVerifyTrustVerifier : ISignatureVerifier
{
    public const uint ErrorSuccess = 0x00000000;
    public const uint TrustENoSignature = 0x800B0100;
    public const uint CertEExpired = 0x800B0101;
    public const uint CertEUntrustedRoot = 0x800B0109;
    public const uint CertEChaining = 0x800B010A;
    public const uint CertERevoked = 0x800B010C;
    public const uint CertERevocationFailure = 0x800B010E;
    public const uint TrustEExplicitDistrust = 0x800B0111;
    public const uint TrustEBadDigest = 0x80096010;
    public const uint CryptENoRevocationCheck = 0x80092012;
    public const uint CryptERevocationOffline = 0x80092013;
    public const uint CryptESecuritySettings = 0x80092026;

    private static readonly Dictionary<uint, string> KnownErrorNames = new()
    {
        [ErrorSuccess] = "ERROR_SUCCESS",
        [TrustENoSignature] = "TRUST_E_NOSIGNATURE",
        [CertEExpired] = "CERT_E_EXPIRED",
        [CertEUntrustedRoot] = "CERT_E_UNTRUSTEDROOT",
        [CertEChaining] = "CERT_E_CHAINING",
        [CertERevoked] = "CERT_E_REVOKED",
        [CertERevocationFailure] = "CERT_E_REVOCATION_FAILURE",
        [TrustEExplicitDistrust] = "TRUST_E_EXPLICIT_DISTRUST",
        [TrustEBadDigest] = "TRUST_E_BAD_DIGEST",
        [CryptENoRevocationCheck] = "CRYPT_E_NO_REVOCATION_CHECK",
        [CryptERevocationOffline] = "CRYPT_E_REVOCATION_OFFLINE",
        [CryptESecuritySettings] = "CRYPT_E_SECURITY_SETTINGS"
    };

    private readonly bool _cacheOnlyUrlRetrieval;

    public WinVerifyTrustVerifier(bool cacheOnlyUrlRetrieval = false)
    {
        _cacheOnlyUrlRetrieval = cacheOnlyUrlRetrieval;
    }

    public static string GetHResultName(uint hResult) =>
        KnownErrorNames.TryGetValue(hResult, out var name) ? name : "UNKNOWN";

    /// <summary>
    /// Fail-closed classification of a WinVerifyTrust HRESULT combined with exact GOG signer identity.
    /// Only ERROR_SUCCESS (0x00000000) with a verified GOG organization returns ValidGog.
    /// </summary>
    public static SignatureStatus ClassifyResult(uint hResult, bool isGogSigner)
    {
        if (hResult == ErrorSuccess)
        {
            return isGogSigner ? SignatureStatus.ValidGog : SignatureStatus.ValidNonGog;
        }

        if (hResult == TrustENoSignature)
        {
            return SignatureStatus.NoSignature;
        }

        if (hResult is CryptERevocationOffline or CertERevocationFailure or CryptENoRevocationCheck)
        {
            return SignatureStatus.IncompleteVerification;
        }

        return SignatureStatus.InvalidSignature;
    }

    public SignatureCheckResult Verify(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        if (!OperatingSystem.IsWindows())
        {
            return new SignatureCheckResult
            {
                Status = SignatureStatus.Error,
                ErrorMessage = "WinVerifyTrust is only supported on Windows."
            };
        }

        if (!File.Exists(filePath))
        {
            return new SignatureCheckResult
            {
                Status = SignatureStatus.Error,
                ErrorMessage = $"File not found: {filePath}"
            };
        }

        uint hResult;
        try
        {
            hResult = NativeWinTrust.VerifyFile(filePath, _cacheOnlyUrlRetrieval);
        }
        catch (Exception ex)
        {
            return new SignatureCheckResult
            {
                Status = SignatureStatus.Error,
                ErrorMessage = ex.Message
            };
        }

        var metadata = ExtractMetadata(filePath);
        var status = ClassifyResult(hResult, metadata.IsGogSigner);

        return new SignatureCheckResult
        {
            Status = status,
            HResult = hResult,
            HResultName = GetHResultName(hResult),
            SignerSubject = metadata.Subject,
            SignerOrganization = metadata.Organization,
            IsGogSigner = metadata.IsGogSigner,
            TimestampUtc = metadata.TimestampUtc,
            TimestampKind = metadata.TimestampKind
        };
    }

    private sealed record SignatureMetadata(
        string? Subject,
        string? Organization,
        bool IsGogSigner,
        DateTimeOffset? TimestampUtc,
        TimestampKind TimestampKind);

    private static SignatureMetadata ExtractMetadata(string filePath)
    {
        try
        {
            var cms = NativeWinTrust.GetEmbeddedSignedCms(filePath);
            if (cms is null || cms.SignerInfos.Count == 0)
            {
                return new SignatureMetadata(null, null, false, null, TimestampKind.None);
            }

            var signerInfo = cms.SignerInfos[0];
            var cert = signerInfo.Certificate;
            string? subject = cert?.Subject;
            string? organization = null;
            bool isGog = false;

            if (cert is not null)
            {
                GogSignerMatcher.TryGetOrganization(cert.SubjectName, out organization);
                isGog = GogSignerMatcher.IsGogOrganization(organization);
            }

            var (tsUtc, tsKind) = ExtractTimestamp(signerInfo);
            return new SignatureMetadata(subject, organization, isGog, tsUtc, tsKind);
        }
        catch
        {
            // Fail-closed: if signer metadata cannot be decoded, IsGogSigner stays false.
            return new SignatureMetadata(null, null, false, null, TimestampKind.None);
        }
    }

    private static (DateTimeOffset? TimestampUtc, TimestampKind Kind) ExtractTimestamp(SignerInfo signerInfo)
    {
        foreach (var counterSigner in signerInfo.CounterSignerInfos)
        {
            var signingTime = GetPkcs9SigningTime(counterSigner);
            if (signingTime.HasValue)
            {
                return (signingTime.Value, TimestampKind.AuthenticodeCounterSigner);
            }
        }

        const string msRfc3161TimestampOid = "1.3.6.1.4.1.311.3.3.1";
        foreach (var attr in signerInfo.UnsignedAttributes)
        {
            if (string.Equals(attr.Oid.Value, msRfc3161TimestampOid, StringComparison.Ordinal) &&
                attr.Values.Count > 0)
            {
                var raw = attr.Values[0].RawData;
                if (Rfc3161TimestampToken.TryDecode(raw, out var token, out _))
                {
                    return (token.TokenInfo.Timestamp.ToUniversalTime(), TimestampKind.Rfc3161);
                }

                try
                {
                    var tsCms = new SignedCms();
                    tsCms.Decode(raw);
                    if (tsCms.SignerInfos.Count > 0)
                    {
                        var tsTime = GetPkcs9SigningTime(tsCms.SignerInfos[0]);
                        if (tsTime.HasValue)
                        {
                            return (tsTime.Value, TimestampKind.Rfc3161);
                        }
                    }
                }
                catch
                {
                    // Ignore malformed timestamp token; WinVerifyTrust remains authoritative.
                }
            }
        }

        var directTime = GetPkcs9SigningTime(signerInfo);
        if (directTime.HasValue)
        {
            return (directTime.Value, TimestampKind.SignerInfoSigningTime);
        }

        return (null, TimestampKind.None);
    }

    private static DateTimeOffset? GetPkcs9SigningTime(SignerInfo signerInfo)
    {
        const string signingTimeOid = "1.2.840.113549.1.9.5";
        foreach (var attr in signerInfo.SignedAttributes)
        {
            if (!string.Equals(attr.Oid.Value, signingTimeOid, StringComparison.Ordinal))
            {
                continue;
            }

            foreach (var value in attr.Values)
            {
                if (value is Pkcs9SigningTime st)
                {
                    return new DateTimeOffset(st.SigningTime.ToUniversalTime(), TimeSpan.Zero);
                }
            }
        }

        return null;
    }

    private static class NativeWinTrust
    {
        private const uint WtdUiNone = 2;
        private const uint WtdRevokeWholeChain = 1;
        private const uint WtdChoiceFile = 1;
        private const uint WtdStateActionVerify = 1;
        private const uint WtdStateActionClose = 2;
        private const uint WtdRevocationCheckChain = 0x00000040;
        private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;

        private const uint CertQueryObjectFile = 1;
        private const uint CertQueryContentFlagPkcs7SignedEmbed = 0x400;
        private const uint CertQueryFormatFlagBinary = 2;
        private const uint CmsgEncodedMessage = 29;

        private static readonly Guid GenericVerifyV2 = new("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustFileInfo
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(
            IntPtr hwnd,
            [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
            ref WinTrustData pWVTData);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptQueryObject(
            uint dwObjectType,
            string pvObject,
            uint dwExpectedContentTypeFlags,
            uint dwExpectedFormatTypeFlags,
            uint dwFlags,
            out uint pdwMsgAndCertEncodingType,
            out uint pdwContentType,
            out uint pdwFormatType,
            out IntPtr phCertStore,
            out IntPtr phMsg,
            out IntPtr ppvContext);

        [DllImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptMsgGetParam(
            IntPtr hMsg,
            uint dwParamType,
            uint dwIndex,
            byte[]? pvData,
            ref uint pcbData);

        [DllImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptMsgClose(IntPtr hMsg);

        [DllImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

        public static uint VerifyFile(string filePath, bool cacheOnly)
        {
            var pathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfoPtr = IntPtr.Zero;
            var data = new WinTrustData();
            try
            {
                var fileInfo = new WinTrustFileInfo
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                    pcwszFilePath = pathPtr
                };

                fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                data = new WinTrustData
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                    dwUIChoice = WtdUiNone,
                    fdwRevocationChecks = WtdRevokeWholeChain,
                    dwUnionChoice = WtdChoiceFile,
                    pFile = fileInfoPtr,
                    dwStateAction = WtdStateActionVerify,
                    dwProvFlags = WtdRevocationCheckChain | (cacheOnly ? WtdCacheOnlyUrlRetrieval : 0u)
                };

                return WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref data);
            }
            finally
            {
                if (data.hWVTStateData != IntPtr.Zero)
                {
                    data.dwStateAction = WtdStateActionClose;
                    _ = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref data);
                }

                if (fileInfoPtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
                    Marshal.FreeCoTaskMem(fileInfoPtr);
                }

                Marshal.FreeCoTaskMem(pathPtr);
            }
        }

        public static SignedCms? GetEmbeddedSignedCms(string filePath)
        {
            if (!CryptQueryObject(
                    CertQueryObjectFile,
                    filePath,
                    CertQueryContentFlagPkcs7SignedEmbed,
                    CertQueryFormatFlagBinary,
                    0,
                    out _,
                    out _,
                    out _,
                    out var store,
                    out var msg,
                    out _))
            {
                return null;
            }

            try
            {
                uint size = 0;
                _ = CryptMsgGetParam(msg, CmsgEncodedMessage, 0, null, ref size);
                if (size == 0)
                {
                    return null;
                }

                var buffer = new byte[size];
                if (!CryptMsgGetParam(msg, CmsgEncodedMessage, 0, buffer, ref size))
                {
                    return null;
                }

                var cms = new SignedCms();
                cms.Decode(buffer);
                return cms;
            }
            finally
            {
                if (msg != IntPtr.Zero)
                {
                    _ = CryptMsgClose(msg);
                }

                if (store != IntPtr.Zero)
                {
                    _ = CertCloseStore(store, 0);
                }
            }
        }
    }
}
