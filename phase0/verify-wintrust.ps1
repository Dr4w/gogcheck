param(
  [Parameter(Mandatory = $true, Position = 0)][string[]]$Installers,
  [string]$OtherExe = '',
  [string]$WorkDir = "$env:TEMP\gogcheck-phase0"
)

# Phase 0 (Option B) feasibility gate using Windows WinVerifyTrust.
# Requires: Windows 10/11, PowerShell 5.1+ or 7+.

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
$report = Join-Path $WorkDir 'phase0-wintrust-report.txt'

try { Stop-Transcript -ErrorAction SilentlyContinue | Out-Null } catch {}
Start-Transcript -Path $report -Force | Out-Null
try {

Add-Type -AssemblyName System.Security
if (-not ('WinTrustPhase0' -as [type])) {
Add-Type @"
using System;
using System.Runtime.InteropServices;

public static class WinTrustPhase0 {
  public const uint WTD_UI_NONE = 2;
  public const uint WTD_REVOKE_WHOLECHAIN = 1;
  public const uint WTD_CHOICE_FILE = 1;
  public const uint WTD_STATEACTION_VERIFY = 1;
  public const uint WTD_STATEACTION_CLOSE = 2;
  public const uint WTD_REVOCATION_CHECK_CHAIN = 0x00000040;
  public const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

  public const uint CERT_QUERY_OBJECT_FILE = 1;
  public const uint CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 0x400;
  public const uint CERT_QUERY_FORMAT_FLAG_BINARY = 2;
  public const uint CMSG_ENCODED_MESSAGE = 29;

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct WINTRUST_FILE_INFO {
    public uint cbStruct;
    public IntPtr pcwszFilePath;
    public IntPtr hFile;
    public IntPtr pgKnownSubject;
  }

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct WINTRUST_DATA {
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
  public static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

  [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CryptQueryObject(uint dwObjectType, string pvObject,
    uint dwExpectedContentTypeFlags, uint dwExpectedFormatTypeFlags, uint dwFlags,
    out uint pdwMsgAndCertEncodingType, out uint pdwContentType, out uint pdwFormatType,
    out IntPtr phCertStore, out IntPtr phMsg, out IntPtr ppvContext);

  [DllImport("crypt32.dll", SetLastError = true)]
  public static extern bool CryptMsgGetParam(IntPtr hMsg, uint dwParamType, uint dwIndex,
    byte[] pvData, ref uint pcbData);

  [DllImport("crypt32.dll", SetLastError = true)]
  public static extern bool CryptMsgClose(IntPtr hMsg);

  [DllImport("crypt32.dll", SetLastError = true)]
  public static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

  public static uint VerifyFile(string filePath, bool cacheOnly) {
    Guid actionId = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");
    IntPtr pathPtr = Marshal.StringToCoTaskMemUni(filePath);
    IntPtr fileInfoPtr = IntPtr.Zero;
    WINTRUST_DATA data = new WINTRUST_DATA();
    try {
      WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO();
      fileInfo.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
      fileInfo.pcwszFilePath = pathPtr;
      fileInfo.hFile = IntPtr.Zero;
      fileInfo.pgKnownSubject = IntPtr.Zero;

      fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
      Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

      data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
      data.dwUIChoice = WTD_UI_NONE;
      data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
      data.dwUnionChoice = WTD_CHOICE_FILE;
      data.pFile = fileInfoPtr;
      data.dwStateAction = WTD_STATEACTION_VERIFY;
      data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN | (cacheOnly ? WTD_CACHE_ONLY_URL_RETRIEVAL : 0u);

      uint result = WinVerifyTrust(IntPtr.Zero, actionId, ref data);
      return result;
    } finally {
      if (data.hWVTStateData != IntPtr.Zero) {
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(IntPtr.Zero, actionId, ref data);
      }
      if (fileInfoPtr != IntPtr.Zero) {
        Marshal.DestroyStructure(fileInfoPtr, typeof(WINTRUST_FILE_INFO));
        Marshal.FreeCoTaskMem(fileInfoPtr);
      }
      if (pathPtr != IntPtr.Zero) {
        Marshal.FreeCoTaskMem(pathPtr);
      }
    }
  }
}
"@
}

$ErrorNames = @{
  '0x00000000' = 'ERROR_SUCCESS'
  '0x800B0100' = 'TRUST_E_NOSIGNATURE'
  '0x800B0101' = 'CERT_E_EXPIRED'
  '0x800B0109' = 'CERT_E_UNTRUSTEDROOT'
  '0x800B010A' = 'CERT_E_CHAINING'
  '0x800B010C' = 'CERT_E_REVOKED'
  '0x800B010E' = 'CERT_E_REVOCATION_FAILURE'
  '0x800B0111' = 'TRUST_E_EXPLICIT_DISTRUST'
  '0x80096010' = 'TRUST_E_BAD_DIGEST'
  '0x80092012' = 'CRYPT_E_NO_REVOCATION_CHECK'
  '0x80092013' = 'CRYPT_E_REVOCATION_OFFLINE'
  '0x80092026' = 'CRYPT_E_SECURITY_SETTINGS'
}

function Format-HResult([uint32]$hr) {
  $hex = '0x{0:X8}' -f $hr
  $name = if ($ErrorNames.ContainsKey($hex)) { $ErrorNames[$hex] } else { 'UNKNOWN' }
  return "$hex ($name)"
}

function Get-EmbeddedSignedCms([string]$path) {
  [uint32]$enc = 0; [uint32]$ct = 0; [uint32]$ft = 0
  [IntPtr]$store = [IntPtr]::Zero; [IntPtr]$msg = [IntPtr]::Zero; [IntPtr]$ctx = [IntPtr]::Zero
  if (-not [WinTrustPhase0]::CryptQueryObject([WinTrustPhase0]::CERT_QUERY_OBJECT_FILE, $path,
       [WinTrustPhase0]::CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
       [WinTrustPhase0]::CERT_QUERY_FORMAT_FLAG_BINARY, 0,
       [ref]$enc, [ref]$ct, [ref]$ft, [ref]$store, [ref]$msg, [ref]$ctx)) {
    return $null
  }
  try {
    [uint32]$size = 0
    [void][WinTrustPhase0]::CryptMsgGetParam($msg, [WinTrustPhase0]::CMSG_ENCODED_MESSAGE, 0, $null, [ref]$size)
    $buf = New-Object byte[] $size
    if (-not [WinTrustPhase0]::CryptMsgGetParam($msg, [WinTrustPhase0]::CMSG_ENCODED_MESSAGE, 0, $buf, [ref]$size)) {
      return $null
    }
    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
    $cms.Decode($buf)
    return $cms
  } finally {
    if ($msg -ne [IntPtr]::Zero) { [void][WinTrustPhase0]::CryptMsgClose($msg) }
    if ($store -ne [IntPtr]::Zero) { [void][WinTrustPhase0]::CertCloseStore($store, 0) }
  }
}

function Get-SignerInfoTime($signerInfo) {
  foreach ($attr in $signerInfo.SignedAttributes) {
    if ($attr.Oid.Value -eq '1.2.840.113549.1.9.5') {
      foreach ($v in $attr.Values) {
        if ($v -is [System.Security.Cryptography.Pkcs.Pkcs9SigningTime]) {
          return $v.SigningTime.ToUniversalTime()
        }
      }
    }
  }
  return $null
}

function Get-Rfc3161TimestampTime([byte[]]$rawToken) {
  try {
    if ('System.Security.Cryptography.Pkcs.Rfc3161TimestampToken' -as [type]) {
      $token = $null
      [int]$consumed = 0
      if ([System.Security.Cryptography.Pkcs.Rfc3161TimestampToken]::TryDecode($rawToken, [ref]$token, [ref]$consumed)) {
        return $token.TokenInfo.Timestamp.UtcDateTime
      }
    }
  } catch {}
  try {
    $ts = New-Object System.Security.Cryptography.Pkcs.SignedCms
    $ts.Decode($rawToken)
    return (Get-SignerInfoTime $ts.SignerInfos[0])
  } catch {
    return $null
  }
}

function Get-SignatureMetadata([string]$path) {
  $cms = Get-EmbeddedSignedCms $path
  if ($null -eq $cms -or $cms.SignerInfos.Count -eq 0) {
    return [pscustomobject]@{
      Subject = '<none>'
      IsGog = $false
      TimestampType = 'none'
      TimestampUtc = $null
    }
  }
  $si = $cms.SignerInfos[0]
  $subject = if ($si.Certificate) { $si.Certificate.Subject } else { '<none>' }
  $isGog = $subject -match '(?:^|,\s*|/)O=GOG\s'
  $tsType = 'none'
  $tsTime = $null

  foreach ($cs in $si.CounterSignerInfos) {
    $t = Get-SignerInfoTime $cs
    if ($t) {
      $tsType = 'Authenticode CounterSigner'
      $tsTime = $t
      break
    }
  }
  if ($null -eq $tsTime) {
    foreach ($attr in $si.UnsignedAttributes) {
      if ($attr.Oid.Value -eq '1.3.6.1.4.1.311.3.3.1' -and $attr.Values.Count -gt 0) {
        $t = Get-Rfc3161TimestampTime $attr.Values[0].RawData
        if ($t) {
          $tsType = 'RFC3161'
          $tsTime = $t
          break
        }
      }
    }
  }
  if ($null -eq $tsTime) {
    $t = Get-SignerInfoTime $si
    if ($t) {
      $tsType = 'SignerInfo SigningTime'
      $tsTime = $t
    }
  }

  return [pscustomobject]@{
    Subject = $subject
    IsGog = $isGog
    TimestampType = $tsType
    TimestampUtc = $tsTime
  }
}

function Get-AppVerdict([uint32]$hr, [bool]$isGog) {
  # Fail-closed: NEVER return OK for any non-zero HRESULT (including offline/incomplete revocation checks).
  if ($hr -ne 0) {
    $hex = '0x{0:X8}' -f $hr
    if ($hex -eq '0x80092013' -or $hex -eq '0x800B010E' -or $hex -eq '0x80092012') {
      return 'INCOMPLETE_OFFLINE_OR_REVOCATION'
    }
    return 'SIGNATURE_INVALID'
  }
  if (-not $isGog) { return 'VALID_NON_GOG' }
  return 'OK_GOG'
}

function Run-Case($label, $path) {
  Write-Output "`n=== CASE: $label ==="
  Write-Output "FILE: $path"
  $hr = [WinTrustPhase0]::VerifyFile($path, $false)
  $meta = Get-SignatureMetadata $path
  $tsText = if ($meta.TimestampUtc) {
    "$($meta.TimestampUtc.ToString('yyyy-MM-dd HH:mm:ss')) UTC ($($meta.TimestampType))"
  } else {
    '<none>'
  }
  $verdict = Get-AppVerdict $hr $meta.IsGog
  Write-Output "WINVERIFYTRUST: $(Format-HResult $hr)"
  Write-Output "TIMESTAMP: $tsText"
  Write-Output "SIGNER_SUBJECT: $($meta.Subject)"
  Write-Output "GOG_MATCH: $($meta.IsGog)"
  Write-Output "VERDICT: $verdict"
}

for ($i = 0; $i -lt $Installers.Count; $i++) {
  $p = (Resolve-Path $Installers[$i]).Path
  Run-Case "GOG installer #$($i+1)" $p

  $copy = Join-Path $WorkDir ("{0}_1byte.exe" -f [IO.Path]::GetFileNameWithoutExtension($p))
  if (-not (Test-Path $copy)) {
    [IO.File]::Copy($p, $copy, $true)
    $fs = [IO.File]::Open($copy, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite)
    try {
      $off = if ($fs.Length -gt 8192) { 4096 } else { [int]($fs.Length / 2) }
      $fs.Position = $off
      $old = $fs.ReadByte()
      $new = $old -bxor 1
      $fs.Position = $off
      $fs.WriteByte([byte]$new)
      Write-Output "MODIFIED_BYTE: offset=$off old=0x$($old.ToString('X2')) new=0x$($new.ToString('X2'))"
    } finally {
      $fs.Dispose()
    }
  } else {
    Write-Output "MODIFIED_BYTE: reused existing $copy"
  }
  Run-Case "GOG installer #$($i+1) + 1 byte modified" $copy
}

if (-not $OtherExe) {
  $candidates = @(
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Mozilla Firefox\firefox.exe",
    "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe"
  )
  $OtherExe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if ($OtherExe -and (Test-Path $OtherExe)) {
  Run-Case 'Non-GOG signed exe' ((Resolve-Path $OtherExe).Path)
} else {
  Write-Output 'CASE Non-GOG SKIPPED: ripeti con -OtherExe "C:\percorso\exe_firmato_non_gog.exe"'
}

Write-Output "`nREPORT: $report"
} finally {
  try { Stop-Transcript | Out-Null } catch {}
}
