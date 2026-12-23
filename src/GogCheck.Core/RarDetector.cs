namespace GogCheck.Core;

public static class RarDetector
{
    // RAR v1.5-v4.x: 52 61 72 21 1A 07 00
    private static ReadOnlySpan<byte> Rar4Magic => [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

    // RAR v5.0+: 52 61 72 21 1A 07 01 00
    private static ReadOnlySpan<byte> Rar5Magic => [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

    public static bool IsRarArchive(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return false;
        }

        try
        {
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            Span<byte> header = stackalloc byte[8];
            var read = stream.Read(header);
            return IsRarHeader(header[..read]);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static bool IsRarHeader(ReadOnlySpan<byte> header)
    {
        if (header.Length >= Rar5Magic.Length && header[..Rar5Magic.Length].SequenceEqual(Rar5Magic))
        {
            return true;
        }

        return header.Length >= Rar4Magic.Length && header[..Rar4Magic.Length].SequenceEqual(Rar4Magic);
    }
}
