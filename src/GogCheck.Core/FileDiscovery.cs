using System.Text.RegularExpressions;

namespace GogCheck.Core;

public static partial class FileDiscovery
{
    public static IReadOnlyList<string> DiscoverExecutables(IEnumerable<string> inputs, ScanOptions options)
    {
        var results = new List<string>();
        var searchOption = options.Recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;

        foreach (var rawInput in inputs)
        {
            if (string.IsNullOrWhiteSpace(rawInput))
            {
                continue;
            }

            if (Directory.Exists(rawInput))
            {
                var files = Directory.EnumerateFiles(rawInput, "*", searchOption)
                    .Where(path => MatchesExecutableFilter(path, options.AllExecutables))
                    .OrderBy(path => path, StringComparer.Ordinal);
                results.AddRange(files);
            }
            else if (File.Exists(rawInput) && MatchesExecutableFilter(rawInput, options.AllExecutables))
            {
                results.Add(Path.GetFullPath(rawInput));
            }
        }

        return results;
    }

    public static bool MatchesExecutableFilter(string path, bool allExecutables)
    {
        var fileName = Path.GetFileName(path);
        return allExecutables
            ? AllExeRegex().IsMatch(fileName)
            : GogExeRegex().IsMatch(fileName);
    }

    [GeneratedRegex(@"^(setup_|patch_).*\.exe$", RegexOptions.IgnoreCase)]
    private static partial Regex GogExeRegex();

    [GeneratedRegex(@"\.exe$", RegexOptions.IgnoreCase)]
    private static partial Regex AllExeRegex();
}
