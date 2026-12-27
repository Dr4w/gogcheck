using GogCheck.Core;
using Xunit;

namespace GogCheck.Core.Tests;

public sealed class SettingsStoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _settingsPath;

    public SettingsStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "gogcheck-settings-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _settingsPath = Path.Combine(_tempDir, "nested", "settings.json");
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
    public void Load_WhenFileMissing_ReturnsDefaults()
    {
        var store = new SettingsStore(_settingsPath);
        var settings = store.Load();

        Assert.Null(settings.UnrarDirectory);
        Assert.True(settings.CheckSignatures);
        Assert.True(settings.CheckBinaries);
        Assert.False(settings.DisableBinChecksum);
        Assert.True(settings.CheckInnoSetup);
        Assert.False(settings.DisableInnoExtracting);
        Assert.True(settings.EnableRarExtraction);
        Assert.False(settings.AllExecutables);
        Assert.False(settings.Recursive);
    }

    [Fact]
    public void SaveAndLoad_RoundTripsAllFields()
    {
        var store = new SettingsStore(_settingsPath);
        var expected = new AppSettings
        {
            UnrarDirectory = @"C:\Tools\UnRAR",
            CheckSignatures = false,
            CheckBinaries = true,
            DisableBinChecksum = true,
            CheckInnoSetup = true,
            DisableInnoExtracting = true,
            EnableRarExtraction = false,
            AllExecutables = true,
            Recursive = true
        };

        store.Save(expected);
        var actual = store.Load();

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Load_WhenJsonCorrupted_ReturnsDefaultsWithoutThrowing()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_settingsPath)!);
        File.WriteAllText(_settingsPath, "{ invalid json !!!");

        var store = new SettingsStore(_settingsPath);
        var settings = store.Load();

        Assert.Equal(new AppSettings(), settings);
    }

    [Fact]
    public void Save_OverwritingExistingSettings_ReplacesAtomically()
    {
        var store = new SettingsStore(_settingsPath);
        store.Save(new AppSettings { UnrarDirectory = @"C:\First" });
        store.Save(new AppSettings { UnrarDirectory = null, Recursive = true });

        var loaded = store.Load();
        Assert.Null(loaded.UnrarDirectory);
        Assert.True(loaded.Recursive);
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(_settingsPath)!, "*.tmp"));
    }
}
