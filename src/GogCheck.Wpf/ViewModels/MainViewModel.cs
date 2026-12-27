using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using GogCheck.Core;
using Microsoft.Win32;

namespace GogCheck.Wpf.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    private readonly GogCheckRunner _runner = new();
    private readonly SettingsStore _settingsStore;
    private CancellationTokenSource? _cts;

    private string _targetPath = string.Empty;
    private bool _checkSignatures = true;
    private bool _checkBinaries = true;
    private bool _disableBinChecksum;
    private bool _checkInnoSetup = true;
    private bool _disableInnoExtracting;
    private bool _enableRarExtraction = true;
    private bool _allExecutables;
    private bool _recursive;
    private string _unrarDirectory = string.Empty;
    private bool _isScanning;
    private string _statusText = "Ready. Drop files/folders or choose a target to scan.";
    private ResultRowViewModel? _selectedRow;

    public MainViewModel() : this(new SettingsStore())
    {
    }

    public MainViewModel(SettingsStore settingsStore)
    {
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        LoadSettings();

        BrowseFilesCommand = new RelayCommand(BrowseFiles, () => !IsScanning);
        BrowseFolderCommand = new RelayCommand(BrowseFolder, () => !IsScanning);
        BrowseUnrarDirCommand = new RelayCommand(BrowseUnrarDir, () => !IsScanning);
        ScanCommand = new RelayCommand(() => _ = RunScanAsync(), CanScan);
        StopCommand = new RelayCommand(StopScan, () => IsScanning);
        ClearCommand = new RelayCommand(ClearResults, () => !IsScanning && Results.Count > 0);
        ExportTextCommand = new RelayCommand(() => ExportResults(ExportFormat.Text, "Text file (*.txt)|*.txt", "gogcheck-report.txt"), () => Results.Count > 0);
        ExportCsvCommand = new RelayCommand(() => ExportResults(ExportFormat.Csv, "CSV file (*.csv)|*.csv", "gogcheck-report.csv"), () => Results.Count > 0);
        ExportJsonCommand = new RelayCommand(() => ExportResults(ExportFormat.Json, "JSON file (*.json)|*.json", "gogcheck-report.json"), () => Results.Count > 0);
    }

    public ObservableCollection<ResultRowViewModel> Results { get; } = [];

    public List<string> PendingInputs { get; } = [];

    public string TargetPath
    {
        get => _targetPath;
        set
        {
            if (SetProperty(ref _targetPath, value))
            {
                PendingInputs.Clear();
                ScanCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool CheckSignatures
    {
        get => _checkSignatures;
        set
        {
            if (SetProperty(ref _checkSignatures, value))
            {
                ScanCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool CheckBinaries
    {
        get => _checkBinaries;
        set
        {
            if (SetProperty(ref _checkBinaries, value))
            {
                ScanCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool DisableBinChecksum
    {
        get => _disableBinChecksum;
        set => SetProperty(ref _disableBinChecksum, value);
    }

    public bool CheckInnoSetup
    {
        get => _checkInnoSetup;
        set
        {
            if (SetProperty(ref _checkInnoSetup, value))
            {
                ScanCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool DisableInnoExtracting
    {
        get => _disableInnoExtracting;
        set => SetProperty(ref _disableInnoExtracting, value);
    }

    public bool EnableRarExtraction
    {
        get => _enableRarExtraction;
        set => SetProperty(ref _enableRarExtraction, value);
    }

    public bool AllExecutables
    {
        get => _allExecutables;
        set => SetProperty(ref _allExecutables, value);
    }

    public bool Recursive
    {
        get => _recursive;
        set => SetProperty(ref _recursive, value);
    }

    public string UnrarDirectory
    {
        get => _unrarDirectory;
        set => SetProperty(ref _unrarDirectory, value);
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                BrowseFilesCommand.RaiseCanExecuteChanged();
                BrowseFolderCommand.RaiseCanExecuteChanged();
                BrowseUnrarDirCommand.RaiseCanExecuteChanged();
                ScanCommand.RaiseCanExecuteChanged();
                StopCommand.RaiseCanExecuteChanged();
                ClearCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public ResultRowViewModel? SelectedRow
    {
        get => _selectedRow;
        set => SetProperty(ref _selectedRow, value);
    }

    public int CheckedCount => Results.Count;
    public int ErrorCount => Results.Count(r => !r.IsOk);

    public RelayCommand BrowseFilesCommand { get; }
    public RelayCommand BrowseFolderCommand { get; }
    public RelayCommand BrowseUnrarDirCommand { get; }
    public RelayCommand ScanCommand { get; }
    public RelayCommand StopCommand { get; }
    public RelayCommand ClearCommand { get; }
    public RelayCommand ExportTextCommand { get; }
    public RelayCommand ExportCsvCommand { get; }
    public RelayCommand ExportJsonCommand { get; }

    public void SetDroppedPaths(IEnumerable<string> paths)
    {
        var list = paths.Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        if (list.Count == 0)
        {
            return;
        }

        PendingInputs.Clear();
        PendingInputs.AddRange(list);
        _targetPath = list.Count == 1 ? list[0] : $"{list.Count} items selected";
        OnPropertyChanged(nameof(TargetPath));
        ScanCommand.RaiseCanExecuteChanged();
        StatusText = $"Selected {list.Count} item(s). Ready to scan.";
    }

    private bool CanScan() =>
        !IsScanning &&
        (CheckSignatures || CheckBinaries || CheckInnoSetup) &&
        (PendingInputs.Count > 0 || !string.IsNullOrWhiteSpace(TargetPath));

    private void BrowseFiles()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select GOG installer executable(s)",
            Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*",
            Multiselect = true
        };

        if (dialog.ShowDialog() == true && dialog.FileNames.Length > 0)
        {
            SetDroppedPaths(dialog.FileNames);
        }
    }

    private void BrowseFolder()
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Select folder containing GOG installers"
        };

        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            SetDroppedPaths([dialog.FolderName]);
        }
    }

    private void BrowseUnrarDir()
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Select folder containing unrar.exe / unar.exe"
        };

        if (dialog.ShowDialog() == true)
        {
            UnrarDirectory = dialog.FolderName;
            SaveSettings();
        }
    }

    public void SaveSettings()
    {
        try
        {
            _settingsStore.Save(new AppSettings
            {
                UnrarDirectory = string.IsNullOrWhiteSpace(UnrarDirectory) ? null : UnrarDirectory.Trim(),
                CheckSignatures = CheckSignatures,
                CheckBinaries = CheckBinaries,
                DisableBinChecksum = DisableBinChecksum,
                CheckInnoSetup = CheckInnoSetup,
                DisableInnoExtracting = DisableInnoExtracting,
                EnableRarExtraction = EnableRarExtraction,
                AllExecutables = AllExecutables,
                Recursive = Recursive
            });
        }
        catch (Exception ex)
        {
            StatusText = $"Failed to save settings: {ex.Message}";
        }
    }

    private void LoadSettings()
    {
        var settings = _settingsStore.Load();
        _unrarDirectory = settings.UnrarDirectory ?? string.Empty;
        _checkSignatures = settings.CheckSignatures;
        _checkBinaries = settings.CheckBinaries;
        _disableBinChecksum = settings.DisableBinChecksum;
        _checkInnoSetup = settings.CheckInnoSetup;
        _disableInnoExtracting = settings.DisableInnoExtracting;
        _enableRarExtraction = settings.EnableRarExtraction;
        _allExecutables = settings.AllExecutables;
        _recursive = settings.Recursive;
    }

    private void ClearResults()
    {
        Results.Clear();
        SelectedRow = null;
        RaiseResultCommands();
        StatusText = "Cleared.";
    }

    private void StopScan()
    {
        if (_cts is { IsCancellationRequested: false })
        {
            StatusText = "Stopping scan...";
            _cts.Cancel();
        }
    }

    private async Task RunScanAsync()
    {
        var inputs = PendingInputs.Count > 0
            ? PendingInputs.ToList()
            : [TargetPath.Trim()];

        var options = new ScanOptions
        {
            CheckSignatures = CheckSignatures,
            CheckBinaries = CheckBinaries,
            DisableBinChecksumCalculation = DisableBinChecksum,
            CheckInnoSetup = CheckInnoSetup,
            DisableInnoExtracting = DisableInnoExtracting,
            EnableRarExtraction = EnableRarExtraction,
            UnrarDirectory = string.IsNullOrWhiteSpace(UnrarDirectory) ? null : UnrarDirectory.Trim(),
            AllExecutables = AllExecutables,
            Recursive = Recursive,
            MaxDegreeOfParallelism = 1
        };

        Results.Clear();
        SelectedRow = null;
        RaiseResultCommands();

        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        IsScanning = true;
        StatusText = "Scanning...";

        try
        {
            var scanResult = await Task.Run(() =>
                _runner.Scan(
                    inputs,
                    options,
                    (index, fileResult) =>
                    {
                        var row = new ResultRowViewModel(index, fileResult);
                        Application.Current.Dispatcher.Invoke(() =>
                        {
                            Results.Add(row);
                            SelectedRow ??= row;
                            RaiseResultCommands();
                            StatusText = $"Checked {CheckedCount} file(s), {ErrorCount} error(s)...";
                        });
                    },
                    token),
                token);

            StatusText = scanResult.CheckedCount == 0
                ? "No matching .exe files found."
                : $"Done: {scanResult.CheckedCount} file(s) checked, {scanResult.ErrorCount} error(s).";
        }
        catch (OperationCanceledException)
        {
            StatusText = $"Stopped after {CheckedCount} file(s), {ErrorCount} error(s).";
        }
        catch (Exception ex)
        {
            StatusText = $"Error: {ex.Message}";
        }
        finally
        {
            _cts.Dispose();
            _cts = null;
            IsScanning = false;
            RaiseResultCommands();
        }
    }

    private void ExportResults(ExportFormat format, string filter, string defaultFileName)
    {
        var dialog = new SaveFileDialog
        {
            Title = $"Export results ({format})",
            Filter = filter,
            FileName = defaultFileName
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            var content = ResultExporter.Export(Results.Select(r => r.Result).ToList(), format);
            File.WriteAllText(dialog.FileName, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            StatusText = $"Exported {Results.Count} result(s) to {dialog.FileName}";
        }
        catch (Exception ex)
        {
            StatusText = $"Export failed: {ex.Message}";
        }
    }

    private void RaiseResultCommands()
    {
        OnPropertyChanged(nameof(CheckedCount));
        OnPropertyChanged(nameof(ErrorCount));
        ClearCommand.RaiseCanExecuteChanged();
        ExportTextCommand.RaiseCanExecuteChanged();
        ExportCsvCommand.RaiseCanExecuteChanged();
        ExportJsonCommand.RaiseCanExecuteChanged();
    }
}
