using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Controls.Selection;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Proxify.Client.Gui.Support;
using Proxify.Client.Sessions;
using Proxify.Common.Crypto;
using Proxify.Common.Metrics;
using Proxify.Common.Networking;
using Proxify.Common.Quic;

namespace Proxify.Client.Gui;

/// <summary>
/// Главное окно GUI-клиента (Avalonia, Windows/Linux). Разметка — в MainWindow.axaml;
/// этот код-бихайнд (code-behind) содержит только логику.
///
/// Вкладка «Клиент»: адрес прокси-сервера (IP/хост и порт туннеля), локальный порт,
/// закрытый ключ в отдельном поле, запуск и остановка сеанса, журнал событий.
/// Вкладка «Генерация ключей»: создание пары ключей P-256 с сохранением в файлы.
/// Вкладка «Метрики»: порт экспорта Prometheus, текущие значения счётчиков и
/// гауже сеанса, текст экспозиции, который отдаёт <c>GET /metrics</c>.
///
/// ProxySession и вспомогательные классы пишут диагностику через Console — вывод
/// перенаправляется в журнал на окне (см. GuiLogWriter).
/// </summary>
public sealed partial class MainWindow : Window
{
    private readonly GuiLogWriter _logWriter = new();
    private readonly DispatcherTimer _metricsTimer = new() { Interval = TimeSpan.FromSeconds(2) };

    private CancellationTokenSource? _runCts;
    private ProxySession? _session;

    // Пишется из потока сессии, читается таймером в UI-потоке — нужен volatile.
    private volatile TunnelMetrics? _metrics;
    private volatile bool _running;
    private string _keyFilePath = "";

    public MainWindow()
    {
        InitializeComponent();

        StartButton.Click += OnStartClicked;
        StopButton.Click += OnStopClicked;
        LoadKeyButton.Click += OnLoadKeyClicked;
        GenerateButton.Click += OnGenerateClicked;
        SavePrivateKeyButton.Click += (_, _) => SavePem(GenPrivateBox.Text ?? "", "client-private.pem");
        SavePublicKeyButton.Click += (_, _) => SavePem(GenPublicBox.Text ?? "", "client-public.pem");
        UseKeyButton.Click += OnUseKeyClicked;

        // Перенаправляем Console.Out в журнал окна (сессия пишет диагностику в Console).
        _logWriter.TextWritten += AppendLogText;
        Console.SetOut(_logWriter);

        _metricsTimer.Tick += (_, _) => RefreshMetricsView();

        Closing += (_, _) =>
        {
            SaveSettingsFromUi();
            _metricsTimer.Stop();
            _runCts?.Cancel();
        };
    }

    protected override void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        LoadSettingsIntoUi();
        RefreshMetricsView();
        AppendLine(AdminRights.IsGranted()
            ? "[gui] Права администратора: есть."
            : "[gui] [!] Запуск без прав администратора.");
    }

    // ---------- Журнал ----------

    private void AppendLogText(string text)
    {
        if (Dispatcher.UIThread.CheckAccess())
            AppendToLog(text);
        else
            Dispatcher.UIThread.Post(() => AppendToLog(text));
    }

    private void AppendToLog(string text)
    {
        LogBox.Text += text;
        LogBox.CaretIndex = LogBox.Text.Length;
    }

    private void AppendLine(string line) => AppendLogText(line + Environment.NewLine);

    // ---------- Действия ----------

    private void OnStartClicked(object? sender, RoutedEventArgs e)
    {
        if (_running)
            return;

        if (!TryBuildSession(out var proxyServer, out var identityKey, out var localPort, out var wireMode,
                out var quicServerName, out var metricsPort))
            return;

        SaveSettingsFromUi();

        SetRunning(true);
        AppendLine($"[gui] Запуск: сервер {proxyServer}, локальный порт {(localPort?.ToString() ?? "авто")}, " +
                   $"маскировка: {DescribeMode(wireMode)}.");

        _runCts = new CancellationTokenSource();
        _ = RunSessionAsync(proxyServer, identityKey, localPort, wireMode, quicServerName, metricsPort, _runCts.Token);
    }

    private bool TryBuildSession(
        out IPEndPoint proxyServer,
        out ECDsa identityKey,
        out int? localPort,
        out WireObfuscationMode wireMode,
        out string quicServerName,
        out int? metricsPort)
    {
        proxyServer = null!;
        identityKey = null!;
        localPort = null;
        metricsPort = null;
        wireMode = SelectedObfuscationMode();
        quicServerName = QuicServerNameBox.Text?.Trim() ?? "";

        if (wireMode == WireObfuscationMode.Quic && quicServerName.Length == 0)
        {
            ShowWarning("Укажите имя сервера для SNI в режиме QUIC (например, www.cloudflare.com).");
            return false;
        }

        var host = HostBox.Text?.Trim() ?? "";
        var tunnelPortText = TunnelPortBox.Text?.Trim() ?? "";

        if (host.Length == 0)
        {
            ShowWarning("Укажите адрес прокси-сервера.");
            return false;
        }

        if (!NetUtils.TryParsePort(tunnelPortText, out var tunnelPort))
        {
            ShowWarning("Неверный порт туннеля (ожидается число от 1 до 65535).");
            return false;
        }

        if (!NetUtils.TryParseEndpoint($"{host}:{tunnelPort}", out var endpoint))
        {
            ShowWarning($"Не удалось разрешить адрес прокси-сервера '{host}'.");
            return false;
        }

        var pem = PrivateKeyBox.Text;
        if (string.IsNullOrWhiteSpace(pem))
        {
            ShowWarning("Введите закрытый ключ (PEM, PKCS#8), загрузите его из файла или сгенерируйте на вкладке «Генерация ключей».");
            return false;
        }
        
        try
        {
            identityKey = TunnelKeys.ImportPrivatePem(pem);
        }
        catch (Exception ex)
        {
            ShowWarning($"Не удалось прочитать закрытый ключ: {ex.Message}");
            return false;
        }

        proxyServer = endpoint;
        return true;
    }

    private async Task RunSessionAsync(
        IPEndPoint proxyServer,
        ECDsa identityKey,
        int? localPort,
        WireObfuscationMode wireMode,
        string quicServerName,
        int? metricsPort,
        CancellationToken token)
    {
        // Метрики Prometheus живут вместе с сеансом: счётчики создаются всегда
        // (в горячем пути они дёшевы), экспорт поднимается только если задан порт.
        using var metrics = new TunnelMetrics(MetricsRole.Client, perClientLabels: false);

        // Ссылка остаётся и после остановки, чтобы вкладка «Метрики» показывала
        // последние значения сеанса; следующий запуск заменит её новой.
        _metrics = metrics;

        using var exporter = TryStartExporter(metrics, metricsPort);

        try
        {
            await RunTunnelAsync(proxyServer, identityKey, localPort, wireMode, quicServerName, metrics, token);
        }
        finally
        {
            // Эндпоинт метрик закрывается вместе с сеансом, даже если тот не
            // авторизовался: адрес, напечатанный при старте, перестаёт отвечать.
            if (exporter != null)
                AppendLine($"[gui] Экспорт метрик остановлен: {exporter.Url}");
        }
    }

    private async Task RunTunnelAsync(
        IPEndPoint proxyServer,
        ECDsa identityKey,
        int? localPort,
        WireObfuscationMode wireMode,
        string quicServerName,
        TunnelMetrics metrics,
        CancellationToken token)
    {
        ProxySession? session;
        try
        {
            session = await ProxySession.CreateAsync(proxyServer, identityKey, localPort, wireMode, quicServerName, metrics);
        }
        catch (Exception ex)
        {
            AppendLine($"[!] Не удалось создать сессию: {ex.Message}");
            return;
        }

        if (session == null)
        {
            AppendLine("[!] Авторизация не удалась — смотрите лог в консоли.");
            return;
        }

        _session = session;

        try
        {
            await session.RunAsync(token);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
        {
            AppendLine("[!] Недостаточно прав: RawSocket требует запуска от имени администратора.");
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            // плановая остановка
        }
        catch (Exception ex)
        {
            AppendLine($"[!] Необработанная ошибка: {ex.Message}");
        }
        finally
        {
            session.Dispose();
            _session = null;
            _runCts?.Dispose();
            _runCts = null;
            SetRunning(false);
            AppendLine("[gui] Клиент остановлен.");
        }
    }

    /// <summary>
    /// Поднимает экспорт метрик, если в поле «Порт метрик» указан корректный порт.
    /// Пустое поле — метрики выключены. Порт занят — предупреждение в журнал, а не
    /// отказ: прокси продолжает работать без метрик (как в консольном клиенте).
    /// </summary>
    private MetricsExporter? TryStartExporter(TunnelMetrics metrics, int? metricsPort)
    {
        if (metricsPort == null)
            return null;

        try
        {
            var exporter = MetricsExporter.TryStart(metrics, metricsPort);
            if (exporter != null)
                AppendLine($"[gui] Метрики Prometheus: {exporter.Url}");
            return exporter;
        }
        catch (Exception ex)
        {
            AppendLine($"[gui] [!] Метрики Prometheus выключены: {ex.Message}");
            return null;
        }
    }

    private void OnStopClicked(object? sender, RoutedEventArgs e)
    {
        AppendLine("[gui] Остановка...");
        _runCts?.Cancel();
    }

    private async void OnLoadKeyClicked(object? sender, RoutedEventArgs e)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Выберите файл закрытого ключа",
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("PEM-файлы") { Patterns = new[] { "*.pem" } },
                FilePickerFileTypes.All,
            },
        });
        if (files.Count == 0)
            return;

        var path = files[0].TryGetLocalPath() ?? files[0].Name;
        try
        {
            PrivateKeyBox.Text = await File.ReadAllTextAsync(path);
            _keyFilePath = path;
        }
        catch (Exception ex)
        {
            ShowWarning($"Не удалось прочитать файл ключа: {ex.Message}");
        }
    }

    private void OnGenerateClicked(object? sender, RoutedEventArgs e)
    {
        try
        {
            var (privatePem, publicPem) = TunnelKeys.GeneratePem();
            GenPrivateBox.Text = privatePem;
            GenPublicBox.Text = publicPem;
            SavePrivateKeyButton.IsEnabled = true;
            SavePublicKeyButton.IsEnabled = true;
            UseKeyButton.IsEnabled = true;
            AppendLine("[gui] Сгенерирована новая пара ключей P-256.");
        }
        catch (Exception ex)
        {
            ShowWarning($"Не удалось сгенерировать ключи: {ex.Message}");
        }
    }

    private void OnUseKeyClicked(object? sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(GenPrivateBox.Text))
            return;
        PrivateKeyBox.Text = GenPrivateBox.Text;
        _keyFilePath = "";
        AppendLine("[gui] Сгенерированный закрытый ключ перенесён в поле клиента на вкладке «Клиент».");
    }

    private async void SavePem(string pem, string defaultFileName)
    {
        if (string.IsNullOrWhiteSpace(pem))
            return;

        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Сохранить ключ",
            SuggestedFileName = defaultFileName,
            FileTypeChoices = new[]
            {
                new FilePickerFileType("PEM-файлы") { Patterns = new[] { "*.pem" } },
                FilePickerFileTypes.All,
            },
        });
        if (file == null)
            return;

        var path = file.TryGetLocalPath() ?? file.Name;
        try
        {
            await File.WriteAllTextAsync(path, pem);
            AppendLine($"[gui] Ключ сохранён: {path}");
        }
        catch (Exception ex)
        {
            ShowWarning($"Не удалось сохранить файл: {ex.Message}");
        }
    }

    // ---------- Вкладка «Метрики» ----------

    private void MainTabs_OnSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        // Событие прилетает и при построении дерева XAML, когда элементы таймера и
        // полей ещё не созданы.
        if (MainTabs == null)
            return;

        // Обновляем метрики, только когда их видно: фоновая перерисовка текста
        // экспозиции, пока открыта другая вкладка, не нужна.
        UpdateMetricsTimer();
        if (MetricsTabSelected)
            RefreshMetricsView();
    }

    private void AutoRefreshBox_OnIsCheckedChanged(object? sender, RoutedEventArgs e)
    {
        if (MainTabs == null)
            return;
        UpdateMetricsTimer();
    }

    private bool MetricsTabSelected => ReferenceEquals(MainTabs.SelectedItem, MetricsTab);

    private void UpdateMetricsTimer()
    {
        if (MetricsTabSelected)
            _metricsTimer.Start();
        else
            _metricsTimer.Stop();
    }

    /// <summary>
    /// Перерисовывает сводку значений и текст экспозиции. Значения читаются через
    /// <see cref="MetricsRegistry.Find"/> по тем же именам, что и в экспозиции, — у
    /// клиента метрики туннеля безымянные, поэтому <c>For()</c> отдаёт их единственную
    /// серию. Метрики при этом не пересоздаются: счётчики те же, что у сеанса.
    /// </summary>
    private void RefreshMetricsView()
    {
        var metrics = _metrics;
        if (metrics == null)
        {
            MetricsSummaryText.Text = _running
                ? "Метрики появятся после авторизации на прокси-сервере."
                : "Метрики появятся после запуска сеанса.";
            return;
        }

        var registry = metrics.Registry;

        long CounterValue(string name) => registry.Find(name) is Counter counter ? counter.For().Value : 0;
        double GaugeValue(string name) => registry.Find(name) is Gauge gauge ? gauge.For().Value : 0;

        var frames = registry.Find("proxify_tunnel_frame_bytes") is Histogram histogram ? histogram.For() : null;
        var scrapes = CounterValue("proxify_metrics_scrapes_total");
        var scrapeErrors = CounterValue("proxify_metrics_scrape_errors_total");
        var startTime = GaugeValue("proxify_start_time_seconds");

        var summary = new StringBuilder();
        void Row(string label, string value) => summary.Append(label.PadRight(22)).Append(" : ").AppendLine(value);

        Row("Состояние", _running ? "сеанс работает" : "сеанс остановлен");
        Row("Процесс", GaugeValue("proxify_up") >= 1 ? "up" : "down");
        if (startTime > 0)
        {
            var uptime = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000d - startTime;
            Row("Время работы", FormatDuration(TimeSpan.FromSeconds(uptime)));
        }
        Row("Порт туннеля", GaugeValue("proxify_tunnel_port").ToString("0"));
        Row("Пакеты", $"принято {CounterValue("proxify_tunnel_packets_in_total")}, " +
                      $"отправлено {CounterValue("proxify_tunnel_packets_out_total")}");
        Row("Трафик", $"принято {FormatBytes(CounterValue("proxify_tunnel_bytes_in_total"))}, " +
                      $"отправлено {FormatBytes(CounterValue("proxify_tunnel_bytes_out_total"))}");
        Row("Кадры в игру", CounterValue("proxify_tunnel_frames_injected_total").ToString());
        Row("Ответы игры", $"перехвачено {CounterValue("proxify_tunnel_replies_captured_total")}, " +
                           $"доставлено {CounterValue("proxify_tunnel_replies_relayed_total")}");
        Row("Соединения", GaugeValue("proxify_tunnel_players").ToString("0"));
        Row("Авторизация", GaugeValue("proxify_tunnel_authorized") >= 1 ? "да" : "нет");
        Row("Очередь обработки", GaugeValue("proxify_tunnel_work_queue_depth").ToString("0"));
        Row("Отклонено", $"плохих кадров {CounterValue("proxify_tunnel_bad_frames_total")}, " +
                         $"неавторизованных {CounterValue("proxify_tunnel_unauthorized_frames_total")}");
        if (frames != null && frames.Count > 0)
        {
            var average = (long)Math.Round(frames.Sum / frames.Count);
            Row("Средний кадр", $"{FormatBytes(average)} (наблюдений {frames.Count})");
        }
        if (scrapes > 0 || scrapeErrors > 0)
            Row("Сборы метрик", $"{scrapes}, ошибок {scrapeErrors}");

        MetricsSummaryText.Text = summary.ToString();
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
            return $"{bytes} Б";

        string[] units = { "КиБ", "МиБ", "ГиБ", "ТиБ" };
        var value = (double)bytes;
        var unit = units[0];
        for (var i = 0; i < units.Length && value >= 1024; i++)
        {
            value /= 1024;
            unit = units[i];
        }

        return $"{value:0.#} {unit} ({bytes} Б)";
    }

    private static string FormatDuration(TimeSpan span)
    {
        if (span < TimeSpan.Zero)
            span = TimeSpan.Zero;
        if (span.TotalHours >= 1)
            return $"{(int)span.TotalHours} ч {span.Minutes} мин";
        if (span.TotalMinutes >= 1)
            return $"{(int)span.TotalMinutes} мин {span.Seconds} с";
        return $"{span.Seconds} с";
    }

    // ---------- Состояние интерфейса ----------

    private void SetRunning(bool running)
    {
        _running = running;
        StartButton.IsEnabled = !running;
        StopButton.IsEnabled = running;
        HostBox.IsReadOnly = running;
        TunnelPortBox.IsReadOnly = running;
        ObfuscationModeBox.IsEnabled = !running;
        QuicServerNameBox.IsEnabled = !running && SelectedObfuscationMode() == WireObfuscationMode.Quic;
        PrivateKeyBox.IsReadOnly = running || PrivateKeyBox.IsReadOnly;
        LoadKeyButton.IsEnabled = !running;
        StatusText.Text = running ? "Статус: работает" : "Статус: остановлен";

        // Значения на вкладке «Метрики» меняются сразу после старта/остановки.
        if (MetricsTabSelected)
            RefreshMetricsView();
    }

    private async void ShowWarning(string message)
        => await WarningDialog.Show(this, message);

    // ---------- Настройки ----------

    private void LoadSettingsIntoUi()
    {
        var settings = GuiSettings.Load();
        HostBox.Text = settings.ServerHost;
        TunnelPortBox.Text = settings.TunnelPort;
        ObfuscationModeBox.SelectedIndex = ModeIndex(settings.ObfuscationMode, settings.WireObfuscation);
        QuicServerNameBox.Text = settings.QuicServerName.Length > 0
            ? settings.QuicServerName
            : QuicConnection.DefaultServerName;
        _keyFilePath = settings.KeyFilePath;

        if (_keyFilePath.Length > 0 && File.Exists(_keyFilePath))
        {
            try
            {
                PrivateKeyBox.Text = File.ReadAllText(_keyFilePath);
            }
            catch
            {
                // файл недоступен — пользователь введёт ключ вручную
            }
        }
    }

    private void SaveSettingsFromUi()
    {
        new GuiSettings
        {
            ServerHost = HostBox.Text?.Trim() ?? "",
            TunnelPort = TunnelPortBox.Text?.Trim() ?? "",
            KeyFilePath = _keyFilePath,
            ObfuscationMode = ModeName(SelectedObfuscationMode()),
            // Прежнее поле держим в синхроне, чтобы старые версии GUI не теряли
            // настройку маскировки.
            WireObfuscation = SelectedObfuscationMode() != WireObfuscationMode.Off,
            QuicServerName = QuicServerNameBox.Text?.Trim() ?? "",
        }.Save();
    }

    // ---------- Режим маскировки ----------

    private void ObfuscationModeBox_OnSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        // Поле SNI имеет смысл только для режима quic.
        if (QuicServerNameBox != null)
            QuicServerNameBox.IsEnabled = !_running && SelectedObfuscationMode() == WireObfuscationMode.Quic;
    }

    private WireObfuscationMode SelectedObfuscationMode() => ObfuscationModeBox.SelectedIndex switch
    {
        1 => WireObfuscationMode.Random,
        2 => WireObfuscationMode.Quic,
        _ => WireObfuscationMode.Off
    };

    private static int ModeIndex(string? modeName, bool legacyFlag) => modeName?.Trim().ToLowerInvariant() switch
    {
        "random" => 1,
        "quic" => 2,
        "off" => 0,
        // Настройки без поля режима: берём прежний переключатель.
        _ => legacyFlag ? 1 : 0
    };

    private static string ModeName(WireObfuscationMode mode) => mode switch
    {
        WireObfuscationMode.Random => "random",
        WireObfuscationMode.Quic => "quic",
        _ => "off"
    };

    private static string DescribeMode(WireObfuscationMode mode) => mode switch
    {
        WireObfuscationMode.Random => "шифрование датаграммы",
        WireObfuscationMode.Quic => "QUIC v1",
        _ => "выключена"
    };
}