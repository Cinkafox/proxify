using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Proxify.Client.Injection;
using Proxify.Client.Tcp;
using Proxify.Common.Config;
using Proxify.Common.Crypto;
using Proxify.Common.Metrics;
using Proxify.Common.Networking;
using Proxify.Common.Protocol;
using Proxify.Common.Sessions;
using Proxify.Common.Transport;

namespace Proxify.Client.Sessions;

/// <summary>
/// Прокси-клиент (машина B).
///
/// Клиент знает только адрес прокси-сервера и свой закрытый ключ (PEM, PKCS#8).
/// Параметры туннеля (список правил: игровой сервер, флаги capture/aliases/tcp)
/// приходят от сервера в кадре AuthAck. Один клиент может обслуживать несколько
/// правил сразу — UDP (с подменой IP через <see cref="RawInjector"/>) и TCP
/// (через <see cref="TcpRelay"/>). Сессионный ключ выводится из ECDH при
/// рукопожатии и обновляется при повторной авторизации (если сервер долго молчит).
///
/// Общее для всех правил: приём кадров, сердцебиение (PING/PONG) и повторная
/// авторизация собраны здесь; протокольные части — в <see cref="CreateComponents"/>
/// и <see cref="HandleProtocolFrameAsync"/>. Ещё более общее с серверной сессией
/// лежит в <see cref="SharedProxySession"/>.
/// </summary>
public sealed class ProxySession : SharedProxySession
{
    private static readonly TimeSpan AuthAttemptTimeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan ReauthTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan HeartbeatMinInterval = TimeSpan.FromSeconds(7);
    private static readonly TimeSpan HeartbeatMaxInterval = TimeSpan.FromSeconds(15);

    private readonly ECDsa _identityKey;
    private readonly object _authLock = new();

    private ECDiffieHellman? _ephemeral;
    private byte[]? _pendingNonce;
    private TaskCompletionSource<bool>? _authTcs;
    private long _lastPongTicks;
    private byte[] _lastPingToken = Array.Empty<byte>();
    private int _lastSendErrorCode = -1;
    private long _lastSendErrorLogTicks;

    private readonly TunnelMetrics _processMetrics;

    private LoopbackAliasManager? _aliases;
    private RawInjector?[] _injectors = Array.Empty<RawInjector?>();
    private ReplySniffer? _sniffer;
    private Task? _snifferTask;
    private TcpRelay? _tcpRelay;

    public IPEndPoint ProxyServer { get; }
    public override TunnelCipher? Cipher { get; protected set; }
    public override ClientConfig? Config { get; protected set; }

    /// <summary>Реестр метрик процесса: его отдаёт наружу экспортёр (--metrics-port).</summary>
    public TunnelMetrics ProcessMetrics => _processMetrics;

    /// <summary>Клиенты игры (IP:порт), от которых проксируются UDP-пакеты.</summary>
    public ConcurrentDictionary<IPEndPoint, DateTime> KnownClients { get; } = new();

    /// <summary>Активные IP игроков (для loopback-алиасов и очистки по таймауту).</summary>
    public ConcurrentDictionary<IPAddress, DateTime> ActiveIps { get; } = new();

    /// <summary>Число игроков (UDP) и активных соединений с игровым сервером (TCP).</summary>
    public int PlayersCount => KnownClients.Count + (_tcpRelay?.ActiveConnectionCount ?? 0);

    /// <summary>Признак включённого TCP-проксирования на прокси-сервере (из AuthAck/PONG).</summary>
    public ServerTcpStatus ServerTcp { get; } = new();

    /// <param name="tunnel">Локальный UDP-сокет туннеля (владеется этой сессией).</param>
    /// <param name="work">Очередь фоновой обработки исходящих пакетов/кадров.</param>
    internal ProxySession(
        IPEndPoint proxyServer,
        ECDsa identityKey,
        ITunnelTransport tunnel,
        TunnelMetricsHandle metrics,
        AsyncWorkQueue work,
        TunnelCipher cipher,
        ClientConfig config,
        TunnelMetrics processMetrics)
        : base(tunnel, metrics, work)
    {
        ProxyServer = proxyServer;
        _identityKey = identityKey;
        _processMetrics = processMetrics;
        Cipher = cipher;
        Config = config;
        ServerTcp.Set(config.HasTcp);
        // Сессия создаётся только после успешного Auth, поэтому она авторизована.
        Metrics.SetAuthorized(true);
        _processMetrics.AddRefreshCallback(RefreshMetrics);
        Interlocked.Exchange(ref _lastPongTicks, DateTime.UtcNow.Ticks);
    }

    /// <summary>
    /// Обновляет «живые» гаужи метрик: число игроков, глубину очереди обработки и
    /// признак авторизации. Вызывается по таймеру, только если метрики включены.
    /// </summary>
    private void RefreshMetrics()
    {
        Metrics.SetPlayers(PlayersCount);
        Metrics.SetQueueDepth(Work.PendingCount);
        Metrics.SetAuthorized(Cipher != null);
    }

    /// <summary>
    /// Точка входа клиента: выполняет рукопожатие Auth/AuthAck напрямую (без
    /// запущенного цикла приёма), затем создаёт и возвращает сессию. При неудаче
    /// печатает подсказки, освобождает ресурсы и возвращает null.
    /// Владелец вызывает у результата <see cref="RunAsync"/> и <see cref="Dispose"/>.
    /// </summary>
    public static async Task<ProxySession?> CreateAsync(
        IPEndPoint proxyServer,
        ECDsa identityKey,
        int? localPort = null,
        TunnelMetrics? metrics = null)
    {
        metrics ??= new TunnelMetrics(MetricsRole.Client, perClientLabels: false);
        var tunnel = new UdpTunnelTransport();
        try
        {
            tunnel.Bind(new IPEndPoint(IPAddress.Any, localPort ?? 0));
        }
        catch (Exception ex)
        {
            tunnel.Dispose();
            identityKey.Dispose();
            Console.WriteLine($"[ошибка конфигурации] Не удалось открыть локальный UDP-сокет: {ex.Message}");
            return null;
        }

        // До рукопожатия конфиг правила ещё неизвестен, поэтому плохие кадры
        // рукопожатия считаем на уровне процесса.
        var authMetrics = metrics.Process;
        var work = new AsyncWorkQueue(Math.Clamp(Environment.ProcessorCount, 2, 8));

        Console.WriteLine("[auth] Авторизация на прокси-сервере...");
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            var sw = Stopwatch.StartNew();
            byte[] nonce;
            ECDiffieHellman ephemeral;
            byte[] authFrame;
            using (ephemeral = TunnelKeys.CreateEphemeral())
            {
                nonce = RandomNumberGenerator.GetBytes(TunnelKeys.NonceSize);
                authFrame = BuildAuth(identityKey, ephemeral, nonce);
                try
                {
                    tunnel.Send(authFrame, proxyServer);
                }
                catch (SocketException ex)
                {
                    Console.WriteLine($"[auth] Ошибка отправки Auth: {ex.Message}");
                    ephemeral.Dispose();
                    break;
                }
                catch (ObjectDisposedException)
                {
                    ephemeral.Dispose();
                    break;
                }

                var deadline = DateTime.UtcNow + AuthAttemptTimeout;
                while (true)
                {
                    var remaining = deadline - DateTime.UtcNow;
                    if (remaining <= TimeSpan.Zero)
                        break;

                    var received = await ReceiveAuthAckAsync(tunnel, remaining);
                    if (received == null)
                        break; // таймаут ожидания

                    var data = received.Value.Data;
                    if (Frame.PeekFrameType(data, data.Length) != Frame.TypeAuthAck)
                        continue;

                    if (TryParseAuthAck(data, data.Length, nonce, ephemeral, out var cipher, out var config))
                    {
                        sw.Stop();
                        Console.WriteLine($"[auth] OK: авторизация за {sw.ElapsedMilliseconds} мс.");

                        tunnel.SetReceiveTimeout(0);
                        PrintConfig(config!);

                        var sessionMetrics = metrics.ForClient(config!.Name ?? "(клиент)");
                        return new ProxySession(proxyServer, identityKey, tunnel, sessionMetrics, work, cipher!, config, metrics);
                    }

                    authMetrics.CountBadFrame();
                    Console.WriteLine("[auth] [!] AuthAck не прошёл проверку (неверный echo nonce или ключ).");
                }
            }

            Console.WriteLine($"[auth] Попытка {attempt}/3: сервер не ответил AuthAck за 3 с.");
        }

        Console.WriteLine("[!] Не удалось авторизоваться на прокси-сервере. Проверьте:");
        Console.WriteLine("[!]   1) сервер запущен и слушает порт туннеля;");
        Console.WriteLine("[!]   2) публичный ключ клиента (client-public.pem) зарегистрирован в конфиге сервера;");
        Console.WriteLine("[!]   3) файрвол машины A пропускает UDP-трафик на порт туннеля.");

        identityKey.Dispose();
        work.Dispose();
        tunnel.Dispose();
        return null;
    }

    /// <summary>
    /// Соединяется с игровым сервером и проксирует через туннель.
    /// </summary>
    /// <param name="externalToken">
    /// Внешний токен отмены: консольный клиент не передаёт его (используется Ctrl+C),
    /// GUI-клиент передаёт токен кнопки «Остановить».
    /// </param>
    public async Task RunAsync(CancellationToken externalToken = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(externalToken);
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        // Компоненты создаются до сборки списка фоновых задач, чтобы задача сниффера
        // (если она есть) попала в Task.WhenAll и её завершение было дождано.
        PrintBanner();
        CreateComponents(cts.Token);

        // Циклы запускаются сразу: приём обрабатывает AuthAck повторной авторизации,
        // а сердцебиение начинает слать PING только после появления сессионного ключа.
        var tasks = new List<Task>
        {
            Task.Run(() => ReceiveLoop(cts.Token)),
            Task.Run(() => HeartbeatLoop(cts.Token)),
        };
        tasks.AddRange(CreateProtocolTasks(cts.Token));

        Console.WriteLine("Ожидание кадров от прокси-сервера...");
        Console.WriteLine("Нажмите Ctrl+C для остановки.");
        Console.WriteLine();

        try
        {
            await Task.WhenAll(tasks);
        }
        catch (OperationCanceledException)
        {
            // плановое завершение
        }
        finally
        {
            // Дожидаемся обработки оставшихся в очереди пакетов перед закрытием сокетов.
            await Work.WaitForDrainAsync();
            DisposeComponents();
            Console.WriteLine("Прокси-клиент остановлен.");
        }
    }

    /// <summary>Создаёт компоненты протокола: инжекторы/алиасы/сниффер (UDP) и релей (TCP).</summary>
    private void CreateComponents(CancellationToken ct)
    {
        var config = Config!;
        _injectors = new RawInjector?[config.Rules.Count];

        var anyUdpAliases = false;
        var udpPortToRule = new Dictionary<ushort, byte>();

        foreach (var rule in config.Rules)
        {
            if (rule.IsTcp)
                continue;

            _injectors[rule.Index] = new RawInjector(rule.GameIp, rule.GamePort);
            anyUdpAliases |= rule.LoopbackAliases;
            if (rule.CaptureReplies)
                udpPortToRule[rule.GamePort] = rule.Index;
        }

        _aliases = new LoopbackAliasManager(anyUdpAliases);

        if (udpPortToRule.Count > 0)
        {
            _sniffer = new ReplySniffer(IPAddress.Loopback, udpPortToRule, KnownClients, Tunnel, ProxyServer, () => Cipher, Metrics, ct);
            _snifferTask = Task.Run(_sniffer.Run);
        }

        var tcpRules = config.Rules.Where(static r => r.IsTcp).ToList();
        if (tcpRules.Count > 0)
            _tcpRelay = new TcpRelay(tcpRules, Tunnel, ProxyServer, () => Cipher, Metrics, ServerTcp);
    }

    private IEnumerable<Task> CreateProtocolTasks(CancellationToken ct)
    {
        var tasks = new List<Task> { Task.Run(() => CleanupLoop(ct)) };
        if (_snifferTask != null)
            tasks.Add(_snifferTask);
        return tasks;
    }

    /// <summary>Обработка протокольного кадра туннеля (данные UDP или TCP-кадры).</summary>
    private async Task HandleProtocolFrameAsync(byte? frameType, byte[] data, int length)
    {
        if (frameType == Frame.TypeData)
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Получен незашифрованный кадр, но шифрование включено. Проверьте конфиг у прокси-сервера.");
            Metrics.CountBadFrame();
            return;
        }

        if (frameType == Frame.TypeDataEncrypted)
        {
            var cipher = Cipher;
            if (cipher == null)
                return;

            if (!Frame.TryDecodeData(data, length, cipher, out var clientIp, out var clientPort, out var ruleIndex, out var payload))
            {
                Metrics.CountBadFrame();
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Не удалось разобрать кадр ({length} байт).");
                return;
            }

            Metrics.CountPacketsIn(payload.Length);

            var injector = GetInjector(ruleIndex);
            if (injector == null)
            {
                Metrics.CountBadFrame();
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Кадр данных с неизвестным индексом правила {ruleIndex}.");
                return;
            }

            // Инжекция и обновление словарей выполняются воркером параллельно,
            // чтобы цикл приёма не ждал отправки «сырых» пакетов.
            try
            {
                await Work.EnqueueAsync(() =>
                {
                    _aliases?.Add(clientIp);
                    KnownClients[new IPEndPoint(clientIp, clientPort)] = DateTime.UtcNow;
                    ActiveIps[clientIp] = DateTime.UtcNow;

                    injector.Inject(clientIp, clientPort, payload);
                    Metrics.CountInjected();
                    return Task.CompletedTask;
                });
            }
            catch (ChannelClosedException)
            {
                // сессия завершается
            }
            return;
        }

        if (frameType is Frame.TypeTcpOpen or Frame.TypeTcpData or Frame.TypeTcpClose or Frame.TypeTcpAck)
        {
            _tcpRelay?.OnFrame(data, length);
            return;
        }

        Metrics.CountBadFrame();
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Получен посторонний кадр.");
    }

    private RawInjector? GetInjector(byte ruleIndex)
        => ruleIndex < _injectors.Length ? _injectors[ruleIndex] : null;

    private void DisposeComponents()
    {
        _sniffer?.Dispose();
        _sniffer = null;
        _snifferTask = null;

        _tcpRelay?.Dispose();
        _tcpRelay = null;

        foreach (var injector in _injectors)
            injector?.Dispose();
        _injectors = Array.Empty<RawInjector?>();

        _aliases?.Dispose();
        _aliases = null;
    }

    private void PrintBanner()
    {
        var config = Config!;
        Console.WriteLine("=== Прокси-клиент (RealIP) ===");
        Console.WriteLine($"Прокси-сервер (машина A) : {ProxyServer}");
        Console.WriteLine($"Правил проксирования      : {config.Rules.Count}");
        foreach (var rule in config.Rules)
            Console.WriteLine("  " + FormatRule(rule));
        Console.WriteLine("Шифрование туннеля        : ECDSA P-256 + ECDH P-256 + AES-256-GCM (сессионный ключ)");
        Console.WriteLine($"Метрики Prometheus         : {(_processMetrics.Enabled ? $"вкл — {_processMetrics.ExpositionUrl}" : "выкл (задайте --metrics-port, чтобы включить)")}");
        Console.WriteLine();
    }

    /// <summary>
    /// Повторная авторизация (после протухания сессии): результата ждём из цикла
    /// приёма через <see cref="_authTcs"/>, как и при стартовом рукопожатии.
    /// </summary>
    private async Task<bool> AuthenticateAsync(CancellationToken ct)
    {
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            var sw = Stopwatch.StartNew();
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            lock (_authLock)
            {
                _authTcs = tcs;
                _pendingNonce = RandomNumberGenerator.GetBytes(TunnelKeys.NonceSize);
                _ephemeral?.Dispose();
                _ephemeral = TunnelKeys.CreateEphemeral();
                SendAuth();
            }

            Task completed;
            try
            {
                completed = await Task.WhenAny(tcs.Task, Task.Delay(AuthAttemptTimeout, ct));
            }
            catch (OperationCanceledException)
            {
                return false;
            }

            if (ct.IsCancellationRequested)
                return false;

            if (completed == tcs.Task)
            {
                sw.Stop();
                Console.WriteLine($"[auth] OK: авторизация за {sw.ElapsedMilliseconds} мс.");
                return true;
            }

            Console.WriteLine($"[auth] Попытка {attempt}/3: сервер не ответил AuthAck за 3 с.");
        }

        lock (_authLock)
        {
            _authTcs = null;
            _pendingNonce = null;
        }
        return false;
    }

    /// <summary>
    /// Отправляет кадр Auth с текущим эфемерным ключом и nonce.
    /// </summary>
    private void SendAuth()
    {
        if (_ephemeral == null || _pendingNonce == null)
            return;

        var (ephX, ephY) = TunnelKeys.ExportPoint(_ephemeral);
        var payload = TunnelKeys.BuildAuthPayload(ephX, ephY, _pendingNonce);
        var signature = TunnelKeys.Sign(_identityKey, payload);
        var frame = Frame.EncodeAuth(TunnelKeys.AuthVersion, ephX, ephY, _pendingNonce, signature);

        try
        {
            Tunnel.Send(frame, ProxyServer);
        }
        catch (SocketException ex)
        {
            LogTunnelSendError("[auth] Ошибка отправки Auth", ex);
        }
        catch (ObjectDisposedException)
        {
            // сокет закрыт — выходим из рукопожатия
        }
    }

    /// <summary>
    /// Логирует ошибку отправки кадра в туннель. Повтор одного и того же кода ошибки
    /// подавляется на ~30 с, чтобы при длительном обрыве журнал не заваливался.
    /// Для ошибок «unreachable» подсказывает проверить VPN-туннель.
    /// </summary>
    private void LogTunnelSendError(string prefix, SocketException ex)
    {
        var code = (int)ex.SocketErrorCode;
        var now = DateTime.UtcNow.Ticks;

        var prevCode = Volatile.Read(ref _lastSendErrorCode);
        var prevTicks = Interlocked.Read(ref _lastSendErrorLogTicks);
        if (prevCode == code && now - prevTicks < TimeSpan.FromSeconds(30).Ticks)
            return;

        Interlocked.Exchange(ref _lastSendErrorCode, code);
        Interlocked.Exchange(ref _lastSendErrorLogTicks, now);

        Console.WriteLine($"{prefix}: {ex.Message} ({ex.SocketErrorCode})");
        if (ex.SocketErrorCode is SocketError.HostUnreachable or SocketError.NetworkUnreachable)
            Console.WriteLine("[!] Маршрут до прокси-сервера недоступен — проверьте VPN/AmneziaWG-туннель до машины A.");
        else if (ex.SocketErrorCode is SocketError.ConnectionRefused or SocketError.ConnectionReset)
            Console.WriteLine("[!] Порт туннеля сервера недоступен — проверьте, что прокси-сервер запущен и порт открыт.");
    }

    /// <summary>
    /// Обработка кадра AuthAck (повторная авторизация): выводит сессионный ключ из
    /// ECDH, расшифровывает «доказательство», проверяет echo nonce и сохраняет конфиг.
    /// </summary>
    private void HandleAuthAck(byte[] buffer, int length)
    {
        byte[]? nonce;
        ECDiffieHellman? ephemeral;
        TaskCompletionSource<bool>? tcs;
        lock (_authLock)
        {
            nonce = _pendingNonce;
            ephemeral = _ephemeral;
            tcs = _authTcs;
        }

        if (nonce == null || ephemeral == null || tcs == null)
            return; // не ожидаем AuthAck в данный момент

        TunnelCipher? cipher;
        ClientConfig? config;
        if (!TryParseAuthAck(buffer, length, nonce, ephemeral, out cipher, out config))
        {
            Metrics.CountBadFrame();
            Console.WriteLine("[auth] [!] AuthAck не прошёл проверку (неверный echo nonce или ключ).");
            return;
        }

        Cipher = cipher;
        Config = config;
        Metrics.SetAuthorized(true);
        ServerTcp.Set(config!.HasTcp);
        Interlocked.Exchange(ref _lastPongTicks, DateTime.UtcNow.Ticks);

        lock (_authLock)
        {
            _authTcs = null;
            _pendingNonce = null;
            _ephemeral?.Dispose();
            _ephemeral = null;
        }

        tcs.TrySetResult(true);
        PrintConfig(config);
    }

    private static void PrintConfig(ClientConfig config)
    {
        Console.WriteLine($"[auth] Получена конфигурация от сервера: правил {config.Rules.Count}.");
        foreach (var rule in config.Rules)
        {
            Console.WriteLine($"[auth]   {FormatRule(rule)}.");
        }
    }

    private static string FormatRule(PortRule rule)
    {
        var proto = rule.IsTcp ? "TCP" : "UDP";
        var baseText = $"{proto}: публичный {rule.PublicPort} -> игра {rule.GameIp}:{rule.GamePort}";
        if (rule.IsTcp)
            return baseText;
        return baseText + $", capture={(rule.CaptureReplies ? "вкл" : "выкл")}, aliases={(rule.LoopbackAliases ? "вкл" : "выкл")}";
    }

    private async Task ReceiveLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult result;
            try
            {
                result = await Tunnel.ReceiveAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                Console.WriteLine($"[tunnel] Ошибка приёма: {ex.Message}");
                continue;
            }

            var data = result.Buffer;
            var frameType = Frame.PeekFrameType(data, data.Length);
            if (frameType == null)
            {
                Metrics.CountBadFrame();
                continue;
            }

            if (frameType == Frame.TypeAuthAck)
            {
                HandleAuthAck(data, data.Length);
                continue;
            }

            var cipher = Cipher;
            if (cipher == null)
                continue;

            if (frameType == Frame.TypePong)
            {
                // Сервер каждым PONG сообщает, включено ли у него TCP-проксирование.
                if (Frame.TryDecodePong(data, data.Length, cipher, _lastPingToken.Length, out _, out var tcpFlag))
                {
                    Interlocked.Exchange(ref _lastPongTicks, DateTime.UtcNow.Ticks);
                    ServerTcp.Set(tcpFlag);
                }
                continue;
            }
            if (frameType == Frame.TypePing)
            {
                // служебные кадры (в т.ч. ответы на сердцебиение) — не трафик
                continue;
            }

            await HandleProtocolFrameAsync(frameType, data, data.Length);
        }
    }

    /// <summary>
    /// Сердцебиение: отправляет прокси-серверу PING через случайный интервал
    /// (7–15 с) с маркером случайной длины. Нерегулярные интервалы и размер
    /// делают служебный трафик неотличимым от данных. Если PONG давно не было
    /// (30 с) — сессия протухла: выполняем повторную авторизацию
    /// (новый Auth/AuthAck и сессионный ключ).
    /// </summary>
    private async Task HeartbeatLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var cipher = Cipher;
                if (cipher != null)
                {
                    var token = new byte[16 + Random.Shared.Next(49)];
                    Random.Shared.NextBytes(token);
                    _lastPingToken = token;

                    var ping = Frame.EncodeControl(Frame.TypePing, token, cipher);
                    await Tunnel.SendAsync(ping, ProxyServer);
                }
            }
            catch (SocketException ex)
            {
                // Сервер временно недоступен — повторяем через интервал, но сообщаем
                // причину (с подавлением повторов), чтобы был виден обрыв туннеля.
                LogTunnelSendError("[tunnel] Ошибка отправки PING", ex);
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            var lastPong = Interlocked.Read(ref _lastPongTicks);
            if (Cipher != null && DateTime.UtcNow.Ticks - lastPong > ReauthTimeout.Ticks)
            {
                Console.WriteLine("[auth] Сессия протухла (нет ответа сервера) — повторная авторизация...");
                if (await AuthenticateAsync(ct))
                    Console.WriteLine("[auth] Сессия восстановлена.");
            }

            try
            {
                var delay = HeartbeatMinInterval.TotalMilliseconds +
                            Random.Shared.NextDouble() * (HeartbeatMaxInterval - HeartbeatMinInterval).TotalMilliseconds;
                await Task.Delay(TimeSpan.FromMilliseconds(delay), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Периодическая очистка словарей игроков и loopback-алиасов по таймауту,
    /// чтобы NAT-записи не копились вечно.
    /// </summary>
    private void CleanupLoop(CancellationToken ct)
    {
        var idleTimeout = TimeSpan.FromMinutes(10);

        while (!ct.IsCancellationRequested)
        {
            if (ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(60)))
                break;

            var now = DateTime.UtcNow;

            foreach (var entry in KnownClients)
            {
                if (now - entry.Value > idleTimeout)
                    KnownClients.TryRemove(entry.Key, out _);
            }

            foreach (var entry in ActiveIps)
            {
                if (now - entry.Value > idleTimeout && ActiveIps.TryRemove(entry.Key, out _))
                    _aliases?.Remove(entry.Key);
            }
        }
    }

    /// <summary>
    /// Собирает кадр Auth из произвольных nonce и эфемерного ключа (общая часть
    /// стартового рукопожатия и повторной авторизации).
    /// </summary>
    private static byte[] BuildAuth(ECDsa identityKey, ECDiffieHellman ephemeral, byte[] nonce)
    {
        var (ephX, ephY) = TunnelKeys.ExportPoint(ephemeral);
        var payload = TunnelKeys.BuildAuthPayload(ephX, ephY, nonce);
        var signature = TunnelKeys.Sign(identityKey, payload);
        return Frame.EncodeAuth(TunnelKeys.AuthVersion, ephX, ephY, nonce, signature);
    }

    /// <summary>
    /// Разбирает AuthAck: выводит сессионный ключ из ECDH, расшифровывает
    /// «доказательство» и проверяет echo nonce. Общее для стартового прямого
    /// рукопожатия (фабрика) и повторной авторизации через цикл приёма.
    /// </summary>
    private static bool TryParseAuthAck(
        byte[] buffer,
        int length,
        byte[] nonce,
        ECDiffieHellman ephemeral,
        out TunnelCipher? cipher,
        out ClientConfig? config)
    {
        cipher = null;
        config = null;
        if (!Frame.TryDecodeAuthAck(buffer, length, out var sX, out var sY, out var wrappedProof))
            return false;

        try
        {
            var sessionKey = TunnelKeys.DeriveSessionKey(ephemeral, sX, sY);
            try
            {
                cipher = new TunnelCipher(sessionKey);
                return ClientConfig.TryDecodeProof(nonce, cipher, wrappedProof, out config);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sessionKey);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[auth] [!] Не удалось установить сессию: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Ожидает одну датаграмму с ограничением по времени (без запуска параллельного
    /// приёма — используется ТОЛЬКО до старта цикла приёма). Возвращает null по таймауту.
    /// </summary>
    private static async Task<(byte[] Data, IPEndPoint From)?> ReceiveAuthAckAsync(ITunnelTransport tunnel, TimeSpan timeout)
    {
        return await Task.Run<(byte[], IPEndPoint)?>(() =>
        {
            var ep = new IPEndPoint(IPAddress.Any, 0);
            try
            {
                tunnel.SetReceiveTimeout((int)Math.Min(Math.Max(timeout.TotalMilliseconds, 1), int.MaxValue));
                var data = tunnel.Receive(ref ep);
                return (data, ep);
            }
            catch (SocketException)
            {
                return null;
            }
            catch (ObjectDisposedException)
            {
                return null;
            }
        });
    }

    public override void Dispose()
    {
        DisposeComponents();
        Work.Dispose();
        Tunnel.Dispose();
        _identityKey.Dispose();
    }
}
