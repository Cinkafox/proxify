using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Proxify.Common.Config;
using Proxify.Common.Crypto;
using Proxify.Common.Metrics;
using Proxify.Common.Protocol;
using Proxify.Common.Sessions;
using Proxify.Common.Transport;
using Proxify.Server.Sessions;

namespace Proxify.Server.Core;

/// <summary>
/// Прокси-сервер (машина A): обслуживает несколько прокси-клиентов одновременно.
///
/// Владеет общим туннельным UDP-сокетом, создаёт по одному <see cref="ProxySession"/>
/// (UDP- или TCP-правило) на каждого зарегистрированного клиента и распределяет
/// кадры туннеля по сессиям.
///
/// Кадры Auth распределяются по клиентам проверкой подписи зарегистрированным
/// публичным ключом. После рукопожатия кадры шифруются сессионным ключом и
/// привязываются к адресу туннеля клиента; если адрес изменился (NAT), сессия
/// находится проверкой аутентификации AES-GCM по сессионным ключам клиентов.
/// </summary>
public sealed class ProxyServer : IDisposable
{
    private long _lastUnknownLogTicks;

    public int TunnelPort { get; }
    public List<ProxySession> Sessions { get; } = new();
    public ITunnelTransport Tunnel { get; }
    public TunnelMetrics Metrics { get; }
    public AsyncWorkQueue TunnelWork { get; }

    public ProxyServer(List<ClientConfig> configs, int tunnelPort, TunnelMetrics metrics)
    {
        TunnelPort = tunnelPort;
        Metrics = metrics;
        metrics.TunnelPort.Set(tunnelPort);
        Tunnel = new UdpTunnelTransport(new IPEndPoint(IPAddress.Any, tunnelPort));
        TunnelWork = new AsyncWorkQueue(Math.Clamp(Environment.ProcessorCount, 2, 8));

        foreach (var config in configs)
        {
            var session = new ClientSession(config);
            if (config.Protocol == TunnelProtocol.Tcp)
                Sessions.Add(new TcpProxySession(session, Tunnel, TunnelWork, metrics.ForClient(session.DisplayName)));
            else
                Sessions.Add(new UdpProxySession(session, Tunnel, TunnelWork, metrics.ForClient(session.DisplayName)));
        }

        metrics.AddRefreshCallback(RefreshMetrics);
    }

    /// <summary>
    /// Обновляет «живые» гаужи метрик: число игроков/соединений и глубину очереди
    /// обработки. Вызывается по таймеру, только если метрики включены
    /// (<c>--metrics-port</c>), иначе значения остаются нулевыми.
    /// </summary>
    private void RefreshMetrics()
    {
        Metrics.TunnelPort.Set(TunnelPort);

        // Очередь обработки на сервере одна на всех клиентов, поэтому глубина
        // отдаётся как метрика процесса, а не каждого правила.
        Metrics.Process.SetQueueDepth(TunnelWork.PendingCount);

        foreach (var session in Sessions)
        {
            session.Metrics.SetPlayers(session.PlayersCount);
            session.Metrics.SetAuthorized(session.Client.Cipher != null);
        }
    }

    public void PrintBanner()
    {
        Console.WriteLine("=== Прокси-сервер (RealIP) ===");
        Console.WriteLine($"Порт туннеля                : {TunnelPort}");
        Console.WriteLine($"Метрики Prometheus          : {(Metrics.Enabled ? $"вкл — {Metrics.ExpositionUrl}" : "выкл (задайте --metrics-port, чтобы включить)")}");
        foreach (var session in Sessions)
        {
            var client = session.Client;
            var protocol = client.Config.Protocol == TunnelProtocol.Tcp
                ? $"TCP (порт {client.Config.Port} -> игра {client.Config.GameIp}:{client.Config.GamePort})"
                : $"UDP (порт {client.Config.Port} -> игра {client.Config.GameIp}:{client.Config.GamePort})";
            Console.WriteLine($"  Клиент '{client.DisplayName}':");
            Console.WriteLine($"    правило: {protocol}");
            Console.WriteLine($"    публичный ключ: {DescribeKey(client.Config.PublicKeyPem)}");
            Console.WriteLine($"    статус        : {(client.Cipher == null ? "ждёт авторизации" : "сессия активна")}");
        }
        Console.WriteLine();
        Console.WriteLine("Ожидание кадров от прокси-клиентов...");
        Console.WriteLine();
    }

    public async Task RunAsync()
    {
        var loops = new List<Task> { Task.Run(TunnelLoop) };
        foreach (var session in Sessions)
            loops.Add(Task.Run(session.ProtocolLoopAsync));
        await Task.WhenAll(loops);
    }

    private async Task TunnelLoop()
    {
        while (true)
        {
            UdpReceiveResult result;
            try
            {
                result = await Tunnel.ReceiveAsync();
            }
            catch (SocketException ex)
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [warn] Ошибка приёма (туннель): {ex.Message}");
                continue;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            try
            {
                await TunnelWork.EnqueueAsync(() => HandleTunnelFrameAsync(result.RemoteEndPoint, result.Buffer));
            }
            catch (ChannelClosedException)
            {
                break;
            }
        }
    }

    private async Task HandleTunnelFrameAsync(IPEndPoint from, byte[] data)
    {
        try
        {
            var frameType = Frame.PeekFrameType(data, data.Length);
            if (frameType == Frame.TypeAuth)
            {
                foreach (var candidate in Sessions)
                {
                    if (HandleAuthFrame(candidate, from, data))
                        return;
                }
            }
            else
            {
                foreach (var candidate in Sessions)
                {
                    var cipher = candidate.Client.Cipher;
                    if (cipher == null)
                        continue;

                    var isKnownEndpoint = candidate.Client.TunnelEndpoint?.Equals(from) == true;
                    if (!isKnownEndpoint && !CanDecryptFrame(data, frameType, cipher))
                        continue;

                    if (!isKnownEndpoint)
                    {
                        candidate.Client.SetSession(from, cipher);
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [auth] Клиент '{candidate.Client.DisplayName}': адрес туннеля обновлён: {from}.");
                    }

                    await candidate.HandleFrameAsync(from, data);
                    return;
                }
            }

            Metrics.UnauthorizedFrames.Inc();
            LogUnknownFrame(from);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [ошибка] {ex.Message}");
        }
    }

    /// <summary>
    /// Проверяет, относится ли зашифрованный кадр к сессии с этим ключом.
    /// Используется, когда датаграмма пришла с нового адреса (например, после
    /// смены порта NAT): аутентификация AES-GCM надёжно отличает чужой ключ.
    /// </summary>
    private static bool CanDecryptFrame(byte[] data, byte? frameType, TunnelCipher cipher)
        => (frameType is Frame.TypeDataEncrypted or Frame.TypePing or Frame.TypePong or
                         Frame.TypeTcpOpen or Frame.TypeTcpData or Frame.TypeTcpClose or Frame.TypeTcpAck)
           && cipher.TryUnwrap(data.AsSpan(Frame.HeaderLength), out _);

    /// <summary>
    /// Разбирает и проверяет кадр Auth подписью кандидата.
    /// Подпись ECDSA подтверждает владение закрытым ключом; при успехе сессия
    /// активируется и запоминает текущий адрес отправителя для обратной отправки.
    /// Возвращает true, если кадр успешно принят этим кандидатом; false — кандидат
    /// не совпал (подпись не его), и перебор стоит продолжить.
    /// </summary>
    private bool HandleAuthFrame(ProxySession candidate, IPEndPoint from, byte[] inner)
    {
        if (!Frame.TryDecodeAuth(inner, inner.Length, out var version, out var ephX, out var ephY, out var nonce, out var signature))
        {
            candidate.Metrics.CountBadFrame();
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Не удалось разобрать кадр Auth от {from}.");
            return false;
        }

        if (version != TunnelKeys.AuthVersion)
        {
            candidate.Metrics.CountBadFrame();
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Auth от {from} с неизвестной версией {version}.");
            return false;
        }

        var payload = TunnelKeys.BuildAuthPayload(ephX, ephY, nonce);
        if (!candidate.TryAuthenticate(from, payload, signature, ephX, ephY, nonce))
        {
            candidate.Metrics.CountBadFrame();
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Auth от {from}: подпись не соответствует зарегистрированному ключу клиента '{candidate.Client.DisplayName}'.");
            return false;
        }

        return true;
    }

    private void LogUnknownFrame(IPEndPoint from)
    {
        var nowTicks = DateTime.UtcNow.Ticks;
        var prev = Interlocked.Read(ref _lastUnknownLogTicks);
        if (nowTicks - prev < TimeSpan.FromSeconds(5).Ticks)
            return;
        if (Interlocked.CompareExchange(ref _lastUnknownLogTicks, nowTicks, prev) != prev)
            return;

        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Кадр от неавторизованного адреса {from} — клиент должен сначала выполнить Auth.");
    }

    private static string DescribeKey(string pem)
    {
        var text = pem.Trim();
        if (text.Length > 60)
            return text[..40] + "..." + text[^10..];
        return text;
    }

    public void Dispose()
    {
        TunnelWork.Dispose();
        foreach (var session in Sessions)
            session.Dispose();
        Tunnel.Dispose();
    }
}
