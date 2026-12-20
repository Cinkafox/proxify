using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Proxify.Common.Config;
using Proxify.Common.Crypto;
using Proxify.Common.Metrics;
using Proxify.Common.Protocol;
using Proxify.Common.Sessions;
using Proxify.Common.Transport;
using Proxify.Common.Tcp;

namespace Proxify.Server.Sessions;

/// <summary>
/// Обработчик одного прокси-клиента (машина B) на прокси-сервере (машина A).
///
/// Один клиент может обслуживать несколько правил сразу — и UDP (с подменой
/// реального IP), и TCP (релей). Для каждого UDP-правила ведётся свой цикл приёма
/// пакетов игроков, для каждого TCP-правила — свой цикл приёма подключений.
/// Авторизация (Auth/AuthAck), сердцебиение (PING/PONG) и разбор кадров — общие.
/// Индекс правила (<see cref="PortRule.Index"/>) переносится в кадрах туннеля и
/// используется для маршрутизации пакетов нужному игровому порту.
/// </summary>
public sealed class ProxySession : SharedProxySession
{
    private readonly ClientSession _client;
    private long _nextTcpConnId;

    public ProxySession(ClientSession client, ITunnelTransport tunnel, AsyncWorkQueue tunnelWork, TunnelMetricsHandle metrics)
        : base(tunnel, metrics, tunnelWork)
    {
        _client = client;
    }

    public ClientSession Client => _client;

    /// <summary>Число известных игроков (UDP) и активных TCP-соединений.</summary>
    public int PlayersCount => _client.TcpClients.Count + _client.SeenClients.Count;

    public override TunnelCipher? Cipher => _client.Cipher;
    public override ClientConfig? Config => _client.Config;

    /// <summary>
    /// Циклы обработки трафика игроков: по одному на каждое правило клиента.
    /// </summary>
    public async Task ProtocolLoopAsync()
    {
        var loops = new List<Task>();
        foreach (var rule in _client.Config.Rules)
        {
            if (rule.IsTcp)
                loops.Add(Task.Run(() => TcpAcceptLoopAsync(rule)));
            else
                loops.Add(Task.Run(() => UdpReceiveLoopAsync(rule)));
        }
        await Task.WhenAll(loops);
    }

    /// <summary>
    /// Пытается авторизовать этого клиента: проверяет подпись кадра Auth своим
    /// зарегистрированным публичным ключом. При успехе устанавливает сессию
    /// (ECDH + сессионный ключ) и отвечает AuthAck. Диспетчер уже разобрал
    /// кадр Auth и проверил версию — сюда передаются проверяемые части.
    /// </summary>
    public bool TryAuthenticate(IPEndPoint from, byte[] payload, byte[] signature, byte[] ephX, byte[] ephY, byte[] nonce)
    {
        if (!TunnelKeys.Verify(_client.RegisteredKey, payload, signature))
            return false;

        byte[] sessionKey;
        byte[] sX;
        byte[] sY;
        using (var ephemeral = TunnelKeys.CreateEphemeral())
        {
            (sX, sY) = TunnelKeys.ExportPoint(ephemeral);
            sessionKey = TunnelKeys.DeriveSessionKey(ephemeral, ephX, ephY);
        }

        TunnelCipher cipher;
        try
        {
            cipher = new TunnelCipher(sessionKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }

        _client.SetSession(from, cipher);
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [auth] Клиент '{_client.DisplayName}' авторизован: {from}.");
        Metrics.SetAuthorized(true);

        var proof = _client.Config.EncodeProof(nonce, cipher);
        var ack = Frame.EncodeAuthAck(sX, sY, proof);
        try
        {
            Tunnel.Send(ack, from);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [ошибка] Отправка AuthAck клиенту '{_client.DisplayName}': {ex.Message}");
        }
        return true;
    }

    /// <summary>
    /// Обрабатывает кадр туннеля от этого клиента: общие служебные (PING/PONG)
    /// обслуживаются здесь, остальные — в <see cref="HandlePayloadFrameAsync"/>.
    /// Вызывается диспетчером только для авторизованной сессии.
    /// </summary>
    public async Task HandleFrameAsync(IPEndPoint from, byte[] data)
    {
        var frameType = Frame.PeekFrameType(data, data.Length);
        var cipher = _client.Cipher!;

        if (frameType == Frame.TypePing)
        {
            if (Frame.TryDecodeControl(data, data.Length, Frame.TypePing, cipher, out var token))
            {
                _client.TouchActivity();
                var pong = Frame.EncodePong(token, _client.Config.HasTcp, cipher);
                await Tunnel.SendAsync(pong, from);
            }
            else
            {
                Metrics.CountBadFrame();
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] PING от {from} не разобран (возможно, сессия устарела).");
            }
            return;
        }

        if (frameType == Frame.TypePong)
            return;

        await HandlePayloadFrameAsync(from, data, frameType);
    }

    // ---------- UDP ----------

    private async Task UdpReceiveLoopAsync(PortRule rule)
    {
        var udp = _client.UdpByRule[rule.Index]!;
        while (true)
        {
            UdpReceiveResult result;
            try
            {
                result = await udp.ReceiveAsync();
            }
            catch (SocketException ex)
            {
                // Windows может вернуть WSAECONNRESET (10054) на UDP-сокете после ICMP
                // "порт недоступен". Такие ошибки преходящи — продолжаем принимать дальше.
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [warn] Ошибка приёма (игроки, клиент '{_client.DisplayName}', порт {rule.PublicPort}): {ex.Message}");
                continue;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            try
            {
                await Work.EnqueueAsync(() => HandlePlayerPacketAsync(rule, result.RemoteEndPoint, result.Buffer));
            }
            catch (ChannelClosedException)
            {
                break;
            }
        }
    }

    private async Task HandlePlayerPacketAsync(PortRule rule, IPEndPoint from, byte[] data)
    {
        try
        {
            var cipher = _client.Cipher;
            var proxyEndpoint = _client.TunnelEndpoint;
            if (cipher == null || proxyEndpoint == null)
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Клиент '{_client.DisplayName}' ещё не авторизовался — пакет от игрока {from} отброшен.");
                return;
            }

            if (_client.SeenClients.TryAdd(from, 0))
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [диагностика] Клиент '{_client.DisplayName}': новый игрок подключился: {from} (порт {rule.PublicPort}).");

            Metrics.CountPacketsIn(data.Length);
            var frame = Frame.EncodeData(from.Address, (ushort)from.Port, rule.Index, data, cipher);
            Metrics.CountPacketsOut(frame.Length);
            await Tunnel.SendAsync(frame, proxyEndpoint);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [ошибка] {ex.Message}");
        }
    }

    // ---------- TCP ----------

    private async Task TcpAcceptLoopAsync(PortRule rule)
    {
        var listener = _client.TcpByRule[rule.Index]!;
        listener.Start();
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [tcp] Клиент '{_client.DisplayName}': слушаем TCP-порт игроков {rule.PublicPort}.");

        while (true)
        {
            TcpClient tcpClient;
            try
            {
                tcpClient = await listener.AcceptTcpClientAsync();
            }
            catch (SocketException ex)
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [warn] Ошибка приёма TCP-подключения (порт {rule.PublicPort}): {ex.Message}");
                continue;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            // Ждём, пока клиент авторизуется, чтобы кадры TcpOpen/TcpData не потерялись.
            IPEndPoint? proxy;
            TunnelCipher? cipher;
            while ((proxy = _client.TunnelEndpoint) == null || (cipher = _client.Cipher) == null)
            {
                try
                {
                    await Task.Delay(200);
                }
                catch (ObjectDisposedException)
                {
                    tcpClient.Close();
                    return;
                }
            }
            var connId = NextTcpConnId();
            tcpClient.NoDelay = true;
            _client.TcpClients[connId] = tcpClient;

            var sender = new TcpReliableSender(connId, SendTcpDataFrame);
            var receiver = new TcpReliableReceiver(connId, payload => WriteToBrowser(connId, payload), SendTcpAck);
            _client.TcpSenders[connId] = sender;
            _client.TcpReceivers[connId] = receiver;

            var remote = (IPEndPoint)tcpClient.Client.RemoteEndPoint!;
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [диагностика] Клиент '{_client.DisplayName}': новый TCP-клиент {remote} (connId {connId}, правило {rule.PublicPort}).");

            var open = Frame.EncodeTcpOpen(rule.Index, remote.Address, (ushort)remote.Port, connId, cipher);
            await Tunnel.SendAsync(open, proxy);

            _ = Task.Run(() => HandleTcpClientAsync(tcpClient, connId, sender));
        }
    }

    private async Task HandleTcpClientAsync(TcpClient tcpClient, uint connId, TcpReliableSender sender)
    {
        try
        {
            var stream = tcpClient.GetStream();
            using var batcher = new TcpFrameBatcher(sender.Send);

            var buffer = new byte[16384];
            while (true)
            {
                int read;
                try
                {
                    read = await stream.ReadAsync(buffer);
                }
                catch (IOException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                if (read <= 0)
                    break;

                batcher.Append(buffer.AsSpan(0, read));
            }
            batcher.Complete();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [ошибка] TCP-клиент (connId {connId}): {ex.Message}");
        }
        finally
        {
            // Закрытие (TcpClose) отправляется только после полного подтверждения всех
            // отправленных кадров, чтобы последние байты запроса/ответа не потерялись.
            sender.WaitDrained(TimeSpan.FromSeconds(10));
            await CloseTcpWithRemoteAsync(connId);
        }
    }

    private void CloseTcpLocally(uint connId)
    {
        if (_client.TcpClients.TryRemove(connId, out var tcpClient))
        {
            try
            {
                tcpClient.Close();
            }
            catch
            {
                // уже закрыт
            }
        }

        if (_client.TcpSenders.TryRemove(connId, out var sender))
            sender.Dispose();

        if (_client.TcpReceivers.TryRemove(connId, out var receiver))
            receiver.Dispose();
    }

    private async Task CloseTcpWithRemoteAsync(uint connId)
    {
        CloseTcpLocally(connId);

        var proxy = _client.TunnelEndpoint;
        var cipher = _client.Cipher;
        if (proxy == null || cipher == null)
            return;

        try
        {
            // TcpClose — управляющий кадр без подтверждения: дублируем, чтобы потеря
            // единственной датаграммы не оставила висящее соединение (повторы
            // идемпотентны). Шифруем один раз — все копии идентичны.
            var frame = Frame.EncodeTcpClose(connId, cipher);
            for (var i = 0; i < 3; i++)
            {
                await Tunnel.SendAsync(frame, proxy);
                if (i < 2)
                    await Task.Delay(30);
            }
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [tcp] Соединение {connId} закрыто, прокси-клиент уведомлён.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [ошибка] Отправка TcpClose (connId {connId}): {ex.Message}");
        }
    }

    private uint NextTcpConnId() => (uint)Interlocked.Increment(ref _nextTcpConnId);

    /// <summary>
    /// Отправка кадра TcpData прокси-клиенту (вызывается отправителем, в том числе
    /// при повторной передаче — каждый раз с актуальным сессионным ключом).
    /// </summary>
    private void SendTcpDataFrame(byte[] payload, uint connId, long seq)
    {
        var proxy = _client.TunnelEndpoint;
        var cipher = _client.Cipher;
        if (proxy == null || cipher == null)
            return;

        var frame = Frame.EncodeTcpData(connId, seq, payload, cipher);
        Metrics.CountPacketsOut(frame.Length);
        Tunnel.Send(frame, proxy);
    }

    /// <summary>
    /// Отправка кадра TcpAck прокси-клиенту.
    /// </summary>
    private void SendTcpAck(uint connId, long ackSeq)
    {
        var proxy = _client.TunnelEndpoint;
        var cipher = _client.Cipher;
        if (proxy == null || cipher == null)
            return;

        Tunnel.Send(Frame.EncodeTcpAck(connId, ackSeq, cipher), proxy);
    }

    /// <summary>
    /// Запись упорядоченных данных реальному TCP-клиенту (доставка от приёмника).
    /// </summary>
    private void WriteToBrowser(uint connId, byte[] payload)
    {
        if (!_client.TcpClients.TryGetValue(connId, out var tcpClient))
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] TcpData для неизвестного connId {connId}.");
            return;
        }

        tcpClient.GetStream().Write(payload, 0, payload.Length);
        Metrics.CountRepliesRelayed();
    }

    // ---------- Диспетчеризация кадров из туннеля ----------

    private async Task HandlePayloadFrameAsync(IPEndPoint from, byte[] data, byte? frameType)
    {
        var cipher = _client.Cipher!;

        if (frameType is Frame.TypeData or Frame.TypeDataEncrypted)
        {
            if (frameType == Frame.TypeData)
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Получен незашифрованный кадр, но сервер работает только с шифрованием. Проверьте конфиг у прокси-клиента.");
                Metrics.CountBadFrame();
                return;
            }

            if (Frame.TryDecodeData(data, data.Length, cipher, out var clientIp, out var clientPort, out var ruleIndex, out var payload))
            {
                _client.TouchActivity();

                var udp = GetUdp(ruleIndex);
                if (udp == null)
                {
                    Metrics.CountBadFrame();
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Кадр данных от {from} с неизвестным индексом правила {ruleIndex}.");
                    return;
                }

                var target = new IPEndPoint(clientIp, clientPort);
                Metrics.CountPacketsIn(payload.Length);
                Metrics.CountRepliesRelayed();
                await udp.SendAsync(payload, target);
            }
            else
            {
                Metrics.CountBadFrame();
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Не удалось разобрать кадр от {from}.");
            }
            return;
        }

        if (frameType is Frame.TypeTcpData or Frame.TypeTcpAck or Frame.TypeTcpClose or Frame.TypeTcpOpen)
        {
            HandleTcpFrame(from, data, frameType.Value);
            return;
        }

        Metrics.CountBadFrame();
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Получен посторонний кадр от {from}.");
    }

    private void HandleTcpFrame(IPEndPoint from, byte[] data, byte frameType)
    {
        var cipher = _client.Cipher!;

        switch (frameType)
        {
            case Frame.TypeTcpData:
                if (Frame.TryDecodeTcpData(data, data.Length, cipher, out var connId, out var seq, out var payload))
                {
                    _client.TouchActivity();
                    if (_client.TcpReceivers.TryGetValue(connId, out var receiver))
                    {
                        receiver.Receive(payload, seq);
                    }
                    else
                    {
                        Metrics.CountBadFrame();
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] TcpData для неизвестного connId {connId}.");
                    }
                }
                else
                {
                    Metrics.CountBadFrame();
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Не удалось разобрать TcpData от {from}.");
                }
                break;

            case Frame.TypeTcpAck:
                if (Frame.TryDecodeTcpAck(data, data.Length, cipher, out var ackConnId, out var ackSeq))
                {
                    _client.TouchActivity();
                    if (_client.TcpSenders.TryGetValue(ackConnId, out var sender))
                    {
                        sender.OnAck(ackSeq);
                    }
                    else
                    {
                        Metrics.CountBadFrame();
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] TcpAck для неизвестного connId {ackConnId}.");
                    }
                }
                else
                {
                    Metrics.CountBadFrame();
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Не удалось разобрать TcpAck от {from}.");
                }
                break;

            case Frame.TypeTcpClose:
                if (Frame.TryDecodeTcpClose(data, data.Length, cipher, out var closeConnId))
                {
                    _client.TouchActivity();
                    CloseTcpLocally(closeConnId);
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [tcp] Закрыто прокси-клиентом: connId {closeConnId}.");
                }
                else
                {
                    Metrics.CountBadFrame();
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Не удалось разобрать TcpClose от {from}.");
                }
                break;

            case Frame.TypeTcpOpen:
                // Прокси-клиент не инициирует TCP-соединения; кадр лишь обновляет активность.
                _client.TouchActivity();
                break;

            default:
                Metrics.CountBadFrame();
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] [!] Получен посторонний TCP-кадр от {from}.");
                break;
        }
    }

    private UdpTunnelTransport? GetUdp(byte ruleIndex)
    {
        if (ruleIndex >= _client.UdpByRule.Length)
            return null;
        return _client.UdpByRule[ruleIndex];
    }

    public override void Dispose() => _client.Dispose();
}
