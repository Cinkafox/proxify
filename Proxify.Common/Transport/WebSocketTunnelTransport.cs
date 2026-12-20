using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;

namespace Proxify.Common.Transport;

/// <summary>
/// Реализация <see cref="ITunnelTransport"/> поверх WebSocket. Датаграммы передаются
/// бинарными сообщениями WebSocket (одна датаграмма — одно сообщение). Поддерживает
/// несколько подключений: для каждого работает отдельный цикл приёма, чтобы не
/// допускать параллельных Receive на одном WebSocket.
/// </summary>
public sealed class WebSocketTunnelTransport : ITunnelTransport
{
    private readonly object _sync = new();
    private readonly List<WebSocket> _sockets = new();
    private readonly List<IPEndPoint> _peers = new();
    private readonly List<int> _ports = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private TransportFanIn<UdpReceiveResult>? _fanIn;
    private bool _running;
    private bool _stopped;

    public WebSocketTunnelTransport(WebSocket webSocket, IPEndPoint peerEndPoint, int port = 0)
    {
        _sockets.Add(webSocket);
        _peers.Add(peerEndPoint);
        _ports.Add(port);
        _running = true;
    }

    public WebSocketTunnelTransport(IEnumerable<(WebSocket Socket, IPEndPoint Peer, int Port)> endpoints)
    {
        foreach (var (socket, peer, port) in endpoints)
        {
            _sockets.Add(socket);
            _peers.Add(peer);
            _ports.Add(port);
        }
        _running = _sockets.Count > 0;
    }

    public static async Task<WebSocketTunnelTransport> ConnectAsync(Uri serverUri, IPEndPoint peerEndPoint, int port = 0, CancellationToken cancellationToken = default)
    {
        var client = new ClientWebSocket();
        await client.ConnectAsync(serverUri, cancellationToken);
        return new WebSocketTunnelTransport(client, peerEndPoint, port);
    }

    public static async Task<WebSocketTunnelTransport> ConnectManyAsync(IEnumerable<(Uri Uri, IPEndPoint Peer, int Port)> endpoints, CancellationToken cancellationToken = default)
    {
        var list = new List<(WebSocket, IPEndPoint, int)>();
        try
        {
            foreach (var (uri, peer, port) in endpoints)
            {
                var client = new ClientWebSocket();
                await client.ConnectAsync(uri, cancellationToken);
                list.Add((client, peer, port));
            }
        }
        catch
        {
            foreach (var (socket, _, _) in list)
                socket.Dispose();
            throw;
        }

        return new WebSocketTunnelTransport(list);
    }

    public Socket? ClientSocket => null;

    public int Port => _ports.Count > 0 ? _ports[0] : 0;

    public IReadOnlyList<int> Ports => _ports;

    public bool IsRunning => _running;

    public void Start()
    {
        if (_stopped)
            throw new InvalidOperationException("Транспорт уже остановлен и не может быть перезапущен.");
        if (_sockets.Count == 0)
            throw new InvalidOperationException("Нет WebSocket-соединений.");
        _running = true;
    }

    public void Stop()
    {
        _running = false;
        _stopped = true;
        var fanIn = _fanIn;
        if (fanIn != null)
        {
            fanIn.Complete(new ObjectDisposedException(nameof(WebSocketTunnelTransport)));
            fanIn.Cancel();
        }
    }

    public void Bind(IPEndPoint localEndPoint)
    {
        // WebSocket не требует привязки к локальному адресу.
    }

    public void SetReceiveTimeout(int milliseconds)
    {
        // Таймаут приёма управляется через CancellationToken в ReceiveAsync.
    }

    public Task<UdpReceiveResult> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        var fanIn = _fanIn;
        if (fanIn == null)
        {
            if (_sockets.Count == 0)
                throw new InvalidOperationException("Нет WebSocket-соединений для приёма.");
            if (_sockets.Count == 1)
                return ReceiveFromAsync(0, cancellationToken);

            EnsureFanIn();
            fanIn = _fanIn!;
        }

        return fanIn.ReadAsync(cancellationToken);
    }

    private async Task<UdpReceiveResult> ReceiveFromAsync(int index, CancellationToken cancellationToken)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[65536];
        WebSocketReceiveResult result;
        do
        {
            result = await _sockets[index].ReceiveAsync(new ArraySegment<byte>(buffer), cancellationToken);
            if (result.MessageType == WebSocketMessageType.Close)
                throw new WebSocketException("WebSocket закрыт удалённой стороной.");
            ms.Write(buffer, 0, result.Count);
        }
        while (!result.EndOfMessage);

        return new UdpReceiveResult(ms.ToArray(), _peers[index]);
    }

    public async Task<int> SendAsync(byte[] datagram, IPEndPoint remoteEndPoint, CancellationToken cancellationToken = default)
    {
        if (datagram == null)
            throw new ArgumentNullException(nameof(datagram));

        // Ищем сокет по удалённому адресату; если не нашли — первый.
        int index = _peers.FindIndex(p => p.Equals(remoteEndPoint));
        if (index < 0) index = 0;
        if (index >= _sockets.Count)
            throw new InvalidOperationException("Нет WebSocket-соединений для отправки.");

        await _sendLock.WaitAsync(cancellationToken);
        try
        {
            await _sockets[index].SendAsync(new ArraySegment<byte>(datagram), WebSocketMessageType.Binary, endOfMessage: true, cancellationToken);
            return datagram.Length;
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public int Send(byte[] datagram, IPEndPoint remoteEndPoint)
    {
        return SendAsync(datagram, remoteEndPoint).GetAwaiter().GetResult();
    }

    public byte[] Receive(ref IPEndPoint remoteEndPoint)
    {
        var result = ReceiveAsync().GetAwaiter().GetResult();
        remoteEndPoint = result.RemoteEndPoint;
        return result.Buffer;
    }

    public Task<TcpClient> AcceptTcpClientAsync(CancellationToken cancellationToken = default)
    {
        throw new NotSupportedException("WebSocket-транспорт не поддерживает приём TCP-подключений.");
    }

    public void Dispose()
    {
        Stop();
        _fanIn?.WaitForPumps(TimeSpan.FromSeconds(2));

        foreach (var ws in _sockets)
        {
            try
            {
                if (ws.State == WebSocketState.Open)
                    ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "dispose", CancellationToken.None).GetAwaiter().GetResult();
            }
            catch
            {
                // Игнорируем ошибки закрытия.
            }
            ws.Dispose();
        }

        _fanIn?.Dispose();
        _sendLock.Dispose();
        _sockets.Clear();
        _peers.Clear();
        _ports.Clear();
    }

    private void EnsureFanIn()
    {
        lock (_sync)
        {
            if (_fanIn != null)
                return;

            var fanIn = new TransportFanIn<UdpReceiveResult>();
            _fanIn = fanIn;
            for (var i = 0; i < _sockets.Count; i++)
            {
                var index = i;
                fanIn.AddPump(async cancellationToken =>
                {
                    while (true)
                    {
                        var result = await ReceiveFromAsync(index, cancellationToken).ConfigureAwait(false);
                        if (!fanIn.TryWrite(result))
                            return;
                    }
                });
            }
        }
    }
}
