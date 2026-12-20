using System.Net;
using System.Net.Sockets;

namespace Proxify.Common.Transport;

/// <summary>
/// Реализация <see cref="ITunnelTransport"/> поверх UDP-сокета (<see cref="UdpClient"/>).
/// Поддерживает несколько портов: для каждого порта создаётся отдельный UdpClient.
/// При нескольких сокетах для каждого запускается собственный цикл приёма, чтобы
/// не допустить параллельных ReceiveAsync на одном сокете.
/// </summary>
public sealed class UdpTunnelTransport : ITunnelTransport
{
    private readonly object _sync = new();
    private readonly List<UdpClient> _udps = new();
    private readonly List<int> _ports = new();
    private TransportFanIn<UdpReceiveResult>? _fanIn;
    private int _receiveTimeoutMs;
    private bool _running;

    public UdpTunnelTransport()
    {
    }

    public UdpTunnelTransport(IPEndPoint localEndPoint)
        : this(new[] { localEndPoint })
    {
    }

    public UdpTunnelTransport(IEnumerable<IPEndPoint> localEndPoints)
    {
        foreach (var ep in localEndPoints)
        {
            var udp = new UdpClient(ep);
            AddClient(udp, ep);
        }
    }

    public UdpTunnelTransport(int port)
        : this(new IPEndPoint(IPAddress.Any, port))
    {
    }

    public UdpTunnelTransport(IEnumerable<int> ports)
        : this(ports.Select(p => new IPEndPoint(IPAddress.Any, p)))
    {
    }

    public Socket? ClientSocket => _udps.Count > 0 ? _udps[0].Client : null;

    public int Port => _ports.Count > 0 ? _ports[0] : 0;

    public IReadOnlyList<int> Ports => _ports;

    public bool IsRunning => _running;

    public void Start()
    {
        if (_udps.Count == 0)
            throw new InvalidOperationException("Транспорт не привязан к портам. Вызовите Bind или передайте порты в конструктор.");
        _running = true;
    }

    public void Stop()
    {
        _running = false;
        var fanIn = _fanIn;
        if (fanIn != null)
        {
            fanIn.Complete(new ObjectDisposedException(nameof(UdpTunnelTransport)));
            fanIn.Cancel();
        }

        foreach (var udp in _udps)
        {
            try { udp.Close(); } catch { /* ignore */ }
        }
    }

    public void Bind(IPEndPoint localEndPoint)
    {
        var udp = new UdpClient();
        try
        {
            udp.Client.Bind(localEndPoint);
        }
        catch
        {
            udp.Dispose();
            throw;
        }

        AddClient(udp, localEndPoint);
    }

    public void Bind(IEnumerable<IPEndPoint> localEndPoints)
    {
        foreach (var ep in localEndPoints)
            Bind(ep);
    }

    public void SetReceiveTimeout(int milliseconds)
    {
        _receiveTimeoutMs = milliseconds;
        foreach (var udp in _udps)
            udp.Client.ReceiveTimeout = milliseconds;
    }

    public Task<UdpReceiveResult> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        var fanIn = _fanIn;
        if (fanIn == null)
        {
            if (_udps.Count == 0)
                throw new InvalidOperationException("Нет UDP-сокетов для приёма.");
            if (_udps.Count == 1)
                return _udps[0].ReceiveAsync(cancellationToken).AsTask();
            EnsureFanIn();
            fanIn = _fanIn!;
        }

        return fanIn.ReadAsync(cancellationToken);
    }

    public Task<int> SendAsync(byte[] datagram, IPEndPoint remoteEndPoint, CancellationToken cancellationToken = default)
    {
        if (_udps.Count == 0)
            throw new InvalidOperationException("Нет UDP-сокетов для отправки.");
        // Отправка с первого сокета (можно расширить выбором по порту удалённой стороны).
        return _udps[0].SendAsync(datagram, remoteEndPoint, cancellationToken).AsTask();
    }

    public int Send(byte[] datagram, IPEndPoint remoteEndPoint)
    {
        if (_udps.Count == 0)
            throw new InvalidOperationException("Нет UDP-сокетов для отправки.");
        return _udps[0].Send(datagram, remoteEndPoint);
    }

    public byte[] Receive(ref IPEndPoint remoteEndPoint)
    {
        var fanIn = _fanIn;
        if (fanIn == null)
        {
            if (_udps.Count == 0)
                throw new InvalidOperationException("Нет UDP-сокетов для приёма.");
            if (_udps.Count == 1)
                return _udps[0].Receive(ref remoteEndPoint);
            EnsureFanIn();
            fanIn = _fanIn!;
        }

        using var cts = new CancellationTokenSource();
        if (_receiveTimeoutMs > 0)
            cts.CancelAfter(_receiveTimeoutMs);

        try
        {
            var result = fanIn.ReadAsync(cts.Token).GetAwaiter().GetResult();
            remoteEndPoint = result.RemoteEndPoint;
            return result.Buffer;
        }
        catch (OperationCanceledException) when (_receiveTimeoutMs > 0 && cts.IsCancellationRequested)
        {
            throw new SocketException((int)SocketError.TimedOut);
        }
    }

    public Task<TcpClient> AcceptTcpClientAsync(CancellationToken cancellationToken = default)
    {
        throw new NotSupportedException("UDP-транспорт не поддерживает приём TCP-подключений.");
    }

    public void Dispose()
    {
        Stop();
        _fanIn?.WaitForPumps(TimeSpan.FromSeconds(2));
        foreach (var udp in _udps)
            udp.Dispose();
        _fanIn?.Dispose();
        _udps.Clear();
        _ports.Clear();
    }

    private void AddClient(UdpClient udp, IPEndPoint localEndPoint)
    {
        lock (_sync)
        {
            _udps.Add(udp);
            _ports.Add(localEndPoint.Port);
            _running = true;

            var fanIn = _fanIn;
            if (fanIn != null)
                fanIn.AddPump(CreatePump(udp, fanIn));
        }
    }

    private void EnsureFanIn()
    {
        lock (_sync)
        {
            if (_fanIn != null)
                return;

            var fanIn = new TransportFanIn<UdpReceiveResult>();
            _fanIn = fanIn;
            foreach (var udp in _udps)
                fanIn.AddPump(CreatePump(udp, fanIn));
        }
    }

    private static Func<CancellationToken, Task> CreatePump(UdpClient udp, TransportFanIn<UdpReceiveResult> fanIn) =>
        async cancellationToken =>
        {
            while (true)
            {
                var result = await udp.ReceiveAsync(cancellationToken).AsTask().ConfigureAwait(false);
                if (!fanIn.TryWrite(result))
                    return;
            }
        };
}
