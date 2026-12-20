using System.Net;
using System.Net.Sockets;

namespace Proxify.Common.Transport;

/// <summary>
/// Обёртка над одним или несколькими <see cref="TcpListener"/>, реализующая общий
/// <see cref="ITransport"/>, чтобы сессии работали с TCP-слушателями через тот же
/// контракт, что и с транспортами туннеля. При нескольких слушателях каждый
/// принимает подключения в собственном фоновом цикле.
/// </summary>
public sealed class TcpListenerTransport : ITransport
{
    private readonly object _sync = new();
    private readonly List<TcpListener> _listeners = new();
    private readonly List<int> _ports = new();
    private TransportFanIn<TcpClient>? _fanIn;
    private bool _running;
    private bool _stopped;

    public TcpListenerTransport(int port)
        : this(new[] { port })
    {
    }

    public TcpListenerTransport(IEnumerable<int> ports)
    {
        foreach (var p in ports)
        {
            var l = new TcpListener(IPAddress.Any, p);
            _listeners.Add(l);
            _ports.Add(p);
        }
    }

    public TcpListenerTransport(TcpListener listener)
    {
        _listeners.Add(listener);
        _ports.Add(((IPEndPoint)listener.LocalEndpoint).Port);
    }

    public TcpListenerTransport(IEnumerable<TcpListener> listeners)
    {
        foreach (var l in listeners)
        {
            _listeners.Add(l);
            _ports.Add(((IPEndPoint)l.LocalEndpoint).Port);
        }
    }

    public Socket? ClientSocket => null;

    public int Port => _ports.Count > 0 ? _ports[0] : 0;

    public IReadOnlyList<int> Ports => _ports;

    public bool IsRunning => _running;

    /// <summary>Все слушатели (для приёма на нескольких портах).</summary>
    public IReadOnlyList<TcpListener> Listeners => _listeners;

    public void Start()
    {
        lock (_sync)
        {
            if (_listeners.Count == 0)
                throw new InvalidOperationException("Нет TCP-слушателей.");
            if (_stopped)
                throw new InvalidOperationException("Транспорт уже остановлен и не может быть перезапущен.");
            if (_running)
                return;

            foreach (var l in _listeners)
                l.Start();
            _running = true;

            if (_listeners.Count > 1 && _fanIn == null)
            {
                var fanIn = new TransportFanIn<TcpClient>();
                _fanIn = fanIn;
                foreach (var l in _listeners)
                    fanIn.AddPump(CreatePump(l, fanIn));
            }
        }
    }

    public void Stop()
    {
        lock (_sync)
        {
            if (!_running && _stopped)
                return;

            _running = false;
            _stopped = true;

            var fanIn = _fanIn;
            if (fanIn != null)
            {
                fanIn.Complete(new ObjectDisposedException(nameof(TcpListenerTransport)));
                fanIn.Cancel();
            }

            foreach (var l in _listeners)
                l.Stop();
        }
    }

    public Task<TcpClient> AcceptTcpClientAsync(CancellationToken cancellationToken = default)
    {
        if (!_running)
            throw new InvalidOperationException("TCP-транспорт не запущен. Вызовите Start().");

        var fanIn = _fanIn;
        if (fanIn == null)
            return _listeners[0].AcceptTcpClientAsync(cancellationToken).AsTask();

        return fanIn.ReadAsync(cancellationToken);
    }

    public void Dispose()
    {
        Stop();
        _fanIn?.WaitForPumps(TimeSpan.FromSeconds(2));
        _fanIn?.Dispose();
    }

    private static Func<CancellationToken, Task> CreatePump(TcpListener listener, TransportFanIn<TcpClient> fanIn) =>
        async cancellationToken =>
        {
            while (true)
            {
                var client = await listener.AcceptTcpClientAsync(cancellationToken).AsTask().ConfigureAwait(false);
                if (!fanIn.TryWrite(client))
                {
                    client.Close();
                    return;
                }
            }
        };
}
