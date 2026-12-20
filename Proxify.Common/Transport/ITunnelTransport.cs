using System.Net;
using System.Net.Sockets;

namespace Proxify.Common.Transport;

/// <summary>
/// Транспорт туннеля (датаграммы): UDP-сокет или WebSocket. Наследует общий
/// <see cref="ITransport"/>, добавляя методы приёма/отправки датаграмм.
/// </summary>
public interface ITunnelTransport : ITransport
{
    /// <summary>Привязывает транспорт к локальному адресу (UDP). Для WebSocket — no-op.</summary>
    void Bind(IPEndPoint localEndPoint);

    /// <summary>Устанавливает таймаут приёма (только UDP-сокет).</summary>
    void SetReceiveTimeout(int milliseconds);

    /// <summary>Асинхронно принимает очередную датаграмму.</summary>
    Task<UdpReceiveResult> ReceiveAsync(CancellationToken cancellationToken = default);

    /// <summary>Асинхронно отправляет датаграмму удалённому адресату.</summary>
    Task<int> SendAsync(byte[] datagram, IPEndPoint remoteEndPoint, CancellationToken cancellationToken = default);

    /// <summary>Синхронно отправляет датаграмму удалённому адресату.</summary>
    int Send(byte[] datagram, IPEndPoint remoteEndPoint);

    /// <summary>Синхронно принимает датаграмму (блокирующий вызов).</summary>
    byte[] Receive(ref IPEndPoint remoteEndPoint);
}
