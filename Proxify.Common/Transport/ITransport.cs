using System.Net;
using System.Net.Sockets;

namespace Proxify.Common.Transport;

/// <summary>
/// Общий контракт транспорта/слушателя для взаимодействия с сессиями.
/// Объединяет UDP/WebSocket-транспорты туннеля и TCP-слушатели игроков:
/// общие методы жизненного цикла (Start/Stop), порты и освобождение.
/// </summary>
public interface ITransport : IDisposable
{
    /// <summary>Основной порт (первый из <see cref="Ports"/>).</summary>
    int Port { get; }

    /// <summary>Все порты, на которых работает транспорт/слушатель.</summary>
    IReadOnlyList<int> Ports { get; }

    /// <summary>Запущен ли транспорт/слушатель.</summary>
    bool IsRunning { get; }

    /// <summary>Запускает приём (для TCP-слушателя — Start()).</summary>
    void Start();

    /// <summary>Останавливает приём.</summary>
    void Stop();

    /// <summary>Локальный сокет (для UDP). Для WebSocket/TCP — null.</summary>
    Socket? ClientSocket { get; }

    /// <summary>Принимает очередное TCP-подключение (только для слушателей).</summary>
    Task<TcpClient> AcceptTcpClientAsync(CancellationToken cancellationToken = default);
}
