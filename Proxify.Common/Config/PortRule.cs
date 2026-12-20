using System.Net;

namespace Proxify.Common.Config;

/// <summary>
/// Одно правило проксирования клиента: публичный порт на машине A и адрес игрового
/// сервера на машине B. Один клиент (одна пара ключей) может обслуживать несколько
/// таких правил одновременно — и UDP, и TCP — список живёт в
/// <see cref="ClientConfig.Rules"/>.
///
/// <see cref="Index"/> — порядковый номер правила внутри клиента (0..N-1).
/// Присваивается сервером после загрузки конфига и передаётся в кадрах туннеля,
/// чтобы обе стороны могли направить пакет нужному игровому порту.
/// </summary>
public sealed class PortRule
{
    /// <summary>Протокол правила: UDP (подмена IP) или TCP (релей).</summary>
    public TunnelProtocol Protocol { get; set; } = TunnelProtocol.Udp;

    /// <summary>Публичный порт на машине A — сюда подключаются игроки.</summary>
    public int PublicPort { get; set; }

    /// <summary>IP игрового сервера на машине B (видимый прокси-клиенту).</summary>
    public IPAddress GameIp { get; set; } = IPAddress.Loopback;

    /// <summary>UDP- или TCP-порт игрового сервера на машине B.</summary>
    public ushort GamePort { get; set; }

    /// <summary>Перехватывать ответы игрового сервера (только UDP).</summary>
    public bool CaptureReplies { get; set; } = true;

    /// <summary>Добавлять IP игроков в loopback-алиасы (только UDP).</summary>
    public bool LoopbackAliases { get; set; } = true;

    /// <summary>Индекс правила внутри клиента (0..N-1), для маршрутизации кадров.</summary>
    public byte Index { get; set; }

    /// <summary>true, если правило — TCP-релей.</summary>
    public bool IsTcp => Protocol == TunnelProtocol.Tcp;
}
