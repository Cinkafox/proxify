using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Proxify.Common.Config;
using Proxify.Common.Crypto;
using Proxify.Common.Transport;
using Proxify.Common.Tcp;

namespace Proxify.Server.Sessions;

/// <summary>
/// Данные одного зарегистрированного прокси-клиента на прокси-сервере (машина A).
///
/// Хранит только состояние: конфиг из server.yml (список правил
/// <see cref="ClientConfig.Rules"/>), зарегистрированный публичный ключ, сокеты
/// игроков (по одному UDP-сокету на UDP-правило и по одному TCP-слушателю на
/// TCP-правило) и активную сессию туннеля (адрес клиента + сессионный ключ).
/// Обработкой кадров и пакетов занимается <see cref="ProxySession"/>.
///
/// Один клиент может обслуживать несколько правил: и UDP (с подменой реального
/// IP), и TCP (релей). Индекс правила (<see cref="PortRule.Index"/>) используется
/// для маршрутизации кадров туннеля и хранится в самом правиле.
/// </summary>
public sealed class ClientSession : IDisposable
{
    private TunnelCipher? _cipher;
    private IPEndPoint? _tunnelEndpoint;
    private long _lastActivityTicks;

    public ClientConfig Config { get; }
    public ECDsa RegisteredKey { get; }

    /// <summary>
    /// UDP-сокеты игроков, индексированные по <see cref="PortRule.Index"/>; null
    /// для TCP-правил.
    /// </summary>
    public UdpTunnelTransport?[] UdpByRule { get; }

    /// <summary>
    /// TCP-слушатели игроков, индексированные по <see cref="PortRule.Index"/>; null
    /// для UDP-правил.
    /// </summary>
    public TcpListenerTransport?[] TcpByRule { get; }

    /// <summary>TCP-соединения реальных клиентов: connId -> сокет.</summary>
    public ConcurrentDictionary<uint, TcpClient> TcpClients { get; } = new();

    /// <summary>Надёжная отправка TCP-данных прокси-клиенту (connId -> отправитель).</summary>
    public ConcurrentDictionary<uint, TcpReliableSender> TcpSenders { get; } = new();

    /// <summary>Надёжный приём TCP-данных от прокси-клиента (connId -> приёмник).</summary>
    public ConcurrentDictionary<uint, TcpReliableReceiver> TcpReceivers { get; } = new();

    /// <summary>Игроки, уже контактировавшие с сервером (для однократного [диагностика]).</summary>
    public ConcurrentDictionary<IPEndPoint, byte> SeenClients { get; } = new();

    public TunnelCipher? Cipher => Volatile.Read(ref _cipher);
    public IPEndPoint? TunnelEndpoint => Volatile.Read(ref _tunnelEndpoint);
    public long LastActivityTicks => Interlocked.Read(ref _lastActivityTicks);

    public ClientSession(ClientConfig config)
    {
        Config = config;
        RegisteredKey = TunnelKeys.ImportPublicPem(config.PublicKeyPem);

        UdpByRule = new UdpTunnelTransport?[config.Rules.Count];
        TcpByRule = new TcpListenerTransport?[config.Rules.Count];

        foreach (var rule in config.Rules)
        {
            if (rule.IsTcp)
                TcpByRule[rule.Index] = new TcpListenerTransport(rule.PublicPort);
            else
                UdpByRule[rule.Index] = new UdpTunnelTransport(new IPEndPoint(IPAddress.Any, rule.PublicPort));
        }
    }

    /// <summary>
    /// Устанавливает новую сессию: адрес туннеля клиента и ключ шифрования.
    /// Вызывается при успешной авторизации (кадр Auth).
    /// </summary>
    public void SetSession(IPEndPoint endpoint, TunnelCipher cipher)
    {
        Interlocked.Exchange(ref _tunnelEndpoint, endpoint);
        Volatile.Write(ref _cipher, cipher);
        Interlocked.Exchange(ref _lastActivityTicks, DateTime.UtcNow.Ticks);
    }

    public void TouchActivity() => Interlocked.Exchange(ref _lastActivityTicks, DateTime.UtcNow.Ticks);

    public string DisplayName => string.IsNullOrWhiteSpace(Config.Name) ? "(без имени)" : Config.Name;

    public void Dispose()
    {
        RegisteredKey.Dispose();

        foreach (var udp in UdpByRule)
            udp?.Dispose();
        foreach (var listener in TcpByRule)
        {
            listener?.Stop();
            listener?.Dispose();
        }

        foreach (var client in TcpClients.Values)
            client.Close();
        foreach (var sender in TcpSenders.Values)
            sender.Dispose();
        foreach (var receiver in TcpReceivers.Values)
            receiver.Dispose();
        TcpClients.Clear();
        TcpSenders.Clear();
        TcpReceivers.Clear();
    }
}
