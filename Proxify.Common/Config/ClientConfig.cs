using System.Net;
using Proxify.Common.Crypto;

namespace Proxify.Common.Config;

/// <summary>
/// Конфигурация одного прокси-клиента (машина B).
///
/// Полная конфигурация задаётся в YAML-конфиге прокси-сервера (машина A). Один
/// клиент — одна пара ключей и список правил <see cref="Rules"/> (одно или
/// несколько; UDP и TCP могут сосуществовать). Сервер слушает публичные порты
/// каждого правила, знает адрес игрового сервера машины B и пересылает клиенту
/// нужные параметры кадром AuthAck. Клиент хранит только адрес сервера и свой
/// закрытый ключ.
///
/// По туннелю (в «доказательстве» AuthAck) передаётся только та часть, которая
/// нужна клиенту: список правил (протокол, gameIp, gamePort, флаги
/// capture/aliases, публичный порт). Публичный ключ не передаётся.
/// </summary>
public sealed class ClientConfig
{
    public const byte FlagCapture = 0x01;
    public const byte FlagAliases = 0x02;
    public const byte FlagTcp = 0x04;

    /// <summary>Максимальное число правил у одного клиента (ширина поля в proof — 1 байт).</summary>
    public const int MaxRules = 255;

    /// <summary>Имя клиента (для логов и меток метрик; по туннелю не передаётся).</summary>
    public string? Name { get; set; }

    /// <summary>Публичный ключ клиента (SPKI PEM); только на сервере.</summary>
    public string PublicKeyPem { get; set; } = "";

    /// <summary>Правила проксирования этого клиента (1..N).</summary>
    public List<PortRule> Rules { get; } = new();

    /// <summary>true, если у клиента есть хотя бы одно TCP-правило.</summary>
    public bool HasTcp => Rules.Any(static r => r.IsTcp);

    /// <summary>true, если у клиента есть хотя бы одно UDP-правило.</summary>
    public bool HasUdp => Rules.Any(static r => !r.IsTcp);

    /// <summary>
    /// Шифрует «доказательство» для AuthAck сессионным ключом.
    /// Открытый текст: [16] nonce клиента [1] число правил N, затем N записей по 9 байт:
    ///   [1] флаги (бит 0 = capture, бит 1 = aliases, бит 2 = tcp)
    ///   [4] gameIp (big endian)
    ///   [2] gamePort (big endian)
    ///   [2] publicPort (big endian)
    /// </summary>
    public byte[] EncodeProof(byte[] clientNonce, TunnelCipher cipher)
    {
        if (Rules.Count == 0 || Rules.Count > MaxRules)
            throw new InvalidOperationException($"Число правил клиента должно быть от 1 до {MaxRules}.");

        var plain = new byte[16 + 1 + Rules.Count * 9];
        clientNonce.CopyTo(plain, 0);
        plain[16] = (byte)Rules.Count;

        var o = 17;
        foreach (var rule in Rules)
        {
            plain[o++] = (byte)((rule.CaptureReplies ? FlagCapture : 0) |
                                (rule.LoopbackAliases ? FlagAliases : 0) |
                                (rule.IsTcp ? FlagTcp : 0));

            var ip = rule.GameIp.GetAddressBytes();
            if (ip.Length != 4)
                throw new InvalidOperationException("Поддерживается только IPv4.");
            Array.Copy(ip, 0, plain, o, 4);
            o += 4;

            plain[o++] = (byte)(rule.GamePort >> 8);
            plain[o++] = (byte)rule.GamePort;
            plain[o++] = (byte)(rule.PublicPort >> 8);
            plain[o++] = (byte)rule.PublicPort;
        }

        return cipher.Wrap(plain);
    }

    /// <summary>
    /// Расшифровывает «доказательство» из AuthAck и проверяет echo nonce.
    /// Заполняет список правил <see cref="Rules"/> (в порядке, заданном сервером).
    /// </summary>
    public static bool TryDecodeProof(byte[] clientNonce, TunnelCipher cipher, ReadOnlySpan<byte> wrappedProof, out ClientConfig config)
    {
        config = new ClientConfig();

        if (!cipher.TryUnwrap(wrappedProof, out var plain))
            return false;
        if (plain.Length < 17)
            return false;
        if (!plain.AsSpan(0, 16).SequenceEqual(clientNonce))
            return false;

        var count = plain[16];
        if (plain.Length != 17 + count * 9)
            return false;

        var o = 17;
        for (var i = 0; i < count; i++)
        {
            var flags = plain[o++];

            var ip = new byte[4];
            Array.Copy(plain, o, ip, 0, 4);
            o += 4;

            var gamePort = (ushort)((plain[o] << 8) | plain[o + 1]);
            o += 2;
            var publicPort = (plain[o] << 8) | plain[o + 1];
            o += 2;

            config.Rules.Add(new PortRule
            {
                Protocol = (flags & FlagTcp) != 0 ? TunnelProtocol.Tcp : TunnelProtocol.Udp,
                GameIp = new IPAddress(ip),
                GamePort = gamePort,
                PublicPort = publicPort,
                CaptureReplies = (flags & FlagCapture) != 0,
                LoopbackAliases = (flags & FlagAliases) != 0,
                Index = (byte)i,
            });
        }

        return true;
    }
}
