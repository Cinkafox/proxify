using System.Security.Cryptography;

namespace Proxify.Common.Crypto;

/// <summary>
/// Отдельный класс логики шифрования туннельных кадров (AES-256-GCM).
///
/// Вынесен отдельно от транспорта и сессий: вся криптография (nonce, tag,
/// шифрование/расшифровка, экспорт ключа) сосредоточена здесь. Сессии и
/// транспорт работают с ним через <see cref="IEncryptionService"/>.
///
/// Ключ — сессионный (32 байта), выводится из ECDH при рукопожатии
/// (см. <see cref="TunnelKeys.DeriveSessionKey"/>). Каждый кадр шифруется
/// отдельным случайным nonce (12 байт) и защищён аутентификационной меткой
/// (16 байт): формат [nonce][tag][ciphertext].
/// </summary>
public class EncryptionService : IEncryptionService
{
    public const int KeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;

    /// <summary>Суммарный оверхед зашифрованного блока (nonce + tag).</summary>
    public const int Overhead = NonceSize + TagSize;

    private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

    private readonly byte[] _key;

    public EncryptionService(byte[] key)
    {
        if (key.Length != KeySize)
            throw new ArgumentException($"Ключ должен быть {KeySize} байт.", nameof(key));

        _key = (byte[])key.Clone();
    }

    /// <summary>
    /// Копия сессионного ключа. Сам ключ у обеих сторон туннеля одинаков.
    /// </summary>
    public byte[] ExportSessionKey() => (byte[])_key.Clone();

    /// <summary>
    /// Шифрует данные: возвращает [nonce][tag][ciphertext].
    /// </summary>
    public byte[] Wrap(ReadOnlySpan<byte> plaintext)
    {
        var nonce = new byte[NonceSize];
        Rng.GetBytes(nonce);

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using (var gcm = new AesGcm(_key, TagSize))
        {
            gcm.Encrypt(nonce, plaintext, ciphertext, tag);
        }

        var result = new byte[NonceSize + TagSize + ciphertext.Length];
        Buffer.BlockCopy(nonce, 0, result, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, result, NonceSize, TagSize);
        Buffer.BlockCopy(ciphertext, 0, result, NonceSize + TagSize, ciphertext.Length);
        return result;
    }

    /// <summary>
    /// Расшифровывает данные из [nonce][tag][ciphertext]. Возвращает false,
    /// если длина неверна или не прошла проверка аутентификации.
    /// </summary>
    public bool TryUnwrap(ReadOnlySpan<byte> input, out byte[] plaintext)
    {
        plaintext = Array.Empty<byte>();

        if (input.Length < NonceSize + TagSize)
            return false;

        var nonce = input[..NonceSize];
        var tag = input.Slice(NonceSize, TagSize);
        var ciphertext = input[(NonceSize + TagSize)..];

        plaintext = new byte[ciphertext.Length];
        try
        {
            using (var gcm = new AesGcm(_key, TagSize))
            {
                gcm.Decrypt(nonce, ciphertext, tag, plaintext);
            }
            return true;
        }
        catch (CryptographicException)
        {
            plaintext = Array.Empty<byte>();
            return false;
        }
    }
}
