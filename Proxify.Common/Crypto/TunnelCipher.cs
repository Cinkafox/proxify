using System.Security.Cryptography;

namespace Proxify.Common.Crypto;

/// <summary>
/// Совместимый алиас/наследник <see cref="EncryptionService"/>: сохраняет старое
/// имя для существующего кода. Вся логика шифрования живёт в
/// <see cref="EncryptionService"/>.
/// </summary>
public sealed class TunnelCipher : EncryptionService
{
    public TunnelCipher(byte[] key) : base(key) { }
}
