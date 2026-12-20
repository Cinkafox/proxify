namespace Proxify.Common.Crypto;

/// <summary>
/// Контракт сервиса шифрования туннельных кадров. Реализация —
/// <see cref="EncryptionService"/> (AES-256-GCM).
/// </summary>
public interface IEncryptionService
{
    byte[] ExportSessionKey();
    byte[] Wrap(ReadOnlySpan<byte> plaintext);
    bool TryUnwrap(ReadOnlySpan<byte> input, out byte[] plaintext);
}
