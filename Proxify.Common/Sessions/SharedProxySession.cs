using Proxify.Common.Config;
using Proxify.Common.Crypto;
using Proxify.Common.Metrics;
using Proxify.Common.Transport;

namespace Proxify.Common.Sessions;

/// <summary>
/// Общие поля и методы прокси-сессий обеих машин: прокси-сервера (машина A)
/// и прокси-клиента (машина B).
///
/// Обе стороны туннеля держат транспорт туннеля, ручки метрик Prometheus и
/// очередь фоновой обработки кадров. Сессионный ключ шифрования и конфиг правила
/// доступны только после рукопожатия — наследники выставляют их абстрактными
/// свойствами.
///
/// Конкретный протокол (эмуляция UDP с подменой исходного IP или TCP-релей)
/// живёт в наследниках: на сервере — <c>ProxySession</c> (одна сессия на клиента,
/// обслуживает все его правила), на клиенте — тоже один класс <c>ProxySession</c>.
/// Шифрование и сердцебиение — общие.
/// </summary>
public abstract class SharedProxySession : IDisposable
{
    protected SharedProxySession(ITunnelTransport tunnel, TunnelMetricsHandle metrics, AsyncWorkQueue work)
    {
        Tunnel = tunnel;
        Metrics = metrics;
        Work = work;
    }

    /// <summary>Транспорт туннеля (на сервере — общий для всех клиентов).</summary>
    protected ITunnelTransport Tunnel { get; }

    /// <summary>Ручка метрик туннеля этой сессии (Prometheus).</summary>
    public TunnelMetricsHandle Metrics { get; }

    /// <summary>Очередь фоновой обработки пакетов/кадров (сериализует работу по сокету).</summary>
    protected AsyncWorkQueue Work { get; }

    /// <summary>Сессионный ключ шифрования туннеля (null до авторизации).</summary>
    public virtual TunnelCipher? Cipher { get; protected set; }

    /// <summary>Конфиг правила клиента (null до авторизации / на сервере — сразу из server.yml).</summary>
    public virtual ClientConfig? Config { get; protected set; }

    /// <summary>
    /// Освобождение ресурсов сессии. Унаследовано от <see cref="IDisposable"/>,
    /// чтобы <c>using</c> в вызывающем коде закрывал и базовые ресурсы тоже.
    /// </summary>
    public abstract void Dispose();
}
