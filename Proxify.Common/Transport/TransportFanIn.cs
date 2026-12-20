using System.Runtime.ExceptionServices;
using System.Threading.Channels;

namespace Proxify.Common.Transport;

/// <summary>
/// Вспомогательная очередь для several transport sources: каждый источник
/// публикует результаты в общий канал, а потребитель читает их через
/// <see cref="ReadAsync"/>. Используется, когда один transport работает с
/// несколькими сокетами/слушателями и у каждого должна быть ровно одна
/// ожидающая операция приёма.
/// </summary>
internal sealed class TransportFanIn<T> : IDisposable
{
    private readonly struct Item
    {
        private Item(T value, Exception? error)
        {
            Value = value;
            Error = error;
        }

        public T Value { get; }

        public Exception? Error { get; }

        public static Item Success(T value) => new(value, null);

        public static Item Failure(Exception error) => new(default!, error);
    }

    private readonly Channel<Item> _channel = Channel.CreateUnbounded<Item>(new UnboundedChannelOptions
    {
        SingleReader = false,
        SingleWriter = false,
        AllowSynchronousContinuations = false
    });

    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _pumps = new();
    private int _activePumps;

    /// <summary>Регистрирует фоновый цикл приёма для одного сокета/слушателя.</summary>
    public void AddPump(Func<CancellationToken, Task> pump)
    {
        if (_cts.IsCancellationRequested)
            throw new ObjectDisposedException(nameof(TransportFanIn<T>));

        Interlocked.Increment(ref _activePumps);
        _pumps.Add(Task.Run(async () =>
        {
            try
            {
                await pump(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                // Нормальная остановка транспорта.
            }
            catch (ObjectDisposedException)
            {
                // Сокет закрыт при Stop/Dispose — больше не читаем.
            }
            catch (Exception ex)
            {
                // Ошибка конкретного сокета должна дойти до вызывающего кода,
                // а не исчезнуть в фоновой задаче.
                _channel.Writer.TryWrite(Item.Failure(ex));
            }
            finally
            {
                if (Interlocked.Decrement(ref _activePumps) == 0)
                    _channel.Writer.TryComplete(new ObjectDisposedException(nameof(TransportFanIn<T>)));
            }
        }));
    }

    /// <summary>Публикует успешно принятый результат.</summary>
    public bool TryWrite(T value) => _channel.Writer.TryWrite(Item.Success(value));

    /// <summary>Завершает канал; ожидающие ReadAsync получают <paramref name="error"/>.</summary>
    public void Complete(Exception? error = null) => _channel.Writer.TryComplete(error);

    /// <summary>Читает следующий результат или выбрасывает сохранённую ошибку сокета.</summary>
    public async Task<T> ReadAsync(CancellationToken cancellationToken = default)
    {
        var item = await _channel.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        if (item.Error != null)
            ExceptionDispatchInfo.Capture(item.Error).Throw();
        return item.Value;
    }

    /// <summary>Отменяет фоновые циклы приёма.</summary>
    public void Cancel()
    {
        if (!_cts.IsCancellationRequested)
            _cts.Cancel();
    }

    /// <summary>Ожидает завершения фоновых циклов (с ограничением по времени).</summary>
    public void WaitForPumps(TimeSpan timeout)
    {
        if (_pumps.Count == 0)
            return;
        try
        {
            Task.WaitAll(_pumps.ToArray(), timeout);
        }
        catch (AggregateException)
        {
            // Ошибки уже доставлены через канал.
        }
    }

    public void Dispose()
    {
        Cancel();
        WaitForPumps(TimeSpan.FromSeconds(2));
        _cts.Dispose();
    }
}
