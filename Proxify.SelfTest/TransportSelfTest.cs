using System.Net;
using System.Net.Sockets;
using System.Text;
using Proxify.Common.Transport;

namespace Proxify.SelfTest;

/// <summary>
/// Самопроверка транспортного слоя: несколько UDP-портов и несколько TCP-слушателей.
/// Прав администратора не требует.
/// Возвращает число проваленных проверок.
/// </summary>
internal static class TransportSelfTest
{
    public static async Task<int> Run()
    {
        Console.WriteLine("=== Самопроверка транспортов ===");

        var failures = 0;
        failures += await CheckUdpMultiplePorts();
        failures += await CheckTcpMultipleListeners();

        Console.WriteLine();
        return failures;
    }

    private static async Task<int> CheckUdpMultiplePorts()
    {
        Console.WriteLine("[1] Несколько UDP-портов: все датаграммы принимаются без потерь");

        var port1 = GetFreeUdpPort();
        var port2 = GetFreeUdpPort();
        using var transport = new UdpTunnelTransport(new[]
        {
            new IPEndPoint(IPAddress.Loopback, port1),
            new IPEndPoint(IPAddress.Loopback, port2)
        });
        using var sender1 = new UdpClient();
        using var sender2 = new UdpClient();

        var expected = new HashSet<string>();
        for (var i = 0; i < 4; i++)
        {
            var first = $"port-{port1}-{i}";
            var second = $"port-{port2}-{i}";
            expected.Add(first);
            expected.Add(second);
            sender1.Send(Encoding.UTF8.GetBytes(first), new IPEndPoint(IPAddress.Loopback, port1));
            sender2.Send(Encoding.UTF8.GetBytes(second), new IPEndPoint(IPAddress.Loopback, port2));
        }

        var received = new HashSet<string>();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            for (var i = 0; i < expected.Count; i++)
            {
                var result = await transport.ReceiveAsync(cts.Token);
                received.Add(Encoding.UTF8.GetString(result.Buffer));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"    Исключение при приёме: {ex.GetType().Name}: {ex.Message}");
        }

        return Expect(
            received.Count == expected.Count && received.SetEquals(expected),
            $"принято {received.Count} из {expected.Count} датаграмм с двух портов");
    }

    private static async Task<int> CheckTcpMultipleListeners()
    {
        Console.WriteLine("[2] Несколько TCP-слушателей: подключения принимаются со всех портов");

        var port1 = GetFreeTcpPort();
        var port2 = GetFreeTcpPort();
        using var transport = new TcpListenerTransport(new[] { port1, port2 });
        transport.Start();

        using var client1 = new TcpClient();
        using var client2 = new TcpClient();
        TcpClient? accepted1 = null;
        TcpClient? accepted2 = null;

        try
        {
            await client1.ConnectAsync(IPAddress.Loopback, port1);
            await client2.ConnectAsync(IPAddress.Loopback, port2);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var first = await transport.AcceptTcpClientAsync(cts.Token);
            var second = await transport.AcceptTcpClientAsync(cts.Token);

            var ports = new HashSet<int>
            {
                ((IPEndPoint)first.Client.LocalEndPoint!).Port,
                ((IPEndPoint)second.Client.LocalEndPoint!).Port
            };

            accepted1 = first;
            accepted2 = second;
            return Expect(
                ports.SetEquals(new[] { port1, port2 }),
                "приняты подключения с обоих TCP-портов");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"    Исключение при приёме: {ex.GetType().Name}: {ex.Message}");
            return Expect(false, "приняты подключения с обоих TCP-портов");
        }
        finally
        {
            accepted1?.Dispose();
            accepted2?.Dispose();
        }
    }

    private static int GetFreeUdpPort()
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
    }

    private static int GetFreeTcpPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static int Expect(bool condition, string message)
    {
        if (condition)
            Console.WriteLine($"    OK: {message}.");
        else
            Console.WriteLine($"    FAIL: {message}.");
        return condition ? 0 : 1;
    }
}
