using System.Net;
using System.Net.Sockets;
using Proxify.Common.Crypto;

namespace Proxify.Common.Config;

/// <summary>
/// Загрузка и проверка конфигурации прокси-сервера (машина A).
///
/// Формат YAML (см. <see cref="TryGenerateTemplate"/>): документ — это отображение,
/// где ключ — либо правило туннелирования (старый формат), либо имя клиента с
/// полем <c>ports</c> (несколько портов у одного клиента), а значение — конфиг
/// прокси-клиента.
///
/// Старый формат (одно правило на клиента):
///   <port>              UDP: публичный порт -> игровой UDP-порт (тот же номер)
///   <port>:<gamePort>   UDP: публичный порт -> игровой UDP-порт
///   <port> tcp          TCP: публичный TCP-порт -> игровой TCP-порт (тот же номер)
///   <port>:<gamePort> tcp  TCP: публичный TCP-порт -> игровой TCP-порт
///
/// Новый формат (несколько правил у одного клиента, TCP и UDP вместе):
///   <имя клиента>:
///     publicKey: ...        # обязательное
///     gameIp: 127.0.0.1     # по умолчанию для всех правил
///     capture: true         # по умолчанию для UDP-правил
///     aliases: true         # по умолчанию для UDP-правил
///     ports: "27015:7777, 27016, 27555:25565 tcp, 27556 tcp"
///       # элементы через запятую в том же формате, что и ключ старого формата
///
///   publicKey  — путь к PEM-файлу (относительно конфига) либо сам PEM-текст
///                (можно многострочным блоком '|').
///   gameIp     — IPv4 игрового сервера на машине B (по умолчанию 127.0.0.1).
///   capture    — перехват ответов игрового сервера (по умолч. true; только UDP).
///   aliases    — loopback-алиасы реальных IP игроков (по умолч. true; только UDP).
///   name       — отображаемое имя клиента (для логов; необязательно).
///
/// Каждый клиент — своя пара ключей и свой процесс Proxify.Client на машине B.
/// TCP и UDP могут обслуживаться одним клиентом через поле <c>ports</c>.
/// </summary>
public static class ServerConfig
{
    public static bool TryLoad(string path, out List<ClientConfig> clients, out string? error)
    {
        clients = new List<ClientConfig>();
        error = null;

        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (Exception ex)
        {
            error = $"Не удалось прочитать конфиг '{path}': {ex.Message}";
            return false;
        }

        YamlValue root;
        try
        {
            root = MiniYaml.Parse(text);
        }
        catch (FormatException ex)
        {
            error = $"Ошибка YAML в '{path}': {ex.Message}";
            return false;
        }

        if (!root.IsMapping || root.Map.Count == 0)
        {
            error = $"Конфиг '{path}' пуст — добавьте хотя бы одно правило вида 'порт' / 'порт:игровойПорт' / 'порт tcp' или клиент с полем 'ports'.";
            return false;
        }

        var baseDir = Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".";
        var usedUdpPorts = new HashSet<int>();
        var usedTcpPorts = new HashSet<int>();
        var usedKeys = new HashSet<string>(StringComparer.Ordinal);

        foreach (var (key, node) in root.Map)
        {
            if (!node.IsMapping)
            {
                error = $"Конфиг '{path}': правило '{key}' должно содержать конфиг: publicKey и параметры.";
                return false;
            }

            if (!TryParseClient(key, node, baseDir, path, out var client, out var fieldError))
            {
                error = fieldError;
                return false;
            }

            if (!usedKeys.Add(client!.PublicKeyPem.Trim()))
            {
                error = $"Конфиг '{path}': правило '{key}' повторяет публичный ключ другого правила. " +
                        "Каждый клиент — своя пара ключей: на машине B для каждого ключа запускается свой процесс.";
                return false;
            }

            byte index = 0;
            foreach (var rule in client.Rules)
            {
                rule.Index = index++;

                var isTcp = rule.IsTcp;
                var collisions = isTcp ? usedTcpPorts : usedUdpPorts;
                if (!collisions.Add(rule.PublicPort))
                {
                    error = $"Конфиг '{path}': {(isTcp ? "TCP" : "UDP")}-порт {rule.PublicPort} уже используется другим правилом.";
                    return false;
                }
            }

            clients.Add(client);
        }

        return true;
    }

    /// <summary>
    /// Разбирает один блок конфига (клиента). Возвращает клиента с одним правилом
    /// (старый формат ключа) или несколькими (поле <c>ports</c>).
    /// </summary>
    private static bool TryParseClient(string key, YamlValue node, string baseDir, string configPath, out ClientConfig? client, out string? error)
    {
        client = null;
        error = null;

        var name = (string?)null;
        var publicKeyPem = "";
        var gameIp = IPAddress.Loopback;
        var capture = true;
        var aliases = true;
        var portsSpec = "";
        var hasPorts = false;

        foreach (var (field, value) in node.Map)
        {
            if (value.Kind != YamlKind.Scalar)
            {
                error = $"Конфиг '{configPath}', правило '{key}': поле '{field}' должно быть простым значением.";
                return false;
            }

            switch (field)
            {
                case "name":
                    name = value.Scalar;
                    break;

                case "publicKey":
                    var publicKey = value.Scalar.Trim();
                    if (string.IsNullOrEmpty(publicKey))
                    {
                        error = $"Конфиг '{configPath}', правило '{key}': 'publicKey' не может быть пустым.";
                        return false;
                    }
                    if (publicKey.Contains("-----BEGIN"))
                    {
                        publicKeyPem = publicKey;
                    }
                    else
                    {
                        var keyPath = Path.IsPathRooted(publicKey) ? publicKey : Path.Combine(baseDir, publicKey);
                        if (!File.Exists(keyPath))
                        {
                            error = $"Конфиг '{configPath}', правило '{key}': файл публичного ключа '{keyPath}' не найден.";
                            return false;
                        }
                        try
                        {
                            publicKeyPem = File.ReadAllText(keyPath);
                        }
                        catch (Exception ex)
                        {
                            error = $"Конфиг '{configPath}', правило '{key}': не удалось прочитать ключ '{keyPath}': {ex.Message}";
                            return false;
                        }
                    }
                    break;

                case "gameIp":
                    if (!IPAddress.TryParse(value.Scalar, out var parsedGameIp) || parsedGameIp.AddressFamily != AddressFamily.InterNetwork)
                    {
                        error = $"Конфиг '{configPath}', правило '{key}': 'gameIp' должен быть IPv4-адресом.";
                        return false;
                    }
                    gameIp = parsedGameIp;
                    break;

                case "capture":
                    if (!TryBool(value, out capture))
                    {
                        error = $"Конфиг '{configPath}', правило '{key}': 'capture' должен быть true или false.";
                        return false;
                    }
                    break;

                case "aliases":
                    if (!TryBool(value, out aliases))
                    {
                        error = $"Конфиг '{configPath}', правило '{key}': 'aliases' должен быть true или false.";
                        return false;
                    }
                    break;

                case "ports":
                    portsSpec = value.Scalar;
                    hasPorts = true;
                    break;

                default:
                    error = $"Конфиг '{configPath}', правило '{key}': неизвестное поле '{field}'.";
                    return false;
            }
        }

        if (string.IsNullOrEmpty(publicKeyPem))
        {
            error = $"Конфиг '{configPath}', правило '{key}': не задан 'publicKey'.";
            return false;
        }

        // Проверяем, что публичный ключ действительно парсится.
        try
        {
            using var _ = TunnelKeys.ImportPublicPem(publicKeyPem);
        }
        catch (Exception ex)
        {
            error = $"Конфиг '{configPath}', правило '{key}': публичный ключ не является допустимым PEM-ключом: {ex.Message}";
            return false;
        }

        // Список описаний портов. В старом формате это сам ключ правила; в новом —
        // элементы поля ports через запятую.
        List<string> specs;
        if (hasPorts)
        {
            if (string.IsNullOrWhiteSpace(portsSpec))
            {
                error = $"Конфиг '{configPath}', правило '{key}': поле 'ports' не может быть пустым.";
                return false;
            }

            specs = portsSpec
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();
            if (specs.Count == 0)
            {
                error = $"Конфиг '{configPath}', правило '{key}': поле 'ports' не содержит ни одного порта.";
                return false;
            }

            // Для именованного клиента имя по умолчанию — сам ключ.
            if (string.IsNullOrWhiteSpace(name))
                name = key;
        }
        else
        {
            specs = new List<string> { key };
        }

        client = new ClientConfig
        {
            Name = string.IsNullOrWhiteSpace(name) ? null : name,
            PublicKeyPem = publicKeyPem,
        };

        foreach (var spec in specs)
        {
            if (!TryParseEndpointKey(spec, out var protocol, out var publicPort, out var gamePort, out var specError))
            {
                error = $"Конфиг '{configPath}', правило '{key}': порт '{spec}' — {specError}";
                return false;
            }

            client.Rules.Add(new PortRule
            {
                Protocol = protocol,
                PublicPort = publicPort,
                GamePort = (ushort)gamePort,
                GameIp = gameIp,
                CaptureReplies = capture,
                LoopbackAliases = aliases,
            });
        }

        return true;
    }

    /// <summary>
    /// Генерирует шаблон server.yml из client-public.pem в указанном каталоге.
    /// </summary>
    public static bool TryGenerateTemplate(string dir, out string path, out string? error)
    {
        path = "";
        error = null;

        var publicKeyPath = Path.Combine(dir, "client-public.pem");
        if (!File.Exists(publicKeyPath))
        {
            error = $"Не найден публичный ключ '{publicKeyPath}'. Сначала сгенерируйте его на машине B:" +
                    Environment.NewLine + "  Proxify.Client --keygen <каталог>";
            return false;
        }

        try
        {
            path = Path.Combine(dir, "server.yml");
            var text =
                "# Конфиг прокси-сервера (машина A) — YAML.\n" +
                "#\n" +
                "# Каждый блок верхнего уровня — отдельный прокси-клиент (своя авторизация Auth,\n" +
                "# свой процесс Proxify.Client на машине B). Ключ задаёт протокол и порты:\n" +
                "#\n" +
                "#   27015           UDP: публичный порт 27015 -> игровой UDP-порт 27015\n" +
                "#   27015:7777      UDP: публичный порт 27015 -> игровой UDP-порт 7777\n" +
                "#   27015 tcp       TCP: публичный TCP-порт 27015 -> игровой TCP-порт 27015\n" +
                "#   27015:7777 tcp  TCP: публичный TCP-порт 27015 -> игровой TCP-порт 7777\n" +
                "#\n" +
                "# Несколько портов у одного клиента — поле ports (элементы через запятую):\n" +
                "#\n" +
                "#   game:\n" +
                "#     publicKey: client-public.pem\n" +
                "#     gameIp: 127.0.0.1\n" +
                "#     ports: \"27015:7777, 27016, 27555:25565 tcp\"\n" +
                "#\n" +
                "# Поля: publicKey (обязательно), gameIp (по умолч. 127.0.0.1),\n" +
                "# capture/aliases (по умолч. true, только UDP), name (необязательно).\n" +
                "# Публичный ключ — путь к PEM-файлу или PEM-текст (блок '|').\n" +
                "27015:7777:\n" +
                "  name: client1\n" +
                "  publicKey: client-public.pem\n" +
                "  gameIp: 127.0.0.1\n" +
                "  capture: true\n" +
                "  aliases: true\n";
            File.WriteAllText(path, text);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Разбирает ключ правила: <c>PORT</c> | <c>PORT:GAMEPORT</c> с необязательным
    /// суффиксом <c>tcp</c> (после пробела или таба).
    /// </summary>
    private static bool TryParseEndpointKey(string raw, out TunnelProtocol protocol, out int publicPort, out int gamePort, out string? error)
    {
        protocol = TunnelProtocol.Udp;
        publicPort = 0;
        gamePort = 0;
        error = null;

        var text = raw.Trim();
        if (text.Length == 0)
        {
            error = "пустой ключ (ожидается 'порт' / 'порт:игровойПорт' / 'порт tcp').";
            return false;
        }

        var ws = -1;
        for (var c = 0; c < text.Length; c++)
        {
            if (text[c] != ' ' && text[c] != '\t')
                continue;
            ws = c;
            break;
        }

        if (ws >= 0)
        {
            var proto = text[(ws + 1)..].Trim();
            if (!proto.Equals("tcp", StringComparison.OrdinalIgnoreCase))
            {
                error = $"неизвестный признак протокола '{proto}' (ожидается 'tcp' после пробела/таба).";
                return false;
            }
            protocol = TunnelProtocol.Tcp;
            text = text[..ws].Trim();
            if (text.Length == 0)
            {
                error = "не указан порт.";
                return false;
            }
        }

        var parts = text.Split(':');
        if (parts.Length > 2)
        {
            error = "слишком много частей (ожидается 'публичныйПорт[:игровойПорт]').";
            return false;
        }

        if (!TryParsePort(parts[0], out publicPort))
        {
            error = $"порт '{parts[0]}' не является числом от 1 до 65535.";
            return false;
        }

        gamePort = publicPort;
        if (parts.Length == 2)
        {
            if (!TryParsePort(parts[1], out gamePort))
            {
                error = $"игровой порт '{parts[1]}' не является числом от 1 до 65535.";
                return false;
            }
        }

        return true;
    }

    private static bool TryParsePort(string text, out int port)
        => int.TryParse(text, out port) && port is >= 1 and <= 65535;

    private static bool TryBool(YamlValue value, out bool result)
    {
        result = false;
        if (value.Kind != YamlKind.Scalar)
            return false;

        switch (value.Scalar.Trim().ToLowerInvariant())
        {
            case "true":
            case "yes":
            case "on":
            case "1":
                result = true;
                return true;
            case "false":
            case "no":
            case "off":
            case "0":
                result = false;
                return true;
            default:
                return false;
        }
    }
}
