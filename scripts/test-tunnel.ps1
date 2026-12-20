param(
    [string]$Key = "",
    # Закрытый ключ TCP-правила (отдельный клиент): если не задан, будет
    # сгенерирована временная пара ключей.
    [string]$TcpKey = "",
    [string]$Config = "",
    [int]$TunnelPort = 5600,
    [int]$Port = 27015,
    # Отдельный TCP-порт: на некоторых машинах 127.0.0.1:27015 занимает
    # AppleMobileDeviceService, и подключения уходят не нашему серверу.
    [int]$TcpPort = 27555,
    [int]$GamePort = 7777,
    [switch]$Tcp = $true,
    [switch]$NoTcp
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if ([string]::IsNullOrEmpty($Key)) {
    throw "Требуется закрытый ключ клиента. Задайте: pwsh scripts\test-tunnel.ps1 -Key path\to\client-private.pem"
}
if (-not (Test-Path -LiteralPath $Key)) {
    throw "Файл ключа не найден: $Key"
}

# --- Вспомогательные функции (обязательно ДО основного потока) ---

function Read-U16BE {
    param([byte[]]$Bytes, [int]$Offset)
    return (([int]$Bytes[$Offset] -shl 8) -bor [int]$Bytes[$Offset + 1])
}

function Read-U32BE {
    param([byte[]]$Bytes, [int]$Offset)
    return ([uint32]$Bytes[$Offset] -shl 24) -bor ([uint32]$Bytes[$Offset + 1] -shl 16) -bor `
           ([uint32]$Bytes[$Offset + 2] -shl 8) -bor [uint32]$Bytes[$Offset + 3]
}

function Write-U16BE {
    param([int]$Value)
    return , [byte[]]@((($Value -shr 8) -band 0xFF), ($Value -band 0xFF))
}

function Write-U32BE {
    param([uint32]$Value)
    return , [byte[]]@(
        (($Value -shr 24) -band 0xFF), (($Value -shr 16) -band 0xFF),
        (($Value -shr 8) -band 0xFF), ($Value -band 0xFF))
}

function Concat-Bytes {
    param([object[]]$Parts)
    $total = 0
    foreach ($p in $Parts) { $total += $p.Length }
    $out = New-Object byte[] $total
    $o = 0
    foreach ($p in $Parts) {
        [Array]::Copy($p, 0, $out, $o, $p.Length)
        $o += $p.Length
    }
    return , $out
}

function Wrap-Data {
    param([byte[]]$key, [byte[]]$plain)
    $gcm = New-Object System.Security.Cryptography.AesGcm($key, 16)
    try {
        $nonce = New-Object byte[] 12
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($nonce) } finally { $rng.Dispose() }

        $cipher = New-Object byte[] $plain.Length
        $tag = New-Object byte[] 16
        $gcm.Encrypt($nonce, $plain, $cipher, $tag)

        return , (Concat-Bytes @($nonce, $tag, $cipher))
    }
    finally {
        $gcm.Dispose()
    }
}

function Unwrap-Data {
    param([byte[]]$key, [byte[]]$blob)
    if ($blob.Length -lt 28) { throw "Слишком короткий зашифрованный блок" }
    $nonce = New-Object byte[] 12
    $tag = New-Object byte[] 16
    [Array]::Copy($blob, 0, $nonce, 0, 12)
    [Array]::Copy($blob, 12, $tag, 0, 16)
    $cipher = New-Object byte[] ($blob.Length - 28)
    [Array]::Copy($blob, 28, $cipher, 0, $cipher.Length)

    $plain = New-Object byte[] $cipher.Length
    $gcm = New-Object System.Security.Cryptography.AesGcm($key, 16)
    try {
        $gcm.Decrypt($nonce, $cipher, $tag, $plain)
        return , $plain
    }
    finally {
        $gcm.Dispose()
    }
}

function New-TestUdp {
    # UdpClient с отключённым SIO_UDP_CONNRESET: без этого Windows бросает
    # WSAECONNRESET в Receive, если предыдущая датаграмма получила ICMP
    # «порт недоступен» (например, от только что убитого процесса прошлого
    # запуска теста). На платформах, где код управления не поддерживается,
    # просто возвращаем обычный сокет.
    $u = New-Object System.Net.Sockets.UdpClient
    try {
        [void]$u.Client.IOControl(-1744830452, [byte[]]@(0, 0, 0, 0), $null)
    } catch { }
    return $u
}

function Receive-TunnelFrame {
    # Принимает кадр туннеля как есть (внешней оболочки нет).
    param([System.Net.Sockets.UdpClient]$Socket, [int]$TimeoutMs, [string]$What)
    $Socket.Client.ReceiveTimeout = $TimeoutMs
    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $data = $Socket.Receive([ref]$ep)
    if ($data.Length -lt 3 -or $data[0] -ne 0xC0 -or $data[1] -ne 0xDE) {
        throw "${What}: в кадре нет magic"
    }
    return , $data
}

function Send-TunnelFrame {
    # Отправляет кадр туннеля как есть (внешней оболочки нет).
    param([byte[]]$Inner)
    [void]$tunnel.Send($Inner, $Inner.Length, "127.0.0.1", $TunnelPort)
}

function Build-AuthFrame {
    param(
        [System.Security.Cryptography.ECDsa]$Key,
        [System.Security.Cryptography.ECDiffieHellman]$Ecdh,
        [byte[]]$Nonce
    )
    $params = $Ecdh.ExportParameters($false)
    $x = $params.Q.X
    $y = $params.Q.Y
    $info = [Text.Encoding]::UTF8.GetBytes("proxify-auth-v1")
    $payload = Concat-Bytes @($info, $x, $y, $Nonce)
    $sig = $Key.SignData($payload, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)

    $body = Concat-Bytes @([byte[]]@(1), $x, $y, $Nonce, $sig)
    return , (Concat-Bytes @([byte[]]@(0xC0, 0xDE, 0x08), $body))
}

function Derive-SessionKey {
    param(
        [System.Security.Cryptography.ECDiffieHellman]$Ecdh,
        [byte[]]$sX,
        [byte[]]$sY
    )
    $peer = [System.Security.Cryptography.ECDiffieHellman]::Create()
    try {
        $ecp = [System.Security.Cryptography.ECParameters]::new()
        $ecp.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
        $q = [System.Security.Cryptography.ECPoint]::new()
        $q.X = $sX
        $q.Y = $sY
        $ecp.Q = $q
        $peer.ImportParameters($ecp)
        $secret = $Ecdh.DeriveRawSecretAgreement($peer.PublicKey)
        try {
            return , [System.Security.Cryptography.HKDF]::DeriveKey(
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                $secret, 32, [Text.Encoding]::UTF8.GetBytes("proxify-session-v1"))
        }
        finally {
            if ($secret) { [System.Security.Cryptography.CryptographicOperations]::ZeroMemory($secret) }
        }
    }
    finally {
        $peer.Dispose()
    }
}

function Build-EncryptedDataFrame {
    param([string]$ClientIp, [int]$ClientPort, [byte[]]$Payload, [byte[]]$Key, [int]$RuleIndex = 0)
    $ipParts = $ClientIp.Split(".") | ForEach-Object { [int]$_ }
    if ($ipParts.Count -ne 4) { throw "Неверный IP: $ClientIp" }
    $inner = Concat-Bytes @(
        [byte[]]@(0xC0, 0xDE, 0x01, [byte]$RuleIndex),
        [byte[]]@($ipParts[0], $ipParts[1], $ipParts[2], $ipParts[3]),
        (Write-U16BE $ClientPort),
        (Write-U16BE $Payload.Length),
        $Payload)
    $blob = Wrap-Data -Key $Key -Plain $inner
    return , (Concat-Bytes @([byte[]]@(0xC0, 0xDE, 0x02), $blob))
}

function Decode-DataFrame {
    param([byte[]]$Frame, [byte[]]$Key)
    if ($Frame.Length -lt 3) { throw "Кадр данных слишком короткий" }
    $type = $Frame[2]
    if ($type -ne 0x02) { throw "Ожидался зашифрованный кадр (0x02), получен 0x$('{0:X2}' -f $type)" }
    $blob = New-Object byte[] ($Frame.Length - 3)
    [Array]::Copy($Frame, 3, $blob, 0, $blob.Length)
    $inner = Unwrap-Data -Key $Key -Blob $blob

    if ($inner.Length -lt 12 -or $inner[0] -ne 0xC0 -or $inner[1] -ne 0xDE -or $inner[2] -ne 0x01) {
        throw "Внутренний кадр данных неверного формата"
    }
    $ruleIndex = [int]$inner[3]
    $ip = "$($inner[4]).$($inner[5]).$($inner[6]).$($inner[7])"
    $port = Read-U16BE -Bytes $inner -Offset 8
    $len = Read-U16BE -Bytes $inner -Offset 10
    if ($len -gt ($inner.Length - 12)) { throw "Длина полезной нагрузки превышает размер кадра" }
    $payload = New-Object byte[] $len
    [Array]::Copy($inner, 12, $payload, 0, $len)
    return , [pscustomobject]@{
        RuleIndex   = $ruleIndex
        ClientIp    = $ip
        ClientPort  = $port
        Payload     = $payload
        PayloadText = [Text.Encoding]::UTF8.GetString($payload)
    }
}

function Build-ControlFrame {
    # Тело кадра: [2] длина полезного тела [M] тело [pad] случайный добор.
    # Итоговый размер датаграммы не выдаёт тип и содержимое кадра.
    param([int]$Type, [byte[]]$Body, [byte[]]$Key)
    $pad = New-Object byte[] (Get-Random -Minimum 0 -Maximum 32)
    ([System.Security.Cryptography.RandomNumberGenerator]::Create()).GetBytes($pad)
    $lenHi = [byte](($Body.Length -shr 8) -band 0xFF)
    $lenLo = [byte]($Body.Length -band 0xFF)
    $plain = Concat-Bytes @([byte[]]@($lenHi, $lenLo), $Body, $pad)
    $blob = Wrap-Data -Key $Key -Plain $plain
    return , (Concat-Bytes @([byte[]]@(0xC0, 0xDE, [byte]$Type), $blob))
}

function Decode-EncryptedBody {
    # Расшифровывает тело служебного кадра и отрезает паддинг по явной длине.
    param([byte[]]$Frame, [byte[]]$Key, [int]$ExpectedType)
    if ($Frame.Length -lt 3) { throw "Кадр слишком короткий" }
    $type = $Frame[2]
    if ($type -ne $ExpectedType) {
        throw "Неверный тип кадра 0x$('{0:X2}' -f $type), ожидался 0x$('{0:X2}' -f $ExpectedType)"
    }
    $blob = New-Object byte[] ($Frame.Length - 3)
    [Array]::Copy($Frame, 3, $blob, 0, $blob.Length)
    $dec = Unwrap-Data -Key $Key -Blob $blob
    if ($dec.Length -lt 2) { throw "Тело кадра короче заголовка длины" }
    $payloadLen = ([uint16]$dec[0] -shl 8) -bor [uint16]$dec[1]
    if ($payloadLen -gt ($dec.Length - 2)) { throw "Длина тела превышает размер кадра" }
    $body = New-Object byte[] $payloadLen
    [Array]::Copy($dec, 2, $body, 0, $payloadLen)
    return ,$body
}

function Build-TcpDataFrame {
    param([uint32]$ConnId, [uint32]$Seq, [byte[]]$Payload, [byte[]]$Key)
    $body = Concat-Bytes @((Write-U32BE $ConnId), (Write-U32BE $Seq), $Payload)
    return Build-ControlFrame -Type 6 -Body $body -Key $Key
}

function Build-TcpAckFrame {
    param([uint32]$ConnId, [uint32]$AckSeq, [byte[]]$Key)
    $body = Concat-Bytes @((Write-U32BE $ConnId), (Write-U32BE $AckSeq))
    return Build-ControlFrame -Type 10 -Body $body -Key $Key
}

function Send-TcpAck {
    param([uint32]$ConnId, [uint32]$AckSeq, [byte[]]$Key)
    $ack = Build-TcpAckFrame -ConnId $ConnId -AckSeq $AckSeq -Key $Key
    Send-TunnelFrame -Inner $ack
}

function Read-TcpData {
    param([uint32]$ConnId, [byte[]]$Key, [int]$TimeoutMs = 3000, [bool]$Ack = $true)
    while ($true) {
        $fr = Receive-TunnelFrame -Socket $tunnel -TimeoutMs $TimeoutMs -What "TcpData"
        $frType = $fr[2]
        if ($frType -eq 10) { continue }  # TcpAck — подтверждение наших кадров, игнорируем
        if ($frType -ne 6) { throw "Ожидался TcpData (0x06), получен 0x$('{0:X2}' -f $frType)" }
        $body = Decode-EncryptedBody -Frame $fr -Key $Key -ExpectedType 6
        if ($body.Length -lt 8) { throw "Неверный формат TcpData (тело меньше 8 байт)" }
        $recvConnId = Read-U32BE -Bytes $body -Offset 0
        if ($recvConnId -ne $ConnId) { throw "TcpData с неверным connId $recvConnId (ожидался $ConnId)" }
        $recvSeq = Read-U32BE -Bytes $body -Offset 4
        $payload = New-Object byte[] ($body.Length - 8)
        [Array]::Copy($body, 8, $payload, 0, $payload.Length)
        if ($Ack) { Send-TcpAck -ConnId $ConnId -AckSeq ([uint32]($recvSeq + 1)) -Key $Key }
        return ,[pscustomobject]@{ ConnId = $recvConnId; Seq = $recvSeq; Payload = $payload }
    }
}

function Build-TcpCloseFrame {
    param([uint32]$ConnId, [byte[]]$Key)
    return Build-ControlFrame -Type 7 -Body (Write-U32BE $ConnId) -Key $Key
}

function Read-YamlPorts {
    # Достаёт публичные порты UDP- и TCP-правил из YAML-конфига.
    param([string]$ConfigPath)
    $udp = $null
    $tcp = $null
    foreach ($line in Get-Content -LiteralPath $ConfigPath) {
        if ($line -notmatch '^\s*\d') { continue }
        $keyPart = ($line -split ":")[0]
        if ($keyPart -match '^(\d+)') {
            $p = [int]$Matches[1]
            if ($line -match 'tcp') { $tcp = $p }
            elseif ($null -eq $udp) { $udp = $p }
        }
    }
    return [pscustomobject]@{ Udp = $udp; Tcp = $tcp }
}

# --- Подготовка ---

$root = Split-Path -Parent $PSScriptRoot
$serverDll = Join-Path $root "Proxify.Server\bin\Release\net8.0\Proxify.Server.dll"
if (-not (Test-Path $serverDll)) {
    throw "Не найдена сборка: $serverDll. Сначала выполните: dotnet build Proxify.slnx -c Release"
}

# Закрытый ключ UDP-правила. TCP-правило — отдельная клиентская пара ключей.
$keyPem = Get-Content -LiteralPath $Key -Raw
$identity = [System.Security.Cryptography.ECDsa]::Create()
$identity.ImportFromPem($keyPem)

$tcpIdentity = [System.Security.Cryptography.ECDsa]::Create()
if (-not [string]::IsNullOrEmpty($TcpKey)) {
    $tcpIdentity.ImportFromPem((Get-Content -LiteralPath $TcpKey -Raw))
} else {
    $tcpIdentity.GenerateKey([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
}

$workDir = Join-Path $env:TEMP "proxify-test-$(Get-Random)"
New-Item -ItemType Directory -Path $workDir | Out-Null

$tcpEnabled = -not $NoTcp
$configPath = $Config
if ([string]::IsNullOrEmpty($configPath)) {
    $publicPem = $identity.ExportSubjectPublicKeyInfoPem()
    $tcpPublicPem = $tcpIdentity.ExportSubjectPublicKeyInfoPem()
    $publicKeyFile = Join-Path $workDir "client-public.pem"
    $tcpPublicKeyFile = Join-Path $workDir "tcp-client-public.pem"
    Set-Content -LiteralPath $publicKeyFile -Value $publicPem -NoNewline
    Set-Content -LiteralPath $tcpPublicKeyFile -Value $tcpPublicPem -NoNewline
    $configPath = Join-Path $workDir "server.yml"
    $yaml = @"
---
# Автоконфиг теста: каждое правило = отдельный прокси-клиент со своим ключом.
# UDP-правило: публичный порт $Port -> игровой $GamePort
${Port}:$($GamePort):
  name: udp-test
  publicKey: client-public.pem
  gameIp: 127.0.0.1
  capture: true
  aliases: false

# TCP-правило: публичный порт $TcpPort -> игровой TCP-порт $GamePort
$($TcpPort):$($GamePort) tcp:
  name: tcp-test
  publicKey: tcp-client-public.pem
  gameIp: 127.0.0.1
"@
    Set-Content -LiteralPath $configPath -Value $yaml
}

Write-Host "=== Тест туннеля (ECDSA P-256 + ECDH P-256 + HKDF + AES-256-GCM) ==="
Write-Host "Конфиг сервера : $configPath"
Write-Host "Ключ UDP-правила: $Key"
if (-not [string]::IsNullOrEmpty($TcpKey)) {
    Write-Host "Ключ TCP-правила: $TcpKey"
} else {
    Write-Host "Ключ TCP-правила: (сгенерирована временная пара)"
}
Write-Host "Порт туннеля   : $TunnelPort"
Write-Host "Порт игроков   : UDP=$Port TCP=$TcpPort (в авто-конфиге)"
Write-Host ""

$serverLog = Join-Path $workDir "server.out.log"
$serverErr = Join-Path $workDir "server.err.log"
$proc = Start-Process dotnet -ArgumentList @($serverDll, "--config", $configPath, "--tunnel-port", "$TunnelPort") `
    -PassThru -NoNewWindow -RedirectStandardOutput $serverLog -RedirectStandardError $serverErr
Start-Sleep -Milliseconds 1500

$tunnel = $null
$player = $null
$tcpClient = $null
$udpSess = $null
$tcpSess = $null

function Open-Session {
    param(
        [System.Security.Cryptography.ECDsa]$IdentityKey,
        [string]$Tag
    )
    $script:tunnel = New-TestUdp

    $nonce = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($nonce) } finally { $rng.Dispose() }
    $ecdh = [System.Security.Cryptography.ECDiffieHellman]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)

    $auth = Build-AuthFrame -Key $IdentityKey -Ecdh $ecdh -Nonce $nonce
    Send-TunnelFrame -Inner $auth

    $ack = Receive-TunnelFrame -Socket $script:tunnel -TimeoutMs 3000 -What "$Tag AuthAck"
    if ($ack[2] -ne 0x09) { throw "Ожидался кадр AuthAck (0x09), получен 0x$('{0:X2}' -f $ack[2])" }
    if ($ack.Length -lt 3 + 32 + 32 + 28) { throw "AuthAck слишком короткий" }
    $sX = New-Object byte[] 32
    $sY = New-Object byte[] 32
    [Array]::Copy($ack, 3, $sX, 0, 32)
    [Array]::Copy($ack, 35, $sY, 0, 32)
    $wrappedProof = New-Object byte[] ($ack.Length - 67)
    [Array]::Copy($ack, 67, $wrappedProof, 0, $wrappedProof.Length)

    $sessionKey = Derive-SessionKey -Ecdh $ecdh -sX $sX -sY $sY

    $proof = Unwrap-Data -Key $sessionKey -Blob $wrappedProof
    if ($proof.Length -lt 17) { throw "Неверная длина proof: $($proof.Length)" }
    for ($i = 0; $i -lt 16; $i++) {
        if ($proof[$i] -ne $nonce[$i]) { throw "echo nonce не совпадает" }
    }
    $ruleCount = [int]$proof[16]
    if ($proof.Length -ne (17 + $ruleCount * 9)) { throw "Неверная длина proof: $($proof.Length), правил $ruleCount" }
    if ($ruleCount -lt 1) { throw "Конфиг не содержит ни одного правила" }

    # Разбор записей правил: [1]флаги [4]ip [2]gamePort [2]publicPort (по 9 байт).
    $rules = @()
    for ($r = 0; $r -lt $ruleCount; $r++) {
        $o = 17 + $r * 9
        $rFlags = $proof[$o]
        $rIp = "$($proof[$o+1]).$($proof[$o+2]).$($proof[$o+3]).$($proof[$o+4])"
        $rGamePort = Read-U16BE -Bytes $proof -Offset ($o+5)
        $rPublicPort = Read-U16BE -Bytes $proof -Offset ($o+7)
        $rules += [pscustomobject]@{ Flags = $rFlags; GameIp = $rIp; GamePort = $rGamePort; PublicPort = $rPublicPort; IsTcp = (($rFlags -band 0x04) -ne 0) }
    }

    $first = $rules[0]
    $gameIp = $first.GameIp
    $gamePort = $first.GamePort
    $flags = $first.Flags
    Write-Host "[$Tag 1] AuthAck: конфиг получен и расшифрован (правил $ruleCount; первое — игра $gameIp`:$gamePort, флаги 0x$('{0:X2}' -f $flags))"
    if ($gamePort -ne $GamePort) { throw "Игровой порт из конфига не совпадает: $gamePort" }

    # PING / PONG — маркер случайной длины, как в клиенте.
    $tokenLen = 16 + (Get-Random -Minimum 0 -Maximum 49)
    $pingToken = New-Object byte[] $tokenLen
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($pingToken) } finally { $rng.Dispose() }
    $ping = Build-ControlFrame -Type 3 -Body $pingToken -Key $sessionKey
    Send-TunnelFrame -Inner $ping
    $pong = Receive-TunnelFrame -Socket $script:tunnel -TimeoutMs 3000 -What "$Tag PONG"
    $pongBody = Decode-EncryptedBody -Frame $pong -Key $sessionKey -ExpectedType 4
    if ($pongBody.Length -ne ($tokenLen + 1)) { throw "Неверный формат PONG ($($pongBody.Length) байт)" }
    for ($i = 0; $i -lt $tokenLen; $i++) {
        if ($pongBody[$i] -ne $pingToken[$i]) { throw "Маркер PONG не совпадает с PING" }
    }
    $tcpFlag = $pongBody[$tokenLen] -eq 1
    Write-Host "[$Tag 2] PONG OK (tcp-флаг: $tcpFlag)."

    return , [pscustomobject]@{
        Socket      = $script:tunnel
        Ecdh        = $ecdh
        SessionKey  = $sessionKey
        GameIp      = $gameIp
        GamePort    = $gamePort
        TcpFlag     = $tcpFlag
        RuleCount   = $ruleCount
        Rules       = $rules
    }
}

function Test-MultiPort {
    param(
        [System.Security.Cryptography.ECDsa]$IdentityKey,
        [int]$BaseTunnelPort
    )
    Write-Host "[MULTI 0] Несколько портов у одного клиента (поле ports)..."

    $dir = Join-Path $env:TEMP ("proxify-multi-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $publicPem = $IdentityKey.ExportSubjectPublicKeyInfoPem()
    Set-Content -LiteralPath (Join-Path $dir "client-public.pem") -Value $publicPem -NoNewline

    $u1Public = 37015; $u1Game = 37777
    $u2Public = 37016; $u2Game = 37778
    $tPublic  = 37555; $tGame  = 37779

    $yaml = @"
game:
  publicKey: client-public.pem
  gameIp: 127.0.0.1
  capture: true
  aliases: false
  ports: "$u1Public:$u1Game, $u2Public:$u2Game, $tPublic:$tGame tcp"
"@
    $cfg = Join-Path $dir "server.yml"
    Set-Content -LiteralPath $cfg -Value $yaml

    $mpTunnel = $BaseTunnelPort + 1
    $proc = Start-Process dotnet -ArgumentList @($serverDll, "--config", $cfg, "--tunnel-port", "$mpTunnel") `
        -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $dir "srv.out") -RedirectStandardError (Join-Path $dir "srv.err")
    Start-Sleep -Milliseconds 1500

    $tun = New-TestUdp
    $ecdh = $null
    try {
        $nonce = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($nonce) } finally { $rng.Dispose() }
        $ecdh = [System.Security.Cryptography.ECDiffieHellman]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $auth = Build-AuthFrame -Key $IdentityKey -Ecdh $ecdh -Nonce $nonce
        [void]$tun.Send($auth, $auth.Length, "127.0.0.1", $mpTunnel)

        $ack = Receive-TunnelFrame -Socket $tun -TimeoutMs 3000 -What "multi AuthAck"
        if ($ack[2] -ne 0x09) { throw "Ожидался кадр AuthAck" }
        $sX = New-Object byte[] 32
        $sY = New-Object byte[] 32
        [Array]::Copy($ack, 3, $sX, 0, 32)
        [Array]::Copy($ack, 35, $sY, 0, 32)
        $wrappedProof = New-Object byte[] ($ack.Length - 67)
        [Array]::Copy($ack, 67, $wrappedProof, 0, $wrappedProof.Length)
        $sessionKey = Derive-SessionKey -Ecdh $ecdh -sX $sX -sY $sY
        $proof = Unwrap-Data -Key $sessionKey -Blob $wrappedProof

        if ($proof.Length -lt 17) { throw "Неверная длина proof" }
        for ($i = 0; $i -lt 16; $i++) { if ($proof[$i] -ne $nonce[$i]) { throw "echo nonce не совпадает" } }
        $ruleCount = [int]$proof[16]
        if ($ruleCount -ne 3) { throw "Ожидалось 3 правила, получено $ruleCount" }
        Write-Host "[MULTI 1] AuthAck: правил $ruleCount (два UDP + один TCP)."

        # UDP-правило 1 (индекс 0)
        $p1 = New-TestUdp
        $p1.Connect("127.0.0.1", $u1Public)
        $m1 = [Text.Encoding]::UTF8.GetBytes("ONE")
        [void]$p1.Send($m1, $m1.Length)
        $fr1 = Receive-TunnelFrame -Socket $tun -TimeoutMs 3000 -What "multi UDP1"
        $f1 = Decode-DataFrame -Frame $fr1 -Key $sessionKey
        if ($f1.RuleIndex -ne 0 -or $f1.PayloadText -ne "ONE") { throw "UDP-правило 1: неверный индекс/данные (rule=$($f1.RuleIndex))" }
        Write-Host "[MULTI 2] UDP-порт $u1Public -> кадр с индексом правила 0."
        $p1.Close()

        # UDP-правило 2 (индекс 1)
        $p2 = New-TestUdp
        $p2.Connect("127.0.0.1", $u2Public)
        $m2 = [Text.Encoding]::UTF8.GetBytes("TWO")
        [void]$p2.Send($m2, $m2.Length)
        $fr2 = Receive-TunnelFrame -Socket $tun -TimeoutMs 3000 -What "multi UDP2"
        $f2 = Decode-DataFrame -Frame $fr2 -Key $sessionKey
        if ($f2.RuleIndex -ne 1 -or $f2.PayloadText -ne "TWO") { throw "UDP-правило 2: неверный индекс/данные (rule=$($f2.RuleIndex))" }
        Write-Host "[MULTI 3] UDP-порт $u2Public -> кадр с индексом правила 1."
        $p2.Close()

        # TCP-правило (индекс 2)
        $tc = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $tPublic)
        $openFrame = Receive-TunnelFrame -Socket $tun -TimeoutMs 3000 -What "multi TcpOpen"
        $openBody = Decode-EncryptedBody -Frame $openFrame -Key $sessionKey -ExpectedType 5
        if ($openBody.Length -ne 11) { throw "Неверный формат TcpOpen" }
        if ($openBody[0] -ne 2) { throw "TCP-правило: неверный индекс ($($openBody[0]))" }
        $tc.Close()
        Write-Host "[MULTI 4] TCP-порт $tPublic -> TcpOpen с индексом правила 2."
        Write-Host "    OK: несколько портов (UDP+UDP+TCP) у одного клиента работают."

        $tun.Close()
        $ecdh.Dispose()
    }
    catch {
        $tun.Close()
        if ($ecdh) { $ecdh.Dispose() }
        throw
    }
    finally {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

try {
    # Публичные порты UDP- и TCP-правил из YAML-конфига.
    $ports = Read-YamlPorts -ConfigPath $configPath
    $playerPort = $ports.Udp
    $tcpPlayerPort = $ports.Tcp
    $tcpEnabled = -not $NoTcp -and ($null -ne $tcpPlayerPort)
    if ($null -eq $playerPort) { throw "Не найден порт UDP-правила в конфиге" }

    # --- 0. Отрицательный тест: чужой ключ должен быть отвергнут ---
    Write-Host "[0] Негативный тест: Auth чужим ключом должен быть отвергнут..."
    $badKey = [System.Security.Cryptography.ECDsa]::Create()
    try {
        $badKey.GenerateKey([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $badEcdh = [System.Security.Cryptography.ECDiffieHellman]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        try {
            $badNonce = New-Object byte[] 16
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($badNonce) } finally { $rng.Dispose() }
            $badAuth = Build-AuthFrame -Key $badKey -Ecdh $badEcdh -Nonce $badNonce
            $badDatagram = $badAuth
            $negTunnel = New-TestUdp
            try {
                [void]$negTunnel.Send($badDatagram, $badDatagram.Length, "127.0.0.1", $TunnelPort)
                $negTunnel.Client.ReceiveTimeout = 1200
                $negEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $rejected = $true
                try {
                    [void]$negTunnel.Receive([ref]$negEp)
                    $rejected = $false
                } catch [System.Net.Sockets.SocketException] {
                    # таймаут или ICMP-reset — валидного ответа сервер не дал,
                    # чужой клиент отвергнут
                } catch {
                    # прочие сетевые ошибки тоже означают «ответа не было»
                }
            }
            finally {
                $negTunnel.Dispose()
            }
        }
        finally {
            $badEcdh.Dispose()
        }
    }
    finally {
        $badKey.Dispose()
    }
    if (-not $rejected) {
        throw "Сервер ответил на Auth чужого ключа (защита не сработала)"
    }
    Write-Host "    OK: сервер отверг Auth чужого ключа."

    # --- 1. Сессия UDP-правила: Auth / AuthAck / PING-PONG ---
    $udpSess = Open-Session -IdentityKey $identity -Tag "UDP"
    if ($udpSess.TcpFlag) { throw "UDP-правило не должно иметь tcp-флаг" }
    $script:tunnel = $udpSess.Socket
    Write-Host "[UDP 0] Авторизация UDP-правила: локальный порт туннеля $($udpSess.Socket.Client.LocalEndPoint.Port)"

    # --- 2. UDP: игрок -> сервер -> туннель -> игрок ---
    $player = New-TestUdp
    $player.Connect("127.0.0.1", $playerPort)
    $hello = [Text.Encoding]::UTF8.GetBytes("HELLO")
    [void]$player.Send($hello, $hello.Length)
    Write-Host "[UDP 3] Игрок отправил 'HELLO' на 127.0.0.1:$playerPort"

    $frame = Receive-TunnelFrame -Socket $udpSess.Socket -TimeoutMs 3000 -What "кадр данных"
    $decoded = Decode-DataFrame -Frame $frame -Key $udpSess.SessionKey
    Write-Host "[UDP 4] Кадр от сервера: клиент=$($decoded.ClientIp):$($decoded.ClientPort) payload='$($decoded.PayloadText)'"
    if ($decoded.PayloadText -ne "HELLO") { throw "Кадр не соответствует ожидаемому формату" }

    $reply = [Text.Encoding]::UTF8.GetBytes("REPLY")
    $rf = Build-EncryptedDataFrame -ClientIp $decoded.ClientIp -ClientPort $decoded.ClientPort -Payload $reply -Key $udpSess.SessionKey
    Send-TunnelFrame -Inner $rf
    Write-Host "[UDP 5] Эмуляция прокси-клиента отправила кадр-ответ."

    $player.Client.ReceiveTimeout = 3000
    $playerEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $got = $player.Receive([ref]$playerEp)
    $gotText = [Text.Encoding]::UTF8.GetString($got)
    Write-Host "[UDP 6] Игрок получил: '$gotText' от $($playerEp.Address):$($playerEp.Port)"
    if ($gotText -ne "REPLY") { throw "Игрок получил неверный ответ" }
    Write-Host "    OK: UDP-путь через туннель работает."

    # Сессия UDP больше не нужна — закрываем её сокет.
    $udpSess.Socket.Close()
    $udpSess.Ecdh.Dispose()
    $udpSess.Socket = $null

    # --- 4. TCP-правило (отдельный клиент, отдельная сессия) ---
    if ($tcpEnabled) {
        Write-Host "[TCP 0] Открываем сессию TCP-правила (свой ключ)..."
        $tcpSess = Open-Session -IdentityKey $tcpIdentity -Tag "TCP"
        if (-not $tcpSess.TcpFlag) { throw "TCP-правило должно иметь tcp-флаг" }
        $script:tunnel = $tcpSess.Socket
        $sessionKey = $tcpSess.SessionKey

        Write-Host "[TCP 1] Игрок подключается по TCP к 127.0.0.1:$tcpPlayerPort"
        $tcpClient = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $tcpPlayerPort)
        $tcpStream = $tcpClient.GetStream()
        $tcpStream.ReadTimeout = 3000

        $openFrame = Receive-TunnelFrame -Socket $tunnel -TimeoutMs 3000 -What "TcpOpen"
        $openBody = Decode-EncryptedBody -Frame $openFrame -Key $sessionKey -ExpectedType 5
        if ($openBody.Length -ne 11) { throw "Неверный формат TcpOpen" }
        $openRuleIndex = $openBody[0]
        $connId = Read-U32BE -Bytes $openBody -Offset 7
        Write-Host "[TCP 2] Сервер уведомил прокси-клиента о TCP-соединении (connId=$connId, правило=$openRuleIndex)"

        $pingTcp = [Text.Encoding]::UTF8.GetBytes("PING-TCP")
        $tcpStream.Write($pingTcp, 0, $pingTcp.Length)
        $data = Read-TcpData -ConnId $connId -Key $sessionKey
        $recvText = [Text.Encoding]::UTF8.GetString($data.Payload)
        Write-Host "[TCP 3] Туннель получил от игрока: '$recvText' (connId=$($data.ConnId), seq=$($data.Seq))"
        if ($recvText -ne "PING-TCP") { throw "TCP-данные переданы в туннель неверно" }

        $echo = [Text.Encoding]::UTF8.GetBytes($recvText)
        $echoFrame = Build-TcpDataFrame -ConnId $connId -Seq 0 -Payload $echo -Key $sessionKey
        Send-TunnelFrame -Inner $echoFrame
        Write-Host "[TCP 4] Эмуляция игрового сервера ответила кадром TcpData (seq=0)."

        $replyBuf = New-Object byte[] 1024
        $gotLen = $tcpStream.Read($replyBuf, 0, $replyBuf.Length)
        $gotTcp = [Text.Encoding]::UTF8.GetString($replyBuf, 0, $gotLen)
        Write-Host "[TCP 5] Игрок (TCP) получил: '$gotTcp'"
        if ($gotTcp -ne "PING-TCP") { throw "Игрок (TCP) получил неверный ответ" }
        Write-Host "    OK: TCP-путь через туннель работает."

        # --- 5a. Проверка повторной передачи: не подтверждаем кадр и ждём его дубликат ---
        $lost = [Text.Encoding]::UTF8.GetBytes("LOST-TEST")
        $tcpStream.Write($lost, 0, $lost.Length)
        $first = $null
        $deadline = (Get-Date).AddSeconds(4)
        while ($null -eq $first -and (Get-Date) -lt $deadline) {
            $d = Read-TcpData -ConnId $connId -Key $sessionKey -Ack $false
            if ([Text.Encoding]::UTF8.GetString($d.Payload) -eq "LOST-TEST") {
                $first = $d   # не подтверждаем — сервер повторит этот кадр
            }
            else {
                Send-TcpAck -ConnId $connId -AckSeq ([uint32]($d.Seq + 1)) -Key $sessionKey
            }
        }
        if ($null -eq $first) { throw "Не получен кадр LOST-TEST" }
        $second = Read-TcpData -ConnId $connId -Key $sessionKey -Ack $false
        if ($second.Seq -ne $first.Seq) { throw "Повторная передача имеет другой seq: $($second.Seq) != $($first.Seq)" }
        Send-TcpAck -ConnId $connId -AckSeq ([uint32]($second.Seq + 1)) -Key $sessionKey
        Write-Host "[TCP 6] Повторная передача подтверждена: seq $($first.Seq) получен дважды, данные целы."
        Write-Host "    OK: надёжность (seq + повторная передача) работает."

        # --- 5b. Большой HTTP-подобный поток (> MaxFramePayload=1400): батчер дробит кадры ---
        $bigHeader = "HTTP/1.1 200 OK`r`nContent-Length: 3000`r`n`r`n"
        $big = [Text.Encoding]::UTF8.GetBytes(($bigHeader + ("x" * 3000)))
        $tcpStream.Write($big, 0, $big.Length)
        Write-Host "[TCP 7] Игрок (TCP) отправил поток $($big.Length) байт (HTTP-ответ + тело 3000 байт)..."

        $bySeq = @{}   # seq -> payload (дедупликация и восстановление порядка)
        $total = 0
        $deadline = (Get-Date).AddSeconds(6)
        while ($total -lt $big.Length -and (Get-Date) -lt $deadline) {
            $d = Read-TcpData -ConnId $connId -Key $sessionKey
            if ($d.Seq -lt 2 -or $bySeq.ContainsKey($d.Seq)) { continue }  # повторы уже подтверждённых кадров
            $bySeq[$d.Seq] = $d.Payload
            $total += $d.Payload.Length
        }
        if ($total -ne $big.Length) { throw "Большой поток получен не полностью: $total/$($big.Length)" }
        $received = New-Object System.Collections.Generic.List[byte]
        foreach ($k in ($bySeq.Keys | Sort-Object)) { $received.AddRange($bySeq[$k]) }
        if ($received.Count -ne $big.Length) { throw "Большой поток получен не полностью: $($received.Count)/$($big.Length)" }
        $receivedBigText = [Text.Encoding]::UTF8.GetString($received.ToArray())
        if ($receivedBigText -ne ([Text.Encoding]::UTF8.GetString($big))) { throw "Содержимое большого потока повреждено" }
        Write-Host "    OK: большой поток ($($big.Length) байт) доставлен целым, батчер корректно дробит кадры."

        $tcpClient.Close()
        $tcpClient = $null
        $closeFrame = $null
        $deadline = (Get-Date).AddSeconds(4)
        while ($null -eq $closeFrame -and (Get-Date) -lt $deadline) {
            $fr = Receive-TunnelFrame -Socket $tunnel -TimeoutMs 1000 -What "TcpClose"
            if ($fr[2] -eq 10) { continue }  # TcpAck — игнорируем
            if ($fr[2] -ne 7) { throw "Ожидался TcpClose, получен 0x$('{0:X2}' -f $fr[2])" }
            $closeFrame = $fr
        }
        if ($null -eq $closeFrame) { throw "Не получен TcpClose в течение 4 секунд" }
        $closeBody = Decode-EncryptedBody -Frame $closeFrame -Key $sessionKey -ExpectedType 7
        $closeConnId = Read-U32BE -Bytes $closeBody -Offset 0
        if ($closeConnId -ne $connId) { throw "TcpClose с неверным connId" }
        Write-Host "[TCP 8] Сервер уведомил о закрытии соединения (connId=$connId)."
    }

    # --- 6. Несколько портов у одного клиента (поле ports) ---
    Test-MultiPort -IdentityKey $identity -BaseTunnelPort $TunnelPort

    Write-Host ""
    Write-Host "ИТОГ: туннель работает (Auth, PING/PONG, UDP и TCP как отдельные правила, а также несколько портов у одного клиента)."
}
catch {
    Write-Host ""
    Write-Host "ОШИБКА: $($_.Exception.Message)"
    if (Test-Path $serverLog) {
        Write-Host "--- Лог прокси-сервера ---"
        Get-Content $serverLog | Select-Object -Last 15
    }
}
finally {
    $identity.Dispose()
    if ($tcpIdentity) { $tcpIdentity.Dispose() }
    if ($udpSess -and $udpSess.Socket) { $udpSess.Socket.Close() }
    if ($udpSess) { $udpSess.Ecdh.Dispose() }
    if ($tcpSess -and $tcpSess.Socket) { $tcpSess.Socket.Close() }
    if ($tcpSess) { $tcpSess.Ecdh.Dispose() }
    if ($tcpClient) { $tcpClient.Close() }
    if ($tunnel) { $tunnel.Close() }
    if ($player) { $player.Close() }
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
