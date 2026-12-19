param(
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Вспомогательные функции вывода и проверки прав администратора
# ---------------------------------------------------------------------------
function Write-Step([string]$StepNum, [string]$Message) {
    Write-Host "`n[$StepNum] $Message" -ForegroundColor Cyan
}

function Write-Ok([string]$Message) {
    Write-Host "  [OK] $Message" -ForegroundColor Green
}

function Write-Info([string]$Message) {
    Write-Host "  [..] $Message" -ForegroundColor Gray
}

function Write-Warn([string]$Message) {
    Write-Host "  [!] $Message" -ForegroundColor Yellow
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    Write-Host "Запрос прав администратора через UAC..." -ForegroundColor Yellow
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    if ($NoPause) { $argList += "-NoPause" }
    Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $argList
    exit 0
}

# ---------------------------------------------------------------------------
# ASN.1 DER / PEM функции для экспорта RSA-ключа без сторонних утилит
# ---------------------------------------------------------------------------
function Encode-DerLength([int]$Length) {
    if ($Length -lt 0x80) {
        return [byte[]]@([byte]$Length)
    }
    $bytes = New-Object System.Collections.Generic.List[byte]
    $val = $Length
    while ($val -gt 0) {
        $bytes.Insert(0, [byte]($val -band 0xFF))
        $val = $val -shr 8
    }
    $out = New-Object byte[] ($bytes.Count + 1)
    $out[0] = [byte](0x80 -bor $bytes.Count)
    $bytes.CopyTo($out, 1)
    return $out
}

function Encode-DerInteger([byte[]]$Data) {
    $idx = 0
    while ($idx -lt ($Data.Length - 1) -and $Data[$idx] -eq 0) {
        $idx++
    }
    $sliceLen = $Data.Length - $idx
    $needZeroPad = ($Data[$idx] -band 0x80) -ne 0
    $bodyLen = $sliceLen + $(if ($needZeroPad) { 1 } else { 0 })
    $body = New-Object byte[] $bodyLen
    $offset = 0
    if ($needZeroPad) {
        $body[0] = 0
        $offset = 1
    }
    [Array]::Copy($Data, $idx, $body, $offset, $sliceLen)
    $lenBytes = Encode-DerLength $body.Length
    $result = New-Object byte[] (1 + $lenBytes.Length + $body.Length)
    $result[0] = 0x02
    [Array]::Copy($lenBytes, 0, $result, 1, $lenBytes.Length)
    [Array]::Copy($body, 0, $result, 1 + $lenBytes.Length, $body.Length)
    return $result
}

function Export-RsaPrivateKeyPem([System.Security.Cryptography.RSAParameters]$Params) {
    $parts = @(
        ,(Encode-DerInteger ([byte[]]@(0)))
        ,(Encode-DerInteger $Params.Modulus)
        ,(Encode-DerInteger $Params.Exponent)
        ,(Encode-DerInteger $Params.D)
        ,(Encode-DerInteger $Params.P)
        ,(Encode-DerInteger $Params.Q)
        ,(Encode-DerInteger $Params.DP)
        ,(Encode-DerInteger $Params.DQ)
        ,(Encode-DerInteger $Params.InverseQ)
    )
    $totalLen = 0
    foreach ($part in $parts) {
        $totalLen += $part.Length
    }
    $seqBody = New-Object byte[] $totalLen
    $pos = 0
    foreach ($part in $parts) {
        [Array]::Copy($part, 0, $seqBody, $pos, $part.Length)
        $pos += $part.Length
    }
    $lenBytes = Encode-DerLength $seqBody.Length
    $der = New-Object byte[] (1 + $lenBytes.Length + $seqBody.Length)
    $der[0] = 0x30
    [Array]::Copy($lenBytes, 0, $der, 1, $lenBytes.Length)
    [Array]::Copy($seqBody, 0, $der, 1 + $lenBytes.Length, $seqBody.Length)
    $b64 = ([Convert]::ToBase64String($der, [Base64FormattingOptions]::InsertLineBreaks)) -replace "`r`n", "`n"
    return "-----BEGIN RSA PRIVATE KEY-----`n$b64`n-----END RSA PRIVATE KEY-----`n"
}

function Export-CertificatePem([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    $der = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    $b64 = ([Convert]::ToBase64String($der, [Base64FormattingOptions]::InsertLineBreaks)) -replace "`r`n", "`n"
    return "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n"
}

# ---------------------------------------------------------------------------
# Константы установки
# ---------------------------------------------------------------------------
$SourceDir   = Split-Path -Parent $MyInvocation.MyCommand.Definition
$TargetDir   = "C:\DiaMock"
$PythonDir   = Join-Path $TargetDir "python"
$PythonwExe  = Join-Path $PythonDir "pythonw.exe"
$ServerPyDst = Join-Path $TargetDir "local_https.py"
$CacheFile   = Join-Path $TargetDir "mock_cache.json"
$CertPemFile = Join-Path $TargetDir "local_cert.pem"
$KeyPemFile  = Join-Path $TargetDir "local_key.pem"
$TaskName    = "LocalMockHTTPS"
$CaCommonName = "DiaLocalCacheCA"
$PythonEmbedUrl = "https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip"

$DiaDomains = @(
    "account.diabrowser.engineering",
    "dia-blocklists-release.diabrowser.engineering",
    "otel-gateway.diabrowser.engineering",
    "tools-cache.diabrowser.engineering"
)

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Установка локального офлайн-кэша HTTPS для Dia (Windows)  " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

try {
    # -----------------------------------------------------------------------
    # Шаг 1. Подготовка C:\DiaMock и копирование файлов
    # -----------------------------------------------------------------------
    Write-Step "1/6" "Подготовка папки $TargetDir и копирование файлов..."

    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask) {
        Write-Info "Остановка существующей задачи $TaskName перед обновлением..."
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }

    Get-Process -Name "pythonw", "python" -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith("$TargetDir\", [System.StringComparison]::OrdinalIgnoreCase)
    } | ForEach-Object {
        Write-Info "Завершение запущенного процесса $($_.Name) (PID $($_.Id))..."
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 400

    if (-not (Test-Path $TargetDir)) {
        New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
        Write-Ok "Создана папка $TargetDir"
    }

    $serverPySrc = Join-Path $SourceDir "local_https.py"
    if (-not (Test-Path $serverPySrc)) {
        throw "Не найден файл $serverPySrc. Убедитесь, что архив распакован полностью."
    }

    if ([IO.Path]::GetFullPath($serverPySrc) -ne [IO.Path]::GetFullPath($ServerPyDst)) {
        Copy-Item -Path $serverPySrc -Destination $ServerPyDst -Force
    }
    Write-Ok "Скопирован серверный скрипт: $ServerPyDst"

    if (-not (Test-Path $CacheFile)) {
        [IO.File]::WriteAllText($CacheFile, "{}", $Utf8NoBom)
        Write-Ok "Создан чистый файл локального кэша: $CacheFile"
    } else {
        Write-Info "Существующий кэш $CacheFile сохранён без изменений."
    }

    # -----------------------------------------------------------------------
    # Шаг 2. Загрузка официального Python 3.11 Windows Embeddable (64-bit)
    # -----------------------------------------------------------------------
    Write-Step "2/6" "Проверка встроенного окружения Python 3.11 (64-bit)..."

    if (Test-Path $PythonwExe) {
        Write-Ok "Python уже установлен в $PythonDir (повторное скачивание не требуется)."
    } else {
        Write-Info "Скачивание официального Python 3.11.9 Embeddable с python.org..."
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
        } catch {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        }

        $tempZip = Join-Path $env:TEMP ("python-3.11.9-embed-amd64-" + [Guid]::NewGuid().ToString("N") + ".zip")
        try {
            Invoke-WebRequest -Uri $PythonEmbedUrl -OutFile $tempZip -UseBasicParsing
            $zipInfo = Get-Item $tempZip
            if ($zipInfo.Length -lt 5MB) {
                throw "Скачанный архив Python повреждён или слишком мал ($($zipInfo.Length) байт)."
            }
            if (Test-Path $PythonDir) {
                Remove-Item -Path $PythonDir -Recurse -Force
            }
            New-Item -ItemType Directory -Path $PythonDir -Force | Out-Null
            Expand-Archive -Path $tempZip -DestinationPath $PythonDir -Force
        } finally {
            if (Test-Path $tempZip) {
                Remove-Item -Path $tempZip -Force -ErrorAction SilentlyContinue
            }
        }

        if (-not (Test-Path $PythonwExe)) {
            throw "После распаковки не найден $PythonwExe."
        }
        Write-Ok "Python 3.11.9 успешно загружен и распакован в $PythonDir"
    }

    # -----------------------------------------------------------------------
    # Шаг 3. Генерация уникального локального CA и серверного TLS-сертификата
    # -----------------------------------------------------------------------
    Write-Step "3/6" "Генерация уникального локального сертификата ($CaCommonName)..."

    # Удаляем старые экземпляры DiaLocalCacheCA при переустановке
    foreach ($storePath in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\My")) {
        Get-ChildItem -Path $storePath -ErrorAction SilentlyContinue | Where-Object {
            $_.Subject -match "(^|,\s*)CN=$([Regex]::Escape($CaCommonName))(,|$)"
        } | ForEach-Object {
            Remove-Item -Path $_.PSPath -Force -ErrorAction SilentlyContinue
        }
    }

    $caCert = $null
    $leafCert = $null
    $caPublicDer = $null

    try {
        $cspName = "Microsoft Enhanced RSA and AES Cryptographic Provider"
        $notBefore = (Get-Date).AddDays(-1)

        $caCert = New-SelfSignedCertificate `
            -Subject "CN=$CaCommonName, O=Dia Local Offline Cache" `
            -Provider $cspName `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -KeyAlgorithm RSA `
            -KeyLength 2048 `
            -HashAlgorithm SHA256 `
            -KeyExportPolicy Exportable `
            -KeyUsage CertSign, CRLSign, DigitalSignature `
            -NotBefore $notBefore `
            -NotAfter (Get-Date).AddYears(10) `
            -TextExtension @("2.5.29.19={critical}{text}ca=1&pathlength=0")

        $sanList = @("*.diabrowser.engineering", "diabrowser.engineering") + $DiaDomains

        $leafCert = New-SelfSignedCertificate `
            -Subject "CN=*.diabrowser.engineering" `
            -Provider $cspName `
            -DnsName $sanList `
            -Signer $caCert `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -KeyAlgorithm RSA `
            -KeyLength 2048 `
            -HashAlgorithm SHA256 `
            -KeyExportPolicy Exportable `
            -KeyUsage DigitalSignature, KeyEncipherment `
            -NotBefore $notBefore `
            -NotAfter (Get-Date).AddDays(825) `
            -TextExtension @(
                "2.5.29.19={critical}{text}",
                "2.5.29.37={text}1.3.6.1.5.5.7.3.1"
            )

        $rsaParams = $leafCert.PrivateKey.ExportParameters($true)
        $keyPemText = Export-RsaPrivateKeyPem $rsaParams
        $certPemText = (Export-CertificatePem $leafCert) + (Export-CertificatePem $caCert)

        [IO.File]::WriteAllText($CertPemFile, $certPemText, $Utf8NoBom)
        [IO.File]::WriteAllText($KeyPemFile, $keyPemText, $Utf8NoBom)

        # Сохраняем только публичную часть корневого сертификата (DER)
        $caPublicDer = $caCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    } finally {
        # Немедленно удаляем временные сертификаты и приватный ключ CA из LocalMachine\My
        if ($leafCert) {
            Remove-Item -Path "Cert:\LocalMachine\My\$($leafCert.Thumbprint)" -Force -ErrorAction SilentlyContinue
        }
        if ($caCert) {
            Remove-Item -Path "Cert:\LocalMachine\My\$($caCert.Thumbprint)" -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Ok "Сгенерированы $CertPemFile и $KeyPemFile (SAN: *.diabrowser.engineering + 4 поддомена)"

    # -----------------------------------------------------------------------
    # Шаг 4. Установка публичного сертификата CA в LocalMachine\Root
    # -----------------------------------------------------------------------
    Write-Step "4/6" "Установка публичного сертификата $CaCommonName в Доверенные корневые ЦС..."

    $publicCaObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(,$caPublicDer)
    $rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store(
        [System.Security.Cryptography.X509Certificates.StoreName]::Root,
        [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
    )
    $rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try {
        $rootStore.Add($publicCaObj)
    } finally {
        $rootStore.Close()
    }
    Write-Ok "Публичный сертификат $CaCommonName установлен в LocalMachine\Root (приватный ключ CA уничтожен)."

    # -----------------------------------------------------------------------
    # Шаг 5. Обновление системного файла hosts и сброс DNS-кэша
    # -----------------------------------------------------------------------
    Write-Step "5/6" "Настройка системного файла hosts и обновление DNS..."

    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    $hostsBak  = "$hostsPath.bak"

    if (-not (Test-Path $hostsPath)) {
        [IO.File]::WriteAllText($hostsPath, "", $Utf8NoBom)
    }

    $rawHosts = [IO.File]::ReadAllText($hostsPath)
    if ((-not (Test-Path $hostsBak)) -or ($rawHosts -notmatch "diabrowser\.engineering")) {
        Copy-Item -Path $hostsPath -Destination $hostsBak -Force
        Write-Ok "Создана резервная копия: $hostsBak"
    } else {
        Write-Info "Резервная копия $hostsBak уже существует."
    }

    $existingLines = $rawHosts -split "`r?`n"
    $linesToAdd = New-Object System.Collections.Generic.List[string]

    foreach ($domain in $DiaDomains) {
        $escapedDomain = [Regex]::Escape($domain)
        $alreadyMapped = $false
        foreach ($line in $existingLines) {
            $uncommented = ($line -replace "#.*$", "").Trim()
            if ($uncommented -match "^127\.0\.0\.2\s+$escapedDomain(\s+|$)") {
                $alreadyMapped = $true
                break
            }
        }
        if (-not $alreadyMapped) {
            $linesToAdd.Add("127.0.0.2 $domain # DiaOfflineCache")
        }
    }

    if ($linesToAdd.Count -gt 0) {
        $hostsItem = Get-Item $hostsPath -Force
        $wasReadOnly = $hostsItem.IsReadOnly
        if ($wasReadOnly) {
            $hostsItem.IsReadOnly = $false
        }
        try {
            $updatedHosts = $rawHosts
            if ($updatedHosts.Length -gt 0 -and -not $updatedHosts.EndsWith("`n")) {
                $updatedHosts += "`r`n"
            }
            $updatedHosts += ($linesToAdd -join "`r`n") + "`r`n"
            [IO.File]::WriteAllText($hostsPath, $updatedHosts, $Utf8NoBom)
        } finally {
            if ($wasReadOnly) {
                $hostsItem.IsReadOnly = $true
            }
        }
        Write-Ok "Добавлено строк в hosts: $($linesToAdd.Count)"
    } else {
        Write-Ok "Все 4 записи 127.0.0.2 для *.diabrowser.engineering уже присутствуют в hosts."
    }

    & ipconfig.exe /flushdns | Out-Null
    Write-Ok "DNS-кэш Windows очищен (ipconfig /flushdns)."

    # -----------------------------------------------------------------------
    # Шаг 6. Создание и запуск задачи LocalMockHTTPS в Планировщике заданий
    # -----------------------------------------------------------------------
    Write-Step "6/6" "Регистрация фоновой задачи $TaskName в Планировщике заданий..."

    $taskAction = New-ScheduledTaskAction `
        -Execute $PythonwExe `
        -Argument "`"$ServerPyDst`"" `
        -WorkingDirectory $TargetDir

    $taskTrigger = New-ScheduledTaskTrigger -AtStartup

    $taskPrincipal = New-ScheduledTaskPrincipal `
        -UserId "NT AUTHORITY\SYSTEM" `
        -LogonType ServiceAccount `
        -RunLevel Highest

    $taskSettings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $taskAction `
        -Trigger $taskTrigger `
        -Principal $taskPrincipal `
        -Settings $taskSettings `
        -Description "Локальный офлайн-кэш HTTPS-ответов для клиента Dia (127.0.0.2:443)" `
        -Force | Out-Null

    Start-ScheduledTask -TaskName $TaskName
    Write-Ok "Задача $TaskName зарегистрирована (NT AUTHORITY\SYSTEM) и запущена."

    # Короткая проверка запуска локального сокета 127.0.0.2:443
    $listening = $false
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 400
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $tcp.BeginConnect("127.0.0.2", 443, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(300, $false) -and $tcp.Connected) {
                $listening = $true
                break
            }
        } catch {
        } finally {
            $tcp.Close()
        }
    }

    if ($listening) {
        Write-Ok "Сервер отвечает на https://127.0.0.2:443"
    } else {
        Write-Warn "Задача запущена, но порт 127.0.0.2:443 ещё инициализируется. Проверьте $TargetDir\local_https.log при необходимости."
    }

    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host "  УСТАНОВКА УСПЕШНО ЗАВЕРШЕНА!" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "Что нужно сделать дальше:" -ForegroundColor White
    Write-Host "  1. Откройте Dia -> перейдите в dia://settings/security" -ForegroundColor White
    Write-Host "     и ОТКЛЮЧИТЕ параметр 'Use secure DNS' (Безопасный DNS)." -ForegroundColor White
    Write-Host "  2. Для первого сохранения сессии включите VPN в режиме TUN" -ForegroundColor White
    Write-Host "     (или системный прокси), откройте Dia и войдите в свой аккаунт." -ForegroundColor White
    Write-Host "  3. После успешного входа кэш сохранится в $CacheFile," -ForegroundColor White
    Write-Host "     и Dia сможет запускаться офлайн без потери сессии." -ForegroundColor White

} catch {
    Write-Host "`n[ОШИБКА] Установка прервана: $($_.Exception.Message)" -ForegroundColor Red
    if (-not $NoPause) {
        Write-Host ""
        Read-Host "Нажмите Enter для закрытия окна"
    }
    exit 1
}

if (-not $NoPause) {
    Write-Host ""
    Read-Host "Нажмите Enter для закрытия окна"
}
