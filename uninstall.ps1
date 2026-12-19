param(
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"

function Write-Step([string]$StepNum, [string]$Message) {
    Write-Host "`n[$StepNum] $Message" -ForegroundColor Cyan
}

function Write-Ok([string]$Message) {
    Write-Host "  [OK] $Message" -ForegroundColor Green
}

function Write-Info([string]$Message) {
    Write-Host "  [..] $Message" -ForegroundColor Gray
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

$TargetDir    = "C:\DiaMock"
$TaskName     = "LocalMockHTTPS"
$CaCommonName = "DiaLocalCacheCA"
$Utf8NoBom    = New-Object System.Text.UTF8Encoding($false)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Удаление локального офлайн-кэша HTTPS для Dia (Windows)   " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

try {
    # Освобождаем рабочую директорию на случай запуска из C:\DiaMock
    Set-Location $env:SystemRoot

    # -----------------------------------------------------------------------
    # Шаг 1. Остановка и удаление задачи LocalMockHTTPS и фонового процесса
    # -----------------------------------------------------------------------
    Write-Step "1/4" "Остановка и удаление задачи $TaskName из Планировщика заданий..."

    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Ok "Задача $TaskName остановлена и удалена."
    } else {
        Write-Info "Задача $TaskName не найдена (уже удалена)."
    }

    Get-Process -Name "pythonw", "python" -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith("$TargetDir\", [System.StringComparison]::OrdinalIgnoreCase)
    } | ForEach-Object {
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
        Write-Ok "Завершён процесс $($_.Name) (PID $($_.Id))."
    }
    Start-Sleep -Milliseconds 400

    # -----------------------------------------------------------------------
    # Шаг 2. Очистка системного файла hosts от добавленных записей
    # -----------------------------------------------------------------------
    Write-Step "2/4" "Удаление записей *.diabrowser.engineering из файла hosts..."

    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    if (Test-Path $hostsPath) {
        $rawHosts = [IO.File]::ReadAllText($hostsPath)
        $lines = $rawHosts -split "`r?`n"
        $filtered = New-Object System.Collections.Generic.List[string]
        $removedCount = 0

        $domainRegex = "^\s*127\.0\.0\.2\s+(account|dia-blocklists-release|otel-gateway|tools-cache)\.diabrowser\.engineering(\s*(#.*)?)?$"

        foreach ($line in $lines) {
            if (($line -match "#\s*DiaOfflineCache\s*$") -or ($line -match $domainRegex)) {
                $removedCount++
            } else {
                $filtered.Add($line)
            }
        }

        if ($removedCount -gt 0) {
            $hostsItem = Get-Item $hostsPath -Force
            $wasReadOnly = $hostsItem.IsReadOnly
            if ($wasReadOnly) {
                $hostsItem.IsReadOnly = $false
            }
            try {
                $newContent = ($filtered -join "`r`n")
                [IO.File]::WriteAllText($hostsPath, $newContent, $Utf8NoBom)
            } finally {
                if ($wasReadOnly) {
                    $hostsItem.IsReadOnly = $true
                }
            }
            Write-Ok "Удалено строк из hosts: $removedCount"
        } else {
            Write-Info "Записи DiaOfflineCache в файле hosts не обнаружены."
        }
    }

    & ipconfig.exe /flushdns | Out-Null
    Write-Ok "DNS-кэш Windows очищен (ipconfig /flushdns)."

    # -----------------------------------------------------------------------
    # Шаг 3. Удаление локального корневого сертификата DiaLocalCacheCA
    # -----------------------------------------------------------------------
    Write-Step "3/4" "Удаление локального сертификата $CaCommonName из хранилища Windows..."

    $removedCerts = 0
    foreach ($storePath in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\My")) {
        Get-ChildItem -Path $storePath -ErrorAction SilentlyContinue | Where-Object {
            $_.Subject -match "(^|,\s*)CN=$([Regex]::Escape($CaCommonName))(,|$)"
        } | ForEach-Object {
            Remove-Item -Path $_.PSPath -Force
            $removedCerts++
        }
    }

    if ($removedCerts -gt 0) {
        Write-Ok "Удалено сертификатов ${CaCommonName}: $removedCerts"
    } else {
        Write-Info "Сертификат $CaCommonName в хранилище Windows не найден."
    }

    # -----------------------------------------------------------------------
    # Шаг 4. Удаление папки C:\DiaMock
    # -----------------------------------------------------------------------
    Write-Step "4/4" "Удаление рабочей папки $TargetDir..."

    if (Test-Path $TargetDir) {
        Remove-Item -Path $TargetDir -Recurse -Force
        Write-Ok "Папка $TargetDir полностью удалена."
    } else {
        Write-Info "Папка $TargetDir уже отсутствует."
    }

    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host "  УДАЛЕНИЕ УСПЕШНО ЗАВЕРШЕНО!" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "При желании вы можете снова включить 'Use secure DNS' в dia://settings/security." -ForegroundColor White

} catch {
    Write-Host "`n[ОШИБКА] Не удалось завершить удаление: $($_.Exception.Message)" -ForegroundColor Red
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
