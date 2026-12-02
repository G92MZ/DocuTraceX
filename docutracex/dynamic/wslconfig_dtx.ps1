# DocuTraceX - Windows-side WSL 2 settings for the dynamic-analysis sandbox.
# Sets in %USERPROFILE%\.wslconfig, section [wsl2]:
#   guiApplications=false   no WSLg (Linux GUI apps / access to the Windows desktop)
#   dnsTunneling=false      no DNS relay (10.255.255.254:53)
#   memory=4GB              cap of the WSL VM (kept if you already set one; change it with -Memory 8GB)
# These apply to EVERY WSL distro, not only the sandbox. Everything else in the file is kept and a backup is
# written next to it. Run it in PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\wslconfig_dtx.ps1
# then: wsl --shutdown   (closes every distro; the settings apply on the next start)
param([string]$Memory = "4GB")
$ErrorActionPreference = "Stop"

$path = Join-Path $env:USERPROFILE ".wslconfig"
$want = [ordered]@{ guiApplications = "false"; dnsTunneling = "false"; memory = $Memory }
$lines = @()
if (Test-Path -LiteralPath $path) {
    $lines = [IO.File]::ReadAllLines($path)
    $backup = "$path.bak-$(Get-Date -Format yyyyMMddHHmmss)"
    Copy-Item -LiteralPath $path -Destination $backup
    Write-Host "Backup: $backup"
}

$out = New-Object System.Collections.Generic.List[string]
$seen = @{}
$section = ""
$hasWsl2 = $false

function Add-Missing {
    foreach ($k in $want.Keys) {
        if (-not $seen.ContainsKey($k)) { $out.Add("$k=$($want[$k])"); $seen[$k] = $true }
    }
}

foreach ($line in $lines) {
    $t = $line.Trim()
    if ($t -match '^\[(.+)\]$') {
        if ($section -eq "wsl2") { Add-Missing }
        $section = $Matches[1].Trim().ToLower()
        if ($section -eq "wsl2") { $hasWsl2 = $true }
        $out.Add($line)
        continue
    }
    if ($section -eq "wsl2" -and $t -match '^([A-Za-z]+)\s*=') {
        $name = $Matches[1]
        $key = $want.Keys | Where-Object { $_ -ieq $name } | Select-Object -First 1
        if ($key) {
            if ($seen.ContainsKey($key)) { continue }                 # duplicate: drop
            $seen[$key] = $true
            if ($key -eq "memory") { $out.Add($line) }                  # keep your own cap
            else { $out.Add("$key=$($want[$key])") }
            continue
        }
    }
    $out.Add($line)
}
if ($section -eq "wsl2") { Add-Missing }
if (-not $hasWsl2) {
    if ($out.Count -gt 0 -and $out[$out.Count - 1].Trim() -ne "") { $out.Add("") }
    $out.Add("[wsl2]")
    Add-Missing
}

[IO.File]::WriteAllLines($path, $out, (New-Object System.Text.UTF8Encoding $false))
Write-Host "Written: $path"
Get-Content -LiteralPath $path | ForEach-Object { Write-Host "  $_" }
Write-Host ""
Write-Host "Now run: wsl --shutdown   (closes every WSL distro; the settings apply on the next start)"
