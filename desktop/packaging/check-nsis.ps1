param([Parameter(Mandatory)][string]$Installer)

$ErrorActionPreference = 'Stop'
$local = [Environment]::GetFolderPath('LocalApplicationData')
$scratch = Join-Path ([IO.Path]::GetTempPath()) 'obsidian-check-nsis'
$redirected = $local.StartsWith("$env:SystemRoot\system32\", 'OrdinalIgnoreCase')
$target = if ($redirected) { "$scratch\Obsidian" } else { "$local\Obsidian" }
$data = "$local\gg.scala.obsidian"
$marker = "$data\check-nsis"
$entry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Obsidian'
$maker = 'HKCU:\Software\Scala Studios'
$shortcuts = @('Programs', 'DesktopDirectory' | ForEach-Object { "$([Environment]::GetFolderPath($_, 'DoNotVerify'))\Obsidian.lnk" })

function Assert($condition, $message) {
    if (-not $condition) { throw $message }
}

function Invoke-Silently($path, $arguments) {
    $process = Start-Process $path $arguments -PassThru
    if (-not $process.WaitForExit(120000)) {
        $process.Kill()
        throw "$path did not finish within two minutes"
    }
    Assert ($process.ExitCode -eq 0) "$path exited with code $($process.ExitCode)"
}

function Wait-Until($condition, $message) {
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (& $condition)) {
        Assert ((Get-Date) -lt $deadline) $message
        Start-Sleep -Milliseconds 250
    }
}

function Remove-Leftovers {
    foreach ($path in @($target, $entry, "$maker\Obsidian") + $shortcuts + $marker) {
        if (Test-Path $path) { Remove-Item $path -Recurse -Force }
    }
    Wait-Until { Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue; -not (Test-Path $scratch) } "$scratch could not be removed"
    foreach ($path in $data, $maker) {
        if ((Test-Path $path) -and -not (Get-ChildItem $path -Force)) { Remove-Item $path }
    }
}

if (Test-Path $marker) { Remove-Leftovers }
foreach ($path in @($target, $data, $entry, "$maker\Obsidian") + $shortcuts) {
    Assert (-not (Test-Path $path)) "$path already exists, so the check does not touch this account"
}

New-Item $scratch, $data -ItemType Directory -Force | Out-Null
$env:TEMP = $env:TMP = $scratch
try {
    Set-Content $marker 'user data'
    Write-Output "account $([Security.Principal.WindowsIdentity]::GetCurrent().Name), install folder $target"

    Invoke-Silently $Installer $(if ($redirected) { "/S /D=$target" } else { '/S' })
    $files = @(Get-ChildItem $target -Recurse -File | ForEach-Object { $_.FullName.Substring($target.Length + 1) } | Sort-Object)
    $expected = @('notices\ICONS', 'notices\Inter-OFL.txt', 'notices\JetBrainsMono-OFL.txt', 'obsidian-desktop.exe', 'uninstall.exe')
    Assert (($files -join '|') -eq ($expected -join '|')) "unexpected installed files: $($files -join ', ')"
    $registered = Get-ItemProperty $entry
    Assert ($registered.DisplayName -eq 'Obsidian') 'the uninstall entry has the wrong name'
    Assert ($registered.Publisher -eq 'Scala Studios') 'the uninstall entry has the wrong publisher'
    Assert ($registered.UninstallString -eq "`"$target\uninstall.exe`"") 'the uninstall entry has the wrong command'
    foreach ($shortcut in $shortcuts) { Assert (Test-Path $shortcut) "$shortcut was not created" }
    Write-Output "installed: $($files.Count) files, the uninstall entry and $($shortcuts.Count) shortcuts"

    Invoke-Silently "$target\uninstall.exe" '/S'
    Wait-Until { -not (Test-Path $target) -and -not (Test-Path $entry) } 'the uninstaller left its folder or uninstall entry behind'
    foreach ($shortcut in $shortcuts) { Assert (-not (Test-Path $shortcut)) "$shortcut was left behind" }
    Assert ((Get-Content $marker) -eq 'user data') 'the uninstaller removed user data'
    Write-Output 'uninstalled: only user data and the remembered install folder are left'
} finally {
    Remove-Leftovers
}
