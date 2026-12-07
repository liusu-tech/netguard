# NetGuard Windows 10/11 (.exe + NSIS Installer) One-Click Build Script
# Prerequisites on Windows:
#   1. Visual Studio Build Tools 2022 (Desktop development with C++ + Windows SDK)
#   2. Rust (x86_64-pc-windows-msvc, 1.85+)
#   3. Node.js 20+
# Run from `netguard/` in PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Version = "0.1.0"
$BinStage = Join-Path $Root "src-tauri\bin"
$ReleaseDir = Join-Path $Root "release"
New-Item -ItemType Directory -Force -Path $BinStage | Out-Null
New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null

# 1. Fetch & SHA-256 verify official Wintun 0.14.1 driver DLL
$WintunDll = Join-Path $BinStage "wintun.dll"
if (-not (Test-Path $WintunDll)) {
    $WintunZip = Join-Path $env:TEMP "wintun-0.14.1.zip"
    $ExpectedSha256 = "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"
    Write-Host "[1/5] Downloading official wintun-0.14.1.zip..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $WintunZip
    $ActualSha256 = (Get-FileHash -Path $WintunZip -Algorithm SHA256).Hash.ToUpper()
    if ($ActualSha256 -ne $ExpectedSha256) {
        Remove-Item -Force $WintunZip
        throw "Wintun SHA-256 mismatch! Expected $ExpectedSha256, got $ActualSha256"
    }
    $ExtractDir = Join-Path $env:TEMP "wintun-0.14.1-extract"
    if (Test-Path $ExtractDir) { Remove-Item -Recurse -Force $ExtractDir }
    Expand-Archive -Path $WintunZip -DestinationPath $ExtractDir -Force
    Copy-Item -Path (Join-Path $ExtractDir "wintun\bin\amd64\wintun.dll") -Destination $WintunDll -Force
    Remove-Item -Force $WintunZip
    Remove-Item -Recurse -Force $ExtractDir
    Write-Host "      Verified wintun.dll (SHA-256 OK)." -ForegroundColor Green
}

# 2. Frontend dependencies & production build (strict CSP injected)
Write-Host "[2/5] Installing web dependencies & building frontend..." -ForegroundColor Cyan
if (-not (Test-Path (Join-Path $Root "node_modules"))) { npm ci }
npm run build

# 3. Build Windows privileged daemon & CLI helper
Write-Host "[3/5] Building netguardd.exe & netguard-ctl.exe (release)..." -ForegroundColor Cyan
cargo build --release -p guard-daemon -p guard-cli
Copy-Item -Path (Join-Path $Root "target\release\netguardd.exe") -Destination (Join-Path $BinStage "netguardd.exe") -Force
Copy-Item -Path (Join-Path $Root "target\release\netguard-ctl.exe") -Destination (Join-Path $BinStage "netguard-ctl.exe") -Force

# 4. Build Tauri 2 native Windows app + NSIS installer (.exe)
Write-Host "[4/5] Building NetGuard desktop app & NSIS setup.exe..." -ForegroundColor Cyan
npx --yes @tauri-apps/cli@2 build --bundles nsis

# 5. Collect release outputs into release/
Write-Host "[5/5] Staging final Windows artifacts..." -ForegroundColor Cyan
$PortableStage = Join-Path $env:TEMP ("netguard-portable-stage-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $PortableStage | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PortableStage "engines") | Out-Null

Copy-Item -Path (Join-Path $Root "src-tauri\target\release\netguard-app.exe") -Destination (Join-Path $PortableStage "NetGuard.exe") -Force
Copy-Item -Path (Join-Path $BinStage "netguardd.exe") -Destination (Join-Path $PortableStage "netguardd.exe") -Force
Copy-Item -Path (Join-Path $BinStage "netguard-ctl.exe") -Destination (Join-Path $PortableStage "netguard-ctl.exe") -Force
Copy-Item -Path $WintunDll -Destination (Join-Path $PortableStage "wintun.dll") -Force
Copy-Item -Path (Join-Path $Root "LICENSE") -Destination (Join-Path $PortableStage "LICENSE") -Force

$ReadmeText = @"
NetGuard Windows 便携版使用说明
====================================

1. 开箱即用启动：
   直接双击 NetGuard.exe 即可。首次启动会自动弹出 Windows UAC 提权框，
   点击「是」后会自动在后台无窗口拉起便携守护进程（netguardd.exe serve），
   不会修改系统服务表，删除本文件夹即完全清理。

2. 安装代理核心（至少任选 1 个，推荐 Mihomo 或 Xray）：
   - 自动方式：进入左侧「代理与节点」页面，在「代理引擎选择」中直接点击「一键下载」。
   - 手动方式：将下载好的 xray.exe / mihomo.exe / v2ray.exe / sing-box.exe
     放入本目录的 engines\ 文件夹后，点击界面上的「刷新」按钮即可识别。

3. 异常断网应急恢复：
   如遇极端断电或强制杀进程导致无法上网，以管理员 PowerShell 运行：
   .\netguard-ctl.exe disable --emergency
"@
Set-Content -Path (Join-Path $PortableStage "使用说明.txt") -Value $ReadmeText -Encoding UTF8

$NsisOut = Get-ChildItem -Path (Join-Path $Root "src-tauri\target\release\bundle\nsis") -Filter "*-setup.exe" | Select-Object -First 1
if ($NsisOut) {
    Copy-Item -Path $NsisOut.FullName -Destination (Join-Path $ReleaseDir "NetGuard_${Version}_x64-setup.exe") -Force
}

$PortableZip = Join-Path $ReleaseDir "NetGuard_${Version}_windows-x64-portable.zip"
if (Test-Path $PortableZip) { Remove-Item -Force $PortableZip }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $PortableStage,
    $PortableZip,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)

# 显式确保空目录条目 engines/ 存在于 ZIP 中，并静态审计产物清单合规性
$ZipCheck = [System.IO.Compression.ZipFile]::Open($PortableZip, [System.IO.Compression.ZipArchiveMode]::Update)
try {
    $HasEnginesEntry = $false
    foreach ($e in $ZipCheck.Entries) {
        if ($e.FullName -eq "engines/" -or $e.FullName -eq "engines\") {
            $HasEnginesEntry = $true
        }
    }
    if (-not $HasEnginesEntry) {
        [void]$ZipCheck.CreateEntry("engines/")
    }
} finally {
    $ZipCheck.Dispose()
}

$AuditZip = [System.IO.Compression.ZipFile]::OpenRead($PortableZip)
try {
    $EntryNames = @($AuditZip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
    foreach ($Required in @("NetGuard.exe", "netguardd.exe", "netguard-ctl.exe", "wintun.dll", "LICENSE", "使用说明.txt", "engines/")) {
        if ($EntryNames -notcontains $Required) {
            throw "便携包静态清单校验失败：缺少必需条目 $Required"
        }
    }
    foreach ($Forbidden in @("mihomo.exe", "verge-mihomo.exe", "xray.exe", "v2ray.exe", "sing-box.exe")) {
        foreach ($Name in $EntryNames) {
            if ($Name.ToLowerInvariant().EndsWith($Forbidden)) {
                throw "许可证红线违规：发布包严禁包含第三方代理核心 $Name"
            }
        }
    }
    Write-Host "      Portable ZIP manifest audit OK ($($EntryNames.Count) entries)." -ForegroundColor Green
} finally {
    $AuditZip.Dispose()
}

# 同步更新解压目录（若旧便携版正在运行导致文件占用则友好跳过，不影响 zip 与 setup.exe 产出）
$Portable = Join-Path $ReleaseDir "netguard-windows-x64"
try {
    if (Test-Path $Portable) { Remove-Item -Recurse -Force $Portable -ErrorAction Stop }
    Copy-Item -Path $PortableStage -Destination $Portable -Recurse -Force -ErrorAction Stop
} catch {
    Write-Warning "release\netguard-windows-x64 正在被运行中的旧进程占用，已跳过覆盖该目录；请关闭旧进程后解压最新 $PortableZip。"
}
Remove-Item -Recurse -Force $PortableStage -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "Build complete!" -ForegroundColor Green
Get-ChildItem $ReleaseDir
