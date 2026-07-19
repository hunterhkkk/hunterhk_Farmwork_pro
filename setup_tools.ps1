#!/usr/bin/env powershell
# HunterHK - 红队工具一键安装脚本
# 自动下载并安装所有红队工具到 modules/ 目录
#
# 用法: .\setup_tools.ps1
#
# 免责声明: 本脚本仅用于授权的安全测试环境

param(
    [switch]$Force,           # 强制重新下载
    [switch]$SkipExisting,    # 跳过已存在的工具
    [string]$ModulesDir = "modules"  # 工具安装目录
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# 颜色输出函数
function Write-Success { Write-Host "[+] $args" -ForegroundColor Green }
function Write-Warning2 { Write-Host "[!] $args" -ForegroundColor Yellow }
function Write-Error2 { Write-Host "[-] $args" -ForegroundColor Red }
function Write-Info { Write-Host "[*] $args" -ForegroundColor Cyan }

# 检查管理员权限
function Test-Admin {
    $currentUser = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $currentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# 下载文件函数
function Download-File {
    param(
        [string]$Url,
        [string]$OutputPath,
        [string]$Description
    )
    
    if ((Test-Path $OutputPath) -and $SkipExisting) {
        Write-Success "$Description 已存在，跳过"
        return $true
    }
    
    Write-Info "下载 $Description ..."
    try {
        $dir = Split-Path $OutputPath -Parent
        if (!(Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $Url -OutFile $OutputPath -UseBasicParsing
        Write-Success "$Description 下载完成"
        return $true
    }
    catch {
        Write-Error2 "$Description 下载失败: $_"
        return $false
    }
}

# 解压文件函数
function Expand-Archive2 {
    param(
        [string]$ArchivePath,
        [string]$DestinationPath
    )
    
    if (!(Test-Path $ArchivePath)) {
        Write-Error2 "归档文件不存在: $ArchivePath"
        return $false
    }
    
    Write-Info "解压 $ArchivePath ..."
    try {
        if ($ArchivePath -match '\.zip$') {
            Expand-Archive -Path $ArchivePath -DestinationPath $DestinationPath -Force
        }
        elseif ($ArchivePath -match '\.7z$') {
            # 需要 7-Zip
            if (Get-Command 7z -ErrorAction SilentlyContinue) {
                7z x $ArchivePath -o"$DestinationPath" -y
            }
            else {
                Write-Error2 "需要安装 7-Zip 来解压 .7z 文件"
                return $false
            }
        }
        Write-Success "解压完成: $DestinationPath"
        return $true
    }
    catch {
        Write-Error2 "解压失败: $_"
        return $false
    }
}

# ==========================================
# 主安装逻辑
# ==========================================

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║                                                          ║" -ForegroundColor Cyan
Write-Host "║    HunterHK - 红队工具一键安装脚本                       ║" -ForegroundColor Cyan
Write-Host "║                                                          ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

# 切换到脚本所在目录
$scriptDir = $PSScriptRoot
if (!$scriptDir) { $scriptDir = Get-Location }
Set-Location $scriptDir

Write-Info "工作目录: $scriptDir"
Write-Info "工具安装目录: $ModulesDir"
Write-Host ""

# 统计
$successCount = 0
$failCount = 0
$skipCount = 0

# ==========================================
# 1. CrackMapExec
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 CrackMapExec" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$cmeDir = "$ModulesDir/CrackMapExecWin"
$cmeExe = "$cmeDir/crackmapexec.exe"

if ((Test-Path $cmeExe) -and $SkipExisting) {
    Write-Success "CrackMapExec 已安装"
    $skipCount++
}
else {
    # 尝试从 GitHub releases 下载
    $cmeUrl = "https://github.com/Porchetta-Industries/CrackMapExec/releases/download/v5.4.0/crackmapexec-v5.4.0-win.zip"
    $cmeZip = "$env:TEMP/crackmapexec.zip"
    
    if (Download-File -Url $cmeUrl -OutputPath $cmeZip -Description "CrackMapExec") {
        if (Expand-Archive2 -ArchivePath $cmeZip -DestinationPath $cmeDir) {
            Write-Success "CrackMapExec 安装完成"
            $successCount++
        }
        else {
            $failCount++
        }
        Remove-Item $cmeZip -ErrorAction SilentlyContinue
    }
    else {
        Write-Warning2 "CrackMapExec 下载失败，尝试使用 pip 安装..."
        try {
            pip install crackmapexec
            Write-Success "CrackMapExec 通过 pip 安装完成"
            $successCount++
        }
        catch {
            Write-Error2 "CrackMapExec 安装失败"
            $failCount++
        }
    }
}

# ==========================================
# 2. Hashcat
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 Hashcat" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$hashcatDir = "$ModulesDir/hashcat"
$hashcatExe = "$hashcatDir/hashcat.exe"

if ((Test-Path $hashcatExe) -and $SkipExisting) {
    Write-Success "Hashcat 已安装"
    $skipCount++
}
else {
    $hashcatUrl = "https://hashcat.net/files/hashcat-7.1.2.7z"
    $hashcatArchive = "$env:TEMP/hashcat.7z"
    
    if (Download-File -Url $hashcatUrl -OutputPath $hashcatArchive -Description "Hashcat") {
        if (Expand-Archive2 -ArchivePath $hashcatArchive -DestinationPath $hashcatDir) {
            Write-Success "Hashcat 安装完成"
            $successCount++
        }
        else {
            $failCount++
        }
        Remove-Item $hashcatArchive -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 3. John the Ripper
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 John the Ripper" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$johnDir = "$ModulesDir/john-the-ripper"
$johnExe = "$johnDir/run/john.exe"

if ((Test-Path $johnExe) -and $SkipExisting) {
    Write-Success "John the Ripper 已安装"
    $skipCount++
}
else {
    Write-Warning2 "John the Ripper 需要从源码编译或使用第三方构建"
    Write-Info "请访问: https://github.com/openwall/john"
    Write-Info "或尝试: pip install john-the-ripper"
    $failCount++
}

# ==========================================
# 4. THC-Hydra
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 THC-Hydra" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$hydraDir = "$ModulesDir/thc-hydra"
$hydraExe = "$hydraDir/hydra.exe"

if ((Test-Path $hydraExe) -and $SkipExisting) {
    Write-Success "THC-Hydra 已安装"
    $skipCount++
}
else {
    Write-Warning2 "THC-Hydra 需要从源码编译"
    Write-Info "请访问: https://github.com/vanhauser-thc/thc-hydra"
    $failCount++
}

# ==========================================
# 5. Mimikatz
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 Mimikatz" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$mimiDir = "$ModulesDir/Mimikatz"
$mimiExe = "$mimiDir/mimikatz.exe"

if ((Test-Path $mimiExe) -and $SkipExisting) {
    Write-Success "Mimikatz 已安装"
    $skipCount++
}
else {
    $mimiUrl = "https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip"
    $mimiZip = "$env:TEMP/mimikatz.zip"
    
    if (Download-File -Url $mimiUrl -OutputPath $mimiZip -Description "Mimikatz") {
        $tempExtract = "$env:TEMP/mimikatz_extract"
        if (Expand-Archive2 -ArchivePath $mimiZip -DestinationPath $tempExtract) {
            # 找到 x64 目录
            $x64Dir = Get-ChildItem -Path $tempExtract -Recurse -Directory -Filter "x64" | Select-Object -First 1
            if ($x64Dir) {
                if (!(Test-Path $mimiDir)) {
                    New-Item -ItemType Directory -Path $mimiDir -Force | Out-Null
                }
                Copy-Item "$($x64Dir.FullName)/*" $mimiDir -Force
                Write-Success "Mimikatz 安装完成"
                $successCount++
            }
            else {
                Write-Error2 "未找到 x64 目录"
                $failCount++
            }
            Remove-Item $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            $failCount++
        }
        Remove-Item $mimiZip -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 6. JuicyPotato
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 JuicyPotato" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$jpDir = "$ModulesDir/JuicyPotato"
$jpExe = "$jpDir/JuicyPotato.exe"

if ((Test-Path $jpExe) -and $SkipExisting) {
    Write-Success "JuicyPotato 已安装"
    $skipCount++
}
else {
    $jpUrl = "https://github.com/ohpe/juicy-potato/releases/download/v0.1/JuicyPotato.exe"
    
    if (Download-File -Url $jpUrl -OutputPath $jpExe -Description "JuicyPotato") {
        Write-Success "JuicyPotato 安装完成"
        $successCount++
    }
    else {
        $failCount++
    }
}

# ==========================================
# 7. Invoke-Obfuscation
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 Invoke-Obfuscation" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$invokeDir = "$ModulesDir/Invoke-Obfuscation"
$invokeScript = "$invokeDir/Invoke-Obfuscation-master/Invoke-Obfuscation.ps1"

if ((Test-Path $invokeScript) -and $SkipExisting) {
    Write-Success "Invoke-Obfuscation 已安装"
    $skipCount++
}
else {
    $invokeUrl = "https://github.com/danielbohannon/Invoke-Obfuscation/archive/refs/heads/master.zip"
    $invokeZip = "$env:TEMP/invoke-obfuscation.zip"
    
    if (Download-File -Url $invokeUrl -OutputPath $invokeZip -Description "Invoke-Obfuscation") {
        if (Expand-Archive2 -ArchivePath $invokeZip -DestinationPath $invokeDir) {
            Write-Success "Invoke-Obfuscation 安装完成"
            $successCount++
        }
        else {
            $failCount++
        }
        Remove-Item $invokeZip -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 8. LuckyStrike
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 LuckyStrike" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$luckyDir = "$ModulesDir/luckystrike"
$luckyScript = "$luckyDir/luckystrike.ps1"

if ((Test-Path $luckyScript) -and $SkipExisting) {
    Write-Success "LuckyStrike 已安装"
    $skipCount++
}
else {
    $luckyUrl = "https://github.com/curi0usJack/luckystrike/archive/refs/heads/master.zip"
    $luckyZip = "$env:TEMP/luckystrike.zip"
    
    if (Download-File -Url $luckyUrl -OutputPath $luckyZip -Description "LuckyStrike") {
        $tempExtract = "$env:TEMP/luckystrike_extract"
        if (Expand-Archive2 -ArchivePath $luckyZip -DestinationPath $tempExtract) {
            if (!(Test-Path $luckyDir)) {
                New-Item -ItemType Directory -Path $luckyDir -Force | Out-Null
            }
            Copy-Item "$tempExtract/luckystrike-master/*" $luckyDir -Recurse -Force
            Write-Success "LuckyStrike 安装完成"
            $successCount++
            Remove-Item $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            $failCount++
        }
        Remove-Item $luckyZip -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 9. PowerShell Suite (PowerSploit)
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 PowerShell Suite" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$psDir = "$ModulesDir/powershellexploit/PowerShell-Suite"

if ((Test-Path "$psDir/PowerSploit.psd1") -and $SkipExisting) {
    Write-Success "PowerShell Suite 已安装"
    $skipCount++
}
else {
    $psUrl = "https://github.com/PowerShellMafia/PowerSploit/archive/refs/heads/master.zip"
    $psZip = "$env:TEMP/powersploit.zip"
    
    if (Download-File -Url $psUrl -OutputPath $psZip -Description "PowerShell Suite") {
        $tempExtract = "$env:TEMP/powersploit_extract"
        if (Expand-Archive2 -ArchivePath $psZip -DestinationPath $tempExtract) {
            if (!(Test-Path $psDir)) {
                New-Item -ItemType Directory -Path $psDir -Force | Out-Null
            }
            Copy-Item "$tempExtract/PowerSploit-master/*" $psDir -Recurse -Force
            Write-Success "PowerShell Suite 安装完成"
            $successCount++
            Remove-Item $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            $failCount++
        }
        Remove-Item $psZip -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 10. RedTeam PowerShell Scripts
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 RedTeam PowerShell Scripts" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$rtDir = "$ModulesDir/powershellexploit/RedTeamPowershellScripts"

if ((Test-Path "$rtDir/README.md") -and $SkipExisting) {
    Write-Success "RedTeam PowerShell Scripts 已安装"
    $skipCount++
}
else {
    $rtUrl = "https://github.com/PowerShellEmpire/PowerTools/archive/refs/heads/master.zip"
    $rtZip = "$env:TEMP/powertools.zip"
    
    if (Download-File -Url $rtUrl -OutputPath $rtZip -Description "RedTeam PowerShell Scripts") {
        $tempExtract = "$env:TEMP/powertools_extract"
        if (Expand-Archive2 -ArchivePath $rtZip -DestinationPath $tempExtract) {
            if (!(Test-Path $rtDir)) {
                New-Item -ItemType Directory -Path $rtDir -Force | Out-Null
            }
            Copy-Item "$tempExtract/PowerTools-master/*" $rtDir -Recurse -Force
            Write-Success "RedTeam PowerShell Scripts 安装完成"
            $successCount++
            Remove-Item $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            $failCount++
        }
        Remove-Item $rtZip -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 11. Netcat
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 Netcat" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$ncDir = "$ModulesDir/netcat"
$ncExe = "$ncDir/nc64.exe"

if ((Test-Path $ncExe) -and $SkipExisting) {
    Write-Success "Netcat 已安装"
    $skipCount++
}
else {
    $ncUrl = "https://eternallybored.org/misc/netcat/netcat-win32-1.12.zip"
    $ncZip = "$env:TEMP/netcat.zip"
    
    if (Download-File -Url $ncUrl -OutputPath $ncZip -Description "Netcat") {
        $tempExtract = "$env:TEMP/netcat_extract"
        if (Expand-Archive2 -ArchivePath $ncZip -DestinationPath $tempExtract) {
            if (!(Test-Path $ncDir)) {
                New-Item -ItemType Directory -Path $ncDir -Force | Out-Null
            }
            # 复制 nc64.exe
            $nc64 = Get-ChildItem -Path $tempExtract -Recurse -Filter "nc64.exe" | Select-Object -First 1
            if ($nc64) {
                Copy-Item $nc64.FullName $ncDir -Force
                Write-Success "Netcat 安装完成"
                $successCount++
            }
            else {
                Write-Error2 "未找到 nc64.exe"
                $failCount++
            }
            Remove-Item $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            $failCount++
        }
        Remove-Item $ncZip -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 12. Aircrack-ng
# ==========================================
Write-Host "`n========================================" -ForegroundColor Yellow
Write-Host "安装 Aircrack-ng" -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Yellow

$airDir = "$ModulesDir/aircrack-ng/bin"
$airExe = "$airDir/aircrack-ng.exe"

if ((Test-Path $airExe) -and $SkipExisting) {
    Write-Success "Aircrack-ng 已安装"
    $skipCount++
}
else {
    $airUrl = "https://download.aircrack-ng.org/aircrack-ng-1.7-win.zip"
    $airZip = "$env:TEMP/aircrack-ng.zip"
    
    if (Download-File -Url $airUrl -OutputPath $airZip -Description "Aircrack-ng") {
        $tempExtract = "$env:TEMP/aircrack_extract"
        if (Expand-Archive2 -ArchivePath $airZip -DestinationPath $tempExtract) {
            if (!(Test-Path $airDir)) {
                New-Item -ItemType Directory -Path $airDir -Force | Out-Null
            }
            # 复制 bin 目录内容
            $binDir = Get-ChildItem -Path $tempExtract -Recurse -Directory -Filter "bin" | Select-Object -First 1
            if ($binDir) {
                Copy-Item "$($binDir.FullName)/*" $airDir -Recurse -Force
                Write-Success "Aircrack-ng 安装完成"
                $successCount++
            }
            else {
                Write-Error2 "未找到 bin 目录"
                $failCount++
            }
            Remove-Item $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            $failCount++
        }
        Remove-Item $airZip -ErrorAction SilentlyContinue
    }
    else {
        $failCount++
    }
}

# ==========================================
# 安装总结
# ==========================================
Write-Host "`n"
Write-Host "╔══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║                    安装完成总结                          ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""
Write-Success "成功安装: $successCount 个工具"
if ($skipCount -gt 0) {
    Write-Warning2 "跳过 (已存在): $skipCount 个工具"
}
if ($failCount -gt 0) {
    Write-Error2 "安装失败: $failCount 个工具"
}

Write-Host ""
Write-Info "提示:"
Write-Info "  - 运行 HunterHK GUI: python main.py gui"
Write-Info "  - 运行 HunterHK CLI: python main.py cli"
Write-Info "  - 重新运行此脚本可安装缺失的工具: .\setup_tools.ps1"
Write-Info "  - 强制重新下载: .\setup_tools.ps1 -Force"
Write-Host ""

# 返回退出码
if ($failCount -gt 0) {
    exit 1
}
else {
    exit 0
}
