<#
.SYNOPSIS
    USTC 校园网 (wlt.ustc.edu.cn) 断网自动登录脚本
.DESCRIPTION
    定时检测外网 IPv4 连通性；一旦检测到断网或被校园网认证页劫持，自动向
    http://wlt.ustc.edu.cn/cgi-bin/ip 发送与点击“一键上网”完全一致的表单请求完成登录。
.PARAMETER Configure
    交互式配置网络通账号密码（使用当前 Windows 用户的 DPAPI 加密保存），并立即测试登录。
.PARAMETER Once
    仅执行一次登录（跳过联网检测或配合 -CheckFirst 使用）。
.PARAMETER CheckOnly
    仅检测当前外网连通性与网络通登录页状态，不执行登录。
.PARAMETER ConfigPath
    配置文件路径，默认为脚本同目录下的 config.json。
#>

[CmdletBinding()]
param(
    [switch]$Configure,
    [switch]$Once,
    [switch]$CheckOnly,
    [switch]$Status,
    [switch]$Foreground,
    [switch]$InstallAutostart,
    [switch]$UninstallAutostart,
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"

# Ensure UTF-8 console output when running interactively
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
}

$ScriptDir = if (-not [string]::IsNullOrEmpty($PSScriptRoot)) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $ScriptDir "config.json"
}
$LogPath = Join-Path $ScriptDir "wlt_auto_login.log"
$GbEncoding = [System.Text.Encoding]::GetEncoding("gb18030")
# "一键上网" 的 GB2312 URL 编码，与页面 charset=gb2312 表单提交完全一致
$OneClickButtonEncoded = "%D2%BB%BC%FC%C9%CF%CD%F8"

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR", "OK")]
        [string]$Level = "INFO",
        [int]$MaxLogSizeKB = 512
    )
    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$timestamp] [$Level] $Message"

    if (-not [Console]::IsOutputRedirected) {
        $color = switch ($Level) {
            "OK"    { "Green" }
            "WARN"  { "Yellow" }
            "ERROR" { "Red" }
            default { "Gray" }
        }
        Write-Host $line -ForegroundColor $color
    } else {
        Write-Output $line
    }

    try {
        if ((Test-Path $LogPath) -and ((Get-Item $LogPath).Length -gt ($MaxLogSizeKB * 1024))) {
            $backupPath = "$LogPath.old"
            Move-Item -Path $LogPath -Destination $backupPath -Force
        }
        Add-Content -Path $LogPath -Value $line -Encoding UTF8
    } catch {
        # Ignore logging errors so daemon stays alive
    }
}

function Get-DefaultConfig {
    return [ordered]@{
        username                    = ""
        password                    = ""
        password_encrypted          = ""
        mode                        = "oneclick"
        type                        = 0
        exp                         = 0
        wlt_url                     = "http://wlt.ustc.edu.cn/cgi-bin/ip"
        wlt_fallback_url            = "http://202.38.64.59/cgi-bin/ip"
        check_interval_seconds      = 15
        retry_interval_seconds      = 5
        auth_error_cooldown_seconds = 300
        http_timeout_ms             = 2500
        max_log_size_kb             = 512
        check_endpoints             = @(
            [ordered]@{
                url             = "http://connect.rom.miui.com/generate_204"
                expected_status = 204
            },
            [ordered]@{
                url             = "http://connectivitycheck.platform.hicloud.com/generate_204"
                expected_status = 204
            },
            [ordered]@{
                url               = "http://www.msftconnecttest.com/connecttest.txt"
                expected_status   = 200
                expected_contains = "Microsoft Connect Test"
            }
        )
    }
}

function Load-Config {
    param([string]$Path)

    $cfg = Get-DefaultConfig
    if (-not (Test-Path $Path)) {
        return $null
    }

    $raw = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($key in @($cfg.Keys)) {
        if ($null -ne $raw.PSObject.Properties[$key]) {
            $cfg[$key] = $raw.$key
        }
    }
    return $cfg
}

function Save-Config {
    param(
        [System.Collections.IDictionary]$Config,
        [string]$Path
    )
    $json = $Config | ConvertTo-Json -Depth 5
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $json, $utf8NoBom)
}

function Get-PlainPassword {
    param([System.Collections.IDictionary]$Config)

    if (-not [string]::IsNullOrEmpty($Config.password_encrypted)) {
        try {
            $secure = ConvertTo-SecureString $Config.password_encrypted
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
            try {
                return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
            } finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        } catch {
            throw "解密 password_encrypted 失败（可能是其他用户/电脑生成的配置），请重新运行配置脚本。"
        }
    }
    return [string]$Config.password
}

function Invoke-DirectHttp {
    <#
    .SYNOPSIS
        发起直连（绕过系统代理、禁止自动跳转、可选强制 IPv4）的 HTTP 请求。
    #>
    param(
        [string]$Url,
        [string]$Method = "GET",
        [string]$Body = $null,
        [string]$ContentType = "application/x-www-form-urlencoded",
        [int]$TimeoutMs = 5000,
        [switch]$ForceIPv4,
        [string]$HostHeader = $null,
        [System.Text.Encoding]$ResponseEncoding = [System.Text.Encoding]::UTF8
    )

    $uri = [System.Uri]$Url
    $targetUrl = $Url
    $effectiveHost = $HostHeader

    if ($ForceIPv4 -and ($uri.HostNameType -eq [System.UriHostNameType]::Dns)) {
        $addrs = [System.Net.Dns]::GetHostAddresses($uri.Host) | Where-Object {
            $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        }
        if (-not $addrs -or $addrs.Count -eq 0) {
            throw "未解析到 $($uri.Host) 的 IPv4 地址"
        }
        $ipv4 = $addrs[0].IPAddressToString
        $builder = New-Object System.UriBuilder($uri)
        $builder.Host = $ipv4
        $targetUrl = $builder.Uri.AbsoluteUri
        if ([string]::IsNullOrEmpty($effectiveHost)) {
            $effectiveHost = if ($uri.IsDefaultPort) { $uri.Host } else { "$($uri.Host):$($uri.Port)" }
        }
    }

    $req = [System.Net.HttpWebRequest]::Create($targetUrl)
    $req.Method = $Method
    $req.Timeout = $TimeoutMs
    $req.ReadWriteTimeout = $TimeoutMs
    $req.AllowAutoRedirect = $false
    $req.KeepAlive = $false
    # 明确绕过系统代理，确保连通性检测与 WLT 认证请求均直连校园网
    $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
    $req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) USTC-WLT-AutoLogin/1.0"
    if (-not [string]::IsNullOrEmpty($effectiveHost)) {
        $req.Host = $effectiveHost
    }

    if ($Method -eq "POST" -and $null -ne $Body) {
        $req.ContentType = $ContentType
        $postBytes = [System.Text.Encoding]::ASCII.GetBytes($Body)
        $req.ContentLength = $postBytes.Length
        $reqStream = $req.GetRequestStream()
        try {
            $reqStream.Write($postBytes, 0, $postBytes.Length)
        } finally {
            $reqStream.Dispose()
        }
    }

    $resp = $null
    try {
        $resp = [System.Net.HttpWebResponse]$req.GetResponse()
    } catch [System.Net.WebException] {
        if ($null -ne $_.Exception.Response) {
            $resp = [System.Net.HttpWebResponse]$_.Exception.Response
        } else {
            throw
        }
    }

    try {
        $statusCode = [int]$resp.StatusCode
        $ms = New-Object System.IO.MemoryStream
        $respStream = $resp.GetResponseStream()
        if ($null -ne $respStream) {
            try {
                $respStream.CopyTo($ms)
            } finally {
                $respStream.Dispose()
            }
        }
        $text = $ResponseEncoding.GetString($ms.ToArray())
        $ms.Dispose()
        return [pscustomobject]@{
            StatusCode = $statusCode
            Body       = $text
            Location   = $resp.Headers["Location"]
        }
    } finally {
        $resp.Close()
    }
}

function Test-InternetConnected {
    param([System.Collections.IDictionary]$Config)

    foreach ($ep in $Config.check_endpoints) {
        try {
            $res = Invoke-DirectHttp -Url $ep.url -Method "GET" -TimeoutMs $Config.http_timeout_ms -ForceIPv4
            $expectedStatus = [int]$ep.expected_status
            if ($res.StatusCode -eq $expectedStatus) {
                $expectedContains = $ep.expected_contains
                if (-not [string]::IsNullOrEmpty($expectedContains)) {
                    if ($res.Body -like "*$expectedContains*") {
                        return $true
                    }
                } else {
                    return $true
                }
            }
        } catch {
            # 当前探测点失败，尝试下一个探测点
        }
    }
    return $false
}

function Get-WltRequestTargets {
    param([System.Collections.IDictionary]$Config)

    $targets = @()
    if (-not [string]::IsNullOrWhiteSpace($Config.wlt_url)) {
        $targets += [pscustomobject]@{ Url = $Config.wlt_url; HostHeader = $null }
    }
    if (-not [string]::IsNullOrWhiteSpace($Config.wlt_fallback_url)) {
        $hostName = $null
        try {
            $hostName = ([System.Uri]$Config.wlt_url).Host
        } catch {
        }
        $targets += [pscustomobject]@{ Url = $Config.wlt_fallback_url; HostHeader = $hostName }
    }
    return $targets
}

function Get-WltCurrentIp {
    param([System.Collections.IDictionary]$Config)

    foreach ($t in (Get-WltRequestTargets -Config $Config)) {
        try {
            $dispUrl = "$($t.Url)?cmd=disp"
            $res = Invoke-DirectHttp -Url $dispUrl -Method "GET" -TimeoutMs $Config.http_timeout_ms -HostHeader $t.HostHeader -ResponseEncoding $GbEncoding
            if ($res.StatusCode -eq 200) {
                $m = [regex]::Match($res.Body, 'name\s*=\s*["'']?ip["'']?\s+value\s*=\s*["'']?([0-9\.]+)["'']?', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
                if ($m.Success) {
                    return [pscustomobject]@{
                        Ip         = $m.Groups[1].Value
                        TargetUrl  = $t.Url
                        HostHeader = $t.HostHeader
                    }
                }
                return [pscustomobject]@{
                    Ip         = ""
                    TargetUrl  = $t.Url
                    HostHeader = $t.HostHeader
                }
            }
        } catch {
            Write-Log "访问登录页 $($t.Url)?cmd=disp 失败: $($_.Exception.Message)" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        }
    }
    return $null
}

function Extract-WltMessage {
    param([string]$Html)
    if ([string]::IsNullOrWhiteSpace($Html)) { return "" }
    # 优先精准提取网络通页面中的“信息：...”提示（避免被前面的导航栏/权限表挤出截断范围）
    $infoMatch = [regex]::Match($Html, '信息[：:]\s*(?:<br\s*/?>\s*)?([^<\r\n]+)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($infoMatch.Success) {
        return $infoMatch.Groups[1].Value.Trim()
    }
    # 兜底：提取 <body> 中去掉 HTML 标签后的简短提示文本
    $bodyMatch = [regex]::Match($Html, '<body[^>]*>(.*?)</body>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Singleline)
    $snippet = if ($bodyMatch.Success) { $bodyMatch.Groups[1].Value } else { $Html }
    $plain = [regex]::Replace($snippet, '<script[^>]*>.*?</script>', '', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Singleline)
    $plain = [regex]::Replace($plain, '<[^>]+>', ' ')
    $plain = [regex]::Replace($plain, '\s+', ' ').Trim()
    if ($plain.Length -gt 200) {
        $plain = $plain.Substring(0, 200) + "..."
    }
    return $plain
}

function Invoke-WltLogin {
    param([System.Collections.IDictionary]$Config)

    $username = [string]$Config.username
    $password = Get-PlainPassword -Config $Config

    if ([string]::IsNullOrWhiteSpace($username) -or [string]::IsNullOrEmpty($password)) {
        return [pscustomobject]@{
            Success   = $false
            AuthError = $true
            Message   = "配置文件中用户名或密码为空，请先运行 setup_account.bat 完成配置。"
        }
    }

    $encUser = [System.Uri]::EscapeDataString($username)
    $encPass = [System.Uri]::EscapeDataString($password)

    # 先访问 ?cmd=disp 获取当前校园网 IP 及可用的网关地址
    $pageInfo = Get-WltCurrentIp -Config $Config
    if ($null -eq $pageInfo) {
        return [pscustomobject]@{
            Success   = $false
            AuthError = $false
            Message   = "无法连接到网络通登录页（请检查是否已连接校园网 ustcnet 或有线网）。"
        }
    }

    $ipPart = if (-not [string]::IsNullOrEmpty($pageInfo.Ip)) { "&ip=$([System.Uri]::EscapeDataString($pageInfo.Ip))" } else { "" }

    if ($Config.mode -eq "set") {
        $body = "cmd=set&url=URL$ipPart&name=$encUser&password=$encPass&type=$($Config.type)&exp=$($Config.exp)"
    } else {
        # 默认 oneclick 模式：完全模拟在 http://wlt.ustc.edu.cn/cgi-bin/ip?cmd=disp 页面点击“一键上网”按钮
        $body = "cmd=login&url=URL$ipPart&name=$encUser&password=$encPass&set=$OneClickButtonEncoded"
    }

    try {
        $res = Invoke-DirectHttp -Url $pageInfo.TargetUrl -Method "POST" -Body $body -TimeoutMs $Config.http_timeout_ms -HostHeader $pageInfo.HostHeader -ResponseEncoding $GbEncoding
    } catch {
        return [pscustomobject]@{
            Success   = $false
            AuthError = $false
            Message   = "提交登录请求失败: $($_.Exception.Message)"
        }
    }

    $msg = Extract-WltMessage -Html $res.Body

    # 识别明确的账号/密码错误，避免高频重试触发封禁
    if ($msg -match "密码错误|用户名不存在|输入的用户名为空|密码为空|账号已停用|欠费|无效用户|请重新登录") {
        # 注意：某些提示页可能带“请重新登录”链接，进一步确认是否确实未连通
        Start-Sleep -Seconds 1
        if (Test-InternetConnected -Config $Config) {
            return [pscustomobject]@{
                Success   = $true
                AuthError = $false
                Message   = "登录成功（IP: $($pageInfo.Ip)）。"
            }
        }
        return [pscustomobject]@{
            Success   = $false
            AuthError = $true
            Message   = "网络通返回错误: $msg"
        }
    }

    # 如果页面明确提示成功，或提交后外网探测立即通过，则判定成功
    if ($msg -match "网络设置成功|开通成功|已开通|succeed") {
        return [pscustomobject]@{
            Success   = $true
            AuthError = $false
            Message   = "一键上网成功（IP: $($pageInfo.Ip)）: $msg"
        }
    }

    Start-Sleep -Seconds 1
    if (Test-InternetConnected -Config $Config) {
        return [pscustomobject]@{
            Success   = $true
            AuthError = $false
            Message   = "一键上网成功（IP: $($pageInfo.Ip)），外网已恢复连通。"
        }
    }

    return [pscustomobject]@{
        Success   = $false
        AuthError = $false
        Message   = "已提交一键上网请求（HTTP $($res.StatusCode)），但外网尚未连通。返回信息: $msg"
    }
}

function Start-InteractiveConfigure {
    Write-Host "==============================================" -ForegroundColor Cyan
    Write-Host "   USTC 校园网 (wlt.ustc.edu.cn) 自动登录配置" -ForegroundColor Cyan
    Write-Host "==============================================" -ForegroundColor Cyan
    Write-Host ""

    $cfg = Load-Config -Path $ConfigPath
    if ($null -eq $cfg) {
        $cfg = Get-DefaultConfig
    }

    $defaultUserPrompt = if (-not [string]::IsNullOrWhiteSpace($cfg.username)) { " [当前: $($cfg.username)]" } else { "" }
    $inputUser = Read-Host "请输入网络通用户名（学号/GID号）$defaultUserPrompt"
    if (-not [string]::IsNullOrWhiteSpace($inputUser)) {
        $cfg.username = $inputUser.Trim()
    }

    $securePass = Read-Host "请输入网络通密码（输入时不会回显）" -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePass)
    $plainLen = 0
    try {
        $plainLen = ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)).Length
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }

    if ($plainLen -gt 0) {
        $cfg.password = ""
        $cfg.password_encrypted = ConvertFrom-SecureString $securePass
    }

    $intervalInput = Read-Host "请输入断网检测间隔（秒，默认 $($cfg.check_interval_seconds)）"
    if (-not [string]::IsNullOrWhiteSpace($intervalInput) -and ($intervalInput -as [int]) -ge 5) {
        $cfg.check_interval_seconds = [int]$intervalInput
    }

    Save-Config -Config $cfg -Path $ConfigPath
    Write-Host ""
    Write-Log "配置已保存至 $ConfigPath（密码已使用 Windows DPAPI 加密）。" -Level "OK" -MaxLogSizeKB $cfg.max_log_size_kb

    Write-Host ""
    Write-Log "正在测试一键上网登录..." -Level "INFO" -MaxLogSizeKB $cfg.max_log_size_kb
    $result = Invoke-WltLogin -Config $cfg
    if ($result.Success) {
        Write-Log $result.Message -Level "OK" -MaxLogSizeKB $cfg.max_log_size_kb
    } else {
        Write-Log $result.Message -Level "ERROR" -MaxLogSizeKB $cfg.max_log_size_kb
        exit 1
    }
}

function Get-DaemonProcesses {
    $list = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object {
        $_.ProcessId -ne $PID -and
        $_.CommandLine -like '*-File*wlt_auto_login.ps1*' -and
        $_.CommandLine -notmatch '-(Configure|Once|CheckOnly|Status|InstallAutostart|UninstallAutostart)\b'
    })
    return ,$list
}

function Stop-DaemonProcesses {
    $procs = @(Get-DaemonProcesses)
    foreach ($p in $procs) {
        try {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        } catch {
        }
    }
}

function Start-BackgroundDaemon {
    $vbsPath = Join-Path $ScriptDir "start_background.vbs"
    Start-Process -FilePath "wscript.exe" -ArgumentList "`"$vbsPath`"" -WorkingDirectory $ScriptDir
    for ($i = 0; $i -lt 16; $i++) {
        Start-Sleep -Milliseconds 500
        $procs = @(Get-DaemonProcesses)
        if ($procs.Count -gt 0) {
            return ,$procs
        }
    }
    return ,@()
}

function Invoke-InstallAutostart {
    if (-not (Test-Path $ConfigPath)) {
        Write-Host "未检测到 config.json，先为您打开账号配置向导..." -ForegroundColor Yellow
        Write-Host ""
        Start-InteractiveConfigure
    }

    $vbsPath = Join-Path $ScriptDir "start_background.vbs"
    $startupDir = [Environment]::GetFolderPath("Startup")
    $lnkPath = Join-Path $startupDir "USTC_WLT_AutoLogin.lnk"

    Write-Host "正在创建开机自启快捷方式（无需管理员权限）..." -ForegroundColor Cyan
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($lnkPath)
    $sc.TargetPath = "wscript.exe"
    $sc.Arguments = "`"$vbsPath`""
    $sc.WorkingDirectory = $ScriptDir
    $sc.Description = "USTC WLT Auto Login"
    $sc.Save()

    Write-Host "正在启动后台断网自动登录服务..." -ForegroundColor Cyan
    Stop-DaemonProcesses
    $procs = @(Start-BackgroundDaemon)
    if ($procs.Count -gt 0) {
        $pids = ($procs | ForEach-Object { $_.ProcessId }) -join ", "
        Write-Host "安装成功！后台服务已运行（PID: $pids），且已添加到登录自启。" -ForegroundColor Green
        Write-Host "自启快捷方式: $lnkPath" -ForegroundColor Gray
        Write-Host "日志文件: $LogPath" -ForegroundColor Gray
    } else {
        Write-Host "警告：未能检测到后台服务进程，请查看 $LogPath。" -ForegroundColor Red
        exit 1
    }
}

function Invoke-UninstallAutostart {
    $startupDir = [Environment]::GetFolderPath("Startup")
    $lnkPath = Join-Path $startupDir "USTC_WLT_AutoLogin.lnk"

    if (Test-Path $lnkPath) {
        Remove-Item -Path $lnkPath -Force
        Write-Host "已删除开机自启快捷方式: $lnkPath" -ForegroundColor Green
    }
    try {
        & schtasks.exe /Delete /TN "USTC_WLT_AutoLogin" /F 2>$null | Out-Null
    } catch {
    }

    Stop-DaemonProcesses
    Write-Host "已停止后台服务并完成卸载。" -ForegroundColor Green
}

function Show-Status {
    Write-Host "=== 后台服务运行状态 ===" -ForegroundColor Cyan
    $procs = @(Get-DaemonProcesses)
    if ($procs.Count -gt 0) {
        $pids = ($procs | ForEach-Object { $_.ProcessId }) -join ", "
        Write-Host "运行中（PID: $pids）" -ForegroundColor Green
    } else {
        Write-Host "未运行（请双击 start_background.vbs 或 install_autostart.bat 启动）" -ForegroundColor Red
    }

    $lnkPath = Join-Path ([Environment]::GetFolderPath("Startup")) "USTC_WLT_AutoLogin.lnk"
    Write-Host ("开机自启状态: " + $(if (Test-Path $lnkPath) { "已开启" } else { "未开启" })) -ForegroundColor Gray

    Write-Host ""
    Write-Host "=== 当前联网与网络通检测 ===" -ForegroundColor Cyan
    $cfg = Load-Config -Path $ConfigPath
    if ($null -eq $cfg) { $cfg = Get-DefaultConfig }
    Write-Host "当前配置检测间隔: $($cfg.check_interval_seconds) 秒" -ForegroundColor Gray
    $online = Test-InternetConnected -Config $cfg
    $page = Get-WltCurrentIp -Config $cfg
    Write-Host ("外网连通状态: " + $(if ($online) { "在线" } else { "已断开" })) -ForegroundColor $(if ($online) { "Green" } else { "Yellow" })
    if ($null -ne $page) {
        Write-Host "网络通页面可达: $($page.TargetUrl)?cmd=disp | 当前 IP: $($page.Ip)" -ForegroundColor Gray
    } else {
        Write-Host "网络通页面不可达（可能未接入校园网）" -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "=== 最近 15 条日志 ===" -ForegroundColor Cyan
    if (Test-Path $LogPath) {
        Get-Content -Path $LogPath -Tail 15 -Encoding UTF8
    } else {
        Write-Host "暂无日志文件" -ForegroundColor Gray
    }
}

# ==================== 主入口 ====================

if ($InstallAutostart) {
    Invoke-InstallAutostart
    exit 0
}

if ($UninstallAutostart) {
    Invoke-UninstallAutostart
    exit 0
}

if ($Status) {
    Show-Status
    exit 0
}

if ($Configure) {
    Start-InteractiveConfigure
    Write-Host ""
    Write-Host "正在启动后台断网自动登录服务..." -ForegroundColor Cyan
    Stop-DaemonProcesses
    $procs = @(Start-BackgroundDaemon)
    if ($procs.Count -gt 0) {
        $pids = ($procs | ForEach-Object { $_.ProcessId }) -join ", "
        Write-Host "后台监控服务已运行（PID: $pids），断网后将自动一键上网。" -ForegroundColor Green
    } else {
        Write-Host "警告：未能检测到后台服务进程，请查看 $LogPath。" -ForegroundColor Yellow
    }
    Write-Host "如需开机自动启动，请再双击运行 install_autostart.bat。" -ForegroundColor Gray
    exit 0
}

if ($Foreground) {
    Stop-DaemonProcesses
}

$Config = Load-Config -Path $ConfigPath
if ($null -eq $Config) {
    if ($CheckOnly) {
        $Config = Get-DefaultConfig
    } else {
        Write-Log "未找到配置文件 $ConfigPath，请先运行 setup_account.bat 配置账号密码。" -Level "ERROR"
        exit 1
    }
}

if ($CheckOnly) {
    $online = Test-InternetConnected -Config $Config
    $page = Get-WltCurrentIp -Config $Config
    Write-Log ("外网连通状态: " + $(if ($online) { "在线" } else { "已断开" })) -Level $(if ($online) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
    if ($null -ne $page) {
        Write-Log "网络通页面可达: $($page.TargetUrl)?cmd=disp | 当前 IP: $($page.Ip)" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
    } else {
        Write-Log "网络通页面不可达（可能未接入校园网）。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
    }
    exit $(if ($online) { 0 } else { 2 })
}

if ($Once) {
    Write-Log "执行单次一键上网登录..." -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
    $res = Invoke-WltLogin -Config $Config
    if ($res.Success) {
        Write-Log $res.Message -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
        exit 0
    } else {
        Write-Log $res.Message -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
        exit 1
    }
}

# 后台常驻模式：使用全局 Mutex 防止重复启动多个实例
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, "Local\USTC_WLT_AutoLogin_Singleton", [ref]$createdNew)
if (-not $createdNew) {
    Write-Log "检测到已有自动登录脚本实例在运行，本次启动自动退出。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
    exit 0
}

try {
    Write-Log "USTC 校园网断网自动登录服务已启动（PID: $PID，模式: $($Config.mode)，检测间隔: $($Config.check_interval_seconds)s）。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
    $wasOffline = $false
    $firstCheck = $true

    while ($true) {
        try {
            $online = Test-InternetConnected -Config $Config
            if ($firstCheck) {
                Write-Log ("初始联网状态检测: " + $(if ($online) { "外网在线" } else { "外网已断开，将立即尝试登录" })) -Level $(if ($online) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
                $firstCheck = $false
            }

            if ($online) {
                if ($wasOffline) {
                    Write-Log "外网连接已恢复正常。" -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
                    $wasOffline = $false
                }
                Start-Sleep -Seconds $Config.check_interval_seconds
            } else {
                if (-not $wasOffline) {
                    Write-Log "检测到外网已断开，正在自动点击[一键上网]登录..." -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
                    $wasOffline = $true
                }
                $res = Invoke-WltLogin -Config $Config
                if ($res.Success) {
                    Write-Log $res.Message -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
                    $wasOffline = $false
                    Start-Sleep -Seconds $Config.check_interval_seconds
                } elseif ($res.AuthError) {
                    Write-Log "$($res.Message) 将在 $($Config.auth_error_cooldown_seconds) 秒后重试。" -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
                    Start-Sleep -Seconds $Config.auth_error_cooldown_seconds
                } else {
                    Write-Log "$($res.Message) 将在 $($Config.retry_interval_seconds) 秒后重试。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
                    Start-Sleep -Seconds $Config.retry_interval_seconds
                }
            }
        } catch {
            Write-Log "监控循环发生异常: $($_.Exception.Message)，将在 $($Config.retry_interval_seconds) 秒后继续。" -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
            Start-Sleep -Seconds $Config.retry_interval_seconds
        }
    }
} finally {
    try {
        $mutex.ReleaseMutex()
    } catch {
    }
    $mutex.Dispose()
}
