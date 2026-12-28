<#
.SYNOPSIS
    USTC 校园网 (wlt.ustc.edu.cn) 断网自动登录脚本
.DESCRIPTION
    定时检测外网 IPv4 连通性；一旦检测到断网或被校园网认证页劫持，在通过多维校园网环境
    与目标页面真实性校验后，自动向 http://wlt.ustc.edu.cn/cgi-bin/ip 发送与点击「一键上网」
    完全一致的表单请求完成登录。

    安全提示：由于 USTC 网络通服务器 (wlt.ustc.edu.cn / 202.38.64.59) 目前仅开放 HTTP 80 端口
    （TCP 443 未开放），登录凭据在局域网/校园网链路上仍以 HTTP 明文 POST 传输。本脚本通过
    校园网 HTTPS 锚点强校验（严格 OS 证书验证）、目标 IP 固定、登录页结构与校内客户端 IP 段
    校验来防止在酒店/机场/公共 Wi-Fi 等非校园网环境下误发凭据，但这不等价于端到端 HTTPS。
.PARAMETER Configure
    交互式配置网络通账号密码（使用当前 Windows 用户的 DPAPI 加密保存），并立即测试登录。
.PARAMETER Once
    仅执行一次登录。
.PARAMETER CheckOnly
    仅检测当前外网连通性、校园网环境与网络通登录页状态，不执行登录。
.PARAMETER Status
    查看后台进程、开机自启状态、当前联网状态与最近日志。
.PARAMETER Foreground
    停止旧后台进程后在前台运行（实时打印日志，Ctrl+C 退出）。
.PARAMETER InstallAutostart
    安装当前用户登录开机自启（无需管理员权限）并启动后台守护进程。
.PARAMETER UninstallAutostart
    停止后台守护进程并卸载开机自启。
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

# Enable TLS 1.2 (and TLS 1.3 when supported by .NET/OS) for strict HTTPS verification
try {
    $tlsProtocols = [System.Net.SecurityProtocolType]::Tls12
    if ([System.Enum]::IsDefined([System.Net.SecurityProtocolType], 12288)) {
        $tlsProtocols = $tlsProtocols -bor [System.Net.SecurityProtocolType](12288)
    }
    [System.Net.ServicePointManager]::SecurityProtocol = $tlsProtocols
} catch {
}

$ScriptPathRaw = if (-not [string]::IsNullOrEmpty($MyInvocation.MyCommand.Path)) {
    $MyInvocation.MyCommand.Path
} else {
    Join-Path $PSScriptRoot "wlt_auto_login.ps1"
}
$CanonicalScriptPath = [System.IO.Path]::GetFullPath($ScriptPathRaw)
$ScriptDir = Split-Path -Parent $CanonicalScriptPath
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $ScriptDir "config.json"
}
$LogPath = Join-Path $ScriptDir "wlt_auto_login.log"
$PidFilePath = Join-Path $ScriptDir ".wlt_daemon.pid"
$GbEncoding = [System.Text.Encoding]::GetEncoding("gb18030")
# "一键上网" 的 GB2312 URL 编码，与页面 charset=gb2312 表单提交完全一致
$OneClickButtonEncoded = "%D2%BB%BC%FC%C9%CF%CD%F8"

function Get-PathHashHex {
    param([string]$InputPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($InputPath.ToLowerInvariant())
        $hash = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hash) -replace '-', '').Substring(0, 16)
    } finally {
        $sha.Dispose()
    }
}

$InstanceHash = Get-PathHashHex -InputPath $CanonicalScriptPath
$DaemonMutexName = "Local\USTC_WLT_AutoLogin_$InstanceHash"
$LogMutexName = "Local\USTC_WLT_Log_$InstanceHash"

# Sensitive strings registered in memory for log redaction
$script:SensitiveSecrets = @()

function Set-LogRedactionSecrets {
    param([string[]]$Secrets)
    $clean = @()
    foreach ($s in $Secrets) {
        if (-not [string]::IsNullOrEmpty($s) -and $s.Length -ge 3) {
            $clean += $s
        }
    }
    $script:SensitiveSecrets = $clean
}

function Protect-LogText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $out = $Text
    foreach ($sec in $script:SensitiveSecrets) {
        $out = $out.Replace($sec, "***")
    }
    # Redact potential session tokens or cookie values like rn=...
    $out = [regex]::Replace($out, '(?i)\b(rn|password|passwd|pwd|token|cookie)\s*=\s*[^\s;&"'']+', '$1=***')
    # Redact USTC username pattern in server HTML like "用户xxx拥有的权限"
    $out = [regex]::Replace($out, '用户[^\s<]{1,40}拥有的权限', '用户***拥有的权限')
    return $out
}

function Format-MaskedIp {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return "unknown" }
    $parts = $Ip.Split('.')
    if ($parts.Length -eq 4) {
        return "$($parts[0]).$($parts[1]).$($parts[2]).*"
    }
    return "masked"
}

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR", "OK")]
        [string]$Level = "INFO",
        [int]$MaxLogSizeKB = 512
    )
    if ($MaxLogSizeKB -lt 64) { $MaxLogSizeKB = 64 }
    $safeMsg = Protect-LogText -Text $Message
    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$timestamp] [$Level] $safeMsg"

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

    $logMutex = $null
    $acquired = $false
    try {
        $logMutex = New-Object System.Threading.Mutex($false, $LogMutexName)
        try {
            $acquired = $logMutex.WaitOne(1000, $false)
        } catch [System.Threading.AbandonedMutexException] {
            $acquired = $true
        }

        if ((Test-Path $LogPath) -and ((Get-Item $LogPath).Length -gt ($MaxLogSizeKB * 1024))) {
            $backupPath = "$LogPath.old"
            try {
                Move-Item -Path $LogPath -Destination $backupPath -Force
            } catch {
                # If backup file is locked, truncate instead of letting log grow unbounded
                try {
                    [System.IO.File]::WriteAllText($LogPath, "", (New-Object System.Text.UTF8Encoding($false)))
                } catch {
                }
            }
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::AppendAllText($LogPath, ($line + [Environment]::NewLine), $utf8NoBom)
    } catch {
        # Ignore logging errors so daemon stays alive
    } finally {
        if ($acquired -and $null -ne $logMutex) {
            try { $logMutex.ReleaseMutex() } catch {}
        }
        if ($null -ne $logMutex) {
            try { $logMutex.Dispose() } catch {}
        }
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
        allowed_wlt_hosts           = @("wlt.ustc.edu.cn")
        allowed_wlt_ips             = @("202.38.64.59")
        allowed_client_cidrs        = @(
            "202.38.64.0/19",
            "114.214.160.0/19",
            "114.214.192.0/18",
            "210.45.64.0/20",
            "210.45.112.0/20",
            "222.195.64.0/19",
            "211.86.144.0/20",
            "202.141.160.0/20",
            "202.141.176.0/20",
            "121.255.0.0/16",
            "210.72.22.0/24"
        )
        require_campus_anchor       = $true
        campus_tls_anchors          = @(
            [ordered]@{
                host        = "zczx.ustc.edu.cn"
                fallback_ip = "202.38.64.246"
                port        = 443
            },
            [ordered]@{
                host        = "mirrors.ustc.edu.cn"
                fallback_ip = "202.38.95.110"
                port        = 443
            }
        )
        allowed_gateway_ips         = @()
        allowed_wifi_ssids          = @()
        check_interval_seconds      = 15
        retry_interval_seconds      = 5
        max_retry_interval_seconds  = 120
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
                url            = "http://www.msftconnecttest.com/connecttest.txt"
                expected_status = 200
                expected_exact = "Microsoft Connect Test"
            }
        )
    }
}

function Get-ObjProp {
    param(
        $Obj,
        [string]$Name,
        $Default = $null
    )
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $Default
    }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function ConvertTo-ClampedInt {
    param(
        $Value,
        [int]$Default,
        [int]$Min,
        [int]$Max,
        [string]$Name,
        [System.Collections.ArrayList]$Warnings
    )
    $parsed = 0
    if ($null -eq $Value -or -not [int]::TryParse([string]$Value, [ref]$parsed)) {
        [void]$Warnings.Add("配置项 $Name 无效，已回退默认值 $Default")
        return $Default
    }
    if ($parsed -lt $Min) {
        [void]$Warnings.Add("配置项 $Name=$parsed 小于下限 $Min，已修正为 $Min")
        return $Min
    }
    if ($parsed -gt $Max) {
        [void]$Warnings.Add("配置项 $Name=$parsed 大于上限 $Max，已修正为 $Max")
        return $Max
    }
    return $parsed
}

function Test-ValidHttpUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    $u = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$u)) { return $false }
    return ($u.Scheme -eq "http" -or $u.Scheme -eq "https")
}

function Normalize-Config {
    param([System.Collections.IDictionary]$Config)

    $defaults = Get-DefaultConfig
    $warnings = New-Object System.Collections.ArrayList

    $modeStr = ([string]$Config.mode).Trim().ToLowerInvariant()
    if ($modeStr -notin @("oneclick", "set")) {
        [void]$warnings.Add("配置项 mode='$modeStr' 无效，已回退为 'oneclick'")
        $Config.mode = "oneclick"
    } else {
        $Config.mode = $modeStr
    }

    $Config.type = ConvertTo-ClampedInt -Value $Config.type -Default 0 -Min 0 -Max 20 -Name "type" -Warnings $warnings
    $Config.exp = ConvertTo-ClampedInt -Value $Config.exp -Default 0 -Min 0 -Max 86400 -Name "exp" -Warnings $warnings
    $Config.check_interval_seconds = ConvertTo-ClampedInt -Value $Config.check_interval_seconds -Default 15 -Min 5 -Max 3600 -Name "check_interval_seconds" -Warnings $warnings
    $Config.retry_interval_seconds = ConvertTo-ClampedInt -Value $Config.retry_interval_seconds -Default 5 -Min 5 -Max 600 -Name "retry_interval_seconds" -Warnings $warnings
    $Config.max_retry_interval_seconds = ConvertTo-ClampedInt -Value $Config.max_retry_interval_seconds -Default 120 -Min $Config.retry_interval_seconds -Max 1800 -Name "max_retry_interval_seconds" -Warnings $warnings
    $Config.auth_error_cooldown_seconds = ConvertTo-ClampedInt -Value $Config.auth_error_cooldown_seconds -Default 300 -Min 60 -Max 86400 -Name "auth_error_cooldown_seconds" -Warnings $warnings
    $Config.http_timeout_ms = ConvertTo-ClampedInt -Value $Config.http_timeout_ms -Default 2500 -Min 1000 -Max 15000 -Name "http_timeout_ms" -Warnings $warnings
    $Config.max_log_size_kb = ConvertTo-ClampedInt -Value $Config.max_log_size_kb -Default 512 -Min 64 -Max 10240 -Name "max_log_size_kb" -Warnings $warnings

    if (-not (Test-ValidHttpUrl -Url ([string]$Config.wlt_url))) {
        [void]$warnings.Add("配置项 wlt_url 无效，已回退默认值")
        $Config.wlt_url = $defaults.wlt_url
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$Config.wlt_fallback_url) -and -not (Test-ValidHttpUrl -Url ([string]$Config.wlt_fallback_url))) {
        [void]$warnings.Add("配置项 wlt_fallback_url 无效，已回退默认值")
        $Config.wlt_fallback_url = $defaults.wlt_fallback_url
    }

    $Config.allowed_wlt_hosts = @($Config.allowed_wlt_hosts | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($Config.allowed_wlt_hosts.Count -eq 0) { $Config.allowed_wlt_hosts = $defaults.allowed_wlt_hosts }

    $Config.allowed_wlt_ips = @($Config.allowed_wlt_ips | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($Config.allowed_wlt_ips.Count -eq 0) { $Config.allowed_wlt_ips = $defaults.allowed_wlt_ips }

    $Config.allowed_client_cidrs = @($Config.allowed_client_cidrs | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($Config.allowed_client_cidrs.Count -eq 0) { $Config.allowed_client_cidrs = $defaults.allowed_client_cidrs }

    $Config.campus_tls_anchors = @($Config.campus_tls_anchors | Where-Object { $null -ne $_ })
    if ($Config.campus_tls_anchors.Count -eq 0) { $Config.campus_tls_anchors = $defaults.campus_tls_anchors }

    $Config.allowed_gateway_ips = @($Config.allowed_gateway_ips | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $Config.allowed_wifi_ssids = @($Config.allowed_wifi_ssids | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })

    $validEps = @($Config.check_endpoints | Where-Object {
        $u = [string](Get-ObjProp -Obj $_ -Name "url" -Default "")
        Test-ValidHttpUrl -Url $u
    })
    if ($validEps.Count -eq 0) {
        [void]$warnings.Add("配置项 check_endpoints 为空或全部无效，已回退默认探测点")
        $Config.check_endpoints = $defaults.check_endpoints
    } else {
        $Config.check_endpoints = $validEps
    }

    $Config.require_campus_anchor = [bool]$Config.require_campus_anchor

    foreach ($w in $warnings) {
        Write-Log $w -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
    }
    return $Config
}

function Load-Config {
    param([string]$Path)

    $cfg = Get-DefaultConfig
    if (-not (Test-Path $Path)) {
        return $null
    }

    try {
        $raw = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        throw "配置文件 $Path JSON 格式解析失败: $($_.Exception.Message)"
    }
    if ($null -eq $raw) {
        throw "配置文件 $Path 内容为空。"
    }

    foreach ($key in @($cfg.Keys)) {
        if ($null -ne $raw.PSObject.Properties[$key]) {
            $cfg[$key] = $raw.$key
        }
    }

    $cfg = Normalize-Config -Config $cfg

    # Register sensitive fields for log redaction
    $secrets = @([string]$cfg.username, [string]$cfg.password, [string]$cfg.password_encrypted)
    Set-LogRedactionSecrets -Secrets $secrets

    if (-not [string]::IsNullOrEmpty([string]$cfg.password) -and [string]::IsNullOrEmpty([string]$cfg.password_encrypted)) {
        Write-Log "安全提示：config.json 正在使用明文 password，建议运行 setup_account.bat 改用 DPAPI 加密保存。" -Level "WARN" -MaxLogSizeKB $cfg.max_log_size_kb
    }

    return $cfg
}

function Set-RestrictiveFileAcl {
    param([string]$FilePath)
    try {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        # Disable inheritance and remove inherited rules
        $acl.SetAccessRuleProtection($true, $false)
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $systemSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $adminSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)

        foreach ($sid in @($currentUser, $systemSid, $adminSid)) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $sid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $acl.AddAccessRule($rule)
        }
        Set-Acl -Path $FilePath -AclObject $acl
    } catch {
        # Best effort: do not fail config save if ACL adjustment is denied
    }
}

function Save-Config {
    param(
        [System.Collections.IDictionary]$Config,
        [string]$Path
    )
    $parentDir = Split-Path -Parent $Path
    if (-not [string]::IsNullOrEmpty($parentDir) -and -not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    $json = $Config | ConvertTo-Json -Depth 6
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tmpPath = "$Path.$PID.$([guid]::NewGuid().ToString('N').Substring(0,8)).tmp"

    try {
        # Write to temp file and flush before atomic replace
        $bytes = $utf8NoBom.GetBytes($json)
        $fs = New-Object System.IO.FileStream($tmpPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }

        Set-RestrictiveFileAcl -FilePath $tmpPath

        if (Test-Path $Path) {
            [System.IO.File]::Replace($tmpPath, $Path, $null)
        } else {
            [System.IO.File]::Move($tmpPath, $Path)
        }
        Set-RestrictiveFileAcl -FilePath $Path
    } finally {
        if (Test-Path $tmpPath) {
            Remove-Item -Path $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-PlainPassword {
    param([System.Collections.IDictionary]$Config)

    if (-not [string]::IsNullOrEmpty([string]$Config.password_encrypted)) {
        try {
            $secure = ConvertTo-SecureString ([string]$Config.password_encrypted)
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
            try {
                $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                Set-LogRedactionSecrets -Secrets @([string]$Config.username, $plain, [string]$Config.password_encrypted)
                return $plain
            } finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        } catch {
            throw "解密 password_encrypted 失败（可能是其他用户/电脑生成的配置），请重新运行配置脚本。"
        }
    }
    return [string]$Config.password
}

function ConvertTo-UInt32IPv4 {
    param([string]$IpString)
    $ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($IpString, [ref]$ipObj)) { return $null }
    if ($ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $null }
    $b = $ipObj.GetAddressBytes()
    return ([uint64]$b[0] * 16777216) + ([uint64]$b[1] * 65536) + ([uint64]$b[2] * 256) + [uint64]$b[3]
}

function Test-IPv4InCidr {
    param(
        [string]$IpString,
        [string]$Cidr
    )
    $parts = $Cidr.Split('/')
    if ($parts.Length -ne 2) { return $false }
    $prefix = 0
    if (-not [int]::TryParse($parts[1], [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 32) { return $false }
    $ipVal = ConvertTo-UInt32IPv4 -IpString $IpString
    $netVal = ConvertTo-UInt32IPv4 -IpString $parts[0]
    if ($null -eq $ipVal -or $null -eq $netVal) { return $false }
    if ($prefix -eq 0) { return $true }
    $shift = 32 - $prefix
    $mask = (([uint64]4294967295) -shl $shift) -band ([uint64]4294967295)
    return (($ipVal -band $mask) -eq ($netVal -band $mask))
}

function Test-IPv4InCidrList {
    param(
        [string]$IpString,
        [string[]]$CidrList
    )
    foreach ($cidr in $CidrList) {
        if (Test-IPv4InCidr -IpString $IpString -Cidr $cidr) {
            return $true
        }
    }
    return $false
}

function Test-IsPublicIPv4 {
    param([string]$IpString)
    $nonPublic = @(
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4"
    )
    if ($null -eq (ConvertTo-UInt32IPv4 -IpString $IpString)) { return $false }
    return -not (Test-IPv4InCidrList -IpString $IpString -CidrList $nonPublic)
}

function Resolve-IPv4WithTimeout {
    param(
        [string]$HostName,
        [int]$TimeoutMs = 2500
    )
    $parsedIp = $null
    if ([System.Net.IPAddress]::TryParse($HostName, [ref]$parsedIp)) {
        if ($parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            return @($parsedIp.IPAddressToString)
        }
        return @()
    }
    try {
        $task = [System.Net.Dns]::GetHostAddressesAsync($HostName)
        if (-not $task.Wait($TimeoutMs)) {
            return @()
        }
        $ips = @($task.Result | Where-Object {
            $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        } | ForEach-Object { $_.IPAddressToString })
        return $ips
    } catch {
        return @()
    }
}

function Invoke-DirectHttp {
    <#
    .SYNOPSIS
        发起直连（绕过系统代理、禁止自动跳转、支持超时 DNS 解析与强制 IPv4）的 HTTP/HTTPS 请求。
        HTTPS 始终使用操作系统默认严格证书校验，禁止忽略证书错误。
    #>
    param(
        [string]$Url,
        [string]$Method = "GET",
        [string]$Body = $null,
        [string]$ContentType = "application/x-www-form-urlencoded",
        [int]$TimeoutMs = 2500,
        [switch]$ForceIPv4,
        [switch]$RequirePublicIPv4,
        [string]$PinnedIPv4 = $null,
        [string]$HostHeader = $null,
        [System.Text.Encoding]$ResponseEncoding = [System.Text.Encoding]::UTF8
    )

    $uri = [System.Uri]$Url
    $targetUrl = $Url
    $effectiveHost = $HostHeader
    $resolvedIp = $null

    if (-not [string]::IsNullOrEmpty($PinnedIPv4)) {
        $resolvedIp = $PinnedIPv4
        if ($uri.Scheme -eq "http") {
            $builder = New-Object System.UriBuilder($uri)
            $builder.Host = $PinnedIPv4
            $targetUrl = $builder.Uri.AbsoluteUri
            if ([string]::IsNullOrEmpty($effectiveHost)) {
                $effectiveHost = if ($uri.IsDefaultPort) { $uri.Host } else { "$($uri.Host):$($uri.Port)" }
            }
        }
    } elseif ($ForceIPv4 -and ($uri.HostNameType -eq [System.UriHostNameType]::Dns)) {
        $addrs = @(Resolve-IPv4WithTimeout -HostName $uri.Host -TimeoutMs $TimeoutMs)
        if ($addrs.Count -eq 0) {
            throw "未在 ${TimeoutMs}ms 内解析到 $($uri.Host) 的 IPv4 地址"
        }
        $resolvedIp = $addrs[0]
        if ($RequirePublicIPv4 -and -not (Test-IsPublicIPv4 -IpString $resolvedIp)) {
            throw "探测目标 $($uri.Host) 解析到非公网 IPv4（疑似被劫持）"
        }
        if ($uri.Scheme -eq "http") {
            $builder = New-Object System.UriBuilder($uri)
            $builder.Host = $resolvedIp
            $targetUrl = $builder.Uri.AbsoluteUri
            if ([string]::IsNullOrEmpty($effectiveHost)) {
                $effectiveHost = if ($uri.IsDefaultPort) { $uri.Host } else { "$($uri.Host):$($uri.Port)" }
            }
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
    $req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) USTC-WLT-AutoLogin/2.0"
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
            try { $req.Abort() } catch {}
            throw
        }
    } catch {
        try { $req.Abort() } catch {}
        throw
    }

    $ms = $null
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
        return [pscustomobject]@{
            StatusCode = $statusCode
            Body       = $text
            BodyLength = $ms.Length
            Location   = $resp.Headers["Location"]
            Server     = $resp.Headers["Server"]
            ResolvedIp = $resolvedIp
        }
    } finally {
        if ($null -ne $ms) { $ms.Dispose() }
        if ($null -ne $resp) { $resp.Close() }
    }
}

function Test-InternetConnected {
    param([System.Collections.IDictionary]$Config)

    foreach ($ep in @($Config.check_endpoints)) {
        try {
            $epUrl = [string](Get-ObjProp -Obj $ep -Name "url" -Default "")
            if ([string]::IsNullOrWhiteSpace($epUrl)) { continue }

            $res = Invoke-DirectHttp -Url $epUrl -Method "GET" -TimeoutMs $Config.http_timeout_ms -ForceIPv4 -RequirePublicIPv4
            $expectedStatus = [int](Get-ObjProp -Obj $ep -Name "expected_status" -Default 204)
            if ($res.StatusCode -ne $expectedStatus) {
                continue
            }

            if ($expectedStatus -eq 204) {
                if ($res.BodyLength -eq 0) { return $true }
                continue
            }

            $expectedExact = [string](Get-ObjProp -Obj $ep -Name "expected_exact" -Default "")
            $expectedContains = [string](Get-ObjProp -Obj $ep -Name "expected_contains" -Default "")
            if (-not [string]::IsNullOrEmpty($expectedExact)) {
                if ($res.Body.Trim() -eq $expectedExact) { return $true }
            } elseif (-not [string]::IsNullOrEmpty($expectedContains)) {
                if ($res.Body.Trim() -eq $expectedContains -or ($res.BodyLength -le 256 -and $res.Body -like "*$expectedContains*")) {
                    return $true
                }
            } else {
                return $true
            }
        } catch {
            # 当前探测点失败，尝试下一个探测点
        }
    }
    return $false
}

function Test-StrictTlsAnchor {
    <#
    .SYNOPSIS
        通过直连 IPv4 + 严格 OS X.509 证书链与主机名校验（SNI）验证指定 USTC 校内 HTTPS 锚点是否真实可达。
        绝不忽略任何证书错误。
    #>
    param(
        [string]$AnchorHost,
        [string]$FallbackIp,
        [int]$Port = 443,
        [string[]]$AllowedCidrs,
        [int]$TimeoutMs = 2500
    )

    $candidateIps = New-Object System.Collections.ArrayList
    $dnsIps = @(Resolve-IPv4WithTimeout -HostName $AnchorHost -TimeoutMs $TimeoutMs)
    foreach ($ip in $dnsIps) {
        if ($AllowedCidrs.Count -eq 0 -or (Test-IPv4InCidrList -IpString $ip -CidrList $AllowedCidrs)) {
            if (-not $candidateIps.Contains($ip)) { [void]$candidateIps.Add($ip) }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($FallbackIp)) {
        if ($AllowedCidrs.Count -eq 0 -or (Test-IPv4InCidrList -IpString $FallbackIp -CidrList $AllowedCidrs)) {
            if (-not $candidateIps.Contains($FallbackIp)) { [void]$candidateIps.Add($FallbackIp) }
        }
    }

    foreach ($ipStr in $candidateIps) {
        $tcp = $null
        $ssl = $null
        try {
            $ipObj = [System.Net.IPAddress]::Parse($ipStr)
            $tcp = New-Object System.Net.Sockets.TcpClient
            $ar = $tcp.BeginConnect($ipObj, $Port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false) -or -not $tcp.Connected) {
                continue
            }
            $tcp.EndConnect($ar)
            $tcp.ReceiveTimeout = $TimeoutMs
            $tcp.SendTimeout = $TimeoutMs

            # Strict OS certificate & hostname validation: ONLY SslPolicyErrors::None is accepted
            $cb = [System.Net.Security.RemoteCertificateValidationCallback]{
                param($sender, $cert, $chain, $sslPolicyErrors)
                return ($sslPolicyErrors -eq [System.Net.Security.SslPolicyErrors]::None)
            }
            $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
            $ssl.ReadTimeout = $TimeoutMs
            $ssl.WriteTimeout = $TimeoutMs
            $ssl.AuthenticateAsClient($AnchorHost)
            if ($ssl.IsAuthenticated) {
                return [pscustomobject]@{
                    Passed   = $true
                    Anchor   = $AnchorHost
                    Ip       = $ipStr
                    Protocol = $ssl.SslProtocol.ToString()
                }
            }
        } catch {
            # Continue to next candidate IP
        } finally {
            if ($null -ne $ssl) { try { $ssl.Dispose() } catch {} }
            if ($null -ne $tcp) { try { $tcp.Close() } catch {} }
        }
    }

    return [pscustomobject]@{
        Passed   = $false
        Anchor   = $AnchorHost
        Ip       = ""
        Protocol = ""
    }
}

function Test-OptionalLocalNetworkPins {
    param([System.Collections.IDictionary]$Config)

    $allowedGws = @($Config.allowed_gateway_ips)
    if ($allowedGws.Count -gt 0) {
        $currentGws = @()
        try {
            $currentGws = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | ForEach-Object { $_.NextHop } | Where-Object { $_ -and $_ -ne "0.0.0.0" })
        } catch {
        }
        $gwMatched = $false
        foreach ($g in $currentGws) {
            if ($allowedGws -contains $g) { $gwMatched = $true; break }
        }
        if (-not $gwMatched) {
            return [pscustomobject]@{ Passed = $false; Reason = "当前默认网关不在 allowed_gateway_ips 白名单内" }
        }
    }

    $allowedSsids = @($Config.allowed_wifi_ssids)
    if ($allowedSsids.Count -gt 0) {
        $currentSsid = ""
        try {
            $wlanOut = & netsh.exe wlan show interfaces 2>$null
            foreach ($line in $wlanOut) {
                if ($line -match '^\s*SSID\s*:\s*(.+)$') {
                    $currentSsid = $Matches[1].Trim()
                    break
                }
            }
        } catch {
        }
        if ([string]::IsNullOrEmpty($currentSsid) -or ($allowedSsids -notcontains $currentSsid)) {
            return [pscustomobject]@{ Passed = $false; Reason = "当前 Wi-Fi SSID 不在 allowed_wifi_ssids 白名单内" }
        }
    }

    return [pscustomobject]@{ Passed = $true; Reason = "" }
}

function Test-CampusNetworkEnvironment {
    <#
    .SYNOPSIS
        验证当前是否处于真实 USTC 校园网环境（支持有线、无线、宿舍路由器、系统代理与 DNS 异常场景）。
    #>
    param([System.Collections.IDictionary]$Config)

    $pinCheck = Test-OptionalLocalNetworkPins -Config $Config
    if (-not $pinCheck.Passed) {
        return [pscustomobject]@{
            IsCampus = $false
            Reason   = $pinCheck.Reason
        }
    }

    if (-not $Config.require_campus_anchor) {
        return [pscustomobject]@{
            IsCampus = $true
            Reason   = "已按配置跳过校园网 TLS 锚点校验"
        }
    }

    foreach ($anchor in @($Config.campus_tls_anchors)) {
        $aHost = [string](Get-ObjProp -Obj $anchor -Name "host" -Default "")
        $aFallbackIp = [string](Get-ObjProp -Obj $anchor -Name "fallback_ip" -Default "")
        $aPort = [int](Get-ObjProp -Obj $anchor -Name "port" -Default 443)
        if ([string]::IsNullOrWhiteSpace($aHost)) { continue }

        $res = Test-StrictTlsAnchor -AnchorHost $aHost -FallbackIp $aFallbackIp -Port $aPort -AllowedCidrs @($Config.allowed_client_cidrs) -TimeoutMs $Config.http_timeout_ms
        if ($res.Passed) {
            return [pscustomobject]@{
                IsCampus = $true
                Reason   = "校园网 HTTPS 锚点校验通过（$($res.Anchor), $($res.Protocol)）"
            }
        }
    }

    return [pscustomobject]@{
        IsCampus = $false
        Reason   = "未能通过任何 USTC 校内 HTTPS 锚点证书校验（可能不在校园网环境，例如酒店/机场/公共 Wi-Fi/热点或本地网络未就绪）"
    }
}

function Get-VerifiedWltTargets {
    param([System.Collections.IDictionary]$Config)

    $targets = New-Object System.Collections.ArrayList
    $allowedIps = @($Config.allowed_wlt_ips)
    $allowedHosts = @($Config.allowed_wlt_hosts | ForEach-Object { $_.ToLowerInvariant() })

    if (-not [string]::IsNullOrWhiteSpace([string]$Config.wlt_url)) {
        $u = [System.Uri]$Config.wlt_url
        $uHostLower = $u.Host.ToLowerInvariant()
        if ($u.HostNameType -eq [System.UriHostNameType]::Dns) {
            if ($allowedHosts -contains $uHostLower) {
                $dnsIps = @(Resolve-IPv4WithTimeout -HostName $u.Host -TimeoutMs $Config.http_timeout_ms)
                $hijacked = @($dnsIps | Where-Object { $allowedIps -notcontains $_ })
                $validIps = @($dnsIps | Where-Object { $allowedIps -contains $_ })
                if ($hijacked.Count -gt 0) {
                    Write-Log "安全拦截：$($u.Host) DNS 解析返回非预期 IP（疑似 DNS 劫持或非校园网），已拒绝连接该解析结果。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
                }
                if ($validIps.Count -gt 0) {
                    [void]$targets.Add([pscustomobject]@{
                        Url        = $Config.wlt_url
                        PinnedIPv4 = $validIps[0]
                        HostHeader = if ($u.IsDefaultPort) { $u.Host } else { "$($u.Host):$($u.Port)" }
                    })
                }
            } else {
                Write-Log "安全拦截：wlt_url 主机 $($u.Host) 不在 allowed_wlt_hosts 白名单内。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
            }
        } else {
            if ($allowedIps -contains $u.Host) {
                [void]$targets.Add([pscustomobject]@{
                    Url        = $Config.wlt_url
                    PinnedIPv4 = $u.Host
                    HostHeader = $null
                })
            } else {
                Write-Log "安全拦截：wlt_url IP $($u.Host) 不在 allowed_wlt_ips 白名单内。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
            }
        }
    }

    # 仅当主地址未产出可用目标且回退 IP 位于白名单中时，追加回退地址（兼容 DNS 异常场景）
    if (-not [string]::IsNullOrWhiteSpace([string]$Config.wlt_fallback_url)) {
        $fu = [System.Uri]$Config.wlt_fallback_url
        if ($allowedIps -contains $fu.Host) {
            $alreadyHas = $false
            foreach ($existing in $targets) {
                if ($existing.PinnedIPv4 -eq $fu.Host) { $alreadyHas = $true; break }
            }
            if (-not $alreadyHas) {
                $hostName = $null
                try {
                    $primaryUri = [System.Uri]$Config.wlt_url
                    if ($primaryUri.HostNameType -eq [System.UriHostNameType]::Dns) {
                        $hostName = if ($primaryUri.IsDefaultPort) { $primaryUri.Host } else { "$($primaryUri.Host):$($primaryUri.Port)" }
                    }
                } catch {
                }
                [void]$targets.Add([pscustomobject]@{
                    Url        = $Config.wlt_fallback_url
                    PinnedIPv4 = $fu.Host
                    HostHeader = $hostName
                })
            }
        } else {
            Write-Log "安全拦截：wlt_fallback_url IP 不在 allowed_wlt_ips 白名单内，已忽略。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        }
    }

    return $targets.ToArray()
}

function Test-WltLoginPageValid {
    <#
    .SYNOPSIS
        严格校验网络通登录页结构与客户端 IP 段，未通过校验时禁止提交凭据。
    #>
    param(
        [string]$Html,
        [System.Collections.IDictionary]$Config
    )

    if ([string]::IsNullOrWhiteSpace($Html)) {
        return [pscustomobject]@{ Valid = $false; Ip = ""; Reason = "页面内容为空" }
    }

    # 1. 提取隐藏字段 ip（兼容 name/value 属性顺序变化）
    $ipMatch = [regex]::Match($Html, '<input\b[^>]*\bname\s*=\s*["'']?ip["'']?[^>]*\bvalue\s*=\s*["'']?([0-9\.]+)["'']?[^>]*>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $ipMatch.Success) {
        $ipMatch = [regex]::Match($Html, '<input\b[^>]*\bvalue\s*=\s*["'']?([0-9\.]+)["'']?[^>]*\bname\s*=\s*["'']?ip["'']?[^>]*>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    if (-not $ipMatch.Success) {
        return [pscustomobject]@{ Valid = $false; Ip = ""; Reason = "未在页面中找到网络通隐藏字段 ip" }
    }
    $clientIp = $ipMatch.Groups[1].Value
    if ($null -eq (ConvertTo-UInt32IPv4 -IpString $clientIp)) {
        return [pscustomobject]@{ Valid = $false; Ip = ""; Reason = "页面中的 ip 字段不是合法 IPv4 地址" }
    }

    # 2. 校验提取到的客户端 IP 属于 USTC 校园网 IP 段
    if (-not (Test-IPv4InCidrList -IpString $clientIp -CidrList @($Config.allowed_client_cidrs))) {
        return [pscustomobject]@{ Valid = $false; Ip = $clientIp; Reason = "页面返回的客户端 IP ($(Format-MaskedIp $clientIp)) 不属于 USTC 校园网网段" }
    }

    # 3. 校验网络通表单核心结构（form action/method、cmd=login、name/password 字段、一键上网按钮及 USTC 页面特征）
    $hasForm = [regex]::IsMatch($Html, '<form\b[^>]*\baction\s*=\s*["'']?/cgi-bin/ip["'']?[^>]*\bmethod\s*=\s*["'']?post["'']?', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $hasCmdLogin = [regex]::IsMatch($Html, '<input\b[^>]*\bname\s*=\s*["'']?cmd["'']?[^>]*\bvalue\s*=\s*["'']?login["'']?', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $hasUserInput = [regex]::IsMatch($Html, '<input\b[^>]*\bname\s*=\s*["'']?name["'']?', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $hasPassInput = [regex]::IsMatch($Html, '<input\b[^>]*\bname\s*=\s*["'']?password["'']?', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $hasOneClickBtn = [regex]::IsMatch($Html, '<input\b[^>]*\bname\s*=\s*["'']?set["'']?[^>]*\bvalue\s*=\s*["'']?一键上网["'']?', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $hasUstcIdentity = ([regex]::IsMatch($Html, '<title>\s*网络通\s*</title>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) -and
                       ([regex]::IsMatch($Html, '中国科学技术大学校园网|nic@ustc\.edu\.cn'))

    if (-not ($hasForm -and $hasCmdLogin -and $hasUserInput -and $hasPassInput -and $hasOneClickBtn -and $hasUstcIdentity)) {
        return [pscustomobject]@{
            Valid  = $false
            Ip     = $clientIp
            Reason = "页面缺少 USTC 网络通登录表单完整特征（form=$hasForm, cmd=$hasCmdLogin, user=$hasUserInput, pass=$hasPassInput, oneclick=$hasOneClickBtn, id=$hasUstcIdentity）"
        }
    }

    return [pscustomobject]@{
        Valid  = $true
        Ip     = $clientIp
        Reason = "通过网络通页面真实性校验"
    }
}

function Get-WltCurrentIp {
    param([System.Collections.IDictionary]$Config)

    $targets = @(Get-VerifiedWltTargets -Config $Config)
    if ($targets.Count -eq 0) {
        Write-Log "没有通过白名单校验的网络通登录目标，已中止访问。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        return $null
    }

    foreach ($t in $targets) {
        try {
            $dispUrl = "$($t.Url)?cmd=disp"
            $res = Invoke-DirectHttp -Url $dispUrl -Method "GET" -TimeoutMs $Config.http_timeout_ms -PinnedIPv4 $t.PinnedIPv4 -HostHeader $t.HostHeader -ResponseEncoding $GbEncoding
            if ($res.StatusCode -ne 200) {
                Write-Log "登录页 $($t.Url)?cmd=disp 返回非预期状态码 HTTP $($res.StatusCode)，已拒绝继续。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
                continue
            }

            $check = Test-WltLoginPageValid -Html $res.Body -Config $Config
            if (-not $check.Valid) {
                Write-Log "安全拦截：登录页真实性校验未通过（$($check.Reason)），拒绝提交凭据。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
                continue
            }

            return [pscustomobject]@{
                Ip         = $check.Ip
                TargetUrl  = $t.Url
                PinnedIPv4 = $t.PinnedIPv4
                HostHeader = $t.HostHeader
            }
        } catch {
            Write-Log "访问登录页 $($t.Url)?cmd=disp 失败: $($_.Exception.Message)" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        }
    }
    return $null
}

function Extract-WltMessage {
    <#
    .SYNOPSIS
        仅提取网络通“信息：...”短提示，绝不将整段原始 HTML 正文（可能含用户名/Cookie）写入日志。
    #>
    param([string]$Html)
    if ([string]::IsNullOrWhiteSpace($Html)) { return "" }
    $infoMatch = [regex]::Match($Html, '信息[：:]\s*(?:<br\s*/?>\s*)?([^<\r\n]{1,120})', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($infoMatch.Success) {
        return (Protect-LogText -Text $infoMatch.Groups[1].Value.Trim())
    }
    return "(未包含标准信息字段)"
}

function Invoke-WltLogin {
    param([System.Collections.IDictionary]$Config)

    $username = [string]$Config.username
    $password = Get-PlainPassword -Config $Config

    if ([string]::IsNullOrWhiteSpace($username) -or [string]::IsNullOrEmpty($password)) {
        return [pscustomobject]@{
            Success        = $false
            AuthError      = $true
            CampusBlocked  = $false
            Message        = "配置文件中用户名或密码为空，请先运行 setup_account.bat 完成配置。"
        }
    }

    # 第一层防线：确认当前处于真实 USTC 校园网环境（防酒店/机场/公共 Wi-Fi/热点误发凭据）
    $campusCheck = Test-CampusNetworkEnvironment -Config $Config
    if (-not $campusCheck.IsCampus) {
        return [pscustomobject]@{
            Success        = $false
            AuthError      = $false
            CampusBlocked  = $true
            Message        = "安全拦截：$($campusCheck.Reason)，已禁止提交校园网凭据。"
        }
    }

    # 第二、三层防线：目标 IP 白名单 + 登录页真实性与校内 IP 段校验
    $pageInfo = Get-WltCurrentIp -Config $Config
    if ($null -eq $pageInfo) {
        return [pscustomobject]@{
            Success        = $false
            AuthError      = $false
            CampusBlocked  = $true
            Message        = "未通过网络通登录页真实性校验或页面不可达，已禁止提交凭据。"
        }
    }

    $encUser = [System.Uri]::EscapeDataString($username)
    $encPass = [System.Uri]::EscapeDataString($password)
    $ipPart = "&ip=$([System.Uri]::EscapeDataString($pageInfo.Ip))"

    if ($Config.mode -eq "set") {
        $body = "cmd=set&url=URL$ipPart&name=$encUser&password=$encPass&type=$($Config.type)&exp=$($Config.exp)"
    } else {
        # 默认 oneclick 模式：模拟在 http://wlt.ustc.edu.cn/cgi-bin/ip?cmd=disp 页面点击「一键上网」按钮
        $body = "cmd=login&url=URL$ipPart&name=$encUser&password=$encPass&set=$OneClickButtonEncoded"
    }

    try {
        $res = Invoke-DirectHttp -Url $pageInfo.TargetUrl -Method "POST" -Body $body -TimeoutMs $Config.http_timeout_ms -PinnedIPv4 $pageInfo.PinnedIPv4 -HostHeader $pageInfo.HostHeader -ResponseEncoding $GbEncoding
    } catch {
        return [pscustomobject]@{
            Success        = $false
            AuthError      = $false
            CampusBlocked  = $false
            Message        = "提交登录请求失败: $($_.Exception.Message)"
        }
    }

    $msg = Extract-WltMessage -Html $res.Body
    $maskedIp = Format-MaskedIp -Ip $pageInfo.Ip

    # 明确识别账号/密码错误，绝不被“已在线”覆盖，并触发长冷却防止高频请求
    if ($msg -match "密码错误|用户名不存在|输入的用户名为空|密码为空|账号已停用|欠费|无效用户|认证失败|密码不正确") {
        return [pscustomobject]@{
            Success        = $false
            AuthError      = $true
            CampusBlocked  = $false
            Message        = "网络通认证失败: $msg"
        }
    }

    # 服务端明确返回成功提示时，仍确认一次外网连通性并准确回报
    if ($msg -match "网络设置成功|开通成功|已开通|succeed") {
        Start-Sleep -Milliseconds 800
        $verifiedOnline = Test-InternetConnected -Config $Config
        if ($verifiedOnline) {
            return [pscustomobject]@{
                Success        = $true
                AuthError      = $false
                CampusBlocked  = $false
                Message        = "一键上网成功（IP: $maskedIp，外网探测已确认连通）: $msg"
            }
        }
        return [pscustomobject]@{
            Success        = $true
            AuthError      = $false
            CampusBlocked  = $false
            Message        = "网络通返回成功（IP: $maskedIp，外网生效中）: $msg"
        }
    }

    Start-Sleep -Seconds 1
    if (Test-InternetConnected -Config $Config) {
        return [pscustomobject]@{
            Success        = $true
            AuthError      = $false
            CampusBlocked  = $false
            Message        = "一键上网后外网已恢复连通（IP: $maskedIp，返回: $msg）。"
        }
    }

    return [pscustomobject]@{
        Success        = $false
        AuthError      = $false
        CampusBlocked  = $false
        Message        = "已提交一键上网请求（HTTP $($res.StatusCode)），但外网尚未连通。返回信息: $msg"
    }
}

function Start-InteractiveConfigure {
    Write-Host "==============================================" -ForegroundColor Cyan
    Write-Host "   USTC 校园网 (wlt.ustc.edu.cn) 自动登录配置" -ForegroundColor Cyan
    Write-Host "==============================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "[安全提示] USTC 网络通服务器目前仅开放 HTTP(80) 端口，不支持 HTTPS。" -ForegroundColor Yellow
    Write-Host "  - 本脚本使用 Windows DPAPI 在本地加密保存密码，并设置了严格的校园网环境与目标校验。" -ForegroundColor Yellow
    Write-Host "  - 但登录瞬间凭据在局域网链路仍为明文 HTTP，请仅在可信的校园网环境中使用。" -ForegroundColor Yellow
    Write-Host ""

    $cfg = Load-Config -Path $ConfigPath
    if ($null -eq $cfg) {
        $cfg = Get-DefaultConfig
    }

    $defaultUserPrompt = if (-not [string]::IsNullOrWhiteSpace([string]$cfg.username)) { " [当前已配置，直接回车保持不变]" } else { "" }
    $inputUser = Read-Host "请输入网络通用户名（学号/GID号）$defaultUserPrompt"
    if (-not [string]::IsNullOrWhiteSpace($inputUser)) {
        $cfg.username = $inputUser.Trim()
    }

    $securePass = Read-Host "请输入网络通密码（输入时不会回显，直接回车保持不变）" -AsSecureString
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

    $intervalInput = Read-Host "请输入断网检测间隔（秒，5-3600，默认 $($cfg.check_interval_seconds)）"
    if (-not [string]::IsNullOrWhiteSpace($intervalInput)) {
        $parsedInt = 0
        if ([int]::TryParse($intervalInput.Trim(), [ref]$parsedInt) -and $parsedInt -ge 5 -and $parsedInt -le 3600) {
            $cfg.check_interval_seconds = $parsedInt
        } else {
            Write-Host "输入不在 5-3600 范围内，保持原值 $($cfg.check_interval_seconds) 秒。" -ForegroundColor Yellow
        }
    }

    $cfg = Normalize-Config -Config $cfg
    Set-LogRedactionSecrets -Secrets @([string]$cfg.username, [string]$cfg.password_encrypted)
    Save-Config -Config $cfg -Path $ConfigPath
    Write-Host ""
    Write-Log "配置已原子保存至 $ConfigPath（密码已使用 Windows DPAPI 加密，已收紧文件权限）。" -Level "OK" -MaxLogSizeKB $cfg.max_log_size_kb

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

function Get-ScriptPathFromCommandLine {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $m = [regex]::Match($CommandLine, '(?i)(?:^|\s)-File\s+(?:"([^"]+)"|''([^'']+)''|(\S+))')
    if (-not $m.Success) { return $null }
    $rawPath = if ($m.Groups[1].Success) { $m.Groups[1].Value } elseif ($m.Groups[2].Success) { $m.Groups[2].Value } else { $m.Groups[3].Value }
    try {
        return [System.IO.Path]::GetFullPath($rawPath)
    } catch {
        return $null
    }
}

function Test-CommandLineMatchesThisDaemon {
    param(
        [string]$CommandLine,
        [string]$TargetScriptPath = $CanonicalScriptPath
    )
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $false }
    if ($CommandLine -match '(?i)(?:^|\s)-(Configure|Once|CheckOnly|Status|InstallAutostart|UninstallAutostart)\b') {
        return $false
    }
    $cmdScriptPath = Get-ScriptPathFromCommandLine -CommandLine $CommandLine
    if ([string]::IsNullOrEmpty($cmdScriptPath)) { return $false }
    return [string]::Equals($cmdScriptPath, $TargetScriptPath, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-DaemonProcesses {
    # 严禁使用 return ,$list（否则调用方 @(Get-DaemonProcesses) 会产生嵌套数组导致 0/2 进程时 Count 恒为 1）
    $matches = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object {
        $_.ProcessId -ne $PID -and (Test-CommandLineMatchesThisDaemon -CommandLine $_.CommandLine -TargetScriptPath $CanonicalScriptPath)
    })
    return $matches
}

function Write-DaemonPidFile {
    try {
        $meta = [ordered]@{
            pid         = $PID
            script_path = $CanonicalScriptPath
            started_at  = (Get-Date).ToString("o")
        }
        $json = $meta | ConvertTo-Json -Depth 3
        [System.IO.File]::WriteAllText($PidFilePath, $json, (New-Object System.Text.UTF8Encoding($false)))
    } catch {
    }
}

function Remove-DaemonPidFile {
    try {
        if (Test-Path $PidFilePath) {
            $raw = Get-Content -Path $PidFilePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($null -eq $raw -or $raw.pid -eq $PID) {
                Remove-Item -Path $PidFilePath -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        Remove-Item -Path $PidFilePath -Force -ErrorAction SilentlyContinue
    }
}

function Stop-DaemonProcesses {
    $procs = @(Get-DaemonProcesses)
    foreach ($p in $procs) {
        try {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        } catch {
        }
    }
    if (Test-Path $PidFilePath) {
        Remove-Item -Path $PidFilePath -Force -ErrorAction SilentlyContinue
    }
}

function Start-BackgroundDaemon {
    $vbsPath = Join-Path $ScriptDir "start_background.vbs"
    Start-Process -FilePath "wscript.exe" -ArgumentList "`"$vbsPath`"" -WorkingDirectory $ScriptDir
    for ($i = 0; $i -lt 16; $i++) {
        Start-Sleep -Milliseconds 500
        $procs = @(Get-DaemonProcesses)
        if ($procs.Count -gt 0) {
            return $procs
        }
    }
    return @()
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
    try {
        $sc = $ws.CreateShortcut($lnkPath)
        $sc.TargetPath = "wscript.exe"
        $sc.Arguments = "`"$vbsPath`""
        $sc.WorkingDirectory = $ScriptDir
        $sc.Description = "USTC WLT Auto Login"
        $sc.Save()
    } finally {
        try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($ws) } catch {}
    }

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

function Get-LocalNetworkFingerprint {
    try {
        $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
            $_.IPAddress -ne "127.0.0.1" -and $_.IPAddress -notlike "169.254.*"
        } | Sort-Object InterfaceAlias, IPAddress | ForEach-Object { "$($_.InterfaceAlias)=$($_.IPAddress)" })
        return ($ips -join ";")
    } catch {
        return ""
    }
}

function Wait-Interruptible {
    <#
    .SYNOPSIS
        可感知睡眠唤醒与网卡 IP 切换的分段休眠函数，避免休眠后或网络切换后长时间卡在退避等待中。
    #>
    param(
        [int]$Seconds,
        [string]$BaselineFingerprint
    )
    if ($Seconds -le 0) { return $false }
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $remainingMs = [int]([Math]::Min(2000, ($deadline - (Get-Date)).TotalMilliseconds))
        if ($remainingMs -le 0) { break }
        $before = Get-Date
        Start-Sleep -Milliseconds $remainingMs
        $elapsedSec = ((Get-Date) - $before).TotalSeconds
        # 检测到系统睡眠唤醒（单次 2s 休眠实际耗时超过 10s）
        if ($elapsedSec -gt 10) {
            return $true
        }
        # 检测到本地网卡 IPv4 状态发生变化（如 Wi-Fi 切换/重连）
        $nowFp = Get-LocalNetworkFingerprint
        if ($nowFp -ne $BaselineFingerprint) {
            return $true
        }
    }
    return $false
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
    Write-Host "=== 当前联网与校园网环境检测 ===" -ForegroundColor Cyan
    $cfg = $null
    try {
        $cfg = Load-Config -Path $ConfigPath
    } catch {
        Write-Host "配置文件读取异常: $($_.Exception.Message)" -ForegroundColor Red
    }
    if ($null -eq $cfg) { $cfg = Get-DefaultConfig }

    Write-Host "当前配置检测间隔: $($cfg.check_interval_seconds) 秒（退避上限: $($cfg.max_retry_interval_seconds) 秒）" -ForegroundColor Gray
    $online = Test-InternetConnected -Config $cfg
    Write-Host ("外网连通状态: " + $(if ($online) { "在线" } else { "已断开" })) -ForegroundColor $(if ($online) { "Green" } else { "Yellow" })

    $campus = Test-CampusNetworkEnvironment -Config $cfg
    Write-Host ("校园网环境校验: " + $(if ($campus.IsCampus) { "通过 - $($campus.Reason)" } else { "未通过 - $($campus.Reason)" })) -ForegroundColor $(if ($campus.IsCampus) { "Green" } else { "Yellow" })

    if ($campus.IsCampus) {
        $page = Get-WltCurrentIp -Config $cfg
        if ($null -ne $page) {
            Write-Host "网络通登录页校验通过: $($page.TargetUrl)?cmd=disp | 当前 IP: $(Format-MaskedIp $page.Ip)" -ForegroundColor Gray
        } else {
            Write-Host "网络通登录页不可达或未通过真实性校验" -ForegroundColor Yellow
        }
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

$Config = $null
try {
    $Config = Load-Config -Path $ConfigPath
} catch {
    Write-Log $_.Exception.Message -Level "ERROR"
    exit 1
}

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
    $campus = Test-CampusNetworkEnvironment -Config $Config
    Write-Log ("外网连通状态: " + $(if ($online) { "在线" } else { "已断开" })) -Level $(if ($online) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
    Write-Log ("校园网环境校验: " + $(if ($campus.IsCampus) { "通过 - $($campus.Reason)" } else { "未通过 - $($campus.Reason)" })) -Level $(if ($campus.IsCampus) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
    if ($campus.IsCampus) {
        $page = Get-WltCurrentIp -Config $Config
        if ($null -ne $page) {
            Write-Log "网络通登录页校验通过: $($page.TargetUrl)?cmd=disp | 当前 IP: $(Format-MaskedIp $page.Ip)" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
        } else {
            Write-Log "网络通登录页不可达或未通过真实性校验。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        }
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

# 后台常驻模式：按脚本规范路径隔离的单实例 Mutex，支持从异常终止遗留的 AbandonedMutex 安全恢复
$mutex = New-Object System.Threading.Mutex($false, $DaemonMutexName)
$hasMutexHandle = $false
try {
    try {
        $hasMutexHandle = $mutex.WaitOne(0, $false)
    } catch [System.Threading.AbandonedMutexException] {
        $hasMutexHandle = $true
        Write-Log "检测到上次实例异常退出遗留的互斥锁，已自动接管并继续启动。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
    }

    if (-not $hasMutexHandle) {
        Write-Log "检测到当前目录已有自动登录脚本实例在运行，本次启动自动退出。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        exit 0
    }

    Write-DaemonPidFile
    Write-Log "USTC 校园网断网自动登录服务已启动（PID: $PID，模式: $($Config.mode)，检测间隔: $($Config.check_interval_seconds)s，退避上限: $($Config.max_retry_interval_seconds)s）。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb

    $wasOffline = $false
    $firstCheck = $true
    $consecutiveFailures = 0
    $lastConfigWriteUtc = if (Test-Path $ConfigPath) { (Get-Item $ConfigPath).LastWriteTimeUtc } else { [datetime]::MinValue }

    while ($true) {
        $netFp = Get-LocalNetworkFingerprint
        $sleepSeconds = $Config.check_interval_seconds

        try {
            # 检测配置文件变更并热加载
            if (Test-Path $ConfigPath) {
                $curWriteUtc = (Get-Item $ConfigPath).LastWriteTimeUtc
                if ($curWriteUtc -ne $lastConfigWriteUtc) {
                    $reloaded = Load-Config -Path $ConfigPath
                    if ($null -ne $reloaded) {
                        $Config = $reloaded
                        $lastConfigWriteUtc = $curWriteUtc
                        $consecutiveFailures = 0
                        Write-Log "检测到配置文件更新，已热加载新配置（检测间隔: $($Config.check_interval_seconds)s）。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
                    }
                }
            }

            $online = Test-InternetConnected -Config $Config
            if ($firstCheck) {
                Write-Log ("初始联网状态检测: " + $(if ($online) { "外网在线" } else { "外网已断开，将立即校验校园网环境并尝试登录" })) -Level $(if ($online) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
                $firstCheck = $false
            }

            if ($online) {
                if ($wasOffline) {
                    Write-Log "外网连接已恢复正常。" -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
                    $wasOffline = $false
                }
                $consecutiveFailures = 0
                $sleepSeconds = $Config.check_interval_seconds
            } else {
                if (-not $wasOffline) {
                    Write-Log "检测到外网已断开，正在校验校园网环境并准备[一键上网]..." -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
                    $wasOffline = $true
                }

                $res = Invoke-WltLogin -Config $Config
                if ($res.Success) {
                    Write-Log $res.Message -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
                    $wasOffline = $false
                    $consecutiveFailures = 0
                    $sleepSeconds = $Config.check_interval_seconds
                } elseif ($res.AuthError) {
                    $consecutiveFailures++
                    Write-Log "$($res.Message) 将在 $($Config.auth_error_cooldown_seconds) 秒后重试。" -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
                    $sleepSeconds = $Config.auth_error_cooldown_seconds
                } else {
                    $consecutiveFailures++
                    $expFactor = [Math]::Pow(2, [Math]::Min(6, $consecutiveFailures - 1))
                    $sleepSeconds = [int][Math]::Min($Config.max_retry_interval_seconds, ($Config.retry_interval_seconds * $expFactor))
                    $lvl = if ($res.CampusBlocked) { "WARN" } else { "WARN" }
                    Write-Log "$($res.Message) 将在 ${sleepSeconds} 秒后重试（连续失败第 ${consecutiveFailures} 次）。" -Level $lvl -MaxLogSizeKB $Config.max_log_size_kb
                }
            }
        } catch {
            $consecutiveFailures++
            $expFactor = [Math]::Pow(2, [Math]::Min(6, $consecutiveFailures - 1))
            $sleepSeconds = [int][Math]::Min($Config.max_retry_interval_seconds, ($Config.retry_interval_seconds * $expFactor))
            Write-Log "监控循环发生异常: $($_.Exception.Message)，将在 ${sleepSeconds} 秒后继续。" -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
        }

        $interrupted = Wait-Interruptible -Seconds $sleepSeconds -BaselineFingerprint $netFp
        if ($interrupted) {
            $consecutiveFailures = 0
            Write-Log "检测到网络环境变化或系统从休眠唤醒，立即重新检测联网状态。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
        }
    }
} finally {
    Remove-DaemonPidFile
    if ($hasMutexHandle) {
        try { $mutex.ReleaseMutex() } catch {}
    }
    try { $mutex.Dispose() } catch {}
}
