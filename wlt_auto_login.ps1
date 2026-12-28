<#
.SYNOPSIS
    USTC 校园网 (wlt.ustc.edu.cn) 断网自动登录脚本
.DESCRIPTION
    定时检测外网 IPv4 连通性；在检测到外网断开后，依次执行网络环境检查、目标 IP 固定、
    登录页结构与校内 IP 段校验，然后向 http://wlt.ustc.edu.cn/cgi-bin/ip 提交与点击
    「一键上网」一致的表单请求，并二次确认外网真实恢复连通。

    信任模型与剩余风险说明：
    1. 服务器身份验证：在当前校园网环境实测中，wlt.ustc.edu.cn (202.38.64.59) 仅 TCP 80 开放、
       TCP 443 连接超时，未发现可用的 HTTPS 登录入口。HTTP 80 无法提供密码学服务器身份认证；
       校内 HTTPS 锚点仅验证锚点自身证书，不能认证独立的 HTTP 登录连接。
    2. 客户端网络归属：当外网不可达且校内 HTTPS 锚点可达时，可辅助排除常见无网公共门户，
       但不能作为客户端物理归属校园网的绝对密码学证明。建议固定场所用户在 config.json 中
       额外配置 allowed_gateway_ips 或 allowed_wifi_ssids。
    3. 登录目标真实性：通过目标 IP 白名单、禁止重定向、登录表单结构与校内 CIDR 校验，防止
       向无关页面误发凭据。
    4. 传输机密性：HTTP 明文 POST 不具备传输层机密性，同网段嗅探或定向主动 MITM 仍可能截获凭据。
.PARAMETER Configure
    交互式配置网络通账号密码（Windows DPAPI 加密保存），并立即测试登录。
.PARAMETER Once
    仅执行一次登录。
.PARAMETER CheckOnly
    仅检测当前外网连通性、辅助锚点状态与网络通登录页状态，不执行登录。
.PARAMETER Status
    查看后台进程、运行版本与磁盘版本一致性、开机自启状态、当前联网状态与最近日志。
.PARAMETER Foreground
    停止旧后台进程后在前台运行（实时打印日志，Ctrl+C 退出）。
.PARAMETER InstallAutostart
    安装当前用户登录开机自启（无需管理员权限）并重启后台守护进程至最新版本。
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

$ScriptVersion = "2.3.0"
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

function Get-FileSha256Hex {
    param(
        [string]$FilePath,
        [int]$Length = 12
    )
    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path $FilePath)) {
        return "unknown"
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $hash = $sha.ComputeHash($fs)
        $hex = ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
        if ($Length -gt 0 -and $Length -lt $hex.Length) {
            return $hex.Substring(0, $Length)
        }
        return $hex
    } catch {
        return "unknown"
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
        $sha.Dispose()
    }
}

$RunningScriptSha256 = Get-FileSha256Hex -FilePath $CanonicalScriptPath -Length 12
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
    $out = [regex]::Replace($out, '(?i)\b(rn|password|passwd|pwd|token|cookie)\s*=\s*[^\s;&"'']+', '$1=***')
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
        # 严禁使用 Write-Output，否则会污染 PowerShell 管道返回值（导致 Load-Config/Get-WltCurrentIp 返回数组或字符串）
        [Console]::Out.WriteLine($line)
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
                host        = "netfee.ustc.edu.cn"
                fallback_ip = "202.38.64.246"
                port        = 443
            }
        )
        allowed_gateway_ips         = @()
        allowed_wifi_ssids          = @()
        check_interval_seconds      = 15
        retry_interval_seconds      = 5
        max_retry_interval_seconds  = 120
        pending_verify_seconds      = 10
        pending_verify_poll_seconds = 2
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
                url             = "http://www.msftconnecttest.com/connecttest.txt"
                expected_status = 200
                expected_exact  = "Microsoft Connect Test"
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

function ConvertTo-UInt64IPv4 {
    param([string]$IpString)
    if ([string]::IsNullOrWhiteSpace($IpString)) { return $null }
    $ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($IpString, [ref]$ipObj)) { return $null }
    if ($ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $null }
    $b = $ipObj.GetAddressBytes()
    return ([uint64]$b[0] * 16777216) + ([uint64]$b[1] * 65536) + ([uint64]$b[2] * 256) + [uint64]$b[3]
}

function Test-ValidIPv4Cidr {
    param(
        [string]$Cidr,
        [int]$MinPrefix = 8,
        [int]$MaxPrefix = 32
    )
    if ([string]::IsNullOrWhiteSpace($Cidr)) { return $false }
    $parts = $Cidr.Split('/')
    if ($parts.Length -ne 2) { return $false }
    $prefix = 0
    if (-not [int]::TryParse($parts[1], [ref]$prefix)) { return $false }
    if ($prefix -lt $MinPrefix -or $prefix -gt $MaxPrefix) { return $false }
    return ($null -ne (ConvertTo-UInt64IPv4 -IpString $parts[0]))
}

function Test-IPv4InCidr {
    param(
        [string]$IpString,
        [string]$Cidr
    )
    if ([string]::IsNullOrWhiteSpace($Cidr)) { return $false }
    $parts = $Cidr.Split('/')
    if ($parts.Length -ne 2) { return $false }
    $prefix = 0
    if (-not [int]::TryParse($parts[1], [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 32) { return $false }
    $ipVal = ConvertTo-UInt64IPv4 -IpString $IpString
    $netVal = ConvertTo-UInt64IPv4 -IpString $parts[0]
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
    if ($null -eq (ConvertTo-UInt64IPv4 -IpString $IpString)) { return $false }
    return -not (Test-IPv4InCidrList -IpString $IpString -CidrList $nonPublic)
}

function ConvertTo-StrictBool {
    <#
    .SYNOPSIS
        严格 Fail-Closed 布尔值解析：仅接受原生布尔类型，null/空串/字符串/数字/数组/对象一律拒绝并回退安全默认值。
    #>
    param(
        $Value,
        [bool]$Default,
        [string]$Name,
        [System.Collections.ArrayList]$Warnings
    )
    if ($Value -is [bool]) {
        return $Value
    }
    $typeDesc = if ($null -eq $Value) { "null" } else { $Value.GetType().Name }
    [void]$Warnings.Add("安全配置项 $Name 类型异常（$typeDesc，必须为 JSON 布尔值 true/false），已按 Fail-Closed 回退为 $Default")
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
    if ($null -eq $Value -or ($Value -is [bool]) -or ($Value -is [System.Array]) -or ($Value -is [System.Collections.IDictionary]) -or ($Value -is [PSCustomObject])) {
        [void]$Warnings.Add("配置项 $Name 类型无效，已回退默认值 $Default")
        return $Default
    }
    $parsed = 0
    if (-not [int]::TryParse([string]$Value, [ref]$parsed)) {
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

function ConvertTo-StrictStringArray {
    param(
        $Value,
        [string[]]$Default,
        [string]$Name,
        [scriptblock]$ItemValidator,
        [bool]$AllowEmpty,
        [System.Collections.ArrayList]$Warnings
    )
    if ($null -eq $Value) {
        if (-not $AllowEmpty) {
            [void]$Warnings.Add("安全配置项 $Name 为 null，已按 Fail-Closed 回退默认值")
            return $Default
        }
        return @()
    }
    if (-not ($Value -is [System.Array]) -and -not ($Value -is [System.Collections.IList])) {
        [void]$Warnings.Add("安全配置项 $Name 不是数组类型，已按 Fail-Closed 回退默认值")
        return $Default
    }
    $valid = New-Object System.Collections.ArrayList
    foreach ($item in $Value) {
        if ($item -is [string] -and -not [string]::IsNullOrWhiteSpace($item)) {
            $trimmed = $item.Trim()
            $ok = $true
            if ($null -ne $ItemValidator) {
                $ok = [bool](& $ItemValidator $trimmed)
            }
            if ($ok) {
                [void]$valid.Add($trimmed)
            } else {
                [void]$Warnings.Add("安全配置项 $Name 包含非法条目，已忽略")
            }
        } else {
            [void]$Warnings.Add("安全配置项 $Name 包含非字符串条目，已忽略")
        }
    }
    if ($valid.Count -eq 0 -and -not $AllowEmpty) {
        [void]$Warnings.Add("安全配置项 $Name 无有效条目，已按 Fail-Closed 回退默认值")
        return $Default
    }
    return @($valid.ToArray())
}

function Parse-OptionalAllowlist {
    <#
    .SYNOPSIS
        严格区分可选白名单（allowed_gateway_ips / allowed_wifi_ssids）的五种状态：
        1. 字段缺失 -> Disabled
        2. 显式空数组 [] -> Disabled
        3. 类型错误（null/字符串/数字/布尔/对象） -> InvalidFailClosed
        4. 非空数组但全部条目无效 -> InvalidFailClosed
        5. 非空数组含有效条目（若有部分非法条目则告警忽略，仍对有效条目强制生效） -> Enforced
    #>
    param(
        $Value,
        [bool]$IsPresent,
        [string]$Name,
        [scriptblock]$ItemValidator,
        [System.Collections.ArrayList]$Warnings
    )
    if (-not $IsPresent) {
        return [pscustomobject]@{ Status = "Disabled"; Items = @(); Reason = "" }
    }
    if ($null -eq $Value -or (-not ($Value -is [System.Array]) -and -not ($Value -is [System.Collections.IList]))) {
        $typeDesc = if ($null -eq $Value) { "null" } else { $Value.GetType().Name }
        $reason = "安全配置项 $Name 类型错误（$typeDesc，必须为字符串数组或空数组 []），已按 Fail-Closed 禁止提交凭据"
        [void]$Warnings.Add($reason)
        return [pscustomobject]@{ Status = "InvalidFailClosed"; Items = @(); Reason = $reason }
    }
    $rawItems = @($Value)
    if ($rawItems.Count -eq 0) {
        return [pscustomobject]@{ Status = "Disabled"; Items = @(); Reason = "" }
    }

    $valid = New-Object System.Collections.ArrayList
    $invalidCount = 0
    foreach ($item in $rawItems) {
        if (($item -is [string]) -and -not [string]::IsNullOrWhiteSpace($item)) {
            $trimmed = $item.Trim()
            $ok = $true
            if ($null -ne $ItemValidator) {
                $ok = [bool](& $ItemValidator $trimmed)
            }
            if ($ok) {
                [void]$valid.Add($trimmed)
            } else {
                $invalidCount++
                [void]$Warnings.Add("安全配置项 $Name 包含非法条目，已忽略")
            }
        } else {
            $invalidCount++
            [void]$Warnings.Add("安全配置项 $Name 包含非字符串或空条目，已忽略")
        }
    }

    if ($valid.Count -eq 0) {
        $reason = "安全配置项 $Name 已配置但全部 $invalidCount 个条目均无效，已按 Fail-Closed 禁止提交凭据"
        [void]$Warnings.Add($reason)
        return [pscustomobject]@{ Status = "InvalidFailClosed"; Items = @(); Reason = $reason }
    }
    return [pscustomobject]@{ Status = "Enforced"; Items = @($valid.ToArray()); Reason = "" }
}

function Clear-InvalidOptionalPin {
    <#
    .SYNOPSIS
        在用户明确确认关闭某项可选白名单限制时，将其显式重置为 Disabled（空数组 []）。
    #>
    param(
        [System.Collections.IDictionary]$Config,
        [ValidateSet("allowed_gateway_ips", "allowed_wifi_ssids")]
        [string]$Name
    )
    $Config[$Name] = @()
    $pinStatus = Get-ObjProp -Obj $Config -Name "_pin_status" -Default $null
    if ($pinStatus -is [System.Collections.IDictionary]) {
        $pinStatus[$Name] = [pscustomobject]@{ Status = "Disabled"; Items = @(); Reason = "" }
    }
}

function Normalize-Config {
    param(
        [System.Collections.IDictionary]$Config,
        [System.Collections.IDictionary]$PresentKeys = $null
    )

    $defaults = Get-DefaultConfig
    $warnings = New-Object System.Collections.ArrayList

    $modeRaw = $Config.mode
    $modeStr = if ($modeRaw -is [string]) { $modeRaw.Trim().ToLowerInvariant() } else { "" }
    if ($modeStr -notin @("oneclick", "set")) {
        [void]$warnings.Add("配置项 mode 无效，已回退为 'oneclick'")
        $Config.mode = "oneclick"
    } else {
        $Config.mode = $modeStr
    }

    $Config.type = ConvertTo-ClampedInt -Value $Config.type -Default 0 -Min 0 -Max 20 -Name "type" -Warnings $warnings
    $Config.exp = ConvertTo-ClampedInt -Value $Config.exp -Default 0 -Min 0 -Max 86400 -Name "exp" -Warnings $warnings
    $Config.check_interval_seconds = ConvertTo-ClampedInt -Value $Config.check_interval_seconds -Default 15 -Min 5 -Max 3600 -Name "check_interval_seconds" -Warnings $warnings
    $Config.retry_interval_seconds = ConvertTo-ClampedInt -Value $Config.retry_interval_seconds -Default 5 -Min 5 -Max 600 -Name "retry_interval_seconds" -Warnings $warnings
    $Config.max_retry_interval_seconds = ConvertTo-ClampedInt -Value $Config.max_retry_interval_seconds -Default 120 -Min $Config.retry_interval_seconds -Max 1800 -Name "max_retry_interval_seconds" -Warnings $warnings
    $Config.pending_verify_seconds = ConvertTo-ClampedInt -Value $Config.pending_verify_seconds -Default 10 -Min 3 -Max 60 -Name "pending_verify_seconds" -Warnings $warnings
    $Config.pending_verify_poll_seconds = ConvertTo-ClampedInt -Value $Config.pending_verify_poll_seconds -Default 2 -Min 1 -Max 10 -Name "pending_verify_poll_seconds" -Warnings $warnings
    $Config.auth_error_cooldown_seconds = ConvertTo-ClampedInt -Value $Config.auth_error_cooldown_seconds -Default 300 -Min 60 -Max 86400 -Name "auth_error_cooldown_seconds" -Warnings $warnings
    $Config.http_timeout_ms = ConvertTo-ClampedInt -Value $Config.http_timeout_ms -Default 2500 -Min 1000 -Max 15000 -Name "http_timeout_ms" -Warnings $warnings
    $Config.max_log_size_kb = ConvertTo-ClampedInt -Value $Config.max_log_size_kb -Default 512 -Min 64 -Max 10240 -Name "max_log_size_kb" -Warnings $warnings

    # Fail-Closed 严格布尔校验：任何非原生 bool 均回退 true
    $Config.require_campus_anchor = ConvertTo-StrictBool -Value $Config.require_campus_anchor -Default $true -Name "require_campus_anchor" -Warnings $warnings

    if (-not ($Config.wlt_url -is [string]) -or -not (Test-ValidHttpUrl -Url $Config.wlt_url)) {
        [void]$warnings.Add("配置项 wlt_url 无效，已回退默认值")
        $Config.wlt_url = $defaults.wlt_url
    }
    if ($null -eq $Config.wlt_fallback_url) {
        $Config.wlt_fallback_url = ""
    } elseif (-not ($Config.wlt_fallback_url -is [string]) -or (-not [string]::IsNullOrWhiteSpace($Config.wlt_fallback_url) -and -not (Test-ValidHttpUrl -Url $Config.wlt_fallback_url))) {
        [void]$warnings.Add("配置项 wlt_fallback_url 无效，已回退默认值")
        $Config.wlt_fallback_url = $defaults.wlt_fallback_url
    }

    $Config.allowed_wlt_hosts = @(ConvertTo-StrictStringArray -Value $Config.allowed_wlt_hosts -Default $defaults.allowed_wlt_hosts -Name "allowed_wlt_hosts" -ItemValidator { param($s) $s -match '^[a-zA-Z0-9\.\-]+$' } -AllowEmpty $false -Warnings $warnings | Where-Object { $null -ne $_ })
    $Config.allowed_wlt_ips = @(ConvertTo-StrictStringArray -Value $Config.allowed_wlt_ips -Default $defaults.allowed_wlt_ips -Name "allowed_wlt_ips" -ItemValidator { param($s) $null -ne (ConvertTo-UInt64IPv4 -IpString $s) } -AllowEmpty $false -Warnings $warnings | Where-Object { $null -ne $_ })
    $Config.allowed_client_cidrs = @(ConvertTo-StrictStringArray -Value $Config.allowed_client_cidrs -Default $defaults.allowed_client_cidrs -Name "allowed_client_cidrs" -ItemValidator { param($s) Test-ValidIPv4Cidr -Cidr $s -MinPrefix 8 -MaxPrefix 32 } -AllowEmpty $false -Warnings $warnings | Where-Object { $null -ne $_ })
    $prevPinStatus = Get-ObjProp -Obj $Config -Name "_pin_status" -Default $null
    $prevGwMeta = if ($null -ne $prevPinStatus) { Get-ObjProp -Obj $prevPinStatus -Name "allowed_gateway_ips" -Default $null } else { $null }
    $prevSsidMeta = if ($null -ne $prevPinStatus) { Get-ObjProp -Obj $prevPinStatus -Name "allowed_wifi_ssids" -Default $null } else { $null }

    $gwPresent = if ($null -ne $PresentKeys) { [bool]$PresentKeys["allowed_gateway_ips"] } else { $Config.Contains("allowed_gateway_ips") -and (@($Config.allowed_gateway_ips).Count -gt 0 -or -not ($Config.allowed_gateway_ips -is [System.Array])) }
    $ssidPresent = if ($null -ne $PresentKeys) { [bool]$PresentKeys["allowed_wifi_ssids"] } else { $Config.Contains("allowed_wifi_ssids") -and (@($Config.allowed_wifi_ssids).Count -gt 0 -or -not ($Config.allowed_wifi_ssids -is [System.Array])) }

    # 幂等保护：若先前已判定 InvalidFailClosed 且当前字段仍是上次规范化留下的空数组（用户尚未修正），保持 InvalidFailClosed 不丢失
    if ($null -eq $PresentKeys -and $null -ne $prevGwMeta -and $prevGwMeta.Status -eq "InvalidFailClosed" -and ($Config.allowed_gateway_ips -is [System.Array]) -and (@($Config.allowed_gateway_ips).Count -eq 0)) {
        $gwParsed = $prevGwMeta
    } else {
        $gwParsed = Parse-OptionalAllowlist -Value $Config.allowed_gateway_ips -IsPresent $gwPresent -Name "allowed_gateway_ips" -ItemValidator { param($s) $null -ne (ConvertTo-UInt64IPv4 -IpString $s) } -Warnings $warnings
    }

    if ($null -eq $PresentKeys -and $null -ne $prevSsidMeta -and $prevSsidMeta.Status -eq "InvalidFailClosed" -and ($Config.allowed_wifi_ssids -is [System.Array]) -and (@($Config.allowed_wifi_ssids).Count -eq 0)) {
        $ssidParsed = $prevSsidMeta
    } else {
        $ssidParsed = Parse-OptionalAllowlist -Value $Config.allowed_wifi_ssids -IsPresent $ssidPresent -Name "allowed_wifi_ssids" -ItemValidator $null -Warnings $warnings
    }

    $Config.allowed_gateway_ips = @($gwParsed.Items | Where-Object { $null -ne $_ })
    $Config.allowed_wifi_ssids = @($ssidParsed.Items | Where-Object { $null -ne $_ })
    $Config["_pin_status"] = @{
        allowed_gateway_ips = $gwParsed
        allowed_wifi_ssids  = $ssidParsed
    }

    $validAnchors = New-Object System.Collections.ArrayList
    if (($Config.campus_tls_anchors -is [System.Array]) -or ($Config.campus_tls_anchors -is [System.Collections.IList])) {
        foreach ($a in $Config.campus_tls_anchors) {
            if ($null -eq $a) { continue }
            $ah = Get-ObjProp -Obj $a -Name "host" -Default $null
            $af = Get-ObjProp -Obj $a -Name "fallback_ip" -Default ""
            $ap = Get-ObjProp -Obj $a -Name "port" -Default 443
            $portInt = 443
            $portOk = [int]::TryParse([string]$ap, [ref]$portInt) -and $portInt -ge 1 -and $portInt -le 65535
            $fbOk = [string]::IsNullOrWhiteSpace([string]$af) -or ($null -ne (ConvertTo-UInt64IPv4 -IpString ([string]$af)))
            if (($ah -is [string]) -and -not [string]::IsNullOrWhiteSpace($ah) -and $portOk -and $fbOk) {
                [void]$validAnchors.Add([ordered]@{
                    host        = $ah.Trim()
                    fallback_ip = ([string]$af).Trim()
                    port        = $portInt
                })
            }
        }
    }
    if ($validAnchors.Count -eq 0) {
        [void]$warnings.Add("安全配置项 campus_tls_anchors 无有效条目，已按 Fail-Closed 回退默认锚点")
        $Config.campus_tls_anchors = $defaults.campus_tls_anchors
    } else {
        $Config.campus_tls_anchors = @($validAnchors.ToArray())
    }

    $validEps = New-Object System.Collections.ArrayList
    if (($Config.check_endpoints -is [System.Array]) -or ($Config.check_endpoints -is [System.Collections.IList])) {
        foreach ($ep in $Config.check_endpoints) {
            $u = Get-ObjProp -Obj $ep -Name "url" -Default $null
            if (($u -is [string]) -and (Test-ValidHttpUrl -Url $u)) {
                [void]$validEps.Add($ep)
            }
        }
    }
    if ($validEps.Count -eq 0) {
        [void]$warnings.Add("配置项 check_endpoints 为空或全部无效，已回退默认探测点")
        $Config.check_endpoints = $defaults.check_endpoints
    } else {
        $Config.check_endpoints = @($validEps.ToArray())
    }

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

    $presentKeys = @{}
    foreach ($key in @($cfg.Keys)) {
        if ($null -ne $raw.PSObject.Properties[$key]) {
            $presentKeys[$key] = $true
            $cfg[$key] = $raw.$key
        } else {
            $presentKeys[$key] = $false
        }
    }

    $cfg = Normalize-Config -Config $cfg -PresentKeys $presentKeys

    $secrets = @([string]$cfg.username, [string]$cfg.password, [string]$cfg.password_encrypted)
    Set-LogRedactionSecrets -Secrets $secrets

    if (-not [string]::IsNullOrEmpty([string]$cfg.password) -and [string]::IsNullOrEmpty([string]$cfg.password_encrypted)) {
        Write-Log "安全提示：config.json 正在使用明文 password，建议运行 setup_account.bat 改用 DPAPI 加密保存。" -Level "WARN" -MaxLogSizeKB $cfg.max_log_size_kb
    }

    return $cfg
}

function Set-RestrictiveFileAcl {
    <#
    .SYNOPSIS
        仅操作 DACL（AccessControlSections::Access），避免普通用户权限下 Set-Acl 触发 SeSecurityPrivilege 报错。
    #>
    param([string]$FilePath)
    $fi = New-Object System.IO.FileInfo($FilePath)
    $acl = $fi.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
    $acl.SetAccessRuleProtection($true, $false)

    # 清除原有显式规则，仅保留当前用户 + SYSTEM + Administrators
    $existingRules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    foreach ($r in $existingRules) {
        [void]$acl.RemoveAccessRule($r)
    }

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
    $fi.SetAccessControl($acl)
}

function Save-Config {
    param(
        [System.Collections.IDictionary]$Config,
        [string]$Path
    )
    # 严禁将无效的可选安全白名单（InvalidFailClosed）静默持久化为空数组 []（即关闭限制）
    $pinStatus = Get-ObjProp -Obj $Config -Name "_pin_status" -Default $null
    if ($null -ne $pinStatus) {
        foreach ($pinKey in @("allowed_gateway_ips", "allowed_wifi_ssids")) {
            $meta = Get-ObjProp -Obj $pinStatus -Name $pinKey -Default $null
            if ($null -ne $meta -and $meta.Status -eq "InvalidFailClosed") {
                throw "拒绝保存配置：$($meta.Reason)。请先修正 $pinKey 为合法数组，或明确将其重置为 [] 后再保存。"
            }
        }
    }

    $parentDir = Split-Path -Parent $Path
    if (-not [string]::IsNullOrEmpty($parentDir) -and -not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    $cleanToSave = [ordered]@{}
    foreach ($k in $Config.Keys) {
        if (-not ([string]$k).StartsWith("_")) {
            $cleanToSave[$k] = $Config[$k]
        }
    }
    $json = $cleanToSave | ConvertTo-Json -Depth 6
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tmpPath = "$Path.$PID.$([guid]::NewGuid().ToString('N').Substring(0,8)).tmp"

    try {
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
            # Windows PowerShell 5.1 中必须使用 [NullString]::Value 传入真正的 CLR null，否则 $null 会被转为 "" 导致 Replace 报错
            [System.IO.File]::Replace($tmpPath, $Path, [System.Management.Automation.Language.NullString]::Value)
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
    $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
    $req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) USTC-WLT-AutoLogin/$ScriptVersion"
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
        通过直连 IPv4 + 严格 OS X.509 证书链与主机名校验（SNI）验证指定 USTC HTTPS 锚点是否可达。
        注意：该校验仅证明对应 HTTPS 锚点服务器身份及其在当前网络下的可达性，不能单独证明客户端
        物理归属校园网，也不能认证后续独立的 HTTP 80 连接。绝不忽略任何证书错误。
    #>
    param(
        [string]$AnchorHost,
        [string]$FallbackIp,
        [int]$Port = 443,
        [string[]]$AllowedCidrs,
        [int]$TimeoutMs = 2500,
        [scriptblock]$ResolveFn = $null
    )

    $candidateIps = New-Object System.Collections.ArrayList
    $dnsIps = if ($null -ne $ResolveFn) {
        @(& $ResolveFn $AnchorHost $TimeoutMs | Where-Object { $null -ne $_ })
    } else {
        @(Resolve-IPv4WithTimeout -HostName $AnchorHost -TimeoutMs $TimeoutMs)
    }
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

function Get-CurrentDefaultGateways {
    try {
        return @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | ForEach-Object { $_.NextHop } | Where-Object { $_ -and $_ -ne "0.0.0.0" } | Select-Object -Unique)
    } catch {
        return @()
    }
}

function Get-CurrentWifiSsid {
    try {
        $wlanOut = & netsh.exe wlan show interfaces 2>$null
        foreach ($line in $wlanOut) {
            if ($line -match '^\s*SSID\s*:\s*(.+)$') {
                return $Matches[1].Trim()
            }
        }
    } catch {
    }
    return ""
}

function Test-OptionalLocalNetworkPins {
    param(
        [System.Collections.IDictionary]$Config,
        [scriptblock]$GetGatewaysFn = $null,
        [scriptblock]$GetSsidFn = $null
    )

    $pinStatus = Get-ObjProp -Obj $Config -Name "_pin_status" -Default $null
    if ($null -ne $pinStatus) {
        $gwMeta = Get-ObjProp -Obj $pinStatus -Name "allowed_gateway_ips" -Default $null
        if ($null -ne $gwMeta -and $gwMeta.Status -eq "InvalidFailClosed") {
            return [pscustomobject]@{ Passed = $false; Reason = $gwMeta.Reason }
        }
        $ssidMeta = Get-ObjProp -Obj $pinStatus -Name "allowed_wifi_ssids" -Default $null
        if ($null -ne $ssidMeta -and $ssidMeta.Status -eq "InvalidFailClosed") {
            return [pscustomobject]@{ Passed = $false; Reason = $ssidMeta.Reason }
        }
    }

    $allowedGws = @($Config.allowed_gateway_ips | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($allowedGws.Count -gt 0) {
        $currentGws = if ($null -ne $GetGatewaysFn) { @(& $GetGatewaysFn | Where-Object { $null -ne $_ }) } else { @(Get-CurrentDefaultGateways) }
        $gwMatched = $false
        foreach ($g in $currentGws) {
            if ($allowedGws -contains $g) { $gwMatched = $true; break }
        }
        if (-not $gwMatched) {
            return [pscustomobject]@{ Passed = $false; Reason = "当前默认网关不在 allowed_gateway_ips 白名单内" }
        }
    }

    $allowedSsids = @($Config.allowed_wifi_ssids | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($allowedSsids.Count -gt 0) {
        $currentSsid = if ($null -ne $GetSsidFn) { [string](& $GetSsidFn) } else { Get-CurrentWifiSsid }
        if ([string]::IsNullOrEmpty($currentSsid) -or ($allowedSsids -notcontains $currentSsid)) {
            return [pscustomobject]@{ Passed = $false; Reason = "当前 Wi-Fi SSID 不在 allowed_wifi_ssids 白名单内" }
        }
    }

    return [pscustomobject]@{ Passed = $true; Reason = "" }
}

function Test-CampusNetworkEnvironment {
    <#
    .SYNOPSIS
        辅助性环境准入检查（可选网关/SSID 绑定 + USTC HTTPS 锚点可达性与证书校验）。
        说明：锚点可达仅在“外网不可达”前提下用于排除常见离线公共门户，不等价于校园网强身份认证。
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
            Reason   = "已按配置跳过 HTTPS 锚点辅助校验"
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
                Reason   = "USTC HTTPS 锚点可达性校验通过（$($res.Anchor), $($res.Protocol)；仅辅助排除离线公共门户）"
            }
        }
    }

    return [pscustomobject]@{
        IsCampus = $false
        Reason   = "未能通过任何 USTC HTTPS 锚点证书校验（可能处于酒店/机场/热点等离线公共网络，或本地网络尚未就绪）"
    }
}

function Get-VerifiedWltTargets {
    param([System.Collections.IDictionary]$Config)

    $targets = New-Object System.Collections.ArrayList
    $allowedIps = @($Config.allowed_wlt_ips)
    $allowedHosts = @($Config.allowed_wlt_hosts | ForEach-Object { $_.ToLowerInvariant() })
    $dnsHijackDetected = $false

    if (-not [string]::IsNullOrWhiteSpace([string]$Config.wlt_url)) {
        $u = [System.Uri]$Config.wlt_url
        $uHostLower = $u.Host.ToLowerInvariant()
        if ($u.HostNameType -eq [System.UriHostNameType]::Dns) {
            if ($allowedHosts -contains $uHostLower) {
                $dnsIps = @(Resolve-IPv4WithTimeout -HostName $u.Host -TimeoutMs $Config.http_timeout_ms)
                $hijacked = @($dnsIps | Where-Object { $allowedIps -notcontains $_ })
                $validIps = @($dnsIps | Where-Object { $allowedIps -contains $_ })
                if ($hijacked.Count -gt 0) {
                    $dnsHijackDetected = $true
                    Write-Log "安全拦截：$($u.Host) DNS 解析返回非预期 IP（疑似 DNS 劫持或非校园网），已拒绝连接且禁用回退直连。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
                } elseif ($validIps.Count -gt 0) {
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

    if ((-not $dnsHijackDetected) -and (-not [string]::IsNullOrWhiteSpace([string]$Config.wlt_fallback_url))) {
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
    param(
        [string]$Html,
        [System.Collections.IDictionary]$Config
    )

    if ([string]::IsNullOrWhiteSpace($Html)) {
        return [pscustomobject]@{ Valid = $false; Ip = ""; Reason = "页面内容为空" }
    }

    $ipMatch = [regex]::Match($Html, '<input\b[^>]*\bname\s*=\s*["'']?ip["'']?[^>]*\bvalue\s*=\s*["'']?([0-9\.]+)["'']?[^>]*>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $ipMatch.Success) {
        $ipMatch = [regex]::Match($Html, '<input\b[^>]*\bvalue\s*=\s*["'']?([0-9\.]+)["'']?[^>]*\bname\s*=\s*["'']?ip["'']?[^>]*>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    if (-not $ipMatch.Success) {
        return [pscustomobject]@{ Valid = $false; Ip = ""; Reason = "未在页面中找到网络通隐藏字段 ip" }
    }
    $clientIp = $ipMatch.Groups[1].Value
    if ($null -eq (ConvertTo-UInt64IPv4 -IpString $clientIp)) {
        return [pscustomobject]@{ Valid = $false; Ip = ""; Reason = "页面中的 ip 字段不是合法 IPv4 地址" }
    }

    if (-not (Test-IPv4InCidrList -IpString $clientIp -CidrList @($Config.allowed_client_cidrs))) {
        return [pscustomobject]@{ Valid = $false; Ip = $clientIp; Reason = "页面返回的客户端 IP ($(Format-MaskedIp $clientIp)) 不属于 USTC 校园网网段" }
    }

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
        Reason = "通过网络通页面特征校验"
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
                Write-Log "安全拦截：登录页特征校验未通过（$($check.Reason)），拒绝提交凭据。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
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
    param([string]$Html)
    if ([string]::IsNullOrWhiteSpace($Html)) { return "" }
    $infoMatch = [regex]::Match($Html, '信息[：:]\s*(?:<br\s*/?>\s*)?([^<\r\n]{1,120})', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($infoMatch.Success) {
        return (Protect-LogText -Text $infoMatch.Groups[1].Value.Trim())
    }
    return "(未包含标准信息字段)"
}

function Invoke-WltLogin {
    <#
    .SYNOPSIS
        执行网络通登录并严格区分 5 种明确结果状态：
        - ConfirmedOnline : 服务端受理且外网连通探测已确认恢复（唯一 Success=$true 状态）
        - AcceptedPending : 服务端返回受理成功，但外网尚未确认恢复（Success=$false, PendingPropagation=$true）
        - AuthError       : 明确认证/账号错误（触发长冷却）
        - CampusBlocked   : 环境/目标/页面校验未通过，未发送凭据
        - Failed          : 请求失败或未生效
    #>
    param([System.Collections.IDictionary]$Config)

    $username = [string]$Config.username
    $password = Get-PlainPassword -Config $Config

    if ([string]::IsNullOrWhiteSpace($username) -or [string]::IsNullOrEmpty($password)) {
        return [pscustomobject]@{
            Outcome            = "AuthError"
            Success            = $false
            AuthError          = $true
            PendingPropagation = $false
            CampusBlocked      = $false
            Message            = "配置文件中用户名或密码为空，请先运行 setup_account.bat 完成配置。"
        }
    }

    $campusCheck = Test-CampusNetworkEnvironment -Config $Config
    if (-not $campusCheck.IsCampus) {
        return [pscustomobject]@{
            Outcome            = "CampusBlocked"
            Success            = $false
            AuthError          = $false
            PendingPropagation = $false
            CampusBlocked      = $true
            Message            = "安全拦截：$($campusCheck.Reason)，已禁止提交校园网凭据。"
        }
    }

    $pageInfo = Get-WltCurrentIp -Config $Config
    if ($null -eq $pageInfo) {
        return [pscustomobject]@{
            Outcome            = "CampusBlocked"
            Success            = $false
            AuthError          = $false
            PendingPropagation = $false
            CampusBlocked      = $true
            Message            = "未通过网络通登录页特征校验或页面不可达，已禁止提交凭据。"
        }
    }

    $encUser = [System.Uri]::EscapeDataString($username)
    $encPass = [System.Uri]::EscapeDataString($password)
    $ipPart = "&ip=$([System.Uri]::EscapeDataString($pageInfo.Ip))"

    if ($Config.mode -eq "set") {
        $body = "cmd=set&url=URL$ipPart&name=$encUser&password=$encPass&type=$($Config.type)&exp=$($Config.exp)"
    } else {
        $body = "cmd=login&url=URL$ipPart&name=$encUser&password=$encPass&set=$OneClickButtonEncoded"
    }

    try {
        $res = Invoke-DirectHttp -Url $pageInfo.TargetUrl -Method "POST" -Body $body -TimeoutMs $Config.http_timeout_ms -PinnedIPv4 $pageInfo.PinnedIPv4 -HostHeader $pageInfo.HostHeader -ResponseEncoding $GbEncoding
    } catch {
        return [pscustomobject]@{
            Outcome            = "Failed"
            Success            = $false
            AuthError          = $false
            PendingPropagation = $false
            CampusBlocked      = $false
            Message            = "提交登录请求失败: $($_.Exception.Message)"
        }
    }

    $msg = Extract-WltMessage -Html $res.Body
    $maskedIp = Format-MaskedIp -Ip $pageInfo.Ip

    if ($msg -match "密码错误|用户名不存在|输入的用户名为空|密码为空|账号已停用|欠费|无效用户|认证失败|密码不正确") {
        return [pscustomobject]@{
            Outcome            = "AuthError"
            Success            = $false
            AuthError          = $true
            PendingPropagation = $false
            CampusBlocked      = $false
            Message            = "网络通认证失败: $msg"
        }
    }

    if ($msg -match "网络设置成功|开通成功|已开通|succeed") {
        Start-Sleep -Milliseconds 800
        if (Test-InternetConnected -Config $Config) {
            return [pscustomobject]@{
                Outcome            = "ConfirmedOnline"
                Success            = $true
                AuthError          = $false
                PendingPropagation = $false
                CampusBlocked      = $false
                Message            = "一键上网成功（IP: $maskedIp，外网探测已确认连通）: $msg"
            }
        }
        return [pscustomobject]@{
            Outcome            = "AcceptedPending"
            Success            = $false
            AuthError          = $false
            PendingPropagation = $true
            CampusBlocked      = $false
            Message            = "网络通已受理登录（IP: $maskedIp，返回: $msg），但外网尚未确认连通，进入等待生效轮询（暂不重复提交凭据）。"
        }
    }

    Start-Sleep -Seconds 1
    if (Test-InternetConnected -Config $Config) {
        return [pscustomobject]@{
            Outcome            = "ConfirmedOnline"
            Success            = $true
            AuthError          = $false
            PendingPropagation = $false
            CampusBlocked      = $false
            Message            = "提交登录请求后外网已确认连通（IP: $maskedIp，返回: $msg）。"
        }
    }

    return [pscustomobject]@{
        Outcome            = "Failed"
        Success            = $false
        AuthError          = $false
        PendingPropagation = $false
        CampusBlocked      = $false
        Message            = "已提交一键上网请求（HTTP $($res.StatusCode)），但外网尚未连通。返回信息: $msg"
    }
}

function Wait-PendingConnectivity {
    <#
    .SYNOPSIS
        在服务端返回 AcceptedPending 后，仅轮询外网连通状态而不重复提交凭据，避免生效窗口期内重复 POST。
    #>
    param([System.Collections.IDictionary]$Config)

    $deadline = (Get-Date).AddSeconds($Config.pending_verify_seconds)
    $pollSec = $Config.pending_verify_poll_seconds
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $pollSec
        if (Test-InternetConnected -Config $Config) {
            return $true
        }
    }
    return $false
}

function Test-AuthCooldownActive {
    param(
        [datetime]$CooldownUntilUtc,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )
    return ($CooldownUntilUtc -gt $NowUtc)
}

function Get-RemainingAuthCooldownSeconds {
    param(
        [datetime]$CooldownUntilUtc,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )
    if ($CooldownUntilUtc -le $NowUtc) { return 0 }
    return [int][Math]::Ceiling(($CooldownUntilUtc - $NowUtc).TotalSeconds)
}

function Start-InteractiveConfigure {
    Write-Host "==============================================" -ForegroundColor Cyan
    Write-Host "   USTC 校园网 (wlt.ustc.edu.cn) 自动登录配置" -ForegroundColor Cyan
    Write-Host "==============================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "[安全提示] 实测当前 wlt.ustc.edu.cn 仅开放 HTTP(80)，TCP 443 超时不可达。" -ForegroundColor Yellow
    Write-Host "  - 本脚本使用 Windows DPAPI 在本地加密保存密码，并设置了目标 IP 固定与页面特征校验。" -ForegroundColor Yellow
    Write-Host "  - 但登录瞬间凭据在局域网链路仍为明文 HTTP，不等价于 HTTPS；建议额外绑定网关或仅在可信校园网使用。" -ForegroundColor Yellow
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

    $pinStatus = Get-ObjProp -Obj $cfg -Name "_pin_status" -Default $null
    if ($null -ne $pinStatus) {
        foreach ($pinKey in @("allowed_gateway_ips", "allowed_wifi_ssids")) {
            $meta = Get-ObjProp -Obj $pinStatus -Name $pinKey -Default $null
            if ($null -ne $meta -and $meta.Status -eq "InvalidFailClosed") {
                Write-Host "[警告] 检测到现有配置中的 $pinKey 无效：$($meta.Reason)" -ForegroundColor Red
                $resetAns = Read-Host "是否明确将 $pinKey 重置为 []（不启用该白名单）？选 N 将拒绝保存以便您手动修正 (y/N)"
                if ($resetAns -match '^(?i)y(es)?$') {
                    Clear-InvalidOptionalPin -Config $cfg -Name $pinKey
                }
            }
        }
    }

    $curGws = @(Get-CurrentDefaultGateways)
    if ($curGws.Count -gt 0) {
        $gwHint = $curGws[0]
        $bindGw = Read-Host "是否将当前默认网关 ($gwHint) 写入 allowed_gateway_ips 以降低非校园网误发风险？(y/N)"
        if ($bindGw -match '^(?i)y(es)?$') {
            if (@($cfg.allowed_gateway_ips) -notcontains $gwHint) {
                $cfg.allowed_gateway_ips = @($cfg.allowed_gateway_ips) + @($gwHint)
            }
        }
    }

    $cfg = Normalize-Config -Config $cfg
    Set-LogRedactionSecrets -Secrets @([string]$cfg.username, [string]$cfg.password_encrypted)
    Save-Config -Config $cfg -Path $ConfigPath
    Write-Host ""
    Write-Log "配置已原子保存至 $ConfigPath（密码已使用 Windows DPAPI 加密，已收紧 DACL 文件权限）。" -Level "OK" -MaxLogSizeKB $cfg.max_log_size_kb

    Write-Host ""
    Write-Log "正在测试一键上网登录..." -Level "INFO" -MaxLogSizeKB $cfg.max_log_size_kb
    $result = Invoke-WltLogin -Config $cfg
    if ($result.Outcome -eq "AcceptedPending") {
        Write-Log $result.Message -Level "WARN" -MaxLogSizeKB $cfg.max_log_size_kb
        if (Wait-PendingConnectivity -Config $cfg) {
            Write-Log "等待生效轮询确认：外网已连通。" -Level "OK" -MaxLogSizeKB $cfg.max_log_size_kb
            return
        }
        Write-Log "等待生效超时：外网仍未连通。" -Level "ERROR" -MaxLogSizeKB $cfg.max_log_size_kb
        exit 1
    } elseif ($result.Success) {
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
    param(
        [scriptblock]$QueryProcessesFn = $null,
        [string]$TargetScriptPath = $CanonicalScriptPath,
        [int]$CurrentProcessId = $PID
    )
    $allProcs = if ($null -ne $QueryProcessesFn) {
        @(& $QueryProcessesFn | Where-Object { $null -ne $_ })
    } else {
        @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'")
    }
    $matches = @($allProcs | Where-Object {
        $_.ProcessId -ne $CurrentProcessId -and (Test-CommandLineMatchesThisDaemon -CommandLine $_.CommandLine -TargetScriptPath $TargetScriptPath)
    })
    return $matches
}

function Write-DaemonPidFile {
    param(
        [string]$Path = $PidFilePath,
        [int]$ProcessId = $PID,
        [string]$Version = $ScriptVersion,
        [string]$ScriptSha256 = $RunningScriptSha256,
        [string]$ScriptPathValue = $CanonicalScriptPath
    )
    $tmpPath = "$Path.$ProcessId.$([guid]::NewGuid().ToString('N').Substring(0,6)).tmp"
    try {
        $procStartUtc = ""
        try {
            $procStartUtc = (Get-Process -Id $ProcessId -ErrorAction Stop).StartTime.ToUniversalTime().ToString("o")
        } catch {
            $procStartUtc = (Get-Date).ToUniversalTime().ToString("o")
        }
        $meta = [ordered]@{
            pid                    = $ProcessId
            version                = $Version
            script_sha256          = $ScriptSha256
            script_path            = $ScriptPathValue
            started_at_utc         = (Get-Date).ToUniversalTime().ToString("o")
            process_start_time_utc = $procStartUtc
        }
        $json = $meta | ConvertTo-Json -Depth 3
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($tmpPath, $json, $utf8NoBom)
        if (Test-Path $Path) {
            [System.IO.File]::Replace($tmpPath, $Path, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [System.IO.File]::Move($tmpPath, $Path)
        }
    } catch {
    } finally {
        if (Test-Path $tmpPath) {
            Remove-Item -Path $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Read-DaemonPidFile {
    param([string]$Path = $PidFilePath)
    if (-not (Test-Path $Path)) { return $null }
    try {
        return (Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Remove-DaemonPidFile {
    try {
        $raw = Read-DaemonPidFile -Path $PidFilePath
        if ($null -eq $raw -or $raw.pid -eq $PID) {
            Remove-Item -Path $PidFilePath -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Remove-Item -Path $PidFilePath -Force -ErrorAction SilentlyContinue
    }
}

function Get-DaemonRuntimeStatus {
    param(
        [object[]]$RunningProcs = $null,
        [string]$DiskScriptPath = $CanonicalScriptPath,
        [string]$PidMetaPath = $PidFilePath
    )
    if ($null -eq $RunningProcs) {
        $RunningProcs = @(Get-DaemonProcesses)
    } else {
        $RunningProcs = @($RunningProcs)
    }

    $diskSha = Get-FileSha256Hex -FilePath $DiskScriptPath -Length 12
    $diskMtime = if (Test-Path $DiskScriptPath) { (Get-Item $DiskScriptPath).LastWriteTime } else { [datetime]::MinValue }
    $pidMeta = Read-DaemonPidFile -Path $PidMetaPath

    if ($RunningProcs.Count -eq 0) {
        return [pscustomobject]@{
            IsRunning      = $false
            Pids           = @()
            StartedAt      = $null
            RunningVersion = $null
            RunningSha256  = $null
            DiskVersion    = $ScriptVersion
            DiskSha256     = $diskSha
            DiskMtime      = $diskMtime
            IsUpToDate     = $false
            Reason         = "未运行"
        }
    }

    $pids = @($RunningProcs | ForEach-Object { [int]$_.ProcessId })
    $primaryProc = $RunningProcs[0]
    $procCreated = $primaryProc.CreationDate

    $runningVer = "unknown(旧版/无版本元数据)"
    $runningSha = "unknown"
    $metaMatched = $false

    if ($null -ne $pidMeta -and ($pids -contains [int]$pidMeta.pid)) {
        $timeMatch = $true
        if ($null -ne $procCreated -and -not [string]::IsNullOrWhiteSpace([string]$pidMeta.process_start_time_utc)) {
            try {
                $metaUtc = [datetime]::Parse([string]$pidMeta.process_start_time_utc).ToUniversalTime()
                $procUtc = ([datetime]$procCreated).ToUniversalTime()
                if ([Math]::Abs(($metaUtc - $procUtc).TotalSeconds) -gt 10) {
                    $timeMatch = $false
                }
            } catch {
                $timeMatch = $false
            }
        }
        if ($timeMatch) {
            $metaMatched = $true
            $runningVer = [string](Get-ObjProp -Obj $pidMeta -Name "version" -Default "unknown")
            $runningSha = [string](Get-ObjProp -Obj $pidMeta -Name "script_sha256" -Default "unknown")
        }
    }

    $isUpToDate = ($metaMatched -and ($runningSha -ne "unknown") -and ($diskSha -ne "unknown") -and ($runningSha -eq $diskSha) -and ($RunningProcs.Count -eq 1))
    $reason = if ($RunningProcs.Count -gt 1) {
        "检测到多个后台实例同时运行"
    } elseif (-not $metaMatched) {
        "进程缺少匹配的版本元数据（很可能仍在运行旧版脚本）"
    } elseif ($runningSha -ne $diskSha) {
        "运行中脚本哈希 ($runningSha) 与磁盘最新脚本哈希 ($diskSha) 不一致"
    } else {
        "运行版本与磁盘一致"
    }

    return [pscustomobject]@{
        IsRunning      = $true
        Pids           = $pids
        StartedAt      = $procCreated
        RunningVersion = $runningVer
        RunningSha256  = $runningSha
        DiskVersion    = $ScriptVersion
        DiskSha256     = $diskSha
        DiskMtime      = $diskMtime
        IsUpToDate     = $isUpToDate
        Reason         = $reason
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
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        $st = Get-DaemonRuntimeStatus
        if ($st.IsRunning -and $st.IsUpToDate) {
            return @(Get-DaemonProcesses)
        }
    }
    return @(Get-DaemonProcesses)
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

    Write-Host "正在重启后台断网自动登录服务并校验新版本加载..." -ForegroundColor Cyan
    Stop-DaemonProcesses
    $procs = @(Start-BackgroundDaemon)
    $st = Get-DaemonRuntimeStatus -RunningProcs $procs
    if ($st.IsRunning -and $st.IsUpToDate) {
        Write-Host "安装成功！新版后台服务已运行（PID: $($st.Pids -join ', ')，版本: $($st.RunningVersion)，SHA256: $($st.RunningSha256)），且已添加到登录自启。" -ForegroundColor Green
        Write-Host "自启快捷方式: $lnkPath" -ForegroundColor Gray
        Write-Host "日志文件: $LogPath" -ForegroundColor Gray
    } elseif ($st.IsRunning) {
        Write-Host "警告：检测到后台进程（PID: $($st.Pids -join ', ')），但版本一致性校验未通过：$($st.Reason)" -ForegroundColor Yellow
        exit 1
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
    param(
        [int]$Seconds,
        [string]$BaselineFingerprint,
        [string]$WatchConfigPath = "",
        [datetime]$BaselineConfigWriteUtc = [datetime]::MinValue
    )
    if ($Seconds -le 0) {
        return [pscustomobject]@{ Interrupted = $false; Reason = "" }
    }
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $remainingMs = [int]([Math]::Min(2000, ($deadline - (Get-Date)).TotalMilliseconds))
        if ($remainingMs -le 0) { break }
        $before = Get-Date
        Start-Sleep -Milliseconds $remainingMs
        $elapsedSec = ((Get-Date) - $before).TotalSeconds

        if (-not [string]::IsNullOrWhiteSpace($WatchConfigPath) -and (Test-Path $WatchConfigPath)) {
            try {
                $curUtc = (Get-Item $WatchConfigPath).LastWriteTimeUtc
                if ($curUtc -ne $BaselineConfigWriteUtc) {
                    return [pscustomobject]@{ Interrupted = $true; Reason = "ConfigChanged" }
                }
            } catch {
            }
        }
        if ($elapsedSec -gt 10) {
            return [pscustomobject]@{ Interrupted = $true; Reason = "WakeFromSleep" }
        }
        $nowFp = Get-LocalNetworkFingerprint
        if ($nowFp -ne $BaselineFingerprint) {
            return [pscustomobject]@{ Interrupted = $true; Reason = "NetworkChanged" }
        }
    }
    return [pscustomobject]@{ Interrupted = $false; Reason = "" }
}

function Show-Status {
    Write-Host "=== 后台服务运行状态 ===" -ForegroundColor Cyan
    $st = Get-DaemonRuntimeStatus
    if ($st.IsRunning) {
        $startStr = if ($null -ne $st.StartedAt) { ([datetime]$st.StartedAt).ToString("yyyy-MM-dd HH:mm:ss") } else { "unknown" }
        Write-Host "运行中（PID: $($st.Pids -join ', ')，启动时间: $startStr）" -ForegroundColor Green
        Write-Host "运行版本: $($st.RunningVersion) (SHA256: $($st.RunningSha256))" -ForegroundColor Gray
        Write-Host "磁盘版本: $($st.DiskVersion) (SHA256: $($st.DiskSha256)，修改时间: $($st.DiskMtime.ToString('yyyy-MM-dd HH:mm:ss')))" -ForegroundColor Gray
        if ($st.IsUpToDate) {
            Write-Host "版本一致性: 一致（已加载磁盘最新版）" -ForegroundColor Green
        } else {
            Write-Host "[警告] 版本一致性: 不一致 - $($st.Reason)！请双击 install_autostart.bat 重启后台服务。" -ForegroundColor Red
        }
    } else {
        Write-Host "未运行（请双击 start_background.vbs 或 install_autostart.bat 启动）" -ForegroundColor Red
        Write-Host "磁盘版本: $($st.DiskVersion) (SHA256: $($st.DiskSha256))" -ForegroundColor Gray
    }

    $lnkPath = Join-Path ([Environment]::GetFolderPath("Startup")) "USTC_WLT_AutoLogin.lnk"
    Write-Host ("开机自启状态: " + $(if (Test-Path $lnkPath) { "已开启" } else { "未开启" })) -ForegroundColor Gray

    Write-Host ""
    Write-Host "=== 当前联网与环境辅助检测 ===" -ForegroundColor Cyan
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
    Write-Host ("环境辅助校验: " + $(if ($campus.IsCampus) { "通过 - $($campus.Reason)" } else { "未通过 - $($campus.Reason)" })) -ForegroundColor $(if ($campus.IsCampus) { "Green" } else { "Yellow" })

    if ($campus.IsCampus) {
        $page = Get-WltCurrentIp -Config $cfg
        if ($null -ne $page) {
            Write-Host "网络通登录页校验通过: $($page.TargetUrl)?cmd=disp | 当前 IP: $(Format-MaskedIp $page.Ip)" -ForegroundColor Gray
        } else {
            Write-Host "网络通登录页不可达或未通过特征校验" -ForegroundColor Yellow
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

function Get-CredentialFingerprint {
    <#
    .SYNOPSIS
        计算当前登录模式下实际生效凭据与登录参数的不可逆 SHA-256 指纹：
        - oneclick 模式仅纳入 username / password / password_encrypted / mode（不纳入未使用的 type、exp）；
        - set 模式纳入 username / password / password_encrypted / mode / type / exp。
    #>
    param([System.Collections.IDictionary]$Config)
    $modeStr = if ($Config.mode -is [string]) { $Config.mode.Trim().ToLowerInvariant() } else { "oneclick" }
    $raw = if ($modeStr -eq "set") {
        "$([string]$Config.username)|$([string]$Config.password)|$([string]$Config.password_encrypted)|set|$([string]$Config.type)|$([string]$Config.exp)"
    } else {
        "$([string]$Config.username)|$([string]$Config.password)|$([string]$Config.password_encrypted)|oneclick"
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($raw)
        $hash = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Sync-DaemonConfigChange {
    <#
    .SYNOPSIS
        热加载配置时精准区分凭据修改与普通配置修改：
        - 仅当凭据/登录参数发生变化时解除认证冷却；
        - 仅修改检测间隔等普通配置时，保留原有认证冷却期不变。
    #>
    param(
        [hashtable]$State,
        [System.Collections.IDictionary]$NewConfig
    )
    $newHash = Get-CredentialFingerprint -Config $NewConfig
    $oldHash = [string]$State.AuthCooldownCredHash
    $hadCooldown = -not [string]::IsNullOrEmpty($oldHash) -and ($State.AuthCooldownUntilUtc -gt [datetime]::MinValue)
    if ($hadCooldown -and ($newHash -ne $oldHash)) {
        $State.AuthCooldownUntilUtc = [datetime]::MinValue
        $State.AuthCooldownCredHash = ""
        $State.ConsecutiveFailures = 0
        return [pscustomobject]@{ CredentialsChanged = $true; CooldownCleared = $true }
    }
    if (-not $hadCooldown) {
        $State.ConsecutiveFailures = 0
    }
    return [pscustomobject]@{ CredentialsChanged = ($newHash -ne $oldHash); CooldownCleared = $false }
}

function Invoke-DaemonStep {
    <#
    .SYNOPSIS
        执行单轮守护状态机决策，认证错误冷却仅在以下 3 种条件解除：
        1. 冷却期自然到期；
        2. 配置文件中的凭据或登录参数发生实际变更；
        3. 本脚本自身后续认证成功（ConfirmedOnline / PendingRecovered）。
        短暂联网恢复（Online）、网络切换、睡眠唤醒或普通非凭据配置修改均不会提前解除认证冷却。
    #>
    param(
        [System.Collections.IDictionary]$Config,
        [hashtable]$State,
        [scriptblock]$CheckOnlineFn = { param($c) Test-InternetConnected -Config $c },
        [scriptblock]$LoginFn = { param($c) Invoke-WltLogin -Config $c },
        [scriptblock]$PendingWaitFn = { param($c) Wait-PendingConnectivity -Config $c },
        [datetime]$NowUtc = (Get-Date).ToUniversalTime()
    )

    $online = [bool](& $CheckOnlineFn $Config)
    if ($State.FirstCheck) {
        Write-Log ("初始联网状态检测: " + $(if ($online) { "外网在线" } else { "外网已断开，将执行环境校验并尝试登录" })) -Level $(if ($online) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
        $State.FirstCheck = $false
    }

    if ($online) {
        if ($State.WasOffline) {
            Write-Log "外网连接已恢复正常。" -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
            $State.WasOffline = $false
        }
        $State.ConsecutiveFailures = 0
        # 注意：短暂联网或人工登录不代表本地保存的凭据已修复，因此不清空 AuthCooldownUntilUtc
        return [pscustomobject]@{ SleepSeconds = $Config.check_interval_seconds; Action = "Online" }
    }

    if (-not $State.WasOffline) {
        Write-Log "检测到外网已断开，准备校验环境并执行[一键上网]..." -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        $State.WasOffline = $true
    }

    if (Test-AuthCooldownActive -CooldownUntilUtc $State.AuthCooldownUntilUtc -NowUtc $NowUtc) {
        $rem = Get-RemainingAuthCooldownSeconds -CooldownUntilUtc $State.AuthCooldownUntilUtc -NowUtc $NowUtc
        Write-Log "仍处于认证错误冷却期（剩余 ${rem} 秒），本次跳过凭据提交（仅修改账号密码或冷却到期后重试）。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        return [pscustomobject]@{ SleepSeconds = $rem; Action = "AuthCooldownSkip" }
    }

    $res = & $LoginFn $Config
    if ($res.Outcome -eq "ConfirmedOnline" -or $res.Success) {
        Write-Log $res.Message -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
        $State.WasOffline = $false
        $State.ConsecutiveFailures = 0
        $State.AuthCooldownUntilUtc = [datetime]::MinValue
        $State.AuthCooldownCredHash = ""
        return [pscustomobject]@{ SleepSeconds = $Config.check_interval_seconds; Action = "ConfirmedOnline" }
    }

    if ($res.Outcome -eq "AcceptedPending" -or $res.PendingPropagation) {
        Write-Log $res.Message -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        $recovered = [bool](& $PendingWaitFn $Config)
        if ($recovered) {
            Write-Log "等待生效轮询确认：外网已恢复连通。" -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
            $State.WasOffline = $false
            $State.ConsecutiveFailures = 0
            $State.AuthCooldownUntilUtc = [datetime]::MinValue
            $State.AuthCooldownCredHash = ""
            return [pscustomobject]@{ SleepSeconds = $Config.check_interval_seconds; Action = "PendingRecovered" }
        }
        $State.ConsecutiveFailures++
        $expFactor = [Math]::Pow(2, [Math]::Min(6, $State.ConsecutiveFailures - 1))
        $backoff = [int][Math]::Min($Config.max_retry_interval_seconds, ($Config.retry_interval_seconds * $expFactor))
        Write-Log "网络通受理后等待 $($Config.pending_verify_seconds) 秒外网仍未连通，将在 ${backoff} 秒后重试（连续失败第 $($State.ConsecutiveFailures) 次）。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        return [pscustomobject]@{ SleepSeconds = $backoff; Action = "PendingTimeout" }
    }

    if ($res.Outcome -eq "AuthError" -or $res.AuthError) {
        $State.ConsecutiveFailures++
        $State.AuthCooldownUntilUtc = $NowUtc.AddSeconds($Config.auth_error_cooldown_seconds)
        $State.AuthCooldownCredHash = Get-CredentialFingerprint -Config $Config
        Write-Log "$($res.Message) 将进入 $($Config.auth_error_cooldown_seconds) 秒认证冷却期。" -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
        return [pscustomobject]@{ SleepSeconds = $Config.auth_error_cooldown_seconds; Action = "AuthError" }
    }

    $State.ConsecutiveFailures++
    $expFactor = [Math]::Pow(2, [Math]::Min(6, $State.ConsecutiveFailures - 1))
    $backoff = [int][Math]::Min($Config.max_retry_interval_seconds, ($Config.retry_interval_seconds * $expFactor))
    Write-Log "$($res.Message) 将在 ${backoff} 秒后重试（连续失败第 $($State.ConsecutiveFailures) 次）。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
    return [pscustomobject]@{ SleepSeconds = $backoff; Action = $res.Outcome }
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
    Write-Host "正在重启后台断网自动登录服务..." -ForegroundColor Cyan
    Stop-DaemonProcesses
    $procs = @(Start-BackgroundDaemon)
    $st = Get-DaemonRuntimeStatus -RunningProcs $procs
    if ($st.IsRunning -and $st.IsUpToDate) {
        Write-Host "后台监控服务已运行（PID: $($st.Pids -join ', ')，版本: $($st.RunningVersion)，SHA256: $($st.RunningSha256)），断网后将自动一键上网。" -ForegroundColor Green
    } else {
        Write-Host "警告：未能确认新版后台服务运行状态（$($st.Reason)），请查看 $LogPath。" -ForegroundColor Yellow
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
    Write-Log ("脚本版本: $ScriptVersion (SHA256: $RunningScriptSha256)") -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
    Write-Log ("外网连通状态: " + $(if ($online) { "在线" } else { "已断开" })) -Level $(if ($online) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
    Write-Log ("环境辅助校验: " + $(if ($campus.IsCampus) { "通过 - $($campus.Reason)" } else { "未通过 - $($campus.Reason)" })) -Level $(if ($campus.IsCampus) { "OK" } else { "WARN" }) -MaxLogSizeKB $Config.max_log_size_kb
    if ($campus.IsCampus) {
        $page = Get-WltCurrentIp -Config $Config
        if ($null -ne $page) {
            Write-Log "网络通登录页校验通过: $($page.TargetUrl)?cmd=disp | 当前 IP: $(Format-MaskedIp $page.Ip)" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
        } else {
            Write-Log "网络通登录页不可达或未通过特征校验。" -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        }
    }
    exit $(if ($online) { 0 } else { 2 })
}

if ($Once) {
    Write-Log "执行单次一键上网登录（版本: $ScriptVersion, SHA256: $RunningScriptSha256）..." -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
    $res = Invoke-WltLogin -Config $Config
    if ($res.Outcome -eq "AcceptedPending") {
        Write-Log $res.Message -Level "WARN" -MaxLogSizeKB $Config.max_log_size_kb
        if (Wait-PendingConnectivity -Config $Config) {
            Write-Log "等待生效轮询确认：外网已连通。" -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
            exit 0
        }
        Write-Log "等待生效超时：外网仍未连通。" -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
        exit 1
    } elseif ($res.Success) {
        Write-Log $res.Message -Level "OK" -MaxLogSizeKB $Config.max_log_size_kb
        exit 0
    } else {
        Write-Log $res.Message -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
        exit 1
    }
}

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
    Write-Log "USTC 校园网断网自动登录服务已启动（版本: $ScriptVersion，SHA256: $RunningScriptSha256，PID: $PID，模式: $($Config.mode)，检测间隔: $($Config.check_interval_seconds)s，退避上限: $($Config.max_retry_interval_seconds)s）。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb

    $daemonState = @{
        WasOffline           = $false
        FirstCheck           = $true
        ConsecutiveFailures  = 0
        AuthCooldownUntilUtc = [datetime]::MinValue
        AuthCooldownCredHash = ""
    }
    $lastConfigWriteUtc = if (Test-Path $ConfigPath) { (Get-Item $ConfigPath).LastWriteTimeUtc } else { [datetime]::MinValue }

    while ($true) {
        $netFp = Get-LocalNetworkFingerprint
        $sleepSeconds = $Config.check_interval_seconds

        try {
            if (Test-Path $ConfigPath) {
                $curWriteUtc = (Get-Item $ConfigPath).LastWriteTimeUtc
                if ($curWriteUtc -ne $lastConfigWriteUtc) {
                    $reloaded = Load-Config -Path $ConfigPath
                    if ($null -ne $reloaded) {
                        $Config = $reloaded
                        $lastConfigWriteUtc = $curWriteUtc
                        $syncRes = Sync-DaemonConfigChange -State $daemonState -NewConfig $Config
                        if ($syncRes.CooldownCleared) {
                            Write-Log "检测到凭据或登录参数变更，已热加载新配置并解除认证冷却（检测间隔: $($Config.check_interval_seconds)s）。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
                        } else {
                            Write-Log "检测到普通配置更新，已热加载新配置（检测间隔: $($Config.check_interval_seconds)s；若处于认证冷却期则继续保持）。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
                        }
                    }
                }
            }

            $stepResult = Invoke-DaemonStep -Config $Config -State $daemonState
            $sleepSeconds = $stepResult.SleepSeconds
        } catch {
            $daemonState.ConsecutiveFailures++
            $expFactor = [Math]::Pow(2, [Math]::Min(6, $daemonState.ConsecutiveFailures - 1))
            $sleepSeconds = [int][Math]::Min($Config.max_retry_interval_seconds, ($Config.retry_interval_seconds * $expFactor))
            Write-Log "监控循环发生异常: $($_.Exception.Message)，将在 ${sleepSeconds} 秒后继续。" -Level "ERROR" -MaxLogSizeKB $Config.max_log_size_kb
        }

        $waitRes = Wait-Interruptible -Seconds $sleepSeconds -BaselineFingerprint $netFp -WatchConfigPath $ConfigPath -BaselineConfigWriteUtc $lastConfigWriteUtc
        if ($waitRes.Interrupted) {
            if ($waitRes.Reason -eq "ConfigChanged") {
                Write-Log "检测到配置文件变更，立即重新加载配置。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
            } else {
                # 网络变化或睡眠唤醒时不重置 AuthCooldownUntilUtc，防止认证错误冷却被网络抖动绕过
                if (-not (Test-AuthCooldownActive -CooldownUntilUtc $daemonState.AuthCooldownUntilUtc)) {
                    $daemonState.ConsecutiveFailures = 0
                }
                Write-Log "检测到网络环境变化或系统从休眠唤醒（$($waitRes.Reason)），立即重新检测联网状态。" -Level "INFO" -MaxLogSizeKB $Config.max_log_size_kb
            }
        }
    }
} finally {
    Remove-DaemonPidFile
    if ($hasMutexHandle) {
        try { $mutex.ReleaseMutex() } catch {}
    }
    try { $mutex.Dispose() } catch {}
}
