<#
.SYNOPSIS
    USTC WLT AutoLogin 严格离线自动化安全与回归测试套件
.DESCRIPTION
    使用虚构凭据、本地回环 Mock 服务器、全拦截离线 DNS 桩与独立临时目录执行完整测试。
    绝不产生外部 DNS 请求、外部 TCP 连接或真实认证请求，绝不接触真实 config.json。
.PARAMETER TargetScriptPath
    可选，被测脚本路径（默认仓库根目录下的 wlt_auto_login.ps1；亦可用于隔离变异测试）。
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
#>

[CmdletBinding()]
param(
    [string]$TargetScriptPath = ""
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$TestsDir = if (-not [string]::IsNullOrEmpty($PSScriptRoot)) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$RepoRoot = Split-Path -Parent $TestsDir
$TargetScript = if (-not [string]::IsNullOrWhiteSpace($TargetScriptPath)) {
    [System.IO.Path]::GetFullPath($TargetScriptPath)
} else {
    Join-Path $RepoRoot "wlt_auto_login.ps1"
}

$TempRoot = Join-Path $env:TEMP ("wlt_test_suite_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null

$script:Passed = 0
$script:Failed = 0
$script:Failures = New-Object System.Collections.ArrayList
$script:ExternalDnsViolations = 0
$script:MockDnsTable = @{}

function Assert-Test {
    param(
        [bool]$Condition,
        [string]$Name,
        [string]$Detail = ""
    )
    if ($Condition) {
        $script:Passed++
        Write-Host "[PASS] $Name" -ForegroundColor Green
    } else {
        $script:Failed++
        $msg = if ([string]::IsNullOrEmpty($Detail)) { $Name } else { "$Name -- $Detail" }
        [void]$script:Failures.Add($msg)
        Write-Host "[FAIL] $msg" -ForegroundColor Red
    }
}

function Get-FreeTcpPort {
    $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $p = ([System.Net.IPEndPoint]$l.LocalEndpoint).Port
    $l.Stop()
    return $p
}

function Start-MockHttpServer {
    param(
        [int]$Port,
        [string]$GetHtml,
        [string]$PostHtml,
        [int]$GetStatus = 200,
        [string]$GetLocation = ""
    )
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$Port/")
    $listener.Start()
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($l, $gHtml, $pHtml, $gStatus, $gLoc)
        $reqs = New-Object System.Collections.ArrayList
        try {
            while ($l.IsListening) {
                $ctx = $l.GetContext()
                $req = $ctx.Request
                $body = ""
                if ($req.HasEntityBody) {
                    $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::ASCII)
                    $body = $sr.ReadToEnd()
                    $sr.Close()
                }
                [void]$reqs.Add([pscustomobject]@{ Method = $req.HttpMethod; RawUrl = $req.RawUrl; Body = $body })
                $gb = [System.Text.Encoding]::GetEncoding("gb18030")
                if ($req.HttpMethod -eq "GET") {
                    $ctx.Response.StatusCode = $gStatus
                    if (-not [string]::IsNullOrEmpty($gLoc)) {
                        $ctx.Response.Headers["Location"] = $gLoc
                    }
                    $buf = $gb.GetBytes($gHtml)
                } else {
                    $ctx.Response.StatusCode = 200
                    $buf = $gb.GetBytes($pHtml)
                }
                $ctx.Response.ContentType = "text/html; charset=gb2312"
                if ($buf.Length -gt 0) {
                    $ctx.Response.OutputStream.Write($buf, 0, $buf.Length)
                }
                $ctx.Response.Close()
            }
        } catch {
        }
        return $reqs
    }).AddArgument($listener).AddArgument($GetHtml).AddArgument($PostHtml).AddArgument($GetStatus).AddArgument($GetLocation)
    $handle = $ps.BeginInvoke()
    return [pscustomobject]@{ Listener = $listener; PS = $ps; Handle = $handle }
}

function Stop-MockHttpServer {
    param($Srv)
    if ($null -eq $Srv) { return @() }
    try { $Srv.Listener.Stop() } catch {}
    try { $Srv.Listener.Close() } catch {}
    Start-Sleep -Milliseconds 120
    $out = @()
    try {
        $raw = $Srv.PS.EndInvoke($Srv.Handle)
        $out = @($raw | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    } catch {}
    try { $Srv.PS.Dispose() } catch {}
    return $out
}

try {
    Write-Host "=== USTC WLT AutoLogin 严格离线测试套件 ===" -ForegroundColor Cyan
    Write-Host "目标脚本: $TargetScript" -ForegroundColor Gray
    Write-Host "隔离临时目录: $TempRoot" -ForegroundColor Gray
    Write-Host ""

    # ------------------------------------------------------------------
    # Suite 1: Encoding & PowerShell 5.1 Syntax
    # ------------------------------------------------------------------
    $rawBytes = [System.IO.File]::ReadAllBytes($TargetScript)
    $hasBom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF)
    Assert-Test $hasBom "S1.1 wlt_auto_login.ps1 具有 UTF-8 BOM（兼容 PowerShell 5.1）"

    $tokens = $null; $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($TargetScript, [ref]$tokens, [ref]$parseErrors) | Out-Null
    Assert-Test ($parseErrors.Count -eq 0) "S1.2 PowerShell 5.1 语法解析 0 错误" "Errors=$($parseErrors.Count)"

    # Load production functions into isolated scope (never executing main entry)
    $srcText = [System.IO.File]::ReadAllText($TargetScript, [System.Text.Encoding]::UTF8)
    $startIdx = $srcText.IndexOf('$ScriptVersion =')
    $mainIdx = $srcText.IndexOf('# ==================== 主入口 ====================')
    $funcBody = $srcText.Substring($startIdx, $mainIdx - $startIdx)
    $CanonicalScriptPath = [System.IO.Path]::GetFullPath($TargetScript)
    $ScriptDir = $TempRoot
    $ConfigPath = Join-Path $TempRoot "isolated_config.json"
    $LogPath = Join-Path $TempRoot "isolated_test.log"
    $PidFilePath = Join-Path $TempRoot ".wlt_daemon.pid"
    Invoke-Expression $funcBody

    # Re-bind isolated paths so nothing ever touches real workspace files
    $ScriptDir = $TempRoot
    $ConfigPath = Join-Path $TempRoot "isolated_config.json"
    $LogPath = Join-Path $TempRoot "isolated_test.log"
    $PidFilePath = Join-Path $TempRoot ".wlt_daemon.pid"
    $CanonicalScriptPath = [System.IO.Path]::GetFullPath($TargetScript)

    # STRICT OFFLINE GUARD: intercept ALL DNS lookups so no external DNS/TCP can ever occur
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
        $key = $HostName.ToLowerInvariant()
        if ($script:MockDnsTable.ContainsKey($key)) {
            return @($script:MockDnsTable[$key] | Where-Object { $null -ne $_ })
        }
        if ($key -eq "localhost") {
            return @("127.0.0.1")
        }
        $script:ExternalDnsViolations++
        throw "OFFLINE_TEST_VIOLATION: Attempted real DNS lookup for '$HostName'"
    }

    # ------------------------------------------------------------------
    # Suite 2: Consecutive Save-Config on Existing File (>= 3 times)
    # ------------------------------------------------------------------
    $cfgSaveDir = Join-Path $TempRoot "save_test"
    New-Item -ItemType Directory -Path $cfgSaveDir -Force | Out-Null
    $cfgSavePath = Join-Path $cfgSaveDir "config.json"
    $saveErrors = @()
    foreach ($interval in @(15, 20, 25)) {
        try {
            $c = Get-DefaultConfig
            $c.username = "dummy_user_$interval"
            $c.check_interval_seconds = $interval
            Save-Config -Config $c -Path $cfgSavePath
            $roundtrip = Load-Config -Path $cfgSavePath
            if ($roundtrip.check_interval_seconds -ne $interval) {
                $saveErrors += "Roundtrip mismatch at $interval"
            }
        } catch {
            $saveErrors += $_.Exception.Message
        }
    }
    Assert-Test ($saveErrors.Count -eq 0) "S2.1 已有配置文件连续保存 3 次并回读均成功（File.Replace [NullString]::Value + DACL）" ($saveErrors -join "; ")

    $savedBytes = [System.IO.File]::ReadAllBytes($cfgSavePath)
    $noUtf8Bom = -not ($savedBytes.Length -ge 3 -and $savedBytes[0] -eq 0xEF -and $savedBytes[1] -eq 0xBB -and $savedBytes[2] -eq 0xBF)
    $parsedSaved = Get-Content -Path $cfgSavePath -Raw -Encoding UTF8 | ConvertFrom-Json
    $hasInternalKey = $null -ne $parsedSaved.PSObject.Properties["_pin_status"]
    Assert-Test ($noUtf8Bom -and (-not $hasInternalKey) -and $parsedSaved.check_interval_seconds -eq 25 -and $parsedSaved.username -eq "dummy_user_25") "S2.2 连续 3 次保存后为 UTF-8 无 BOM、无内部字段泄漏且内容准确"

    $aclRules = (Get-Acl $cfgSavePath).Access
    $nonPrivRules = @($aclRules | Where-Object { $_.IdentityReference.Value -match '(?i)\\Users$|Everyone|CodexSandboxUsers|Authenticated Users' })
    $ownerUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $hasOwnerRule = @($aclRules | Where-Object { $_.IdentityReference.Value -eq $ownerUser }).Count -gt 0
    Assert-Test (($nonPrivRules.Count -eq 0) -and $hasOwnerRule) "S2.3 保存后 NTFS ACL 保留当前所有者且移除非特权/其他用户权限" "NonPriv=$($nonPrivRules.Count) HasOwner=$hasOwnerRule"

    $leftoverTmps = @(Get-ChildItem -Path $cfgSaveDir -Filter "*.tmp")
    Assert-Test ($leftoverTmps.Count -eq 0) "S2.4 连续保存后目录内无残留 .tmp 临时文件" "TmpCount=$($leftoverTmps.Count)"

    # ------------------------------------------------------------------
    # Suite 3: Malformed JSON & Atomic Write Failure Recovery
    # ------------------------------------------------------------------
    $badJsonPath = Join-Path $TempRoot "corrupt.json"
    [System.IO.File]::WriteAllText($badJsonPath, "{ bad json !!!", (New-Object System.Text.UTF8Encoding($false)))
    $threwOnCorrupt = $false
    try { Load-Config -Path $badJsonPath | Out-Null } catch { $threwOnCorrupt = $true }
    Assert-Test $threwOnCorrupt "S3.1 损坏的 JSON 配置文件触发明确解析异常"

    $beforeLockContent = [System.IO.File]::ReadAllText($cfgSavePath, [System.Text.Encoding]::UTF8)
    $lockStream = New-Object System.IO.FileStream($cfgSavePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    $threwOnLocked = $false
    try {
        $cLock = Get-DefaultConfig
        $cLock.check_interval_seconds = 99
        Save-Config -Config $cLock -Path $cfgSavePath
    } catch {
        $threwOnLocked = $true
    } finally {
        $lockStream.Dispose()
    }
    $afterLockContent = [System.IO.File]::ReadAllText($cfgSavePath, [System.Text.Encoding]::UTF8)
    $leftoverAfterFail = @(Get-ChildItem -Path $cfgSaveDir -Filter "*.tmp")
    Assert-Test ($threwOnLocked -and ($afterLockContent -eq $beforeLockContent) -and ($leftoverAfterFail.Count -eq 0)) "S3.2 原子写入失败时原配置文件完好无损且自动清理 .tmp 临时文件"

    # ------------------------------------------------------------------
    # Suite 4: Security Parameter Type Anomalies & Optional Allowlist Fail-Closed
    # ------------------------------------------------------------------
    $badAnchorCases = @(
        '{"require_campus_anchor": null}',
        '{"require_campus_anchor": ""}',
        '{"require_campus_anchor": "false"}',
        '{"require_campus_anchor": "true"}',
        '{"require_campus_anchor": 0}',
        '{"require_campus_anchor": 1}',
        '{"require_campus_anchor": []}',
        '{"require_campus_anchor": {}}',
        '{}'
    )
    $allFailedClosed = $true
    $badCaseDetail = ""
    foreach ($jsonCase in $badAnchorCases) {
        $pCase = Join-Path $TempRoot ("case_" + [guid]::NewGuid().ToString("N") + ".json")
        [System.IO.File]::WriteAllText($pCase, $jsonCase, (New-Object System.Text.UTF8Encoding($false)))
        $loaded = Load-Config -Path $pCase
        if ($loaded.require_campus_anchor -ne $true) {
            $allFailedClosed = $false
            $badCaseDetail = "Failed on $jsonCase -> got $($loaded.require_campus_anchor)"
            break
        }
    }
    Assert-Test $allFailedClosed "S4.1 require_campus_anchor 面对 null/空串/字符串/数字/数组/对象/缺失字段全部 Fail-Closed 为 true" $badCaseDetail

    $explicitFalsePath = Join-Path $TempRoot "explicit_false.json"
    [System.IO.File]::WriteAllText($explicitFalsePath, '{"require_campus_anchor": false}', (New-Object System.Text.UTF8Encoding($false)))
    $loadedFalse = Load-Config -Path $explicitFalsePath
    Assert-Test ($loadedFalse.require_campus_anchor -eq $false) "S4.2 仅原生 JSON 布尔值 false 可显式关闭 require_campus_anchor"

    $badSecPath = Join-Path $TempRoot "bad_sec.json"
    $badSecJson = @'
{
  "mode": "bogus",
  "check_interval_seconds": -5,
  "retry_interval_seconds": 0,
  "max_retry_interval_seconds": 99999,
  "pending_verify_seconds": 0,
  "auth_error_cooldown_seconds": 1,
  "http_timeout_ms": 50,
  "allowed_wlt_ips": ["not-an-ip", 123],
  "allowed_client_cidrs": ["0.0.0.0/0", "10.0.0.0/4", "bad-cidr"],
  "campus_tls_anchors": {},
  "check_endpoints": []
}
'@
    [System.IO.File]::WriteAllText($badSecPath, $badSecJson, (New-Object System.Text.UTF8Encoding($false)))
    $normSec = Load-Config -Path $badSecPath
    $secOk = ($normSec.mode -eq "oneclick") -and
             ($normSec.check_interval_seconds -eq 5) -and
             ($normSec.retry_interval_seconds -eq 5) -and
             ($normSec.max_retry_interval_seconds -eq 1800) -and
             ($normSec.pending_verify_seconds -eq 3) -and
             ($normSec.auth_error_cooldown_seconds -eq 60) -and
             ($normSec.http_timeout_ms -eq 1000) -and
             (@($normSec.allowed_wlt_ips) -contains "202.38.64.59") -and
             (@($normSec.allowed_client_cidrs) -notcontains "0.0.0.0/0") -and
             (@($normSec.allowed_client_cidrs) -contains "202.38.64.0/19") -and
             (@($normSec.campus_tls_anchors).Count -ge 1) -and
             (@($normSec.check_endpoints).Count -ge 1)
    Assert-Test $secOk "S4.3 非法 CIDR(0.0.0.0/0)、非法 IP 白名单与越界参数全部 Fail-Closed 回退/钳制"

    # S4.4: Optional gateway/SSID allowlist 5-case matrix (missing, [], wrong type, all-invalid, partial-invalid)
    $mockGw = { @("192.0.2.10") }
    $mockSsid = { "CampusWiFi" }

    function Invoke-PinCase {
        param([string]$JsonText, [scriptblock]$GwFn = $mockGw, [scriptblock]$SsidFn = $mockSsid)
        $p = Join-Path $TempRoot ("pin_" + [guid]::NewGuid().ToString("N") + ".json")
        [System.IO.File]::WriteAllText($p, $JsonText, (New-Object System.Text.UTF8Encoding($false)))
        $c = Load-Config -Path $p
        return (Test-OptionalLocalNetworkPins -Config $c -GetGatewaysFn $GwFn -GetSsidFn $SsidFn)
    }

    $pinMissing  = Invoke-PinCase '{}'
    $pinEmpty    = Invoke-PinCase '{"allowed_gateway_ips": [], "allowed_wifi_ssids": []}'
    Assert-Test ($pinMissing.Passed -and $pinEmpty.Passed) "S4.4a 字段缺失与显式空数组 [] 均正确视为未启用白名单（Passed=True）"

    $failClosedCases = @(
        '{"allowed_gateway_ips": null}',
        '{"allowed_gateway_ips": "192.0.2.10"}',
        '{"allowed_gateway_ips": 123}',
        '{"allowed_gateway_ips": {}}',
        '{"allowed_gateway_ips": ["999.999.1.1"]}',
        '{"allowed_gateway_ips": [""]}',
        '{"allowed_wifi_ssids": null}',
        '{"allowed_wifi_ssids": "CampusWiFi"}',
        '{"allowed_wifi_ssids": 123}',
        '{"allowed_wifi_ssids": [""]}',
        '{"allowed_wifi_ssids": [123]}'
    )
    $allPinsClosed = $true
    $pinFailDetail = ""
    foreach ($fc in $failClosedCases) {
        $r = Invoke-PinCase $fc
        if ($r.Passed) {
            $allPinsClosed = $false
            $pinFailDetail = "Fail-Open on $fc"
            break
        }
    }
    Assert-Test $allPinsClosed "S4.4b 网关/SSID 白名单类型错误或全部条目无效时严格 Fail-Closed（Passed=False）" $pinFailDetail

    $pinPartialMatch    = Invoke-PinCase '{"allowed_gateway_ips": ["192.0.2.10", "bad-ip"]}' -GwFn { @("192.0.2.10") }
    $pinPartialMismatch = Invoke-PinCase '{"allowed_gateway_ips": ["192.0.2.10", "bad-ip"]}' -GwFn { @("192.0.2.99") }
    Assert-Test ($pinPartialMatch.Passed -and (-not $pinPartialMismatch.Passed)) "S4.4c 部分条目无效时告警忽略非法项并仍对有效项强制校验"

    # S4.4d: Idempotence across repeated Normalize-Config calls + Save-Config refusal + repair flow
    $idemOk = $true
    $idemDetail = ""
    foreach ($idemJson in @('{"allowed_wifi_ssids": "CampusWiFi"}', '{"allowed_gateway_ips": ["999.999.1.1"]}')) {
        $pIdem = Join-Path $TempRoot ("idem_" + [guid]::NewGuid().ToString("N") + ".json")
        [System.IO.File]::WriteAllText($pIdem, $idemJson, (New-Object System.Text.UTF8Encoding($false)))
        $cIdem = Load-Config -Path $pIdem
        $r1 = Test-OptionalLocalNetworkPins -Config $cIdem -GetGatewaysFn $mockGw -GetSsidFn $mockSsid
        $cIdem = Normalize-Config -Config $cIdem
        $r2 = Test-OptionalLocalNetworkPins -Config $cIdem -GetGatewaysFn $mockGw -GetSsidFn $mockSsid
        $cIdem = Normalize-Config -Config $cIdem
        $r3 = Test-OptionalLocalNetworkPins -Config $cIdem -GetGatewaysFn $mockGw -GetSsidFn $mockSsid

        $saveRefused = $false
        try { Save-Config -Config $cIdem -Path $pIdem } catch { $saveRefused = $true }
        $afterRefuseRaw = [System.IO.File]::ReadAllText($pIdem, [System.Text.Encoding]::UTF8)
        $cReload = Load-Config -Path $pIdem
        $r4 = Test-OptionalLocalNetworkPins -Config $cReload -GetGatewaysFn $mockGw -GetSsidFn $mockSsid

        if ($r1.Passed -or $r2.Passed -or $r3.Passed -or (-not $saveRefused) -or ($afterRefuseRaw -ne $idemJson) -or $r4.Passed) {
            $idemOk = $false
            $idemDetail = "Json=$idemJson r1=$($r1.Passed) r2=$($r2.Passed) r3=$($r3.Passed) saveRefused=$saveRefused r4=$($r4.Passed)"
            break
        }
    }
    Assert-Test $idemOk "S4.4d 多次 Normalize-Config 保持 Fail-Closed 幂等，且未修正前 Save-Config 拒绝保存并保持原文件完整" $idemDetail

    # S4.4e: Wizard repair chain (invalid -> explicit Clear-InvalidOptionalPin OR valid IP fix -> Normalize -> Save -> Reload)
    $pWiz = Join-Path $TempRoot ("wiz_" + [guid]::NewGuid().ToString("N") + ".json")
    [System.IO.File]::WriteAllText($pWiz, '{"allowed_gateway_ips": ["999.999.1.1"], "allowed_wifi_ssids": "BadString"}', (New-Object System.Text.UTF8Encoding($false)))
    $cWiz = Load-Config -Path $pWiz
    Clear-InvalidOptionalPin -Config $cWiz -Name "allowed_wifi_ssids"
    $cWiz.allowed_gateway_ips = @("192.0.2.10")
    $cWiz = Normalize-Config -Config $cWiz
    Save-Config -Config $cWiz -Path $pWiz
    $cWizReload = Load-Config -Path $pWiz
    $wizMatch    = Test-OptionalLocalNetworkPins -Config $cWizReload -GetGatewaysFn { @("192.0.2.10") } -GetSsidFn { "AnySSID" }
    $wizMismatch = Test-OptionalLocalNetworkPins -Config $cWizReload -GetGatewaysFn { @("192.0.2.99") } -GetSsidFn { "AnySSID" }
    Assert-Test ($wizMatch.Passed -and (-not $wizMismatch.Passed)) "S4.4e 配置向导修正链路（显式重置无效项 + 填入合法网关）保存重载后正确生效"

    # ------------------------------------------------------------------
    # Suite 5: Direct Production Get-DaemonProcesses Coverage (0, 1, 2 + Noise)
    # ------------------------------------------------------------------
    $fakeTarget = "C:\MockApp\wlt_auto_login.ps1"
    $noiseProcs = @(
        [pscustomobject]@{ ProcessId = 99999; CommandLine = "powershell.exe -File `"$fakeTarget`"" },
        [pscustomobject]@{ ProcessId = 20001; CommandLine = 'powershell.exe -NoProfile -File "D:\OtherFolder\wlt_auto_login.ps1"' },
        [pscustomobject]@{ ProcessId = 20002; CommandLine = "powershell.exe -File `"$fakeTarget`" -Status" },
        [pscustomobject]@{ ProcessId = 20003; CommandLine = "powershell.exe -File `"$fakeTarget`" -Configure" },
        [pscustomobject]@{ ProcessId = 20004; CommandLine = "powershell.exe -File `"$fakeTarget`" -Once" },
        [pscustomobject]@{ ProcessId = 20005; CommandLine = "powershell.exe -File `"$fakeTarget`" -CheckOnly" },
        [pscustomobject]@{ ProcessId = 20006; CommandLine = "powershell.exe -File `"$fakeTarget`" -InstallAutostart" },
        [pscustomobject]@{ ProcessId = 20007; CommandLine = "powershell.exe -File `"$fakeTarget`" -UninstallAutostart" },
        [pscustomobject]@{ ProcessId = 20008; CommandLine = "" },
        [pscustomobject]@{ ProcessId = 20009; CommandLine = $null },
        [pscustomobject]@{ ProcessId = 20010; CommandLine = "powershell.exe -Command `"Write-Host hi`"" }
    )
    $match1 = [pscustomobject]@{ ProcessId = 30001; CommandLine = "`"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -WindowStyle Hidden -File `"$fakeTarget`"" }
    $match2 = [pscustomobject]@{ ProcessId = 30002; CommandLine = "powershell.exe -File `"$fakeTarget`" -Foreground" }

    $res0 = @(Get-DaemonProcesses -QueryProcessesFn { $noiseProcs } -TargetScriptPath $fakeTarget -CurrentProcessId 99999)
    $res1 = @(Get-DaemonProcesses -QueryProcessesFn { $noiseProcs + @($match1) } -TargetScriptPath $fakeTarget -CurrentProcessId 99999)
    $res2 = @(Get-DaemonProcesses -QueryProcessesFn { $noiseProcs + @($match1, $match2) } -TargetScriptPath $fakeTarget -CurrentProcessId 99999)

    $s5Ok = ($res0.Count -eq 0) -and
            ($res1.Count -eq 1) -and ($res1[0].ProcessId -eq 30001) -and
            ($res2.Count -eq 2) -and ($res2[0].ProcessId -eq 30001) -and ($res2[1].ProcessId -eq 30002)
    Assert-Test $s5Ok "S5 直接调用生产函数 Get-DaemonProcesses：0/1/2 匹配进程计数准确且过滤异目录/非守护/无效命令行/自身 PID" "Counts=$($res0.Count),$($res1.Count),$($res2.Count)"

    # ------------------------------------------------------------------
    # Suite 6: Unrelated HTML, Non-USTC IP, Redirect, Target IP Pinning, DNS Hijack
    # ------------------------------------------------------------------
    $validWltHtml = @'
<HTML><HEAD><TITLE>网络通</TITLE></HEAD><BODY>
<form action=/cgi-bin/ip method=post name=login>
<input name=cmd value=login type=hidden>
<input type=hidden name=ip value=202.38.64.100>
<INPUT name=name><INPUT name=password type=password>
<INPUT type=submit name=set value="一键上网">
中国科学技术大学校园网 nic@ustc.edu.cn
</form></BODY></HTML>
'@

    $portHotel = Get-FreeTcpPort
    $srvHotel = Start-MockHttpServer -Port $portHotel -GetHtml "<html><title>Hotel WiFi</title><body>Free Internet</body></html>" -PostHtml "stolen"
    try {
        $cfgHotel = Get-DefaultConfig
        $cfgHotel.username = "dummy_secret_user"; $cfgHotel.password = "S3cr3t!Pass99"
        $cfgHotel.wlt_url = "http://127.0.0.1:$portHotel/cgi-bin/ip"; $cfgHotel.wlt_fallback_url = ""
        $cfgHotel.allowed_wlt_ips = @("127.0.0.1"); $cfgHotel.require_campus_anchor = $false
        $resHotel = Invoke-WltLogin -Config $cfgHotel
    } finally {
        $reqsHotel = @(Stop-MockHttpServer -Srv $srvHotel)
    }
    $postsHotel = @($reqsHotel | Where-Object { $_.Method -eq "POST" })
    Assert-Test (($resHotel.Outcome -eq "CampusBlocked") -and (-not $resHotel.Success) -and ($postsHotel.Count -eq 0)) "S6.1 无关 HTML 登录页（酒店 Wi-Fi）拒绝提交凭据（POST=0）"

    $portFakeIp = Get-FreeTcpPort
    $srvFakeIp = Start-MockHttpServer -Port $portFakeIp -GetHtml ($validWltHtml.Replace("202.38.64.100", "192.168.1.50")) -PostHtml "stolen"
    try {
        $cfgFakeIp = Get-DefaultConfig
        $cfgFakeIp.username = "dummy_secret_user"; $cfgFakeIp.password = "S3cr3t!Pass99"
        $cfgFakeIp.wlt_url = "http://127.0.0.1:$portFakeIp/cgi-bin/ip"; $cfgFakeIp.wlt_fallback_url = ""
        $cfgFakeIp.allowed_wlt_ips = @("127.0.0.1"); $cfgFakeIp.require_campus_anchor = $false
        $resFakeIp = Invoke-WltLogin -Config $cfgFakeIp
    } finally {
        $reqsFakeIp = @(Stop-MockHttpServer -Srv $srvFakeIp)
    }
    $postsFakeIp = @($reqsFakeIp | Where-Object { $_.Method -eq "POST" })
    Assert-Test (($resFakeIp.Outcome -eq "CampusBlocked") -and ($postsFakeIp.Count -eq 0)) "S6.2 伪造页面返回非校内 IP(192.168.1.50) 时拒绝提交凭据（POST=0）"

    $portRedir = Get-FreeTcpPort
    $srvRedir = Start-MockHttpServer -Port $portRedir -GetHtml "redirect" -PostHtml "stolen" -GetStatus 302 -GetLocation "http://evil.invalid/login"
    try {
        $cfgRedir = Get-DefaultConfig
        $cfgRedir.username = "dummy_secret_user"; $cfgRedir.password = "S3cr3t!Pass99"
        $cfgRedir.wlt_url = "http://127.0.0.1:$portRedir/cgi-bin/ip"; $cfgRedir.wlt_fallback_url = ""
        $cfgRedir.allowed_wlt_ips = @("127.0.0.1"); $cfgRedir.require_campus_anchor = $false
        $resRedir = Invoke-WltLogin -Config $cfgRedir
    } finally {
        $reqsRedir = @(Stop-MockHttpServer -Srv $srvRedir)
    }
    $postsRedir = @($reqsRedir | Where-Object { $_.Method -eq "POST" })
    Assert-Test (($resRedir.Outcome -eq "CampusBlocked") -and ($postsRedir.Count -eq 0)) "S6.3 HTTP 302 重定向门户拒绝跟随并禁止提交凭据（POST=0）"

    $portPin = Get-FreeTcpPort
    $srvPin = Start-MockHttpServer -Port $portPin -GetHtml $validWltHtml -PostHtml "stolen"
    try {
        $cfgPin = Get-DefaultConfig
        $cfgPin.username = "dummy_secret_user"; $cfgPin.password = "S3cr3t!Pass99"
        $cfgPin.wlt_url = "http://127.0.0.1:$portPin/cgi-bin/ip"; $cfgPin.wlt_fallback_url = ""
        $cfgPin.allowed_wlt_ips = @("202.38.64.59"); $cfgPin.require_campus_anchor = $false
        $resPin = Invoke-WltLogin -Config $cfgPin
    } finally {
        $reqsPin = @(Stop-MockHttpServer -Srv $srvPin)
    }
    Assert-Test (($resPin.Outcome -eq "CampusBlocked") -and ($reqsPin.Count -eq 0)) "S6.4 目标 IP 白名单拦截非白名单地址（总请求=0）"

    # S6.5: Active DNS hijack blocks fallback; DNS empty/timeout allows whitelisted fallback
    $cfgHijack = Get-DefaultConfig
    $cfgHijack.wlt_url = "http://wlt.test.invalid/cgi-bin/ip"
    $cfgHijack.wlt_fallback_url = "http://202.38.64.59/cgi-bin/ip"
    $cfgHijack.allowed_wlt_hosts = @("wlt.test.invalid")
    $cfgHijack.allowed_wlt_ips = @("202.38.64.59")

    $script:MockDnsTable["wlt.test.invalid"] = @("192.168.99.1")
    $hijackTargets = @(Get-VerifiedWltTargets -Config $cfgHijack)
    $script:MockDnsTable["wlt.test.invalid"] = @()
    $timeoutTargets = @(Get-VerifiedWltTargets -Config $cfgHijack)
    Assert-Test (($hijackTargets.Count -eq 0) -and ($timeoutTargets.Count -eq 1) -and ($timeoutTargets[0].PinnedIPv4 -eq "202.38.64.59")) "S6.5 主动 DNS 劫持返回非白名单 IP 时禁用回退（targets=0），纯 DNS 无结果时允许白名单回退"

    # ------------------------------------------------------------------
    # Suite 7: Strictly Offline TLS Anchor Failure Tests (Zero External DNS/TCP)
    # ------------------------------------------------------------------
    $script:MockDnsTable["anchor.test.invalid"] = @()
    $portClosedTls = Get-FreeTcpPort
    $portWltBlocked = Get-FreeTcpPort
    $srvBlocked = Start-MockHttpServer -Port $portWltBlocked -GetHtml $validWltHtml -PostHtml "stolen"
    try {
        $cfgTlsFail = Get-DefaultConfig
        $cfgTlsFail.username = "dummy_secret_user"; $cfgTlsFail.password = "S3cr3t!Pass99"
        $cfgTlsFail.wlt_url = "http://127.0.0.1:$portWltBlocked/cgi-bin/ip"; $cfgTlsFail.wlt_fallback_url = ""
        $cfgTlsFail.allowed_wlt_ips = @("127.0.0.1")
        $cfgTlsFail.allowed_client_cidrs = @("127.0.0.0/8", "202.38.64.0/19")
        $cfgTlsFail.require_campus_anchor = $true
        $cfgTlsFail.campus_tls_anchors = @([ordered]@{ host = "anchor.test.invalid"; fallback_ip = "127.0.0.1"; port = $portClosedTls })
        $cfgTlsFail.http_timeout_ms = 1000
        $resTlsFail = Invoke-WltLogin -Config $cfgTlsFail
    } finally {
        $reqsBlocked = @(Stop-MockHttpServer -Srv $srvBlocked)
    }
    Assert-Test (($resTlsFail.Outcome -eq "CampusBlocked") -and ($reqsBlocked.Count -eq 0)) "S7.1 离线锚点不可达时阻断全部登录请求（总请求=0，无外部 DNS）"

    $portBadTls = Get-FreeTcpPort
    $badTlsListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $portBadTls)
    $badTlsListener.Start()
    $badTlsPs = [powershell]::Create()
    [void]$badTlsPs.AddScript({
        param($tl)
        try {
            $c = $tl.AcceptTcpClient()
            $b = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`n`r`nNot TLS")
            $c.GetStream().Write($b, 0, $b.Length)
            $c.Close()
        } catch {}
    }).AddArgument($badTlsListener)
    $badTlsH = $badTlsPs.BeginInvoke()
    try {
        $tlsRes = Test-StrictTlsAnchor -AnchorHost "anchor.test.invalid" -FallbackIp "127.0.0.1" -Port $portBadTls -AllowedCidrs @("127.0.0.0/8") -TimeoutMs 1200 -ResolveFn { param($h, $t) @("127.0.0.1") }
    } finally {
        try { $badTlsListener.Stop() } catch {}
        try { $badTlsPs.EndInvoke($badTlsH) | Out-Null } catch {}
        $badTlsPs.Dispose()
    }
    Assert-Test (-not $tlsRes.Passed) "S7.2 伪造非 TLS/无效证书锚点响应被严格校验拒绝（完全离线）"

    # ------------------------------------------------------------------
    # Suite 8: AcceptedPending & Non-Public Probe Rejection
    # ------------------------------------------------------------------
    $portLoop204 = Get-FreeTcpPort
    $srvLoop204 = Start-MockHttpServer -Port $portLoop204 -GetHtml "" -PostHtml "" -GetStatus 204
    try {
        $script:MockDnsTable["probe.test.invalid"] = @("127.0.0.1")
        $cfgLoopProbe = Get-DefaultConfig
        $cfgLoopProbe.check_endpoints = @([ordered]@{ url = "http://probe.test.invalid:$portLoop204/generate_204"; expected_status = 204 })
        $loopOnline = Test-InternetConnected -Config $cfgLoopProbe
    } finally {
        Stop-MockHttpServer -Srv $srvLoop204 | Out-Null
    }
    Assert-Test (-not $loopOnline) "S8.0 连通性探测拒绝解析到非公网 IP(127.0.0.1) 的伪造 204 响应"

    $portPending = Get-FreeTcpPort
    $portDeadCheck = Get-FreeTcpPort
    $okRespHtml = "<html><body>用户dummy_secret_user拥有的权限 <td>信息：网络设置成功<p></td></body></html>"
    $srvPending = Start-MockHttpServer -Port $portPending -GetHtml $validWltHtml -PostHtml $okRespHtml
    try {
        $cfgPend = Get-DefaultConfig
        $cfgPend.username = "dummy_secret_user"; $cfgPend.password = "S3cr3t!Pass99"
        Set-LogRedactionSecrets -Secrets @("dummy_secret_user", "S3cr3t!Pass99")
        $cfgPend.wlt_url = "http://127.0.0.1:$portPending/cgi-bin/ip"; $cfgPend.wlt_fallback_url = ""
        $cfgPend.allowed_wlt_ips = @("127.0.0.1"); $cfgPend.require_campus_anchor = $false
        $cfgPend.check_endpoints = @([ordered]@{ url = "http://127.0.0.1:$portDeadCheck/generate_204"; expected_status = 204 })
        $cfgPend.http_timeout_ms = 1000
        $resPend = Invoke-WltLogin -Config $cfgPend
    } finally {
        $reqsPend = @(Stop-MockHttpServer -Srv $srvPending)
    }
    $postsPend = @($reqsPend | Where-Object { $_.Method -eq "POST" })
    Assert-Test (($resPend.Outcome -eq "AcceptedPending") -and (-not $resPend.Success) -and $resPend.PendingPropagation -and ($postsPend.Count -eq 1)) "S8.1 服务端返回成功但外网未通时返回 AcceptedPending 且 Success=False"

    $script:loginCalls8 = 0
    $st8a = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 1; AuthCooldownUntilUtc = [datetime]::MinValue; AuthCooldownCredHash = "" }
    $step8a = Invoke-DaemonStep -Config $cfgPend -State $st8a `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:loginCalls8++; [pscustomobject]@{ Outcome = "AcceptedPending"; Success = $false; AuthError = $false; PendingPropagation = $true; CampusBlocked = $false; Message = "pending" } } `
        -PendingWaitFn { param($c) $false }
    Assert-Test (($step8a.Action -eq "PendingTimeout") -and ($st8a.ConsecutiveFailures -eq 2) -and ($script:loginCalls8 -eq 1) -and ($step8a.SleepSeconds -ge $cfgPend.retry_interval_seconds)) "S8.2 等待生效超时后不误清零失败计数、不重复提交凭据且进入退避"

    $script:loginCalls8b = 0
    $st8b = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 2; AuthCooldownUntilUtc = [datetime]::MinValue; AuthCooldownCredHash = "" }
    $step8b = Invoke-DaemonStep -Config $cfgPend -State $st8b `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:loginCalls8b++; [pscustomobject]@{ Outcome = "AcceptedPending"; Success = $false; AuthError = $false; PendingPropagation = $true; CampusBlocked = $false; Message = "pending" } } `
        -PendingWaitFn { param($c) $true }
    Assert-Test (($step8b.Action -eq "PendingRecovered") -and ($st8b.ConsecutiveFailures -eq 0) -and (-not $st8b.WasOffline) -and ($script:loginCalls8b -eq 1)) "S8.3 等待生效轮询期间外网恢复则清零计数且无重复提交"

    # ------------------------------------------------------------------
    # Suite 9: Running Process Version/Hash vs Disk Version Consistency
    # ------------------------------------------------------------------
    $fakeDiskScript = Join-Path $TempRoot "fake_script.ps1"
    $fakePidFile = Join-Path $TempRoot "fake_daemon.pid"
    [System.IO.File]::WriteAllText($fakeDiskScript, "# version 1", (New-Object System.Text.UTF8Encoding($false)))
    $shaV1 = Get-FileSha256Hex -FilePath $fakeDiskScript -Length 12
    $curProcStart = (Get-Process -Id $PID).StartTime
    $mockProc = [pscustomobject]@{ ProcessId = $PID; CreationDate = $curProcStart }

    # Call REAL production Write-DaemonPidFile (twice to verify overwrite works too!)
    Write-DaemonPidFile -Path $fakePidFile -ProcessId $PID -Version $ScriptVersion -ScriptSha256 $shaV1 -ScriptPathValue $fakeDiskScript
    Write-DaemonPidFile -Path $fakePidFile -ProcessId $PID -Version $ScriptVersion -ScriptSha256 $shaV1 -ScriptPathValue $fakeDiskScript
    $rtGood = Get-DaemonRuntimeStatus -RunningProcs @($mockProc) -DiskScriptPath $fakeDiskScript -PidMetaPath $fakePidFile
    Assert-Test ($rtGood.IsRunning -and $rtGood.IsUpToDate -and ($rtGood.RunningSha256 -eq $shaV1)) "S9.1 Write-DaemonPidFile 与 Get-DaemonRuntimeStatus 联合校验一致时 IsUpToDate=True"

    [System.IO.File]::WriteAllText($fakeDiskScript, "# version 2 modified", (New-Object System.Text.UTF8Encoding($false)))
    $rtStale = Get-DaemonRuntimeStatus -RunningProcs @($mockProc) -DiskScriptPath $fakeDiskScript -PidMetaPath $fakePidFile
    Assert-Test ($rtStale.IsRunning -and (-not $rtStale.IsUpToDate) -and ($rtStale.RunningSha256 -ne $rtStale.DiskSha256)) "S9.2 磁盘脚本更新后精准识别旧进程哈希不一致（IsUpToDate=False）"

    Remove-Item $fakePidFile -Force
    $rtLegacy = Get-DaemonRuntimeStatus -RunningProcs @($mockProc) -DiskScriptPath $fakeDiskScript -PidMetaPath $fakePidFile
    Assert-Test ($rtLegacy.IsRunning -and (-not $rtLegacy.IsUpToDate) -and ($rtLegacy.RunningVersion -like "*旧版*")) "S9.3 缺少版本元数据的旧版进程被准确标记为未更新"

    # ------------------------------------------------------------------
    # Suite 10: Log Sanitization & Redaction
    # ------------------------------------------------------------------
    Set-LogRedactionSecrets -Secrets @("dummy_secret_user", "S3cr3t!Pass99")
    $sanitized = Protect-LogText -Text "用户dummy_secret_user拥有的权限 rn=DEADBEEF8888 password=S3cr3t!Pass99"
    $rawBodyFiltered = Extract-WltMessage -Html "<html><body>用户dummy_secret_user拥有的权限 internal_secret_body</body></html>"
    $logText = if (Test-Path $LogPath) { [System.IO.File]::ReadAllText($LogPath, [System.Text.Encoding]::UTF8) } else { "" }
    Assert-Test (($sanitized -notlike "*dummy_secret_user*") -and ($sanitized -notlike "*S3cr3t!Pass99*") -and ($sanitized -notlike "*DEADBEEF8888*") -and ($rawBodyFiltered -notlike "*internal_secret_body*") -and ($logText -notlike "*dummy_secret_user*") -and ($logText -notlike "*S3cr3t!Pass99*") -and ($logText -notlike "*202.38.64.100*")) "S10 日志脱敏彻底抹除用户名、密码、会话 token、原始 HTML 正文与完整客户端 IP"

    # ------------------------------------------------------------------
    # Suite 11: Auth Error Cooldown State Machine (Jitter, Brief Online, Config vs Cred Change)
    # ------------------------------------------------------------------
    $cfgAuth = Get-DefaultConfig
    $cfgAuth.username = "dummy_user"; $cfgAuth.password = "wrong_pass"
    $cfgAuth.auth_error_cooldown_seconds = 300
    $stAuth = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 0; AuthCooldownUntilUtc = [datetime]::MinValue; AuthCooldownCredHash = "" }
    $script:authLoginCalls = 0
    $t0 = [datetime]::SpecifyKind([datetime]"2026-12-28T12:00:00", [System.DateTimeKind]::Utc)

    # T=0: Offline -> AuthError enters 300s cooldown
    $rAuth0 = Invoke-DaemonStep -Config $cfgAuth -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++; [pscustomobject]@{ Outcome = "AuthError"; Success = $false; AuthError = $true; PendingPropagation = $false; CampusBlocked = $false; Message = "密码错误" } } `
        -NowUtc $t0

    # T=20: Offline jitter -> MUST skip
    $rAuth20 = Invoke-DaemonStep -Config $cfgAuth -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++; [pscustomobject]@{ Outcome = "AuthError"; Success = $false; AuthError = $true; PendingPropagation = $false; CampusBlocked = $false; Message = "密码错误" } } `
        -NowUtc ($t0.AddSeconds(20))
    Assert-Test (($rAuth0.Action -eq "AuthError") -and ($rAuth20.Action -eq "AuthCooldownSkip") -and ($script:authLoginCalls -eq 1) -and ($rAuth20.SleepSeconds -eq 280)) "S11.1 离线抖动期间保持认证冷却（调用次数=1，剩余 280s）"

    # T=30: Brief Online -> MUST NOT clear AuthCooldown! Then T=60: Offline again -> MUST STILL skip!
    $rAuth30 = Invoke-DaemonStep -Config $cfgAuth -State $stAuth `
        -CheckOnlineFn { param($c) $true } `
        -LoginFn { param($c) $script:authLoginCalls++ } `
        -NowUtc ($t0.AddSeconds(30))
    $rAuth60 = Invoke-DaemonStep -Config $cfgAuth -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++; [pscustomobject]@{ Outcome = "AuthError"; Success = $false; AuthError = $true; PendingPropagation = $false; CampusBlocked = $false; Message = "密码错误" } } `
        -NowUtc ($t0.AddSeconds(60))
    Assert-Test (($rAuth30.Action -eq "Online") -and ($rAuth60.Action -eq "AuthCooldownSkip") -and ($script:authLoginCalls -eq 1) -and ($rAuth60.SleepSeconds -eq 240)) "S11.2 短暂联网恢复后再次断网仍维持认证冷却（调用次数=1，剩余 240s）"

    # T=90: Ordinary config change (interval + unused type/exp in oneclick mode) -> MUST NOT clear cooldown!
    $cfgOrdChange = Get-DefaultConfig
    $cfgOrdChange.mode = "oneclick"
    $cfgOrdChange.username = "dummy_user"; $cfgOrdChange.password = "wrong_pass"
    $cfgOrdChange.check_interval_seconds = 30
    $cfgOrdChange.type = 3
    $cfgOrdChange.exp = 3600
    $syncOrd = Sync-DaemonConfigChange -State $stAuth -NewConfig $cfgOrdChange
    $rAuth90 = Invoke-DaemonStep -Config $cfgOrdChange -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++ } `
        -NowUtc ($t0.AddSeconds(90))
    Assert-Test ((-not $syncOrd.CooldownCleared) -and ($rAuth90.Action -eq "AuthCooldownSkip") -and ($script:authLoginCalls -eq 1)) "S11.3a oneclick 模式下修改普通配置及未生效的 type/exp 均不解除认证冷却"

    # Switching login mode (oneclick -> set) OR modifying type/exp in set mode DOES clear cooldown; modifying interval in set mode does NOT
    $cfgModeSwitch = Get-DefaultConfig
    $cfgModeSwitch.mode = "set"; $cfgModeSwitch.type = 0; $cfgModeSwitch.exp = 0
    $cfgModeSwitch.username = "dummy_user"; $cfgModeSwitch.password = "wrong_pass"
    $stMode = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 1; AuthCooldownUntilUtc = $t0.AddSeconds(300); AuthCooldownCredHash = (Get-CredentialFingerprint -Config $cfgAuth) }
    $syncMode = Sync-DaemonConfigChange -State $stMode -NewConfig $cfgModeSwitch

    $stSetMode = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 1; AuthCooldownUntilUtc = $t0.AddSeconds(300); AuthCooldownCredHash = (Get-CredentialFingerprint -Config $cfgModeSwitch) }
    $cfgSetIntervalOnly = Get-DefaultConfig
    $cfgSetIntervalOnly.mode = "set"; $cfgSetIntervalOnly.type = 0; $cfgSetIntervalOnly.exp = 0; $cfgSetIntervalOnly.check_interval_seconds = 60
    $cfgSetIntervalOnly.username = "dummy_user"; $cfgSetIntervalOnly.password = "wrong_pass"
    $syncSetNoClear = Sync-DaemonConfigChange -State $stSetMode -NewConfig $cfgSetIntervalOnly

    $cfgSetTypeChange = Get-DefaultConfig
    $cfgSetTypeChange.mode = "set"; $cfgSetTypeChange.type = 1; $cfgSetTypeChange.exp = 0
    $cfgSetTypeChange.username = "dummy_user"; $cfgSetTypeChange.password = "wrong_pass"
    $syncSetClear = Sync-DaemonConfigChange -State $stSetMode -NewConfig $cfgSetTypeChange
    Assert-Test ($syncMode.CooldownCleared -and (-not $syncSetNoClear.CooldownCleared) -and $syncSetClear.CooldownCleared) "S11.3b 切换登录模式及 set 模式下修改生效参数(type/exp)可解除冷却，set 模式修改无关配置不解除冷却"

    # T=120: Credential change -> DOES clear cooldown immediately!
    $cfgCredChange = Get-DefaultConfig
    $cfgCredChange.username = "dummy_user"; $cfgCredChange.password = "fixed_new_pass"
    $syncCred = Sync-DaemonConfigChange -State $stAuth -NewConfig $cfgCredChange
    $rAuth120 = Invoke-DaemonStep -Config $cfgCredChange -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++; [pscustomobject]@{ Outcome = "ConfirmedOnline"; Success = $true; AuthError = $false; PendingPropagation = $false; CampusBlocked = $false; Message = "ok" } } `
        -NowUtc ($t0.AddSeconds(120))
    Assert-Test ($syncCred.CooldownCleared -and ($rAuth120.Action -eq "ConfirmedOnline") -and ($script:authLoginCalls -eq 2) -and ($stAuth.AuthCooldownUntilUtc -eq [datetime]::MinValue)) "S11.4 凭据变更立即解除冷却并允许重登，自身认证成功后清零状态"

    # Natural expiry test (independent state)
    $stExp = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 0; AuthCooldownUntilUtc = [datetime]::MinValue; AuthCooldownCredHash = "" }
    $script:expCalls = 0
    Invoke-DaemonStep -Config $cfgAuth -State $stExp -CheckOnlineFn { param($c) $false } -LoginFn { param($c) $script:expCalls++; [pscustomobject]@{ Outcome = "AuthError"; Success = $false; AuthError = $true; PendingPropagation = $false; CampusBlocked = $false; Message = "密码错误" } } -NowUtc $t0 | Out-Null
    $rExpAfter = Invoke-DaemonStep -Config $cfgAuth -State $stExp -CheckOnlineFn { param($c) $false } -LoginFn { param($c) $script:expCalls++; [pscustomobject]@{ Outcome = "ConfirmedOnline"; Success = $true; AuthError = $false; PendingPropagation = $false; CampusBlocked = $false; Message = "ok" } } -NowUtc ($t0.AddSeconds(301))
    Assert-Test (($rExpAfter.Action -eq "ConfirmedOnline") -and ($script:expCalls -eq 2)) "S11.5 认证冷却期自然到期（T+301s）后恢复重试"

    # ------------------------------------------------------------------
    # Suite 12: Strictly Offline Guarantee Verification
    # ------------------------------------------------------------------
    Assert-Test ($script:ExternalDnsViolations -eq 0) "S12 全套测试严格离线：外部 DNS 解析尝试次数为 0" "Violations=$($script:ExternalDnsViolations)"

    Write-Host ""
    Write-Host "==============================================" -ForegroundColor Cyan
    Write-Host "测试汇总: PASSED=$($script:Passed)  FAILED=$($script:Failed)" -ForegroundColor $(if ($script:Failed -eq 0) { "Green" } else { "Red" })
    Write-Host "==============================================" -ForegroundColor Cyan
    if ($script:Failed -gt 0) {
        foreach ($f in $script:Failures) {
            Write-Host "  - $f" -ForegroundColor Red
        }
        exit 1
    }
    exit 0
} finally {
    if (Test-Path $TempRoot) {
        Remove-Item -Path $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
