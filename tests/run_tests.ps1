<#
.SYNOPSIS
    USTC WLT AutoLogin 离线自动化安全与回归测试套件
.DESCRIPTION
    使用虚构凭据、本地回环 Mock 服务器与独立临时目录执行完整测试。
    绝不读取或修改真实 config.json，绝不向真实网络通服务器发送请求。
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$TestsDir = if (-not [string]::IsNullOrEmpty($PSScriptRoot)) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$RepoRoot = Split-Path -Parent $TestsDir
$TargetScript = Join-Path $RepoRoot "wlt_auto_login.ps1"

$TempRoot = Join-Path $env:TEMP ("wlt_test_suite_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null

$script:Passed = 0
$script:Failed = 0
$script:Failures = New-Object System.Collections.ArrayList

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
                $ctx.Response.OutputStream.Write($buf, 0, $buf.Length)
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
    Write-Host "=== USTC WLT AutoLogin 离线测试套件 ===" -ForegroundColor Cyan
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

    # Load functions into isolated test scope (never executing main entry, never touching real files)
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
    # Re-bind isolated paths after ScriptDir initialization inside loaded block
    $ScriptDir = $TempRoot
    $ConfigPath = Join-Path $TempRoot "isolated_config.json"
    $LogPath = Join-Path $TempRoot "isolated_test.log"
    $PidFilePath = Join-Path $TempRoot ".wlt_daemon.pid"
    $CanonicalScriptPath = [System.IO.Path]::GetFullPath($TargetScript)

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
        } catch {
            $saveErrors += $_.Exception.Message
        }
    }
    Assert-Test ($saveErrors.Count -eq 0) "S2.1 已有配置文件连续保存 3 次均成功（含 File.Replace [NullString]::Value 与 DACL 权限）" ($saveErrors -join "; ")

    $savedBytes = [System.IO.File]::ReadAllBytes($cfgSavePath)
    $noUtf8Bom = -not ($savedBytes.Length -ge 3 -and $savedBytes[0] -eq 0xEF -and $savedBytes[1] -eq 0xBB -and $savedBytes[2] -eq 0xBF)
    $parsedSaved = Get-Content -Path $cfgSavePath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Test ($noUtf8Bom -and $parsedSaved.check_interval_seconds -eq 25 -and $parsedSaved.username -eq "dummy_user_25") "S2.2 连续 3 次保存后编码（UTF-8 无 BOM）与最终内容准确"

    $aclRules = (Get-Acl $cfgSavePath).Access
    $nonPrivRules = @($aclRules | Where-Object { $_.IdentityReference.Value -match '(?i)\\Users$|Everyone|CodexSandboxUsers|Authenticated Users' })
    Assert-Test ($nonPrivRules.Count -eq 0) "S2.3 保存后的配置文件 NTFS ACL 已移除非特权/其他用户权限" "NonPrivCount=$($nonPrivRules.Count)"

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
    # Suite 4: Security Parameter Type Anomalies (Fail-Closed)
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

    $pinResDefault = Test-OptionalLocalNetworkPins -Config $normSec
    Assert-Test ($pinResDefault.Passed -and (@($normSec.allowed_gateway_ips).Count -eq 0) -and (@($normSec.allowed_wifi_ssids).Count -eq 0)) "S4.4 默认空的 allowed_gateway_ips / allowed_wifi_ssids 不因 PowerShell `@(`$null) 陷阱误拦截"

    # ------------------------------------------------------------------
    # Suite 5: 0, 1, 2 Daemon Processes & Exact Canonical Path Isolation
    # ------------------------------------------------------------------
    function Test-MockGetProcs {
        param([int]$Limit)
        $list = if ($Limit -eq 0) {
            @(Get-CimInstance Win32_Process -Filter "Name='nonexistent_wlt_proc_999.exe'")
        } else {
            @(Get-CimInstance Win32_Process | Select-Object -First $Limit)
        }
        return $list
    }
    $p0 = @(Test-MockGetProcs -Limit 0)
    $p1 = @(Test-MockGetProcs -Limit 1)
    $p2 = @(Test-MockGetProcs -Limit 2)
    Assert-Test (($p0.Count -eq 0) -and ($p1.Count -eq 1) -and ($p2.Count -eq 2)) "S5.1 0/1/2 个真实 CimInstance 进程扁平数组计数严格为 0/1/2" "Got $($p0.Count),$($p1.Count),$($p2.Count)"

    $cmdOtherDir = '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "D:\OtherFolder\wlt_auto_login.ps1"'
    $cmdStatus   = "`"powershell.exe`" -NoProfile -File `"$CanonicalScriptPath`" -Status"
    $cmdValid    = "`"powershell.exe`" -NoProfile -WindowStyle Hidden -File `"$CanonicalScriptPath`""
    Assert-Test ((-not (Test-CommandLineMatchesThisDaemon -CommandLine $cmdOtherDir)) -and (-not (Test-CommandLineMatchesThisDaemon -CommandLine $cmdStatus)) -and (Test-CommandLineMatchesThisDaemon -CommandLine $cmdValid)) "S5.2 进程识别拒绝异目录同名脚本与非守护开关，仅匹配当前规范路径实例"

    # ------------------------------------------------------------------
    # Suite 6: Unrelated HTML, Non-USTC IP, Redirect, Target IP Pinning
    # ------------------------------------------------------------------
    $validWltHtml = @'
<HTML><HEAD><TITLE>网络通</TITLE></HEAD><BODY>
<form action=/cgi-bin/ip method=post name=login>
<input name=cmd value=login type=hidden>
<input type=hidden name=ip value=114.214.191.234>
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
        $reqsHotel = @(Stop-MockHttpServer -Srv $srvHotel | Where-Object { $null -ne $_ })
    }
    $postsHotel = @($reqsHotel | Where-Object { $_.Method -eq "POST" })
    Assert-Test (($resHotel.Outcome -eq "CampusBlocked") -and (-not $resHotel.Success) -and ($postsHotel.Count -eq 0)) "S6.1 无关 HTML 登录页（酒店 Wi-Fi）拒绝提交凭据（POST=0）" "Outcome=$($resHotel.Outcome) Posts=$($postsHotel.Count) Reqs=$($reqsHotel.Count)"

    $portFakeIp = Get-FreeTcpPort
    $srvFakeIp = Start-MockHttpServer -Port $portFakeIp -GetHtml ($validWltHtml.Replace("114.214.191.234", "192.168.1.50")) -PostHtml "stolen"
    try {
        $cfgFakeIp = Get-DefaultConfig
        $cfgFakeIp.username = "dummy_secret_user"; $cfgFakeIp.password = "S3cr3t!Pass99"
        $cfgFakeIp.wlt_url = "http://127.0.0.1:$portFakeIp/cgi-bin/ip"; $cfgFakeIp.wlt_fallback_url = ""
        $cfgFakeIp.allowed_wlt_ips = @("127.0.0.1"); $cfgFakeIp.require_campus_anchor = $false
        $resFakeIp = Invoke-WltLogin -Config $cfgFakeIp
    } finally {
        $reqsFakeIp = @(Stop-MockHttpServer -Srv $srvFakeIp | Where-Object { $null -ne $_ })
    }
    $postsFakeIp = @($reqsFakeIp | Where-Object { $_.Method -eq "POST" })
    Assert-Test (($resFakeIp.Outcome -eq "CampusBlocked") -and ($postsFakeIp.Count -eq 0)) "S6.2 伪造页面返回非校内 IP(192.168.1.50) 时拒绝提交凭据（POST=0）" "Outcome=$($resFakeIp.Outcome) Posts=$($postsFakeIp.Count)"

    $portRedir = Get-FreeTcpPort
    $srvRedir = Start-MockHttpServer -Port $portRedir -GetHtml "redirect" -PostHtml "stolen" -GetStatus 302 -GetLocation "http://evil.example/login"
    try {
        $cfgRedir = Get-DefaultConfig
        $cfgRedir.username = "dummy_secret_user"; $cfgRedir.password = "S3cr3t!Pass99"
        $cfgRedir.wlt_url = "http://127.0.0.1:$portRedir/cgi-bin/ip"; $cfgRedir.wlt_fallback_url = ""
        $cfgRedir.allowed_wlt_ips = @("127.0.0.1"); $cfgRedir.require_campus_anchor = $false
        $resRedir = Invoke-WltLogin -Config $cfgRedir
    } finally {
        $reqsRedir = @(Stop-MockHttpServer -Srv $srvRedir | Where-Object { $null -ne $_ })
    }
    $postsRedir = @($reqsRedir | Where-Object { $_.Method -eq "POST" })
    Assert-Test (($resRedir.Outcome -eq "CampusBlocked") -and ($postsRedir.Count -eq 0)) "S6.3 HTTP 302 重定向门户拒绝跟随并禁止提交凭据（POST=0）" "Outcome=$($resRedir.Outcome) Posts=$($postsRedir.Count)"

    $portPin = Get-FreeTcpPort
    $srvPin = Start-MockHttpServer -Port $portPin -GetHtml $validWltHtml -PostHtml "stolen"
    try {
        $cfgPin = Get-DefaultConfig
        $cfgPin.username = "dummy_secret_user"; $cfgPin.password = "S3cr3t!Pass99"
        $cfgPin.wlt_url = "http://127.0.0.1:$portPin/cgi-bin/ip"; $cfgPin.wlt_fallback_url = ""
        $cfgPin.allowed_wlt_ips = @("202.38.64.59"); $cfgPin.require_campus_anchor = $false
        $resPin = Invoke-WltLogin -Config $cfgPin
    } finally {
        $reqsPin = @(Stop-MockHttpServer -Srv $srvPin | Where-Object { $null -ne $_ })
    }
    Assert-Test (($resPin.Outcome -eq "CampusBlocked") -and ($reqsPin.Count -eq 0)) "S6.4 目标 IP 白名单拦截非白名单地址（总请求=0）" "Outcome=$($resPin.Outcome) Reqs=$($reqsPin.Count)"

    # ------------------------------------------------------------------
    # Suite 7: TLS Anchor Failure (Unreachable & Invalid TLS)
    # ------------------------------------------------------------------
    $portClosedTls = Get-FreeTcpPort
    $portWltBlocked = Get-FreeTcpPort
    $srvBlocked = Start-MockHttpServer -Port $portWltBlocked -GetHtml $validWltHtml -PostHtml "stolen"
    try {
        $cfgTlsFail = Get-DefaultConfig
        $cfgTlsFail.username = "dummy_secret_user"; $cfgTlsFail.password = "S3cr3t!Pass99"
        $cfgTlsFail.wlt_url = "http://127.0.0.1:$portWltBlocked/cgi-bin/ip"; $cfgTlsFail.wlt_fallback_url = ""
        $cfgTlsFail.allowed_wlt_ips = @("127.0.0.1")
        $cfgTlsFail.allowed_client_cidrs = @("127.0.0.0/8", "114.214.160.0/19")
        $cfgTlsFail.require_campus_anchor = $true
        $cfgTlsFail.campus_tls_anchors = @([ordered]@{ host = "zczx.ustc.edu.cn"; fallback_ip = "127.0.0.1"; port = $portClosedTls })
        $cfgTlsFail.http_timeout_ms = 1000
        $resTlsFail = Invoke-WltLogin -Config $cfgTlsFail
    } finally {
        $reqsBlocked = @(Stop-MockHttpServer -Srv $srvBlocked)
    }
    Assert-Test (($resTlsFail.Outcome -eq "CampusBlocked") -and ($reqsBlocked.Count -eq 0)) "S7.1 HTTPS 锚点不可达时阻断全部登录请求（总请求=0）"

    # Non-TLS responder on anchor port must fail strict TLS handshake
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
        $tlsRes = Test-StrictTlsAnchor -AnchorHost "zczx.ustc.edu.cn" -FallbackIp "127.0.0.1" -Port $portBadTls -AllowedCidrs @("127.0.0.0/8") -TimeoutMs 1200
    } finally {
        try { $badTlsListener.Stop() } catch {}
        try { $badTlsPs.EndInvoke($badTlsH) | Out-Null } catch {}
        $badTlsPs.Dispose()
    }
    Assert-Test (-not $tlsRes.Passed) "S7.2 伪造非 TLS/无效证书锚点响应被严格校验拒绝"

    # ------------------------------------------------------------------
    # Suite 8: AcceptedPending (Server says success, Internet still offline)
    # ------------------------------------------------------------------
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

    # Daemon step test: AcceptedPending -> timeout does NOT zero ConsecutiveFailures & does NOT double-POST
    $script:loginCalls8 = 0
    $st8a = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 1; AuthCooldownUntilUtc = [datetime]::MinValue }
    $step8a = Invoke-DaemonStep -Config $cfgPend -State $st8a `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:loginCalls8++; [pscustomobject]@{ Outcome = "AcceptedPending"; Success = $false; AuthError = $false; PendingPropagation = $true; CampusBlocked = $false; Message = "pending" } } `
        -PendingWaitFn { param($c) $false }
    Assert-Test (($step8a.Action -eq "PendingTimeout") -and ($st8a.ConsecutiveFailures -eq 2) -and ($script:loginCalls8 -eq 1) -and ($step8a.SleepSeconds -ge $cfgPend.retry_interval_seconds)) "S8.2 等待生效超时后不误清零失败计数、不重复提交凭据且进入退避"

    $script:loginCalls8b = 0
    $st8b = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 2; AuthCooldownUntilUtc = [datetime]::MinValue }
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
    $nowDt = Get-Date
    $mockProc = [pscustomobject]@{ ProcessId = 45678; CreationDate = $nowDt }

    # 9.1 Matching PID + hash -> UpToDate
    $metaGood = [ordered]@{
        pid = 45678; version = $ScriptVersion; script_sha256 = $shaV1; script_path = $fakeDiskScript
        started_at_utc = $nowDt.ToUniversalTime().ToString("o")
        process_start_time_utc = $nowDt.ToUniversalTime().ToString("o")
    }
    [System.IO.File]::WriteAllText($fakePidFile, ($metaGood | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
    $rtGood = Get-DaemonRuntimeStatus -RunningProcs @($mockProc) -DiskScriptPath $fakeDiskScript -PidMetaPath $fakePidFile
    Assert-Test ($rtGood.IsRunning -and $rtGood.IsUpToDate -and ($rtGood.RunningSha256 -eq $shaV1)) "S9.1 运行进程哈希与磁盘脚本一致时判定 IsUpToDate=True"

    # 9.2 Disk script updated -> SHA mismatch detected
    [System.IO.File]::WriteAllText($fakeDiskScript, "# version 2 modified", (New-Object System.Text.UTF8Encoding($false)))
    $rtStale = Get-DaemonRuntimeStatus -RunningProcs @($mockProc) -DiskScriptPath $fakeDiskScript -PidMetaPath $fakePidFile
    Assert-Test ($rtStale.IsRunning -and (-not $rtStale.IsUpToDate) -and ($rtStale.RunningSha256 -ne $rtStale.DiskSha256)) "S9.2 磁盘脚本更新后精准识别旧进程哈希不一致（IsUpToDate=False）"

    # 9.3 Missing PID metadata (legacy process) -> detected as outdated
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
    Assert-Test (($sanitized -notlike "*dummy_secret_user*") -and ($sanitized -notlike "*S3cr3t!Pass99*") -and ($sanitized -notlike "*DEADBEEF8888*") -and ($rawBodyFiltered -notlike "*internal_secret_body*") -and ($logText -notlike "*dummy_secret_user*") -and ($logText -notlike "*S3cr3t!Pass99*") -and ($logText -notlike "*114.214.191.234*")) "S10 日志脱敏彻底抹除用户名、密码、会话 token、原始 HTML 正文与完整客户端 IP"

    # ------------------------------------------------------------------
    # Suite 11: Auth Error Cooldown Persists Across Network Jitter
    # ------------------------------------------------------------------
    $cfgAuth = Get-DefaultConfig
    $cfgAuth.auth_error_cooldown_seconds = 300
    $stAuth = @{ WasOffline = $false; FirstCheck = $false; ConsecutiveFailures = 0; AuthCooldownUntilUtc = [datetime]::MinValue }
    $script:authLoginCalls = 0
    $t0 = [datetime]::SpecifyKind([datetime]"2026-12-28T12:00:00", [System.DateTimeKind]::Utc)

    # First attempt -> AuthError sets 300s cooldown
    $rAuth1 = Invoke-DaemonStep -Config $cfgAuth -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++; [pscustomobject]@{ Outcome = "AuthError"; Success = $false; AuthError = $true; PendingPropagation = $false; CampusBlocked = $false; Message = "密码错误" } } `
        -NowUtc $t0

    # Network change triggers immediate wake 30s later -> MUST skip credential submission!
    $rAuth2 = Invoke-DaemonStep -Config $cfgAuth -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++; [pscustomobject]@{ Outcome = "AuthError"; Success = $false; AuthError = $true; PendingPropagation = $false; CampusBlocked = $false; Message = "密码错误" } } `
        -NowUtc ($t0.AddSeconds(30))

    Assert-Test (($rAuth1.Action -eq "AuthError") -and ($rAuth2.Action -eq "AuthCooldownSkip") -and ($script:authLoginCalls -eq 1) -and ($rAuth2.SleepSeconds -eq 270)) "S11.1 认证错误冷却期间发生网络变化不会提前重发凭据（登录调用保持 1 次，剩余 270s）"

    # After cooldown expires (T0 + 301s) -> allowed to try again
    $rAuth3 = Invoke-DaemonStep -Config $cfgAuth -State $stAuth `
        -CheckOnlineFn { param($c) $false } `
        -LoginFn { param($c) $script:authLoginCalls++; [pscustomobject]@{ Outcome = "ConfirmedOnline"; Success = $true; AuthError = $false; PendingPropagation = $false; CampusBlocked = $false; Message = "ok" } } `
        -NowUtc ($t0.AddSeconds(301))
    Assert-Test (($rAuth3.Action -eq "ConfirmedOnline") -and ($script:authLoginCalls -eq 2) -and ($stAuth.AuthCooldownUntilUtc -eq [datetime]::MinValue)) "S11.2 认证冷却到期后恢复正常登录并在成功后解除冷却"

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
