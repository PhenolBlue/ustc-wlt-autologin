# 自动化测试套件说明

本目录包含**严格离线**、可重复执行的 Windows PowerShell 5.1 安全与回归测试套件。

## 运行方式

在仓库根目录执行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

可选参数 `-TargetScriptPath <path>` 可指定隔离副本路径（用于变异测试）。

- 全部通过返回退出码 `0`，任意用例失败返回 `1`。
- **严格离线保证**：测试框架拦截所有 DNS 解析，仅允许 `127.0.0.1`、`localhost` 与受控的 `.invalid` Mock 域名；任何对真实域名的外部 DNS 尝试都会触发 `OFFLINE_TEST_VIOLATION` 失败（由 `S12` 兜底断言）。
- 仅使用虚构凭据、本地回环 `127.0.0.1` Mock 服务器与独立临时目录（结束后自动清理），绝不接触真实 `config.json` 或真实校园网接口。

## 测试覆盖清单

| 套件 | 验证内容 |
| --- | --- |
| **S1** | `wlt_auto_login.ps1` 的 UTF-8 BOM 与 Windows PowerShell 5.1 语法 0 错误 |
| **S2** | 对**已有**配置文件连续 3 次原子保存与回读：验证 `[NullString]::Value` 替换、UTF-8 无 BOM、无内部字段泄漏、DACL 权限收紧、无 `.tmp` 残留 |
| **S3** | 损坏 JSON 解析报错；目标文件被独占锁导致原子替换失败时，原文件完好且 `.tmp` 自动清理 |
| **S4** | `require_campus_anchor` 面对 `null`/空串/字符串/数字/数组/对象/缺失全部 Fail-Closed；可选 `allowed_gateway_ips` / `allowed_wifi_ssids` 五种状态、连续多次 `Normalize-Config` 幂等性、`Save-Config` 拒绝持久化无效项及配置向导修正链路 |
| **S5** | 直接调用生产函数 `Get-DaemonProcesses`（注入 `QueryProcessesFn`），覆盖 0/1/2 匹配进程、异目录同名脚本、全部非守护模式开关、空/无效命令行与当前进程 PID |
| **S6** | 酒店无关 HTML、非校内 IP(`192.168.1.50`)、HTTP 302 重定向、非白名单目标 IP 全部禁止提交凭据；主动 DNS 劫持时禁用回退，纯 DNS 无结果时允许白名单回退 |
| **S7** | 严格离线（`.invalid` + 回环端口）验证 HTTPS 锚点不可达与伪造非 TLS 响应均阻断全部请求 |
| **S8** | 连通性探测拒绝解析到 `127.0.0.1` 的伪造 204；服务端返回成功但外网未通时返回 `AcceptedPending` (`Success=False`)，轮询期间不重复 POST，超时不误清零失败计数并退避 |
| **S9** | 直接调用生产函数 `Write-DaemonPidFile` + `Get-DaemonRuntimeStatus`，验证运行版本/SHA-256 一致、磁盘更新失配与旧版无元数据识别 |
| **S10** | 日志脱敏：用户名、密码、会话 token(`rn=`)、原始 HTML 正文与完整客户端 IP 末段脱敏 |
| **S11** | 认证错误冷却完整状态机：离线抖动、短暂联网后再次断网、`oneclick` 模式修改未生效的 `type`/`exp` 与普通配置均不解除冷却；凭据变更、切换登录模式、`set` 模式修改 `type`/`exp` 与自然到期可解除冷却 |
| **S12** | 断言全套测试外部 DNS 违规次数为 `0` |
