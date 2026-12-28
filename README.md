# USTC WLT AutoLogin

中国科学技术大学校园网（`http://wlt.ustc.edu.cn/cgi-bin/ip?cmd=disp`）断网自动登录工具。纯 Windows 内置 PowerShell 编写，**零依赖**、**免管理员权限**、**无窗口后台常驻**。

## 快速安装

```powershell
git clone https://github.com/PhenolBlue/ustc-wlt-autologin.git
cd ustc-wlt-autologin
```

1. 双击 **`setup_account.bat`**：输入网络通账号密码（Windows DPAPI 本机加密保存），测试「一键上网」并启动后台监控。
2. 双击 **`install_autostart.bat`**：开启登录自启并重启至最新版后台进程（可选）。
3. 常用辅助脚本：
   - **`check_status.bat`**：查看运行状态、版本一致性、联网状态与最近日志
   - **`run_foreground.bat`**：前台实时看日志调试
   - **`uninstall_autostart.bat`**：停止后台进程并移除开机自启

## 命令行与测试

```powershell
# 查看状态 / 仅检测联网 / 单次登录 / 安装或卸载自启
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Status
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -CheckOnly
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Once
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -InstallAutostart
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -UninstallAutostart

# 运行严格离线自动化测试套件（仅用虚构凭据与本地回环 Mock）
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

## 常用配置（`config.json`）

首次运行 `setup_account.bat` 自动生成，支持热加载（模板见 [config.example.json](config.example.json)）：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `mode` | `"oneclick"` | `"oneclick"` 模拟点击「一键上网」；`"set"` 可指定出口 `type` 与时长 `exp` |
| `check_interval_seconds` | `15` | 在线检测间隔（秒，5–3600） |
| `allowed_gateway_ips` | `[]` | 可选（推荐固定场所配置）：限定仅在指定默认网关下允许登录；配置错误将 Fail-Closed 拒绝提交 |
| `allowed_wifi_ssids` | `[]` | 可选：限定仅在指定 Wi-Fi SSID 下允许登录；配置错误将 Fail-Closed 拒绝提交 |
| `auth_error_cooldown_seconds` | `300` | 账号/密码错误后的冷却时长（秒，最小 60）；仅在到期、当前模式有效凭据/参数变更或自身认证成功后解除 |

## 安全说明与剩余风险

- **本地保护**：密码使用 Windows DPAPI（当前用户）加密并原子写入 `config.json`（收紧 DACL 权限）；日志自动脱敏用户名、密码与 IP 末段；`.gitignore` 默认排除 `config.json` 与 `*.log`。
- **防误发校验（Fail-Closed）**：绕过系统代理直连公网 IPv4 探测断网；提交前校验 USTC HTTPS 锚点证书、目标 IP 白名单（`202.38.64.59`）、禁止重定向、登录表单结构及校内客户端 IP 段。
- **剩余风险**：实测当前 `wlt.ustc.edu.cn` 仅开放 HTTP 80（TCP 443 超时），登录瞬间凭据在局域网链路上仍为**明文 HTTP**。客户端校验可拦截常见公共 Wi-Fi 强制门户与 DNS 劫持，但**不等价于端到端 HTTPS**，无法防御同网段嗅探或定向主动 MITM；建议仅在可信校园网使用，并按需配置 `allowed_gateway_ips`。
