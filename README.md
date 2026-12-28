# USTC 校园网（网络通）断网自动登录脚本

适用于中国科学技术大学（USTC）校园网登录页 `http://wlt.ustc.edu.cn/cgi-bin/ip?cmd=disp`，基于 Windows 内置 PowerShell 编写，**零额外依赖**（无需安装 Python 或第三方模块）。

## 核心特性

- **1:1 模拟点击「一键上网」**：自动访问 `?cmd=disp` 提取当前校园网 IP，并以 GB2312 编码向 `/cgi-bin/ip` 提交 `cmd=login` + `set=一键上网` 表单，直接沿用账户的默认出口与时长。
- **多层校园网环境与目标真实性防护**：
  - **校内 HTTPS 锚点强校验**：在提交任何凭据前，强制对 USTC 校内 HTTPS 服务（`zczx.ustc.edu.cn` / `mirrors.ustc.edu.cn`）进行直连 IPv4 + 严格 OS X.509 证书链校验（绝不忽略证书错误），兼容校园有线、无线、宿舍路由 NAT、系统代理与 DNS 异常，同时阻止在酒店/机场/公共 Wi-Fi/热点等非校园网环境下误发凭据。
  - **目标域名与 IP 固定**：`wlt.ustc.edu.cn` 解析结果必须位于 `allowed_wlt_ips`（默认 `202.38.64.59`），拦截 DNS 劫持；禁止 HTTP 自动重定向。
  - **登录页结构与校内 IP 段校验**：必须严格匹配网络通 POST 表单、隐藏字段 `ip`、`cmd=login`、`一键上网`按钮及 USTC 标识，且提取出的客户端 IP 必须属于 USTC 校园网 IPv4 网段，否则严禁提交凭据。
  - **可选本地网络绑定**：支持在 `config.json` 中额外配置 `allowed_gateway_ips` 或 `allowed_wifi_ssids` 做进一步锁定。
- **防 IPv6 假在线 & 防代理干扰**：连通性探测强制直连公网 IPv4 探测点（绕过系统代理、拒绝非公网 IP、校验 HTTP 204 空响应体或精确文本）。
- **本地加密保存 & 日志脱敏**：密码通过 Windows DPAPI（当前用户作用域）加密写入本地 `config.json`（原子写入 + 收紧 NTFS 文件 ACL 权限），日志自动脱敏用户名、密钥与客户端 IP 末段。
- **高可靠后台常驻**：按脚本完整路径隔离进程与单实例 Mutex（支持异常退出后的 `AbandonedMutex` 自愈）、指数退避防高频请求、感知睡眠唤醒与网卡切换、配置热加载、无窗口后台静默运行及免管理员开机自启。

## 安全说明与剩余风险（请务必阅读）

> **重要提示**：经实测，USTC 网络通认证服务器 `wlt.ustc.edu.cn`（`202.38.64.59`）目前**仅开放 HTTP 80 端口，未开放 HTTPS 443 端口**（TCP 443 连接超时）。
>
> - 本脚本虽然对本地凭据存储（DPAPI + 严格文件 ACL）和非校园网防误发（校内 HTTPS 锚点 + IP 固定 + 登录页结构校验）做了多层加固，但**登录瞬间账号密码在本地局域网/Wi-Fi 到 `202.38.64.59:80` 的链路上仍以明文 HTTP POST 传输**。
> - 上述客户端校验可以有效拦截酒店/机场/咖啡馆/手机热点等常见公共网络的强制认证门户与 DNS 劫持，但**不等价于端到端 HTTPS**：若同一二层局域网/无线网内存在针对 USTC 网络通的定向主动中间人（MITM）或流量嗅探攻击者，明文 HTTP 凭据仍可能被截获。
> - 建议仅在可信的校园网环境（有线网、个人加密宿舍路由、官方校园网）下使用，切勿在不可信共享设备中使用明文 `password` 字段。

## 获取与安装

```powershell
git clone https://github.com/PhenolBlue/ustc-wlt-autologin.git
cd ustc-wlt-autologin
```

或直接下载仓库 ZIP 解压到任意本地目录。

## 快速上手（Windows）

1. **配置账号并启动后台监控**  
   双击运行 `setup_account.bat`，按提示输入你的网络通用户名和密码，脚本会自动加密保存至本地 `config.json`、测试一次「一键上网」，并自动启动后台断网监控服务。
2. **设置开机自启（可选，无需管理员权限）**  
   双击 `install_autostart.bat`，将在当前用户的 Windows 启动文件夹中创建快捷方式并启动后台服务；之后每次登录桌面都会静默自启。
3. **查看运行状态与日志**  
   双击 `check_status.bat`，可立即查看后台进程 PID、开机自启状态、当前外网连通性、校园网环境校验结果以及最近 15 条日志。
4. **前台调试运行（可选）**  
   双击 `run_foreground.bat`，会在控制台窗口实时打印检测与重连日志（适合手动断网实测）。
5. **停止与卸载**  
   双击 `uninstall_autostart.bat` 即可结束后台进程并移除开机自启快捷方式。

## 命令行与 Agent 自动化用法

所有操作均已封装为 `wlt_auto_login.ps1` 的命令行开关，方便脚本或 AI Agent 直接调用：

```powershell
# 交互式配置账号密码（DPAPI 加密保存至 config.json）并测试登录
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Configure

# 仅检测当前外网连通性、校园网环境校验与网络通登录页状态（退出码: 0=在线, 2=离线）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -CheckOnly

# 立即执行一次「一键上网」登录（退出码: 0=成功, 1=失败）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Once

# 查看后台服务进程、开机自启状态、校园网校验状态与最近日志
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Status

# 安装当前用户开机自启并拉起后台守护进程（无需管理员权限）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -InstallAutostart

# 停止后台守护进程并卸载开机自启
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -UninstallAutostart

# 前台运行（停止旧后台进程后在当前终端运行，Ctrl+C 退出）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Foreground
```

> **Agent 部署提示**：
> - 请勿把用户账号密码硬编码进脚本或提交到 Git；引导用户运行 `setup_account.bat`（或 `-Configure`）以 DPAPI 加密写入本地 `config.json`。
> - 在带进程回收机制的命令行工具中启动 `start_background.vbs` / `-InstallAutostart` 时，后台子进程可能会在命令结束时被宿主回收；请提示用户在本地双击 `install_autostart.bat` 或 `start_background.vbs` 以持久化后台常驻。

## 可选配置说明（`config.json`）

首次运行配置向导会自动生成 `config.json`（也可复制 `config.example.json` 手动编辑；支持运行时热加载）：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `username` | `""` | 网络通用户名（学号 / GID 号） |
| `password_encrypted` | `""` | 通过 `-Configure` 生成的 Windows DPAPI 加密密码（推荐） |
| `password` | `""` | 可选明文密码（仅当 `password_encrypted` 为空时生效，不推荐） |
| `mode` | `"oneclick"` | `"oneclick"` 模拟点击「一键上网」；如需手动指定出口与时长，可改为 `"set"` 并配置 `type`（`0` 教育网、`1` 电信、`2` 联通等）和 `exp`（`0` 永久） |
| `require_campus_anchor` | `true` | 提交凭据前是否强制校验 USTC 校内 HTTPS 锚点证书（强烈建议保持 `true`） |
| `allowed_wlt_ips` | `["202.38.64.59"]` | 允许提交登录请求的网络通服务器 IPv4 白名单 |
| `allowed_client_cidrs` | USTC 校内 IPv4 网段列表 | 登录页返回的客户端 IP 必须位于此白名单内才允许提交凭据 |
| `allowed_gateway_ips` | `[]` | 可选：限制仅在指定默认网关 IP（如个人宿舍路由器）下允许登录 |
| `allowed_wifi_ssids` | `[]` | 可选：限制仅在指定 Wi-Fi SSID 下允许登录 |
| `check_interval_seconds` | `15` | 在线时的检测间隔（秒，范围 5–3600） |
| `retry_interval_seconds` | `5` | 断网首次重试间隔（秒，范围 5–600） |
| `max_retry_interval_seconds` | `120` | 连续失败时的指数退避上限（秒，最大 1800） |
| `auth_error_cooldown_seconds` | `300` | 账号或密码报错时的冷却间隔（秒，最小 60） |
| `http_timeout_ms` | `2500` | 单次 HTTP/TLS/DNS 探测超时（毫秒，范围 1000–15000） |
| `wlt_fallback_url` | `"http://202.38.64.59/cgi-bin/ip"` | 域名无法解析时的回退地址（需在 `allowed_wlt_ips` 内） |

## 文件一览

- `wlt_auto_login.ps1`：主程序脚本（支持全部 CLI 参数）
- `setup_account.bat`：交互式配置账号密码、测试登录并启动后台监控
- `install_autostart.bat`：安装开机自启（免管理员）并启动后台监控
- `uninstall_autostart.bat`：停止后台监控并卸载开机自启
- `check_status.bat`：查看后台进程、自启状态、校园网校验与最近日志
- `run_foreground.bat`：前台运行实时查看日志
- `start_background.vbs`：无窗口后台启动器
- `config.example.json`：不含敏感信息的配置模板
- `.gitignore`：排除本地 `config.json`、`*.log`、`*.log.old`、`.wlt_daemon.pid`、`*.tmp`
