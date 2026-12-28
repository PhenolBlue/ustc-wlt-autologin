# USTC 校园网（网络通）断网自动登录脚本

适用于中国科学技术大学（USTC）校园网登录页 `http://wlt.ustc.edu.cn/cgi-bin/ip?cmd=disp`，基于 Windows 内置 PowerShell 编写，**零额外依赖**（无需安装 Python 或第三方模块）。

## 核心特性

- **1:1 模拟点击「一键上网」**：自动访问 `?cmd=disp` 提取当前校园网 IP，并以 GB2312 编码向 `/cgi-bin/ip` 提交 `cmd=login` + `set=一键上网` 表单，直接沿用账户的默认出口与时长，并二次确认外网连通性（严格区分 `ConfirmedOnline` / `AcceptedPending` / `AuthError` / `CampusBlocked` / `Failed` 状态）。
- **多层纵深防误发校验（Fail-Closed）**：
  - **可选本地网络绑定（推荐）**：支持配置 `allowed_gateway_ips`（默认网关白名单）和 `allowed_wifi_ssids`（Wi-Fi SSID 白名单）。
  - **USTC HTTPS 锚点辅助校验**：对外网不可达场景下，强制对 `zczx.ustc.edu.cn` / `netfee.ustc.edu.cn` 执行直连 IPv4 + 严格 OS X.509 证书链校验（绝不忽略证书错误），辅助排除常见离线公共 Wi-Fi 强制门户。
  - **目标域名与 IP 固定**：`wlt.ustc.edu.cn` 解析结果必须位于 `allowed_wlt_ips`（默认 `202.38.64.59`），拦截 DNS 劫持；禁止 HTTP 自动重定向。
  - **登录页结构与校内 IP 段校验**：必须完整匹配网络通 POST 表单、隐藏字段 `ip`、`cmd=login`、`一键上网`按钮及 USTC 标识，且提取出的客户端 IP 必须属于 USTC 校园网 IPv4 网段，否则严禁提交凭据。
  - **严格类型校验与 Fail-Closed**：`require_campus_anchor` 仅接受 JSON 原生布尔值；可选的 `allowed_gateway_ips` 与 `allowed_wifi_ssids` 严格区分“字段缺失 / 显式 `[]`（不启用）”与“类型错误 / 全部条目无效（Fail-Closed 禁止提交凭据）”，多次规范化具备幂等性，且未修正无效白名单前 `Save-Config` 拒绝保存，不会静默降级为 `[]`。
- **防 IPv6 假在线 & 防代理干扰**：连通性探测强制直连公网 IPv4 探测点（绕过系统代理、拒绝非公网 IP、校验 HTTP 204 空响应体或精确文本）。
- **本地加密保存 & 日志脱敏**：密码通过 Windows DPAPI（当前用户作用域）加密写入本地 `config.json`（使用 `[NullString]::Value` 原子替换 + 仅操作 DACL 收紧文件权限，免管理员权限），日志自动脱敏用户名、密钥、会话标识与客户端 IP 末段。
- **版本追踪与高可靠后台常驻**：启动日志与 `-Status` 均显示实际运行进程的版本号与源码 SHA-256，自动对比磁盘最新脚本哈希防“改了文件但旧进程还在跑”；按规范路径隔离单实例 Mutex 与进程识别、支持 `AbandonedMutex` 自愈、指数退避、认证错误冷却不因网络抖动被绕过、配置热加载。

## 信任模型与剩余风险（请务必阅读）

为了避免任何安全误导，下面明确区分四个安全维度：

1. **传输机密性（Transport Confidentiality）**：在 2026-12-28 于 USTC 校园网环境的实测中，`wlt.ustc.edu.cn`（`202.38.64.59`）的 TCP 80 开放，而 TCP 443/8443/4443 连接超时、严格 HTTPS 请求超时。就当前可观测到的服务端状态而言，未发现可用的 HTTPS 登录入口（注：端口超时说明在当前测试环境下不可达，不排除服务端未来升级的可能）。因此**登录瞬间凭据在局域网/Wi-Fi 到 `202.38.64.59:80` 的链路上仍为明文 HTTP POST，不具备传输层机密性**。
2. **服务器身份验证（Server Authentication）**：HTTP 80 本身无法提供密码学服务器身份认证。本脚本校验 `zczx.ustc.edu.cn` / `netfee.ustc.edu.cn` 的 HTTPS 证书，**只能证明对应 HTTPS 锚点服务器的身份与可达性，无法认证独立的 HTTP 80 登录连接**。
3. **客户端网络归属判断（Network Belonging）**：`zczx.ustc.edu.cn`、`netfee.ustc.edu.cn` 等属于公网可达服务，成功握手本身不能单独证明设备物理位于校园网；只有在“外网不可达 + 校内 HTTPS 锚点可达”的组合条件下，才可辅助排除常见无网公共门户。由于 `allowed_gateway_ips` 和 `allowed_wifi_ssids` 默认为空，且客户端 IP 来自未加密的 HTTP 页面响应，**现有机制属于纵深防御，不能声称在所有非校园网或对抗环境下绝对阻止凭据误发**。
4. **登录目标真实性（Target Integrity）**：IP 固定 + 禁止重定向 + 表单结构校验可有效阻断无关页面与通用强制门户的误投递，但无法防御同二层局域网/恶意热点内针对 USTC 网络通的定向主动 MITM（例如同时转发 `*.ustc.edu.cn:443` 并伪造 `202.38.64.59:80` 页面）。

> **安全建议**：如果你在固定宿舍/实验室（如个人路由器）使用，强烈建议在 `config.json` 中填写 `allowed_gateway_ips` 或 `allowed_wifi_ssids`；出差或长期接入不可信公共网络前，建议运行 `uninstall_autostart.bat` 暂停自动登录。

## 获取与安装

```powershell
git clone https://github.com/PhenolBlue/ustc-wlt-autologin.git
cd ustc-wlt-autologin
```

或直接下载仓库 ZIP 解压到任意本地目录。

## 快速上手（Windows）

1. **配置账号并启动后台监控**  
   双击运行 `setup_account.bat`，按提示输入网络通用户名和密码（可选绑定当前默认网关），脚本会以 DPAPI 加密保存至 `config.json`、测试一次「一键上网」，并自动重启加载新版后台监控服务。
2. **设置开机自启（可选，无需管理员权限）**  
   双击 `install_autostart.bat`，将在当前用户的 Windows 启动文件夹中创建快捷方式，停止旧后台进程并启动新版守护进程，同时校验运行中进程的版本与磁盘一致。
3. **查看运行状态、版本一致性与日志**  
   双击 `check_status.bat`，可查看后台进程 PID、启动时间、**运行版本 SHA-256 与磁盘版本 SHA-256 是否一致**、开机自启状态、当前联网状态以及最近 15 条日志。
4. **前台调试运行（可选）**  
   双击 `run_foreground.bat`，会在控制台窗口实时打印检测与重连日志。
5. **停止与卸载**  
   双击 `uninstall_autostart.bat` 即可结束后台进程并移除开机自启快捷方式。

## 命令行与 Agent 自动化用法

```powershell
# 交互式配置账号密码（DPAPI 加密保存至 config.json）并测试登录
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Configure

# 仅检测当前外网连通性、辅助锚点状态与网络通登录页状态（退出码: 0=在线, 2=离线）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -CheckOnly

# 立即执行一次「一键上网」登录（退出码: 0=确认在线, 1=失败/超时）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Once

# 查看后台进程、版本一致性、开机自启状态、当前联网状态与最近日志
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Status

# 安装当前用户开机自启并重启至最新版后台守护进程（无需管理员权限）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -InstallAutostart

# 停止后台守护进程并卸载开机自启
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -UninstallAutostart

# 前台运行（停止旧后台进程后在当前终端运行，Ctrl+C 退出）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Foreground
```

## 运行自动化测试套件

仓库内置完全离线、使用虚构凭据与独立临时目录的自动化测试套件（绝不接触真实 `config.json`，不向真实网络通发请求）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\run_tests.ps1
```

详细测试覆盖清单见 [tests/README.md](tests/README.md)。

## 可选配置说明（`config.json`）

首次运行配置向导会自动生成 `config.json`（也可复制 `config.example.json` 手动编辑；支持运行时热加载）：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `username` | `""` | 网络通用户名（学号 / GID 号） |
| `password_encrypted` | `""` | 通过 `-Configure` 生成的 Windows DPAPI 加密密码（推荐） |
| `password` | `""` | 可选明文密码（仅当 `password_encrypted` 为空时生效，不推荐） |
| `mode` | `"oneclick"` | `"oneclick"` 模拟点击「一键上网」；如需手动指定出口与时长，可改为 `"set"` 并配置 `type` 和 `exp` |
| `require_campus_anchor` | `true` | 必须为 JSON 布尔值；非法类型按 Fail-Closed 回退 `true` |
| `allowed_wlt_ips` | `["202.38.64.59"]` | 允许提交登录请求的网络通服务器 IPv4 白名单 |
| `allowed_client_cidrs` | USTC 校内 IPv4 网段列表 | 登录页返回的客户端 IP 必须位于此白名单内才允许提交凭据 |
| `allowed_gateway_ips` | `[]` | 可选（推荐固定场所配置）：留空 `[]` 或省略表示不启用；若类型错误或全部条目无效将 Fail-Closed 禁止登录 |
| `allowed_wifi_ssids` | `[]` | 可选：留空 `[]` 或省略表示不启用；若类型错误或全部条目无效将 Fail-Closed 禁止登录 |
| `check_interval_seconds` | `15` | 在线时的检测间隔（秒，5–3600） |
| `retry_interval_seconds` | `5` | 断网首次重试间隔（秒，5–600） |
| `max_retry_interval_seconds` | `120` | 连续失败时的指数退避上限（秒，最大 1800） |
| `pending_verify_seconds` | `10` | 服务端受理但外网尚未连通时的等待轮询时长（秒，3–60，期间不重复提交凭据） |
| `pending_verify_poll_seconds` | `2` | 等待生效期间的轮询间隔（秒，1–10） |
| `auth_error_cooldown_seconds` | `300` | 账号或密码报错时的冷却间隔（秒，最小 60）；仅在冷却到期、当前模式下实际生效凭据/登录参数修改（`oneclick` 模式含 `username`/`password`/`password_encrypted`/`mode`，不含未使用的 `type`/`exp`；`set` 模式额外含 `type`/`exp`）或自身认证成功后解除，不受短暂联网恢复/网络抖动/无关配置修改影响 |
| `http_timeout_ms` | `2500` | 单次 HTTP/TLS/DNS 探测超时（毫秒，1000–15000） |

## 文件一览

- `wlt_auto_login.ps1`：主程序脚本（含版本与 SHA-256 追踪、全部 CLI 参数）
- `setup_account.bat`：交互式配置账号密码、测试登录并重启后台监控
- `install_autostart.bat`：安装开机自启（免管理员）并重启加载最新版后台监控
- `uninstall_autostart.bat`：停止后台监控并卸载开机自启
- `check_status.bat`：查看后台进程、运行/磁盘版本一致性、自启状态与最近日志
- `run_foreground.bat`：前台运行实时查看日志
- `start_background.vbs`：无窗口后台启动器
- `config.example.json`：不含敏感信息的配置模板
- `tests/run_tests.ps1` 与 `tests/README.md`：离线自动化安全与回归测试套件
- `.gitignore`：排除本地 `config.json`、`*.log`、`*.log.old`、`.wlt_daemon.pid`、`*.tmp`
