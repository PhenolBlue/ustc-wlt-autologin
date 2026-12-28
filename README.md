# USTC 校园网（网络通）断网自动登录脚本

适用于中国科学技术大学（USTC）校园网登录页 `http://wlt.ustc.edu.cn/cgi-bin/ip?cmd=disp`，基于 Windows 内置 PowerShell 编写，**零额外依赖**（无需安装 Python 或第三方模块）。

## 核心特性

- **1:1 模拟点击“一键上网”**：自动访问 `?cmd=disp` 提取当前校园网 IP，并以 GB2312 编码向 `/cgi-bin/ip` 提交 `cmd=login` + `set=一键上网` 表单，直接沿用账户的默认出口与时长。
- **防 IPv6 假在线 & 防代理干扰**：连通性探测强制直连外网 IPv4 的 HTTP 204 探测点（显式绕过系统代理、禁止重定向），避免校园网断网后因 IPv6 可通或网关重定向导致误判。
- **DNS 异常兜底**：断网导致外部 DNS 无法解析 `wlt.ustc.edu.cn` 时，自动回退直连网关 IP `202.38.64.59`。
- **密码本机加密保存**：通过配置向导保存时使用 Windows DPAPI（当前用户作用域）加密，不落盘明文密码；`.gitignore` 默认忽略 `config.json` 与 `*.log`。
- **无窗口后台常驻 & 免管理员开机自启**：内置单实例防重、循环异常兜底、日志自动轮转，开机自启写入当前用户 Startup 文件夹，无需管理员权限。

## 获取与安装

```powershell
git clone https://github.com/PhenolBlue/ustc-wlt-autologin.git
cd ustc-wlt-autologin
```

或直接下载仓库 ZIP 解压到任意本地目录。

## 快速上手（Windows）

1. **配置账号并启动后台监控**  
   双击运行 `setup_account.bat`，按提示输入你的网络通用户名和密码，脚本会自动加密保存至本地 `config.json`、测试一次“一键上网”，并自动启动后台断网监控服务。
2. **设置开机自启（可选，无需管理员权限）**  
   双击 `install_autostart.bat`，将在当前用户的 Windows 启动文件夹中创建快捷方式并启动后台服务；之后每次登录桌面都会静默自启。
3. **查看运行状态与日志**  
   双击 `check_status.bat`，可立即查看后台进程 PID、开机自启状态、当前外网连通性以及最近 15 条日志。
4. **前台调试运行（可选）**  
   双击 `run_foreground.bat`，会在控制台窗口实时打印检测与重连日志（适合手动断网实测）。
5. **停止与卸载**  
   双击 `uninstall_autostart.bat` 即可结束后台进程并移除开机自启快捷方式。

## 命令行与 Agent 自动化用法

所有操作均已封装为 `wlt_auto_login.ps1` 的命令行开关，方便脚本或 AI Agent 直接调用：

```powershell
# 交互式配置账号密码（DPAPI 加密保存至 config.json）并测试登录
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Configure

# 仅检测当前外网连通性与网络通页面 IP（退出码: 0=在线, 2=离线）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -CheckOnly

# 立即执行一次“一键上网”登录（退出码: 0=成功, 1=失败）
powershell -NoProfile -ExecutionPolicy Bypass -File .\wlt_auto_login.ps1 -Once

# 查看后台服务进程、开机自启状态、联网状态与最近日志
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

首次运行配置向导会自动生成 `config.json`（也可复制 `config.example.json` 手动编辑）：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `username` | `""` | 网络通用户名（学号 / GID 号） |
| `password_encrypted` | `""` | 通过 `-Configure` 生成的 Windows DPAPI 加密密码（推荐） |
| `password` | `""` | 可选明文密码（仅当 `password_encrypted` 为空时生效，不推荐） |
| `mode` | `"oneclick"` | `"oneclick"` 模拟点击“一键上网”；如需手动指定出口与时长，可改为 `"set"` 并配置 `type`（`0` 教育网、`1` 电信、`2` 联通等）和 `exp`（`0` 永久） |
| `check_interval_seconds` | `15` | 在线时的检测间隔（秒） |
| `retry_interval_seconds` | `5` | 断网重试间隔（秒） |
| `auth_error_cooldown_seconds` | `300` | 账号或密码报错时的冷却间隔（秒），防止高频请求 |
| `http_timeout_ms` | `2500` | 单次 HTTP 探测超时（毫秒） |
| `wlt_fallback_url` | `"http://202.38.64.59/cgi-bin/ip"` | 域名无法解析时的回退地址 |

## 文件一览

- `wlt_auto_login.ps1`：主程序脚本（支持全部 CLI 参数）
- `setup_account.bat`：交互式配置账号密码、测试登录并启动后台监控
- `install_autostart.bat`：安装开机自启（免管理员）并启动后台监控
- `uninstall_autostart.bat`：停止后台监控并卸载开机自启
- `check_status.bat`：查看后台进程、自启状态、外网状态与最近日志
- `run_foreground.bat`：前台运行实时查看日志
- `start_background.vbs`：无窗口后台启动器
- `config.example.json`：不含敏感信息的配置模板
- `.gitignore`：排除本地 `config.json`、`*.log`、`*.log.old`
