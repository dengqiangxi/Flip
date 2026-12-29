# Flip 桌面预览版和独立命令行

## 不打开桌面端也能用的功能

macOS 安装包内的 `/Applications/Flip.app/Contents/MacOS/Flip` 可以直接运行以下命令。已安装 CLI 软链接时使用 `flip`，独立可执行文件使用 `flip-cli`，Windows 使用 `flip-cli.exe`。

在 iTerm2、系统终端或流水线中，把命令输出通过标准输入交给 Flip。以下示例保留了命令的实际退出码。

```sh
output=$(df -Pk)
status=$?
printf '%s\n' "$output" | flip-cli inspect --command 'df -Pk' --exit-code "$status"
```

`inspect` 返回 JSON，包含脱敏后的文本、命中类型、解析状态以及可选的异常表格。它只把 `--command` 当作选择解析器的标签，绝不执行。标签请省略账户和凭证。日志可直接运行 `flip-cli inspect < server.log`。输入上限为 256 KiB UTF-8，超限会拒绝整次请求。默认假定退出码为 0，失败命令和标为 `--truncated` 的不完整输出均跳过结构化分析。

在 Windows PowerShell 中可以这样试用。

```powershell
'{"status":502,"password":"example"}' | .\flip-cli.exe inspect
```

独立 MCP 服务器只提供 `inspect_output` 和 `list_presets`。它通过标准输入输出与调用者通信，不读取主机清单、不连接桌面服务、不打开 HTTP 端口，也不会执行巡检命令。运行以下命令生成独立的 `flip_offline` 配置，合并到相应客户端已有配置中。支持 `codex`、`cursor`、`vscode`、`antigravity`、`claude`。

```sh
flip-cli mcp config --standalone --client codex
```

客户端实际启动 `flip-cli mcp serve --standalone --stdio`。检查文本时可传入 `{"text":"…","command":"df -Pk","exitCode":0,"truncated":false}`，只要求 `text`。客户端在调用工具前已经能看到所传内容，请先在本机用 `inspect` 脱敏并人工复核。未知格式的密钥、个人信息和业务数据仍可能保留。

需要连接真实主机时，沿用默认的 `flip-cli mcp serve --stdio`。此模式需要启动桌面端、启用 MCP，并按桌面端策略逐项授权。两种模式不会自动相互切换。Windows 暂时无法识别客户端父进程，每次启动桌面桥接进程都需要重新授权。

## 构建和验证

使用当前 Rust stable、Node.js 22.24.0 和对应平台的本机开发工具。在仓库根目录运行以下命令可单独构建无桌面依赖的控制台程序。

```sh
cargo test --locked -p flip-core --test standalone
cargo build --release --locked -p flip-core --bin flip-cli
```

桌面预览版还需要平台依赖。Ubuntu 安装 `libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf pkg-config`。Windows 使用 MSVC 工具链、Windows SDK 和 WebView2。Windows 的本地终端使用 ConPTY，默认选择 Windows PowerShell，可在设置中改为 cmd。

```sh
npm ci
npm run build
cargo build --release --locked -p flip -p flip-core --bins
```

在 `target/release` 中运行 `flip` 或 `flip.exe`。Windows 上请把 `flip-cli.exe` 放在同目录。手动运行 GitHub Actions 的 CI 工作流时会构建 Linux x64 和 Windows x64 两份未签名预览包。常规 CI 保留编译与测试，不发布安装包。

## 跨平台能力与限制

- **系统钥匙串**：macOS 使用 Apple Keychain；Windows 使用原生 Windows Credential Manager（`CredReadW`/`CredWriteW`）；Linux 桌面优先使用 Freedesktop Secret Service（需安装 `secret-tool` / `libsecret-tools` 且存在 D-Bus 会话），无桌面环境时自动降级到本地 Argon2id 口令保险库。Windows 默认数据目录为 `%LOCALAPPDATA%\flip`，请勿将 `FLIP_DATA_DIR` 指向共享位置。
- **跨端加密同步**：除 iCloud / 本地文件夹外，支持私有 Git 仓库、WebDAV 与 S3/R2/MinIO 端到端加密同步，以及只读 Git 团队共享主机目录（Team Catalog，零密钥导出并保留成员本地 SSH 密钥绑定）。
- **桌面集成**：Windows 支持原生文件/目录选择器、Win32 剪贴板、`ShellExecuteW` 打开链接与 Explorer 定位、托盘左键恢复窗口以及系统休眠唤醒断线自动恢复；Linux 支持 `zenity`/`kdialog` 原生选择器、`wl-clipboard`/`xclip`/`xsel` 剪贴板、`xdg-open` 与 `FileManager1` 定位、托盘及休眠唤醒恢复。
- **平台差异**：Windows 仅允许通过 `\\.\pipe\openssh-ssh-agent` 访问本机 OpenSSH Agent（可在启动前设置 `SSH_AUTH_SOCK`）。Touch ID 生物识别解锁、全局热键与串口支持目前为 macOS / Unix 功能。Release 工作流正式产出 macOS `.dmg`、Linux `.AppImage`/`.deb` 与 Windows `.msi`/`-setup.exe` 及多平台签名 `latest.json`。
