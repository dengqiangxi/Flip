<div align="center">
  <img src="public/flip-logo.png" alt="Flip logo" width="96" height="96" />
  <h1>Flip</h1>
  <p><strong>本地优先、零遥测、原生支持 MCP 安全编排的现代 SSH 与终端工作台（Rust + Tauri 2）。</strong></p>

  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/platform-macOS%2013%2B%20(arm64)-000000.svg" alt="Platform: macOS 13+ (arm64)" />
    <img src="https://img.shields.io/badge/core-Rust%202024%20%2B%20Tauri%202-orange.svg" alt="Rust + Tauri 2" />
    <img src="https://img.shields.io/badge/MCP-33%20Tools%20%7C%206%20Resources%20%7C%205%20Prompts-10b981.svg" alt="MCP Native" />
  </p>

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong>
  </p>
</div>

---

**Flip** 采用纯 Rust 单进程协议核心 + 轻量 Tauri 2 / WebGL `xterm.js 6.0` 界面（macOS `.dmg` 安装包约 **8.7 MB**）。全部核心能力离线可用、无云端账号、零遥测；同时内置具备完整审批与审计护栏的 **Model Context Protocol (MCP)** 服务，让 Claude Desktop、Cursor、Codex、VS Code、Antigravity 等 AI Agent 能在你的实时可视化监督下连接主机、分屏巡检集群、执行命令或安全修补远程配置。

> **当前平台状态**：首发预览版面向 **macOS 13+（Apple Silicon）**。Rust 核心已按跨平台分层设计，Linux 与 Windows 适配见下方 [路线图](#路线图)。

<p align="center">
  <img src="docs/assets/demo.gif" alt="flip 实机演示：MCP 触发 2×2 集群分屏、人工审批弹窗、异常节点高亮与 PROD 批量广播护栏" width="960" />
  <br />
  <sub><em>实机录屏：MCP <code>open_group_split</code> 一键 4 节点分屏 → 人工写操作审批弹窗 → 并发重载与异常节点高亮 → 底部批量命令栏与 PROD 生产二次确认护栏。</em></sub>
</p>

---

## 核心特性

### 1. 原生 MCP + 人工可视审批的集群运维闭环
不同于看不见过程、缺乏凭据管理和审批机制的无头 `ssh-mcp` 工具，**flip** 让每一次 AI 远程操作都**可见、可控、可审计、可随时接管**：
- **内置 33 个 MCP Tools、6 个 Resources、5 个运维 Prompts**（基于官方 `rmcp` SDK，支持 `stdio` 与仅限本地回环的 HTTP 传输）：
  - 单机与会话能力：`connect_host`、`open_local_terminal`、`run_command`、`send_input`、`read_terminal_output`、`get_host_stats`、`sftp_list/read/write/patch_file`、`start/stop_port_forward`、`search_command_history`、`read_session_log`。
  - 集群编排能力：`open_group_split`（按分组/标签过滤并自动分页多窗格分屏）、`broadcast_command`（并发 / 金丝雀 / 串行发布 + 输出指纹聚类与异常节点识别）、`get_group_stats`（集群并发状态采样）、`broadcast_sftp_patch`（全节点内存预检 + 统一 Diff 审批卡片 + 自动 `.bak` 备份 + 可选验证命令失败自动回滚）。
- **纵深安全护栏**：
  - 默认关闭（需在 **设置 → MCP** 显式开启）。
  - 沿进程祖先树识别调用客户端并计算 SHA-256 指纹，首次接入弹出客户端授权卡片。
  - 最小权限 Scope（默认仅勾选只读 `hosts:read`、`sessions:read`）；写/执行操作支持分级审批策略（`strict` / `smart` / `auto`），对 shell 元字符、破坏性命令与原始 `send_input` 强制拦截确认。
  - 控制面仅监听 `127.0.0.1` 随机端口 + 原子 `0600` `control.json` + 常量时间 Bearer 校验 + `Host`/`Origin` 防 DNS rebinding。
  - 密码、私钥、passphrase 与命名密钥永不出核；所有调用记录写入脱敏后的本地审计日志。
- **实时接管**：MCP 发起的会话会带 `MCP` 徽标直接呈现在 GUI 分屏标签页中，你可随时直接键入接管或断开。

### 2. Rust 协议核心与高吞吐终端
- **现代 SSH 协议栈（`russh`）**：支持密码、公钥（Ed25519 / ECDSA / RSA / 传统 PKCS#1 / PKCS#8 / SEC1 / PuTTY PPK）、Keyboard-Interactive（OTP/2FA）、OpenSSH 用户证书、`ssh-agent`（`IdentitiesOnly` + 可选 Agent Forwarding）、1Password 与 Secretive（Touch ID）Agent 自动发现、FIDO2 `sk-*` 触碰提示，并默认支持 **后量子密钥交换（`mlkem768x25519-sha256`）**。
- **分层 `known_hosts` 严格校验**：基于 `ssh-key` 自建校验器，支持 `@revoked` 硬拒绝、`@cert-authority`、哈希主机名；多跳跳板链始终校验逻辑目标主机/别名。
- **跳板机链、前置代理与 `ProxyCommand`**：支持最多 8 跳跳板链（含环检测、逐跳独立认证与错误归因、级联回收）、SOCKS4 / SOCKS5 / HTTP CONNECT 连接代理，以及 OpenSSH `ProxyCommand`（支持 `%h` / `%p` / `%r` 展开，无缝适配 AWS SSM、Cloudflare Access、Teleport 等）。
- **无损背压流控**：Tauri 2 原始二进制 Channel + ack 驱动背压 + WebGL 加速 `xterm.js 6.0`（支持 DOM 自动回退）；UI 重载后可无感 attach 恢复现有核心会话，不断开 SSH。
- **Shell 集成与命令块**：支持本地/远端 bash、zsh、fish、sh、tcsh 的 OSC 133/7/1337（兼容 OSC 4545）。远端连接先 `exec` 探测后关闭通道（兼容 `MaxSessions=1`），遇到堡垒机选单或禁用 `exec` 时 **0 字节盲注**；自动记录退出码、耗时、工作目录与敏感词过滤后的 SQLite FTS5 命令历史。

### 3. 一线运维与生产体验
- **多窗格广播与底部批量命令栏**：支持多窗格同步键入（Broadcast）以及底部停靠式批量命令编排条（按当前分屏 / 全部 SSH / 全部标签 / 自定义勾选发送），内置 **PROD 生产环境自动识别与二次确认护栏**。
- **SFTP（双栏视图 + 终端内联抽屉）**：并发传输队列、支持符号链接防逃逸保护的递归上传/下载/删除、内置轻量代码编辑器（带冲突检测）、外部编辑器自动同步监听、Finder 拖拽上传，以及 `MaxSessions=1` 自动回退独立连接。
- **端口转发**：支持 Local、Remote 与内置 Dynamic SOCKS5 服务端（RFC 1928 CONNECT，默认仅监听回环、可选鉴权），支持连接时自动启动与可视化拓扑展示。
- **多环境接入与终端内传文件**：本地 Docker / Kubernetes Pod 自动发现与一键 `exec`、**Tailscale 节点自动发现**（`tailscale status --json`）、**纯 Rust `trzsz` 终端内文件/目录传输**（穿透 SSH / 跳板机 / 容器 / tmux）、Mosh 弱网漫游会话、POSIX 串口控制台、按需零 Agent 远端主机状态采样（CPU / 负载 / 内存 / 磁盘）。
- **加密分屏同步录制与离线 HTML 回放**：默认关闭、默认加密的 `FLIPCAST1` 录制格式（XChaCha20-Poly1305 + HKDF 派生索引 sidecar），支持**分屏整 Tab 同步录制、单主时钟多窗格同步回放剧场**、标准 `asciicast v3`（`.cast`）导出与零依赖离线 HTML 导出。
- **精密外观系统**：4 套可自由组合的 UI 风格（`Obsidian` / `Quartz` / `Tactile Braun` / `Zen Void`）+ 内置深浅色主题 + 自定义 JSON 主题导入导出 + 中英双语切换。

### 4. 本地加密保险库、迁移与便携备份
- **KEK/DEK 两级保险库**：OS 钥匙串仅存唯一 1 条 32B KEK（`flip/localKey`，不可用时支持 Argon2id 口令降级）包裹 SQLite 中的 DEK；所有敏感字段均以 XChaCha20-Poly1305 绑定 `v1|<table>|<row_id>|<column>` AAD 加密存储，敏感内存自动 `zeroize`。
- **便携 `.flip` 配置包**：支持 `--dry-run` 差异预览、`merge` / `replace` / `skip` 冲突策略、UUIDv7 关系重映射单事务导入、口令加密 `secrets.enc`（Argon2id + HKDF 分域 + manifest HMAC 防篡改）以及强制脱敏的明文 JSON 导出。
- **iCloud Drive 端到端加密同步**：复用加密 `.flip` 包实现推送 / 拉取 / 双向合并与冲突备份，云盘不落任何明文密钥。
- **开箱迁移导入**：支持 `~/.ssh/config`（含 `Include` / 通配 / `ProxyJump` / `IdentitiesOnly` / `LocalForward`）、PuTTY `.reg`、Termius CSV 与 `~/.ssh/known_hosts`。

---

## 架构总览

```text
┌──────────────────────────────────────────────────────────────────────┐
│  桌面 UI 层（Tauri 2 WebView · React 19 · TypeScript · xterm.js 6.0） │
│  WebGL/DOM 终端 · 分屏布局 · SFTP · 批量命令栏 · MCP 审批与审计界面    │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ Tauri IPC 命令 + 原始二进制 Channel
┌───────────────────────────────┴──────────────────────────────────────┐
│  flip-core（单进程 Rust 引擎 · Tokio）                                │
│  ├─ SessionManager & SessionBuffer（ack 背压、原子 attach 恢复）      │
│  ├─ SSH（russh + PQC + 跳板链 + 代理）& SFTP（russh-sftp）            │
│  ├─ 本地 PTY（portable-pty）· Mosh · 串口 · Docker/K8s 发现           │
│  ├─ PortForwardManager（Local / Remote / 内置 SOCKS5 服务端）         │
│  ├─ ShellIntegration（OSC 133/7/1337/4545）& FTS5 命令历史            │
│  ├─ 录制与分屏同步播放器（FLIPCAST1 / asciicast v3 / 离线 HTML）      │
│  ├─ 本地保险库（Keychain KEK + SQLite DEK + 字段级 AAD 加密）          │
│  ├─ 配置包（.flip）· iCloud E2EE 同步 · Ed25519 签名更新校验          │
│  └─ MCP 控制面服务（127.0.0.1 + 0600 control.json + 审计）            │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ stdio / loopback HTTP（`flip mcp serve`）
┌───────────────────────────────┴──────────────────────────────────────┐
│  外部 AI 客户端（Claude Desktop · Cursor · Codex · VS Code · ...）    │
└──────────────────────────────────────────────────────────────────────┘
```

GUI 与 CLI 共用同一个 `flip` 二进制：入口在初始化 Tauri/AppKit 之前优先分流 CLI 子命令，因此命令行与 MCP 调用纯 Rust 无头运行，不会闪烁 Dock 图标。

---

## 快速开始

### 从源码构建与打包（macOS）

前置依赖：**macOS 13+**、**Rust stable（支持 edition 2024，`rustc 1.85+`）**、**Node.js 20+** 与 Xcode Command Line Tools。

```bash
git clone https://github.com/dengqiangxi/flip.git
cd flip
npm install

# 编译前端并运行全量 Rust 测试
npm run build
cargo test --workspace

# 可选：首次创建固定本地签名证书，避免本地重复编译后触发 macOS 钥匙串重复弹窗
npm run signing:setup

# 打包已签名的 Flip.app 与 .dmg 到 dist-release/
npm run package:macos
# 或编译并直接安装到 /Applications/Flip.app：
npm run package:install
```

### 接入 AI Agent（MCP）

1. 安装 `flip` CLI 软链（可在 **设置 → 应用与更新** 一键安装，或在终端运行）：
   ```bash
   /Applications/Flip.app/Contents/MacOS/Flip cli install --user
   ```
2. 打开 **Flip**，进入 **设置 → MCP** 开启 **启用 MCP Server**。
3. 生成不含任何密钥的客户端配置片段：
   ```bash
   flip mcp config --client claude       # Claude Desktop
   flip mcp config --client cursor       # Cursor
   flip mcp config --client codex        # Codex
   flip mcp config --client vscode       # VS Code
   flip mcp config --client antigravity  # Antigravity
   ```
4. 将配置片段粘贴到对应客户端并重启。首次连接时 flip 会弹出授权卡片供你勾选允许的权限范围。

---

## CLI 命令速查

```bash
# 环境、存储权限、保险库与签名健康检查
flip doctor [--json]

# 管理 PATH 中的 flip CLI 软链
flip cli status [--json]
flip cli install [--user] [--target-exe <PATH>]
flip cli uninstall [--user]

# 配置管理与加密备份包（.flip）
flip config path
flip config show
flip config export -o backup.flip [--with-secrets] [--include-history] [--include-logs]
flip config export -o sanitized.json --plaintext
flip config import backup.flip [--dry-run] [--strategy merge|replace|skip]
flip config validate backup.flip
flip config export-hosts -o hosts.json --format json|csv
flip config export-themes -o themes.json

# MCP 代理与配置生成
flip mcp serve --stdio
flip mcp serve --http 127.0.0.1:48321
flip mcp config --client claude|cursor|codex|vscode|antigravity [--json]
flip mcp status [--json]

# Ed25519 + SHA-256 签名更新校验（默认关闭自动检查、零遥测）
flip update check [--endpoint <URL>] [--pubkey <KEY>] [--json]
flip update download [-o <DIR>]
flip update keygen --out-secret release.key --out-public release.pub
flip update verify --manifest latest.json --pubkey release.pub
```

---

## 默认快捷键

所有快捷键均可在 **设置 → 快捷键** 自定义并自动检测冲突：

| 功能 | macOS 默认 |
| :--- | :--- |
| 命令面板 | `⌘K` |
| 内置 AI 终端助手（BYO-Key） | `⌘I` |
| 新建标签页 / 新建独立窗口 | `⌘T` / `⌘⇧N` |
| 关闭窗格 / 标签页 | `⌘W` |
| 向右分屏（垂直分割） | `⌘D` |
| 向下分屏（水平分割） | `⌘⇧D` |
| 终端内搜索 | `⌘F` |
| 全局命令历史搜索（FTS5） | `⌘R` |
| 上一个 / 下一个标签页 | `⌘⇧[` / `⌘⇧]` |
| 切换侧边栏 | `⌘B` |
| 打开设置 | `⌘,` |

---

## 路线图

- [x] **终端内文件传输（`trzsz`）**、**OpenSSH `ProxyCommand`**、**Tailscale 节点自动发现**与 **Vitest 前端测试套**
- [x] **多窗口与零断连 Tab 拆离**（`⌘⇧N` 独立窗口、直接将 Tab 拖出窗口外部或右键无断连移入新窗口）
- [x] **内置 BYO-Key AI 助手（`⌘I`）**（支持 OpenAI / Anthropic / 本地 Ollama / 自定义端点、Vault 加密 Key、危险命令兜底拦截与外部 MCP 工具逐次人工确认调用）
- [ ] **Linux 与 Windows 支持**（Secret Service / Windows Credential Manager 密钥环、跨平台文件锁与串口、多平台 CI 构建）
- [ ] **跨平台 E2EE 同步后端**（支持 Git 私有库 / WebDAV / S3 兼容存储，与 iCloud Drive 并行）
- [ ] **原生 FIDO2/SK 硬件直连签名**、**GSSAPI/Kerberos** 与 `tmux -CC` 控制模式

---

## 安全与贡献

- 安全架构边界与漏洞私密披露流程请参阅 [SECURITY.md](./SECURITY.md)。
- 欢迎提 Issue 和 PR！本地开发、测试命令与高优先级贡献方向请参阅 [CONTRIBUTING.md](./CONTRIBUTING.md)。

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源。
