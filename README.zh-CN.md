<div align="center">
  <img src="public/flip-logo.png" alt="Flip logo" width="88" height="88" />
  <h1>Flip</h1>
  <p><strong>面向生产安全、集群运维与人工可控 AI Ops 的现代 SSH 工作台。</strong></p>
  <p><sub>本地优先 · 零遥测 · 纯 Rust 引擎 + Tauri 2 · macOS / Linux / Windows</sub></p>

  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MITNC--1.0-blue.svg" alt="License: MITNC-1.0" /></a>
    <img src="https://img.shields.io/badge/platform-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-0f172a.svg" alt="Platform: macOS, Linux, Windows" />
    <img src="https://img.shields.io/badge/core-Rust%202024%20%2B%20Tauri%202-orange.svg" alt="Rust + Tauri 2" />
    <img src="https://img.shields.io/badge/MCP-39%20Tools%20%7C%207%20Resources%20%7C%205%20Prompts-10b981.svg" alt="MCP Native" />
  </p>

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong>
    &nbsp;&nbsp;|&nbsp;&nbsp;
    <a href="#为什么是-flip">为什么是 Flip</a> · <a href="#核心特性">详细特性</a> · <a href="#快速开始">快速开始</a> · <a href="#接入-ai-agentmcp">接入 AI</a> · <a href="./SECURITY.md">安全架构</a>
  </p>
</div>

---

大多数 SSH 客户端只围绕“一个人手动连一台服务器”设计。**Flip** 专为同时维护多套环境、又想让 AI Agent（**Claude Code、Codex、Cursor、VS Code、Antigravity**）安全参与排障与变更的工程师打造——让每一次远程操作都在实时可视化监督、生产护栏与一键回滚之下执行，而不是把裸 SSH 盲交给模型。

全部核心能力运行在单进程纯 Rust 引擎上，接入三大平台原生钥匙串隔离，无云端账号、零遥测（macOS `.dmg` 约 **9.8 MB**，同时内置 Linux `.AppImage`/`.deb`、Windows `.msi`/`.exe` 及独立离线 `flip-cli`）。

<p align="center">
  <img src="docs/assets/demo.gif" alt="Flip 实机演示：MCP 触发 2×2 集群分屏、人工审批弹窗、异常节点高亮与 PROD 批量广播护栏" width="960" />
  <br />
  <sub><em>实机录屏：MCP <code>open_group_split</code> 一键 4 节点分屏 → 人工写操作审批弹窗 → 并发重载与异常节点高亮 → 底部批量命令栏与 PROD 生产二次确认护栏。</em></sub>
</p>

## 为什么是 Flip

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>带硬护栏的 AI Ops 与 MCP 控制面</h3>
      支持 Claude、Cursor、Codex、VS Code、Antigravity <strong>一键自动配置</strong>、实时握手自检与可复用策略预设（<code>只读审计</code> / <code>开发与预发运维</code> / <code>严格生产运维</code>）。MCP 会话直接呈现在分屏里随时人工接管，搭配混合非侵入审批队列、脱敏 Diff 审计与一键人工回滚；内置 AI（<code>⌘I</code>）支持严格只读工具循环与后端强制出站确认门禁。
    </td>
    <td width="50%" valign="top">
      <h3>生产环境治理与原子安全 SFTP</h3>
      主机与多级分组支持 <code>dev / staging / prod</code> 正式环境继承，Rust 内核强制执行<strong>操作保护（Guarded）</strong>与<strong>严格只读（Strict Read-Only）</strong>模式及无痕隐私会话。上传、编辑、批量 Patch 均走 <code>0600</code> 暂存 + <code>posix-rename</code> 原子替换，保留 UID/GID、自动轮转隐藏备份 <code>.flip-bak.*</code>，并支持滑动窗口高速下载与双 SHA-256 断点续传。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>集群运维、基线漂移与跨主机日志</h3>
      支持最高 <strong>100 台主机</strong>的即时体检与 Parallel / Canary / Serial 可控发布；内置 <strong>18 类结构化 Command Lenses</strong>、<strong>集群基线快照与漂移对比（Baseline Drift Diff）</strong>、异常节点 LCS Diff、跨主机 SSH 与 Kubernetes Pod 实时日志聚合，以及带持久化回滚索引的多块（Multi-Hunk）批量配置修补。
    </td>
    <td width="50%" valign="top">
      <h3>云原生发现、原生 <code>tmux -CC</code> 与多后端 E2EE 同步</h3>
      零凭据复用本机 CLI 动态发现并导入 <strong>AWS SSM、GCP IAP、Hetzner、阿里云 ECS、腾讯云 CVM</strong>（macOS 支持一键 Homebrew 安装）、Tailscale 与 Kubernetes（<code>exec</code> + 托管 <code>kubectl port-forward</code>）；原生 <strong><code>tmux -CC</code></strong> 控制模式直接映射为标签与分屏；支持会话端口发现与只读 DB 隧道检查、多传输 E2EE 同步（<strong>iCloud / Git / WebDAV / S3</strong>）及只读 <strong>Git 团队主机目录</strong>。
    </td>
  </tr>
</table>

| 当你需要…… | Flip 的做法 |
| :--- | :--- |
| **让 AI Agent 操作真实服务器** | 实时分屏可见可接管、按主机/分组 Deny-Wins 策略、PROD 护栏、脱敏 Diff 审计与人工一键回滚，告别看不见过程的盲跑 `ssh-mcp`。 |
| **修改或批量下发生产配置** | 环境继承保护锁（`Guarded` / `Strict Read-Only`）、多变体 Diff 预检、原子替换、写后 `verifyCommand` 验证与持久化回滚 + `.flip-bak.*` 恢复。 |
| **同时排查 10～100 台机器与 Pod** | 双通道 `exec`/PTY 发布、结果一致性聚类与基线漂移 Diff、跨主机 + K8s Pod 实时日志、会话端口发现与只读 DB 隧道核查。 |
| **多设备同步或团队共享主机清单** | 本地优先 E2EE `.flip` 加密包支持 iCloud / 目录 / Git / WebDAV / S3，另提供无密钥只读 Git Team Catalog，无需绑定第三方云账号。 |

> **平台支持与独立 CLI**：**macOS（Apple Silicon & Intel）** 为主力深度验证平台；**Linux**（`.AppImage`/`.deb`、Secret Service 钥匙串）与 **Windows**（`.msi`/`.exe`、Win32 Credential Manager）已完成桌面端能力对齐与多平台发布流水线，同时提供独立离线工具 `flip-cli`（详见[跨平台与独立 CLI/MCP 说明](docs/portable.md)）。

---

## 核心场景实录

### 集群工作台 — 即时体检、结构化 Lens、基线漂移与跨主机日志

<p align="center">
  <img src="docs/assets/cluster-workbench.gif" alt="Flip 集群工作台：集群体检、PROD 保护确认、Disk Usage 结构化 Lens、异常 LCS Diff、基线漂移与跨主机脱敏日志" width="900" />
  <br />
  <sub><em>集群体检标出 <code>prod-web-03</code> 异常（Load/Core 162.5%、<code>/var/log</code> 92%）→ PROD 批量执行二次确认 → <code>df -Pk</code> 结构化表格 → 异常节点 LCS Diff 与基线漂移对比 → 跨主机按时间归并的脱敏日志。</em></sub>
</p>

### AI 运维中心与 MCP 控制面 — 一键自动配置、策略预设、脱敏 Diff 审计与人工回滚

<p align="center">
  <img src="docs/assets/ai-ops-governance.gif" alt="Flip AI 运维中心与 MCP 控制面：一键配置与握手自检、策略预设、PROD 写操作审批、脱敏 Diff 审计与人工接管回滚" width="900" />
  <br />
  <sub><em>MCP 客户端一键自动配置（统一 Diff 预览 + <code>.flip-bak.*</code> 备份）与 4ms 回环握手自检 → 安全策略预设 → PROD 审批弹窗与非侵入队列抽屉 → 运行期脱敏 Diff 审计 → 人工接管一键回滚。</em></sub>
</p>

### 主机工作台 — 零凭据云主机发现、多后端 E2EE 同步与 Git 团队目录

<p align="center">
  <img src="docs/assets/hosts-cloud-sync.gif" alt="Flip 主机工作台：Guarded/Strict RO 防护标识、AWS SSM 与阿里云 ECS 零凭据发现、S3/Git 多后端 E2EE 同步与只读 Git 团队目录" width="900" />
  <br />
  <sub><em>全新主机工作台与 <code>PROD</code> / <code>GUARDED</code> / <code>STRICT RO</code> 标识 → 零凭据 AWS SSM 与阿里云 ECS 发现（支持 macOS Homebrew 一键安装 CLI）→ 多后端 E2EE 同步（iCloud / Git / WebDAV / S3）与只读 Git 团队主机目录。</em></sub>
</p>

---

## 核心特性

### 1. 原生 MCP AI 运维中心与人工可视审批闭环
不同于看不见过程、缺乏凭据隔离与审批机制的无头 `ssh-mcp` 工具，**Flip** 让每一次 AI 远程操作都**可见、可控、可审计、可随时接管**：
- **内置 37 个 MCP Tools 和 2 个可选配置工具、7 个 Resources、5 个运维 Prompts**（基于官方 `rmcp` SDK，支持 `stdio` 与仅限本地回环的 HTTP 传输）：
  - 单机、知识库与会话能力：`connect_host`、`open_local_terminal`、`run_command`、`send_input`、`read_terminal_output`、`wait_for_session`（事件驱动只读等待 `prompt` / `idle` / `exit` / `status_change`，不占用全局执行并发槽且不注入字符，返回脱敏有界尾输出）、`get_host_stats`、`get_host_knowledge`（以及受独立 `knowledge:read` 权限保护的 `flip://knowledge/{hostId}` Resource）、`sftp_list/read/write/patch_file`、`start/stop_port_forward`、`search_command_history`、`read_session_log`。
  - 集群编排能力：`open_group_split`（按分组/标签过滤并自动分页多窗格分屏）、`broadcast_command`（并发 / 金丝雀 / 串行发布，支持可选 `execMode`：默认 `interactive_pty` 保持 Shell 状态兼容，另支持 `exec_only` / `auto`；头部保留截断、结构化 Lens 解析、四层结果完整性语义 `allComplete` / `allIdentical` / `consensus` / `truncatedHosts` / `unknownOutcomeHosts` 与 600s 统一 RPC 超时预算）、`get_group_stats`（多挂载点磁盘采样、无截断 `loadRatioPct`、可选 `sampleTrueCpu` 与默认关闭的 `onDemandConnect`，开启需 `sessions:write` 与 PROD 策略/审批）、`broadcast_sftp_patch`（统一经由 `ClusterPatchManager` 全节点预检、多差异变体 Diff 审批、隐藏 `.flip-bak.*` 备份、5 点完整性冲突检查、`verifyCommand` 失败与超时分离、安全回滚 `rollbackId` 与未知结果核查 `pendingVerifyIds`）。
- **按主机/分组细粒度授权与纵深护栏**：
  - 默认关闭（需在 **设置 → MCP** 显式开启）。
  - 沿进程祖先树识别调用客户端并计算 SHA-256 指纹，首次接入授权卡片即可直接指定目标主机范围与 PROD 策略。
  - 最小权限 Scope（默认仅只读 `hosts:read`、`sessions:read`；`knowledge:read` 独立按需授予）+ 按客户端独立配置 **目标访问范围**（`全部` / `白名单`、Deny-Wins 分组与主机黑名单、本地会话开关、只收紧不放宽的逐目标覆盖、损坏策略自动 fail-closed `MCP_POLICY_CORRUPTED`、受限客户端禁导整包）与 **PROD 策略**（`deny` / `readonly` / `approval`），统一覆盖全部 MCP Tool、Resource、历史查询、录制日志、SFTP 连接复用及显式 `sessionIds` 目标；审批后与串行/金丝雀逐台执行前均执行逐目标 TOCTOU 与连接身份复验。
- **AI 运维中心、非侵入审批队列与人工接管回滚**：
  - 侧边栏独立 **AI 运维中心** + 顶部常驻待审批角标与非侵入 **审批抽屉**，支持 **混合模式**（推荐默认：非 PROD 静默入队、PROD/首次授权弹窗）、**全非侵入队列**、**始终弹窗** 三种呈现模式；审批排队（16 槽位）与执行并发（4 槽位）解耦，由后端单调 `queueSeq`/`snapshotVersion`、权威 `expiresAtMs` 与 `mcp_approval_resolved` 同步驱动。
  - 统一 **AI 操作时间线** 聚合外部 MCP、内置 AI 与人工接管回滚记录，真实展示 `executionOutcome`，审计参数采用白名单摘要（文件正文与补丁原文绝不落 SQLite）；配套运行期内存脱敏 **Diff 审计**（绝不落盘、排除隐私会话）与 **人工接管 MCP 回滚** / 未知结果重新核查（保留原操作者来源，强制执行人工授权与远端 SHA-256 冲突校验）。
  - 控制面仅监听 `127.0.0.1` 随机端口 + 原子 `0600` `control.json` + 常量时间 Bearer 校验 + `Host`/`Origin` 防 DNS rebinding；凭据永不出 Rust 内核。
- **实时接管**：MCP 发起的会话会带 `MCP` 徽标直接呈现在 GUI 分屏标签页中，你可随时直接键入接管或断开。

### 2. 集群运维工作台（即时体检、双通道批量执行与安全配置回滚）
GUI 与 MCP 共用同一套 Rust 集群引擎，在侧边栏独立 **集群** 工作台即可安全管理多台服务器（支持从终端底部批量命令栏一键跳转，且切换侧栏与子页签自动保留工作状态）：
- **集群即时体检**：
  - 通过独立 SSH `exec` 通道执行内置固化的零写入 POSIX 探针（`StrictReadonly` 主机同样可执行，不向交互终端注入字符）；自动复用已有非隐私 SSH 连接或按需临时建连（不新增终端标签页）。
  - 采集无上限截断的 `Load/Core`（保留 >100% 便于区分过载程度）、1m/5m/15m 负载、内存、**全部真实挂载点磁盘**（自动过滤伪文件系统）、`Healthy` / `Warn` / `Danger` 阈值告警，并支持按需开启 Linux `/proc/stat` ~200ms 真实 CPU 采样。
- **双通道批量执行与内置结构化 Lens**：
  - **三通道执行**：`ExecOnly`（独立 SSH `exec`，零终端噪声）、`Auto`（优先 `exec`，仅在服务端明确执行前拒绝且目标满足“非隐私、Shell Integration 空闲提示符、非备用屏”时安全回退 PTY——保持堡垒机零盲注且绝不重跑结果未知命令）、`InteractivePty`（Marker 包装 PTY，保留目录/环境变量并支持本地终端）。
  - **可控发布策略**：支持 `Parallel` / `Canary` / `Serial` 与遇错即停（Fail-Fast），按窗口隔离推送实时进度、支持即时取消（严格区分 `CancelledBeforeStart` 与 `CancelledOutcomeUnknown`），并在逐台下发前复验连接身份快照与保护策略。
  - **仅展示用结构化解析与三视图**：内置 11 个机器可读优先的运维预设（`df -Pk`、`docker ps`、`kubectl get pods`、`systemctl list-units`、`ss -tlnp`、`free -m`、`ps aux`、`journalctl -o json`、`lsof -i -P -n`、`helm list -A -o json`、`uptime`）、17 类内置运维 Lens（含 `journalctl`、`lsof`、`git status`、`git log`、`git diff`、`terraform`/`tofu plan`、`helm list`、`ping`/`dig`）、最多 32 条线性时间防 ReDoS 自定义声明式 Lens 以及 8 个一键运维模板（Nginx、Redis、MySQL Processlist、JVM `jps`/`jstat`、Supervisor、Crontab、Systemd Timers）——仅用于展示，绝不绕过安全审批，失败或截断主机绝不污染结构化表格。同一批结果支持在 **终端视图**、**聚合视图**（可搜索/排序结构化表格 + 脱敏前指纹聚类，严格区分 `Identical` / `MajorityWithOutliers` / `Split` / `Incomplete`）与 **异常视图**（故障/离群/分歧节点 + 任意两台主机交互式 LCS 逐行 Diff）间切换；提供防电子表格公式注入的 CSV 导出、JSON 复制以及按窗口隔离的有界内存历史（最近 20 次 / 16 MiB，隐私任务自动排除）。
- **统一批量配置修改与双生命周期回滚**：
  - **预检 → 发布**：短 TTL 单次消费的 `PreparedPatch`（5 分钟）先对最多 24 台主机完成全量预检与多变体 Diff 预览，并在写入任何远端字节前预先预留回滚内存容量。
  - **防误覆盖回滚与未知结果核查**：写入采用 `0600 + O_EXCL` 暂存 + `posix-rename` 原子替换 + 写后 SHA-256 校验，并支持可选 `verifyCommand`（严格区分非 0 退出与超时/未知）。成功写入后独立沉淀运行期 `RollbackRecord`（8 小时 / 96 MiB 上限）支持一键安全回滚，回滚前再次校验远端 SHA-256 防止覆盖第三方修改（`ROLLBACK_ABORTED_CONFLICT`）；rename 断网时落轻量 `PendingVerifyRecord` 供重新核查远端真实状态，杜绝盲目重试。
- **GUI 专属可选首次指纹信任（TOFU）**：集群工作台提供可选开关（GUI 默认开启，Rust 核心对 MCP 严格忽略），仅自动信任并持久化全新未见过的 SSH 主机密钥；密钥变更（`FingerprintChanged`）与 `@revoked` 依然硬阻断。

### 3. 生产安全、隐私脱敏与环境治理
- **正式环境继承与双模式保护**：
  - 主机与多级分组支持显式环境属性（`dev` / `staging` / `unknown` / `prod`）与祖先继承，升级存量主机提供一键确认向导。
  - Rust 核心强制执行两种保护模式：**操作保护（`guarded`）** 阻断批量/Snippet/MCP 写操作但保留人工终端交互；**严格只读（`strict_readonly`）** 阻断全部终端输入与远端写入；均支持按主体限时的临时解锁。
  - PROD 终端持久边框提示，并在 `.flip` 配置包导入与 iCloud 同步中阻止治理策略被静默降级。
- **原子级防损坏 SFTP 与大文件断点续传**：
  - 上传、下载、内置/外部编辑器保存与 MCP 文件写入统一先落 `0600` + `O_EXCL` 临时文件，再通过 `posix-rename@openssh.com` 原子替换；取消传输只清理临时文件，绝不损坏原文件。
  - 保留原文件权限位与 UID/GID 属主（PROD 禁止静默变更属主），执行 5 点 SHA-256/mtime 并发冲突复核，自动轮转远端隐藏备份（`.flip-bak.*`，PROD/Unknown 默认开启）；PROD/Unknown/MCP/批量场景严禁非原子降级，rename 期间断网明确回报 `SFTP_REPLACE_OUTCOME_UNKNOWN` 防止盲目重试。
  - 双栏 SFTP 与终端内联 SFTP 抽屉均提供同名冲突预检（覆盖 / 跳过 / 重命名）。
  - **大文件断点续传（`≥ 1 MiB`）**：GUI 交互上传/下载支持 SQLite 持久化断点，恢复前执行 7 点双 64 KiB 首尾 SHA-256 + 符号链接防篡改校验，上传侧以 512 KiB 服务端 ACK flush 屏障保证偏移精确；显式取消立即清理分片，断网保留断点并在 7 天 TTL 后自动清理本地与远端残留（隐私会话与 MCP 调用不落断点）。
- **统一脱敏引擎、强制 AI 出站门禁与故障上下文交接**：
  - Rust 侧统一脱敏引擎覆盖命令历史、批量命令历史、Snippet 参数、结构化运维知识以及外部 MCP 工具返回（在 128 KiB 截断前完成脱敏）。
  - 内置 BYO-Key AI 助手（`⌘I`）在后端强制执行 **出站脱敏预览 + 单次绑定确认门禁**（绑定 Provider、Endpoint、Model、规范化载荷 SHA-256 与请求指纹），覆盖按钮、快捷键与外部工具结果再次生成等全部路径，未确认直发一律被 Rust 内核拒绝。
  - **结构化主机/分组运维知识**：支持为分组与主机维护职责说明、操作护栏、服务清单、日志路径与常用 Runbooks，自动多级分组继承合并、保存前凭据扫描拦截、`.flip` 配置包导入导出 UUID 重映射，以及受独立 `knowledge:read` 权限管控的 MCP 查询。
  - **四入口权威故障上下文交接**：在 **终端选区（`⌥⌘L` 及右键菜单）**、单窗格命令块、`CommandLensCard` 结构化卡片与集群工作台任务结果中一键触发 **AI 排障** 或 **复制脱敏上下文（Markdown）**——由 Rust 后端直接装配权威脱敏上下文，在截断前执行大小写不敏感的 `<untrusted_terminal_output>`/`<untrusted_terminal_selection>` 边界标签转义隔离，按窗口严格隔离并自动附带对应主机运维知识。
  - **隐私模式会话**禁止自动与分屏录制、不记录普通/批量/集群任务历史、运行期 Diff 与 Snippet 参数、不生成续传断点与工作区恢复项，禁止混合隐私与普通会话批量执行，并可在隐藏到托盘时自动关闭。

### 4. 休眠无缝恢复与日常终端效率
- **macOS 原生休眠唤醒与 3 阶段统一恢复编排**：
  - 监听 macOS `NSWorkspaceWillSleepNotification` / `NSWorkspaceDidWakeNotification`，对半开僵死 SSH、SFTP、端口转发执行主动探活；内置 2s 抖动防抖与按主机单飞串行编排（`SSH → SFTP 原地重连与目录恢复 → 端口转发探活恢复`），同时屏蔽恢复期交互认证弹窗风暴。
  - 顶部聚合 **恢复状态条** 实时汇报各主机恢复进度，对需要 2FA/口令的主机提供一键人工接管入口，全部恢复后自动收起。
- **`⌘K` 统一搜索、跨会话实时命令块搜索（`⇧⌘F`）与秒切工作区**：
  - 单一入口聚合全部高频定位，支持前缀直达：`/` 活跃窗格（跨 Tab/分屏秒切并自动取消冲突 Zoom）、`@` 主机（按名称/地址/标签/备注/负责人/用途检索，收藏优先）、`!` 异步防抖 FTS5 命令历史（回车仅插入无换行文本供复核，`⇧↵` 复制）、**`?` 跨会话实时命令与输出搜索**（自动排除隐私会话）、`#` Snippet 与工作区预设、`>` 快捷动作（含直达集群工作台）与外观主题。
  - 独立 **`⇧⌘F` 跨会话命令块搜索** 弹窗覆盖全部活跃标签、分屏、停机坪与画中画悬浮窗的命令、脱敏采集输出与结构化 Lens 行，支持仅看失败、Lens 异常、Lens 类型与显式勾选当前窗口隐私会话筛选，标注真实 `outputEvicted` 状态并支持一键跳转自动还原停机坪窗格与展开目标卡片。
- **单窗格 Command Lenses、富文本卡片（Diff / 安全 Markdown / 离线 Mermaid）与运维模板库**：
  - 在 Rust 核心（`CoreOscTracker`）按 `OSC 133;C` → `OSC 133;D` 精确字节边界采集交互命令输出，自动剥离 ANSI/OSC 序列与 zsh `PROMPT_SP` 标记、跳过全屏备用屏 TUI（`vim`/`top`/`less`）、在 256 KiB 头部截断前完成边界脱敏，并按单会话 4 MiB FIFO 有界淘汰。
  - 正常退出（`exit 0`）且命中 17 类内置运维 Lens（`df`、`docker ps`、`kubectl get`、`systemctl list-units`、`ss`、`free`、`ps`、`journalctl`、`lsof`、`git status`、`git log`、`git diff`、`terraform`/`tofu plan`、`helm list`、`ping`/`dig`、自动 JSON/NDJSON）或声明式自定义 Lens 规则（**设置 → 命令解析 (Lenses)**，内置 8 个一键运维模板与实时样例试跑器）的命令自动浮出轻量 **结构化卡片** 入口，一键展开可搜索、可排序、高亮异常的视图，支持防公式注入 CSV 复制与一键切回原始输出。
  - **富输出零 XSS / 零遥测渲染**：`CommandLensCard`、AI 运维中心 Diff 审计与内置 AI 助手均支持纯 React **Unified / Split Diff 查看器**、**安全 Markdown 渲染器**（拦截原生 HTML、危险链接协议与外部图片拉取）以及懒加载 **离线 Mermaid 图表**（`securityLevel: 'strict'` + 二次 SVG 白名单净化）。
- **零 Daemon 远端 `tmux` 会话管理（防断连生存）**：
  - **零 PTY 污染发现**：通过独立 SSH `exec` 通道探测远端 `tmux` 会话、窗口、窗格与连接客户端（复用活跃非隐私 SSH 连接或显式按需探测），兼容 `tmux 1.8`–`3.5+`，自动脱敏窗格标题/命令，并将 `>256 KiB` 截断快照标记为 `incomplete`（阻断破坏性操作）。
  - **安全 Attach、只读观察者（`-r -E`）、优雅 Detach 与身份复验重连**：采用 `request_pty` + `channel.exec` 逐请求回执校验接入（堡垒机零盲注），自动跳过 Shell 集成与启动片段，在 Rust 内核跨批量/广播/Snippet/MCP/集群路径实施防注入护栏，断开前同连接核验远端存活态（`DetachedAlive` / `SessionEnded` / `Unknown`），并在断网、休眠唤醒与工作区重启确认恢复时完整核验 SSH 连接与 `tmux` 服务端/会话身份（`server_pid`、`server_start_time`、`$id`、`session_created`；老旧 `tmux < 2.1` 禁用无人值守自动重连）。
  - **主机与分组继承配置**：支持分组/主机继承的 `tmux` 偏好（`Off` / `Prompt` / `AttachOrCreate`、socket `-L`、白名单校验二进制路径）、内联 `TmuxDrawer`、主机视图弹窗、标签页徽标与 `⌘K` 快捷入口，同时将 `StrictReadonly` 主机严格限制为只读发现。
- **停机坪、悬浮画中画与标准 OSC 状态通知**：
  - **窗格停机坪（`⌃⇧↓`）**：将活跃窗格移出分屏树进入停机坪而不断开底层 SSH/PTY 会话（2 MiB 回滚缓冲完整保留），按 `等待处理 > 异常失败 > 已完成 > 运行中 > 空闲` 与等待时长自动排序。
  - **画中画悬浮终端（`⌃⌘P`）**：将任意窗格转为跨视图悬浮窗，在集群工作台、AI 运维中心、SFTP 与主机列表上方保持可拖拽、可缩放、可折叠与可交互，完整继承 `Guarded`/`StrictReadonly` 保护。
  - **跳至最久等待项（`⇧⌘U`）**：单一快捷键聚合定位队首待审 MCP 请求、交互式认证提示或停机坪/后台标签中等待最久的窗格。
  - **OSC 9 / 99 / 777 与 OSC 7501 状态协议**：在 Rust 内核解析终端通知与程序状态（`working`/`waiting`/`done`/`failed`/`idle`），强制脱敏、2 秒限频、隐私会话自动屏蔽正文，并可在设置页独立开关。
  - 命令非 0 退出时在窗格右下角弹出轻量操作条：一键 **`AI 解释错误`**（优先使用精确 OSC 脱敏输出，16 KiB 有界并走脱敏门禁）、**`复制报错`**、**`存为 Snippet`**（保存前自动扫描疑似凭据拦截）。
  - 命令块抽屉支持全部 / 结构化 / 仅失败筛选、关键词过滤、精确 OSC 折叠预览、历史命令结构化卡片回看以及任意两块输出的 LCS 统一 Diff 对比。
- **行内幽灵建议、`Tab` 路径补全与 `⌘+Click` 智能链接 / 图片 PDF 预览**：
  - **零干扰行内幽灵建议（`→` / `⌥→`）**：采用类 Fish / `zsh-autosuggestions` 的光标右侧半透明灰字预测，严格按主机/本地/会话隔离并优先推荐同目录 `exit 0` 历史，绝不遮挡画面，绝不劫持 `Enter`、`↑↓`、`Tab` 或 `Esc`。行尾按 `→` 采纳整条建议，`⌥→` 按词/路径段逐步采纳（可在 **设置 → 终端** 切换：行内幽灵建议 / 仅手动触发 / 关闭）。
  - **可选 `Tab` 路径补全与 `Ctrl+Space` 手动命令浮窗**：默认 `Tab` 直接交给 Shell，零延迟原生补全；在 **设置 → 终端 → Tab 远端路径补全弹窗** 开启后，按 `Tab` 触发本地与远端 SSH 真实目录路径补全（SSH 复用会话辅助 SFTP 通道，零额外 SSH 通道；非路径位自动透传 Shell 原生补全）。按 `Ctrl+Space` 按需唤出命令/参数/历史列表；两类浮窗按键统一为 **`Enter` 补齐（不直接执行）**、`↑↓` 切换、`Esc` 关闭。
  - **`⌘+Click` 智能链接与一键临时回环端口转发**：支持跨行折行、CJK/Emoji 精确坐标的 URL、回环 URL、文件路径（含 `:line:col`、中文/Unicode、Retina `@2x`）与 OSC 8 链接识别，悬停弹出胶囊提示，点击弹出上下文操作菜单（只读预览、SFTP 定位/编辑/下载含隐私模式二次确认、空闲检测安全 `cd`、拦截可执行文件的安全本地打开）。点击 SSH 输出中的 `localhost` / `127.0.0.1` / `0.0.0.0` / `[::1]` URL 可一键拉起会话级临时端口转发并在本地浏览器打开改写后的地址，随时单点停止且不影响终端连接。
  - **内置图片与 PDF 预览（`⌘+Click`，上限 50 MiB）**：直接预览本地与远端 SSH 图片（`PNG`、`JPEG`、`GIF`、`WebP`、`SVG`、`BMP`、`ICO`、`TIFF`、`AVIF`、`HEIC`/`HEIF`）与 `PDF` 文档（≤ 50 MiB）。经由窗口隔离的纯内存自定义 `flip-preview://` 协议零拷贝投递，内置 HTTP `Range` 分片、文件头魔数校验、SVG 严格 CSP 沙箱、独立 Origin 原生 macOS PDFKit 渲染、缩放/拖拽/旋转/棋盘格底纹/SVG 查看源码切换，关闭弹窗或销毁窗口即刻释放内存。
  - **上下文感知 macOS 终端键位、命令块跳跃与 `⌥+Click` 精准定位光标**：在普通命令行缓冲区自动启用自然 macOS 行编辑映射（`⌥←`/`⌥→` 按词跳转、`⌥⌦` 向后删词、`⌘←`/`⌘→` 行首/行尾、`⌘⌫`/`⌘⌦` 删至行首/行尾），彻底消除向 zsh/bash 漏出 `A`/`B`/`C`/`D` 字母的问题；保持 `⌃+方向键` 与标准 Terminal 一致，并在进入 `vim`/`less`/`htop`/`tmux` 等 Alternate Screen 全屏程序时自动切回标准 CSI 透传零误伤。支持 `⌘↑`/`⌘↓` 或 `⌥↑`/`⌥↓` 按 OSC 133 命令块精准上下跳转并轻高亮，以及 `⌥+Click` 在单行/多行折行命令（含中文宽字符）上精准移动光标（受 OSC 133 Prompt 边界保护，且不影响 `⌥+Drag` 列选）。
  - **GPU 微动效与连接交互打磨**：浮窗/抽屉/弹窗采用遵循 `prefers-reduced-motion` 的硬件加速进退场动效；支持早期 SSH 认证提示与连接日志缓冲、自动抑制远端 Shell 初始化回显。
- **主机资产管理与 SSH 导入去重**：
  - 支持收藏置顶、备注/负责人/用途字段、多选批量编辑标签与治理策略，以及 `~/.ssh/config` 导入前重复主机检测与差异预览（`跳过` / `合并` / `覆盖`，保留既有治理与非 ssh_config 字段）。
- **多窗口、分屏重载恢复与可选菜单栏常驻保活**：
  - 支持 `⌘⇧N` 独立窗口与拖出标签页零断连拆离；按窗口隔离的单调序列布局快照确保 WebView 重载后完整恢复多窗格分屏树且不断开 SSH。
  - 可选 **菜单栏常驻与关窗保活**（**设置 → 终端**，默认关闭）：开启后关闭主窗口仅隐藏至 macOS 菜单栏，保留活跃 SSH 会话、端口转发隧道与 MCP 服务运行，托盘实时展示连接数、待审批数量与收藏主机快捷连接，并在隐藏时自动清理活跃的隐私终端与隐私 SFTP 会话。

### 5. Rust 协议核心与高吞吐终端
- **现代 SSH 协议栈（`russh`）**：密码、公钥（Ed25519 / ECDSA / RSA / 传统 PKCS#1 / PKCS#8 / SEC1 / PuTTY PPK）、Keyboard-Interactive（OTP/2FA）、OpenSSH 用户证书、`ssh-agent`（`IdentitiesOnly` + 可选 Agent Forwarding）、1Password 与 Secretive（Touch ID）Agent 自动发现、FIDO2 `sk-*` 触碰提示，并默认支持 **后量子密钥交换（`mlkem768x25519-sha256`）**。
- **分层 `known_hosts` 与跳板/代理链**：基于 `ssh-key` 严格校验（`@revoked` 硬拒绝、`@cert-authority`、哈希主机名），支持最多 8 跳跳板链（始终校验逻辑目标主机）、SOCKS4/SOCKS5/HTTP CONNECT 代理与 OpenSSH `ProxyCommand`（`%h` / `%p` / `%r`）。
- **无损背压流控、二进制安全 PTY 与 Shell 集成**：Tauri 2 原始二进制 Channel + ack 背压 + UTF-8 边界安全与 panic 隔离的 OSC/ANSI 清洗（对 `cat` 二进制图片等原始二进制输出免疫防崩溃）+ WebGL `xterm.js 6.0`（DOM 自动回退）；支持本地/远端 bash/zsh/fish/sh/tcsh 的 OSC 133/7/1337/4545（远端先 `exec` 探测，堡垒机选单 **0 字节盲注**）。
- **多环境接入与终端内传文件**：本地 Docker / Kubernetes Pod 自动发现与一键 `exec`、**Tailscale 节点自动发现**、**纯 Rust `trzsz` 终端内文件/目录传输**、Local/Remote/Dynamic SOCKS5 端口转发、Mosh 弱网漫游、POSIX 串口控制台、按需零 Agent 远端主机状态采样。
- **加密分屏同步录制与离线回放**：默认关闭、默认加密的 `FLIPCAST1` 格式（XChaCha20-Poly1305 + HKDF 索引），支持分屏整 Tab 同步录制与多窗格回放剧场、`asciicast v3`（`.cast`）与零依赖离线 HTML 导出。
- **精密外观系统**：4 套 UI 风格（`Obsidian` / `Quartz` / `Tactile Braun` / `Zen Void`）+ 内置深浅主题 + 自定义 JSON 主题导入导出 + 中英双语切换。

### 6. 本地加密保险库、迁移与便携备份
- **KEK/DEK 两级保险库**：OS 钥匙串仅存 1 条 32B KEK（`flip/localKey`，支持 Argon2id 口令降级）包裹 SQLite 中的 DEK；所有敏感字段以 XChaCha20-Poly1305 绑定 `v1|<table>|<row_id>|<column>` AAD 加密存储，敏感内存自动 `zeroize`。
- **便携 `.flip` 配置包与 iCloud Drive E2EE 同步**：支持 `--dry-run` 差异预览、`merge` / `replace` / `skip` 策略（内置治理防降级）、UUIDv7 重映射单事务导入、口令加密 `secrets.enc` + manifest HMAC 防篡改，以及原子 iCloud Drive 端到端加密同步。
- **开箱迁移导入**：支持 `~/.ssh/config`（含去重预览）、PuTTY `.reg`、Termius CSV 与 `~/.ssh/known_hosts`。

---

## 架构总览

```text
┌──────────────────────────────────────────────────────────────────────┐
│  桌面 UI 层（Tauri 2 WebView · React 19 · TypeScript · xterm.js 6.0） │
│  终端 · 集群工作台 · AI 运维中心 · ⌘K/⇧⌘F · 媒体预览 · SFTP · 托盘    │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ Tauri IPC + 原始二进制 Channel + flip-preview://
┌───────────────────────────────┴──────────────────────────────────────┐
│  flip-core（单进程 Rust 引擎 · Tokio）                                │
│  ├─ SessionManager & SessionBuffer（ack 背压、aux SFTP、媒体预览）    │
│  ├─ ClusterEngine（双通道 Exec/PTY、17 Lens + 模板、体检、配置回滚）  │
│  ├─ RemoteTmuxManager（零污染发现、PTY+exec Attach、双层身份复验）    │
│  ├─ RecoveryOrchestrator（macOS 唤醒、僵尸探活、3 阶段串行恢复）      │
│  ├─ SSH（russh + PQC + 跳板链 + 代理）& 原子/断点续传 SFTP            │
│  ├─ 环境治理继承、双模式保护与统一脱敏引擎                            │
│  ├─ 本地 PTY（portable-pty）· Mosh · 串口 · Docker/K8s 发现           │
│  ├─ PortForwardManager（Local / Remote / 临时回环 / 内置 SOCKS5）     │
│  ├─ ShellIntegration（OSC 133/7/1337/4545）& FTS5 / 跨会话实时检索    │
│  ├─ 录制与分屏同步播放器（FLIPCAST1 / asciicast v3 / 离线 HTML）      │
│  ├─ 本地保险库（Keychain KEK + SQLite DEK + 字段级 AAD 加密）          │
│  ├─ 配置包（.flip）· iCloud E2EE 同步 · Ed25519 签名更新校验          │
│  └─ MCP 控制面（127.0.0.1 + 细粒度策略 + 运维知识 + 脱敏审计）         │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ stdio / loopback HTTP（`flip mcp serve`）
┌───────────────────────────────┴──────────────────────────────────────┐
│  外部 AI 客户端（Codex · Cursor · VS Code · Antigravity · ...）       │
└──────────────────────────────────────────────────────────────────────┘
```

GUI 与 CLI 共用同一个 `flip` 二进制：入口在初始化 Tauri/AppKit 之前优先分流 CLI 子命令，因此命令行与 MCP 调用纯 Rust 无头运行，不会闪烁 Dock 图标。

---

## 快速开始

### 从源码构建与打包（macOS）

前置依赖：**macOS 13+**、**Rust stable（支持 edition 2024，`rustc 1.85+`）**、**Node.js 22.24.0** 与 Xcode Command Line Tools。

```bash
git clone https://github.com/dengqiangxi/Flip.git
cd Flip
npm install

# 运行前端类型检查、单测、构建与全量 Rust 测试
npm run typecheck
npm run test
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

1. 打开 **Flip**，进入 **设置 → MCP** 开启 **启用 MCP Server**。
2. 直接在 **设置 → MCP** 使用 **一键自动配置**，自动检测 **Claude Desktop、Cursor、Codex、VS Code 或 Antigravity** 配置文件，预览统一 Diff、带 `.flip-bak.*` 备份地原子合并 Flip 条目，并执行本地 `/v1/health` 握手自检；也可通过命令行手动生成配置片段：
   ```bash
   flip cli install --user
   flip mcp config --client codex        # Codex
   flip mcp config --client cursor       # Cursor
   flip mcp config --client vscode       # VS Code
   flip mcp config --client antigravity  # Antigravity
   flip mcp config --client claude       # Claude Desktop
   ```
3. 重启对应 MCP 客户端。首次连接时 Flip 会弹出授权卡片，支持直接套用策略预设（**只读审计** / **开发与预发运维** / **严格生产运维**）并细粒度控制主机/分组访问范围。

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
flip mcp config --client codex|cursor|vscode|antigravity|claude [--json]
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
| 统一搜索与命令面板（`/` `@` `!` `?` `#` `>`） | `⌘K` |
| 跨会话实时命令块搜索（含停机坪与画中画） | `⇧⌘F` |
| 内置 AI 终端助手（BYO-Key，脱敏确认门禁） | `⌘I` |
| 选区 / 最近命令 AI 排障上下文交接 | `⌥⌘L` |
| 停泊当前窗格至停机坪（后台保活） | `⌃⇧↓` |
| 切换画中画悬浮终端 | `⌃⌘P` |
| 跳至最久等待项（审批 / 认证 / 窗格） | `⇧⌘U` |
| 打开链接 / 预览图片与 PDF（≤ 50 MiB）/ 转发回环 URL | `⌘+Click` |
| 跳至上一条 / 下一条命令块（OSC 133） | `⌘↑` / `⌘↓` 或 `⌥↑` / `⌥↓` |
| 按词跳转 / 行首行尾 / 删至行首 | `⌥←` `⌥→` / `⌘←` `⌘→` / `⌘⌫` |
| 点击当前命令行精准定位光标 | `⌥+Click` |
| 采纳行内幽灵建议 / 按词采纳 | `→` / `⌥→` |
| 终端路径补全浮窗（需开启）/ 命令候选菜单 | `Tab` / `⌃Space` |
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

- [x] **v0.1 基础架构**：纯 Rust SSH/SFTP/PTY 核心、后量子密钥交换、跳板链、`ProxyCommand`、`trzsz`、Tailscale 自动发现、多窗口零断连拆离、加密分屏录制、BYO-Key AI 助手与 33 工具 MCP Server
- [x] **v0.2 安全、治理与隐私底座**：SFTP 原子安全写入（`0600+EXCLUDE` + `posix-rename` + 5 点完整性校验 + 隐藏备份轮转）、正式环境继承与双模式保护、全入口 MCP PROD 访问策略、统一脱敏与 AI 出站确认门禁、隐私会话全生命周期以及多窗口隔离分屏恢复
- [x] **v0.3 日常体验、恢复编排与断点续传**：macOS 原生休眠唤醒监听与 3 阶段统一恢复编排、`⌘K` 统一搜索与窗格秒切、失败命令就地快捷条与命令块 LCS Diff、主机收藏/资产管理/SSH 导入去重，以及双 SHA-256 校验的大文件 SFTP 断点续传与 7 天 TTL GC
- [x] **v0.4 集群运维工作台**：统一 Rust 集群引擎、双通道 SSH `exec` / PTY 批量执行（并发 / 金丝雀 / 串行 / 遇错即停）、按需多挂载点集群即时体检与可选真实 CPU 采样、8 个内置机器可读预设与展示用结构化 Lens、终端 / 聚合 / 异常 + LCS Diff 三视图与防公式注入 CSV 导出、双生命周期批量配置修改与安全回滚（含 `PendingVerifyRecord`）以及同步 MCP 审批截止时间
- [x] **v0.4.x 单窗格 Command Lenses**：基于精确 OSC 边界的单窗格命令输出采集（256 KiB 截断前边界脱敏 / 4 MiB FIFO / 跳过全屏备用屏）、支持原始输出切换与防公式注入 CSV 导出的结构化结果卡片，以及 `⌘K` 集群工作台直达入口
- [x] **v0.5 AI 运维工作台与菜单栏保活**：按主机/分组细粒度 MCP 授权（Deny-Wins、只收紧不放宽、逐目标 TOCTOU 与执行中策略漂移复验）、AI 运维中心（混合非侵入审批队列、统一时间线、运行期脱敏 Diff 审计与人工接管 MCP 回滚）、分组继承结构化运维知识（`knowledge:read`）、后端强制 AI 出站确认门禁与三入口故障上下文交接，以及可选菜单栏常驻保活与隐藏自动清理隐私会话
- [x] **v0.5.1 停机坪、画中画、第二批运维 Lenses 与事件驱动 MCP 等待**：标准 OSC 9/99/777 通知与 OSC 7501 程序状态（脱敏、2s 限频、隐私屏蔽）、按状态自动排序的窗格停机坪（`⌃⇧↓`）、跨视图交互画中画悬浮窗（`⌃⌘P`）、`⇧⌘U` 跳至最久等待项、7 类第二批运维 Command Lenses + 3 个集群预设 + 线性时间防 ReDoS 自定义规则与实时试跑器、`⌥⌘L` 选区权威排障上下文交接，以及事件驱动 MCP `wait_for_session`（35 Tools）
- [x] **v0.5.2 富文本输出卡片、跨会话实时命令块搜索与运维模板库**：纯 React Unified/Split Diff 查看器（`git diff` 第 17 类 Lens）、XSS 安全 Markdown 与离线严格模式 Mermaid 渲染器、跨标签/分屏/停机坪/画中画实时命令块搜索（`⌘K ?` / `⇧⌘F`），以及 8 个一键运维自定义 Lens 模板与实时预览
- [x] **v0.6.0 远端 `tmux` 会话管理**：零 Daemon 远端 `tmux` 发现、新建、安全 `request_pty + exec` 接入、只读观察者（`-r -E`）、断开前存活核验优雅 Detach、双层 SSH + `tmux` 服务端/会话身份复验重连、工作区确认恢复、可继承主机配置以及统一防注入与隐私护栏
- [x] **v0.6.1 终端交互打磨、行内幽灵建议、智能链接与内置图片/PDF 预览**：零干扰行内幽灵建议（`→` / `⌥→`、严格主机/本地/会话隔离与同目录 `exit 0` 优先、幽灵/手动/关闭三模式）、专职 `Tab` 路径补全浮窗（本地 & SSH 复用辅助 SFTP）与 `Ctrl+Space` 命令浮窗统一 `Enter` 补齐、上下文感知 macOS 终端键位（`⌥←/→`、`⌘←/→/⌫`、`⌘/⌥+↑/↓` 命令块跳跃、`⌥+Click` Prompt 边界安全移光标、全屏 TUI 自动透传）、`⌘+Click` 跨行/OSC 8 智能链接菜单、一键 SSH 临时回环端口转发、基于零拷贝窗口隔离 `flip-preview://` 协议的 ≤ 50 MiB 内置图片与 PDF 预览、GPU 微动效、早期 SSH 认证提示缓冲以及二进制 PTY 输出防崩溃加固
- [x] **v0.7.0 大规模集群、高速 SFTP 与跨主机可观测性**：大目录虚拟滚动与懒加载 CodeMirror 6 冲突 Diff 编辑器、16 并发滑动窗口 SFTP 下载、持久化回滚索引与远端 `.flip-bak.*` 恢复、多块（Multi-Hunk）批量 Patch UI、百台主机集群批量执行、独立离线 `flip-cli` / MCP（`inspect_output`）、会话端口发现与只读 DB 隧道检查以及跨主机日志页签
- [x] **v0.8.0（已合入 `main`）AI 基线漂移、多传输同步、云/K8s 与原生 `tmux -CC`**：MCP 客户端一键自动配置、握手自检与策略预设；内置 AI 严格只读工具调用循环；DEK 加密集群基线快照与全 18 类 Lens 结构化漂移 Diff；多传输 E2EE 同步（目录/iCloud、Git、WebDAV、S3/R2/MinIO）与只读 Git 团队主机目录；Windows Credential Manager 与 Linux Secret Service 原生钥匙串及多平台发布流水线；Kubernetes `kubectl port-forward` 与脱敏 Pod 实时日志；零凭据云 CLI 动态发现导入（AWS SSM、GCP IAP、Hetzner、阿里云 ECS、腾讯云 CVM，macOS 支持一键 Homebrew 安装）；原生 `tmux -CC` 控制模式标签/分屏映射；以及统一响应式工作区 UI
- [ ] **后续计划**：原生 FIDO2/SK 硬件直连签名、GSSAPI/Kerberos 与更多 Linux / Windows 真机环境验证

---

## 安全与贡献

- 安全架构边界与漏洞私密披露流程请参阅 [SECURITY.md](./SECURITY.md)。
- 欢迎提 Issue 和 PR！本地开发、测试命令与高优先级贡献方向请参阅 [CONTRIBUTING.md](./CONTRIBUTING.md)。

## 许可证

本项目采用 [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE)（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）许可发布。
