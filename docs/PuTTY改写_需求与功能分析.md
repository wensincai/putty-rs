# PuTTY → Rust 改写：需求与功能分析

- 基线版本：PuTTY **0.85**（`putty-src/version.h`）
- 源码规模：**约 225,000 行 C**（.c/.h），71 个顶层条目，MIT 许可证
- 本文档目标：界定"改写什么、不做什么、先做什么"，作为架构设计与研发计划的输入

## 1. 基线模块构成

| 模块 | 行数（约） | 职责 | 改写取舍 |
|---|---|---|---|
| `unix/` | 46,500 | Unix/macOS 前端：GTK 窗口、字体、剪贴板、pty、plink/pscp/psftp 命令行入口 | 部分改写：pty 封装、CLI 入口；GUI 用 egui 替代 GTK |
| `windows/` | 28,600 | Win32 前端：窗口、自绘控件、注册表配置、Pageant、安装器 | **不逐行改写**：配置改 JSON，GUI 用 egui，Pageant 用 agent 协议客户端 |
| `ssh/` | 29,900 | SSH 协议栈：传输层、kex、认证、连接层、通道、端口转发、SFTP/SCP 服务端、连接共享 | **核心改写目标**；传输层用 russh，其余（会话/转发/SFTP 客户端）自研 |
| `crypto/` | 24,600 | 自有密码学：AES/ChaCha20/Poly1305、SHA-1/256/512、RSA/ECDSA/Ed25519、Argon2、DH | **不复刻**：改用 RustCrypto / ring（经 russh 引入），避免自实现密码学 |
| `terminal/` | 10,800 | 终端仿真器（8,185 行 terminal.c）+ 双向文本（bidi） | **核心改写目标**：自研 `pt-term` 网格模型 + 解析器 |
| `proxy/` | 4,450 | HTTP CONNECT / SOCKS4/5 / telnet 代理 | 自研 `pt-core::proxy`（可复用前项目经验） |
| 顶层（`.c`） | 34,100 | ldisc、配置、会话存储、对话框、cmdline、charset 转换 | 分散改写：配置模型、行规程、字符集 |

## 2. 原版关键抽象（改写时的对应锚点）

- **Backend / Seat**：后端（ssh/telnet/serial/raw）通过 `Seat` 回调向前端索要素材（输出、回声、用户名密码询问、主机密钥确认）；`BackendVtable` 定义后端生命周期。
- **Terminal**：纯数据模型（网格 + 属性 + 滚动回看 + 备用屏 + 滚动区 + 字符集 + 鼠标/选择），不含任何绘制代码。
- **Ldisc**（行规程）：终端与后端之间的中间层，处理本地回显、行编辑、Telnet 协商字符。
- **Conf**：211 项配置的扁平结构 + 保存/加载映射（注册表 / `~/.putty/sessions`）。

> 这四层是 PuTTY 可移植性的关键，Rust 改写必须保留同样的分层，否则后续加功能会重新耦合。

## 3. 用户与场景

| 角色 | 场景 | 关键需求 |
|---|---|---|
| 运维/开发 | 日常登录 Linux 服务器，跑 vim/top/htop | 终端仿真正确、响应快、中文/宽字符正常 |
| 自动化脚本 | 非交互执行远端命令、取退出码 | `pt host cmd` 单命令模式、退出码透传、stdout/stderr 分离 |
| 文件搬运 | 上传/下载/同步目录 | SFTP get/put/ls、递归、断点续传、权限保留 |
| 内网穿透 | 通过跳板机访问数据库/Web | `-L` 本地转发、`-R` 远程转发、`-D` SOCKS5 |
| 安全敏感用户 | 首次连接校验主机指纹 | known_hosts 校验、指纹展示、变更告警 |

## 4. 功能需求

> 状态标记（对照当前代码，2026-11-23）：✅ 已实现 · ⚠️ 部分实现 · ❌ 未实现

### FR-1 连接与传输（P0）
- ✅ FR-1.1 支持 `ssh://user@host:port` 与 `user@host` 简写；IPv4/IPv6/域名
- ✅ FR-1.2 SSH-2 传输：算法协商由 russh 提供（curve25519-sha256、aes256-gcm、chacha20-poly1305、hmac-sha2-256 等）
- ✅ FR-1.3 主机密钥校验：OpenSSH `known_hosts` 格式读取/追加；策略 `strict`（拒绝未知）/`accept-new`（TOFU）/`off`
- ✅ FR-1.4 指纹展示：SHA256 base64（OpenSSH 风格）+ MD5 十六进制
- ✅ FR-1.5 保活与连接超时；异常断开给出明确错误
- ✅ FR-1.6 代理：HTTP CONNECT、SOCKS5（含用户名密码），用于 SSH 连接本身

### FR-2 认证（P0）
- ✅ FR-2.1 密码认证
- ✅ FR-2.2 公钥认证：`~/.ssh/id_ed25519` 等 OpenSSH 私钥，支持带 passphrase
- ✅ FR-2.3 ssh-agent 认证（`SSH_AUTH_SOCK`）
- ✅ FR-2.4 keyboard-interactive（RFC 4256）：已实现；非回显提示统一以密码应答，多因素 OTP 的附加文本提示暂不能交互输入（见已知差异）
- ✅ FR-2.5 认证方式可排序（`-o PreferredAuthentications=...` 风格），默认 `publickey,agent,password,keyboard-interactive`

### FR-3 会话（P0）
- ✅ FR-3.1 单命令执行：`pt [-batch] user@host -- cmd args`，透传退出码，stdout/stderr 分离
- ✅ FR-3.2 交互式 shell：请求 PTY、raw 模式、窗口尺寸变化（window-change）；`--force-pty` 供脚本/管道场景强制申请 PTY，stdin 非 TTY 时给出明确警告
- ✅ FR-3.3 终端仿真：VT100/xterm 子集——光标移动、SGR（16/256/真彩色）、滚动区、备用屏、制表位、自动换行、插入/删除行、擦除、OSC 标题、DECSET 私有模式（app cursor 25/1049/2004/1000/1002/1003/1006/1004）、DSR 应答
- ✅ FR-3.4 字符集：UTF-8（默认）；宽字符（CJK）双宽、组合字符零宽占位
- ✅ FR-3.5 滚动回看（默认 2000 行）、Shift+PgUp/PgDn 本地滚动、选择复制粘贴（CLI 下交给终端复用器/系统）
- ⚠️ FR-3.6 断线提示已实现（会话结束/远端 shell 退出给出状态，GUI 自动关闭对应标签页）；自动重连未实现

### FR-4 文件传输（P1）
- ✅ FR-4.1 SFTP：`ls`、`get`、`put`、`mkdir`、`rm`（`rename/chmod/stat` 未暴露，❌）
- ✅ FR-4.2 递归传输（`-r`）
- ✅ FR-4.3 断点续传（远端 `size` 比对 + 偏移续写，`--resume`）
- ✅ FR-4.4 进度显示（字节/速率），非 TTY 时退化为静默

### FR-5 端口转发（P1）
- ✅ FR-5.1 `-L [bind:]lport:host:hport` 本地转发
- ❌ FR-5.2 `-R` 远程转发（russh 未向客户端暴露 `forwarded-tcpip` 入站通道，CLI 明确报错）
- ✅ FR-5.3 `-D [bind:]port` 动态转发（SOCKS5，含用户名密码子协商）
- ✅ FR-5.4 多路并发、半关闭（FIN 单向传递）、连接失败诊断

### FR-6 配置与会话管理（P1）
- ✅ FR-6.1 会话（host/port/user/auth/key/proxy/terminal 尺寸/颜色主题）持久化到 `%APPDATA%\pt-rs\sessions.json`（POSIX 为 `~/.config/pt-rs/`）
- ✅ FR-6.2 CLI 覆盖优先级：命令行 > 环境变量 > 会话配置 > 默认值
- ✅ FR-6.3 不在配置文件（明文 JSON）中保存密码：GUI 密码按需存入 **Windows 凭据管理器**（DPAPI 加密、按 `user@host:port` 键控、会话间隔离）；服务端拒绝已记忆密码时自动清除并重新询问；删除会话同步删除凭据。CLI 密码仅内存/环境变量（`PT_PASSWORD`）

### FR-7 图形界面（P2）
- ✅ FR-7.1 终端渲染：等宽字体（内置字体）、256 色/真彩、粗体/斜体/下划线/反显、光标形状与闪烁
- ✅ FR-7.2 会话管理器：列表、新建/编辑/删除、连接；**多标签页**（类编辑器 tab，✕ 关闭按钮，标题颜色指示连接状态，远端 shell 退出自动关闭标签）
- ✅ FR-7.3 复制粘贴：松开选中即复制、Ctrl+C（有选中则复制否则发 ^C）、Ctrl+V / Shift+Insert / 右键粘贴、Ctrl+Insert 复制；bracketed-paste 包裹（mode 2004）；LF→CR 转换；中文 IME 输入（Event::Ime 通路）
- ✅ FR-7.4 明暗主题
- ✅ FR-7.5 键盘：egui 焦点锁（Tab/Esc/方向键不再被 UI 劫持）、Shift+Tab→CSI Z、Alt+字符→ESC 前缀、修饰方向键（Ctrl/Alt/Shift → xterm `1;5`/`1;3`/`1;2` 参数）、应用光标模式
- ✅ FR-7.6 鼠标：远端鼠标上报（xterm 1000/1002/1003 + SGR 1006，滚轮与修饰键编码，Shift 按下时上报让位于本地选择）；本地选择——流式/Alt 拖拽矩形列选/双击选词/三击选行
- ❌ FR-7.7 窗口缩放字符网格重排（reflow）——改宽度按行截断/补空

### FR-8 可观测性（P0）
- ✅ FR-8.1 `-v` 分级日志：连接、kex、认证尝试、通道、转发；敏感信息（密码、私钥材料）不落日志

## 5. 非功能需求

| 编号 | 要求 |
|---|---|
| NFR-1 | 代码安全：`#![forbid(unsafe_code)]`（除非有充分理由并在评审中记录）；不自行实现密码学 |
| NFR-2 | 跨平台：Windows / Linux / macOS 单套代码（pty 用 `portable-pty` 或平台条件编译） |
| NFR-3 | 性能：终端解析 ≥ 10 MB/s 吞吐；10 万行输出不卡顿；内存随回看行数线性 |
| NFR-4 | 可靠性：连接异常、网络中断、远端 RST 均返回明确错误而非 panic |
| NFR-5 | 可测试性：协议/终端模型/配置层纯函数化，单测覆盖；E2E 对真实 sshd |
| NFR-6 | 可扩展性：新增后端（telnet/serial）或新通道类型不改动前端 |

## 6. 明确不做（Non-goals，本期）

| 项 | 理由 |
|---|---|
| Telnet / Rlogin / Serial / Raw 后端 | MIT 原版仍在，Rust 版聚焦 SSH；架构预留 `Backend` trait |
| SSH 服务端（PuTTY 0.85 新增的 `ssh/server.c`） | 场景为客户端；后续可作为独立里程碑 |
| Pageant 服务端协议、PuTTYgen GUI | 可用系统 agent + `ssh-keygen`；预留 `agent` 模块 |
| GSSAPI / Kerberos | 依赖重、受众窄；接口预留 |
| 连接共享（sharing.c，2,176 行） | 与 PuTTY 特有 IPC 强绑定，跨语言复用价值低 |
| 逐行移植 crypto/ | 自实现密码学是负资产；用审计过的 crate |
| PuTTY 注册表配置兼容 | 改用 JSON；提供一次性导入脚本（P2） |

## 7. 需求优先级与实现状态汇总

| 优先级 | 需求 | 里程碑 | 状态 |
|---|---|---|---|
| P0 | FR-1、FR-2.1~2.3、FR-3.1~3.4、FR-8 | M1 / M2 | ✅ 全部完成 |
| P1 | FR-2.4~2.5、FR-3.5~3.6、FR-4、FR-5.1/5.3/5.4、FR-6 | M2 / M3 / M4 | ✅ 完成（FR-5.2 `-R` 除外） |
| P2 | FR-7、PuTTY 配置导入、Telnet 后端 | M5 / 后续 | FR-7 大部分完成；配置导入/Telnet 未做 |

**当前缺口**（按影响排序）：`-R` 远程转发、SFTP rename/chmod/stat、终端 reflow、F1-F12 带修饰键组合与 modifyOtherKeys 扩展编码、keyboard-interactive 多因素文本提示、Telnet 后端。

## 8. 验收基线

- 能登录本机 MSYS2 sshd 与 GitHub（`ssh -T git@github.com` 等价路径）
- `vim`/`top`/`htop` 交互正常，中文与 emoji 宽度正确，窗口缩放后不错行
- 1 GB 文件 SFTP 传输校验一致；`-L`/`-R`/`-D` 各有一条可复现的连通性用例
- `cargo test` 全绿、`cargo clippy` 零警告、release 构建产物可直接运行

## 9. 当前功能清单（对照代码，2026-11-23）

### 9.1 pt-cli（`pt`）
- 单命令模式：`pt [-batch] user@host -- cmd`，退出码透传，stdout/stderr 分离
- 交互式 shell：PTY 申请、window-change、raw 键盘；stdin 非 TTY 时警告并支持 `--force-pty`
- 连接参数：`-P`、`-i`、`-pw`、`-o PreferredAuthentications/UserKnownHostsFile`、`--host-key-policy`、`--proxy`
- 认证：publickey（含 passphrase）→ agent → password（`PT_PASSWORD` 或不回显提示）→ keyboard-interactive（RFC 4256）
- SFTP 子命令：`pt sftp ls/get/put/mkdir/rm`，`-r` 递归、`--resume` 续传、进度显示
- 端口转发：`-N -L 本地转发`、`-N -D SOCKS5 动态转发`（`-R` 明确报错）

### 9.2 pt-gui（egui 前端）
- **会话管理器**：列表、新建/编辑/删除、▶ 一键连接；表单含主机/端口/用户/认证方式/私钥路径/密码
- **多标签页**：多个会话并行；顶部 tab 带标题与 ✕ 关闭钮；标题颜色 = 连接状态（绿已连/红断开）；远端 shell 退出（exit/logout/连接断开）自动关闭对应标签
- **凭据存储**：密码按 `user@host:port` 存 Windows 凭据管理器（DPAPI），Save 与 Save & connect 均记忆，连接失败自动清除；删除会话同步删除凭据
- **终端渲染**：等宽网格、256 色/真彩 SGR、粗斜下反、明暗主题、滚动条 + 回看
- **键盘**（对齐 PuTTY）：
  - 焦点锁：Tab / Esc / 方向键直通远端（egui 焦点导航已禁用）
  - Ctrl 特殊键全表（Ctrl+A..Z、Num2-8 别名、`[`\`\`、`^`、`_`、`?`）、Shift+Tab→CSI Z、Alt+字符→ESC 前缀
  - 修饰方向键：Ctrl/Alt/Shift → `ESC[1;5A` / `1;3` / `1;2` / `1` 参数编码；应用光标模式自适应
  - 中文 IME 直通（`Event::Ime::Commit`）
  - Shift+PgUp/PgDn 本地滚动回看
- **剪贴板**：松开选中即复制；Ctrl+C 有选中则复制、无选中发 `^C`；Ctrl+V / Shift+Insert / 右键粘贴（Windows 下 Ctrl+V 手动拦截读取剪贴板）；Ctrl+Insert 复制；粘贴内容 LF→CR，且按 bracketed-paste（mode 2004）包裹
- **鼠标**：
  - 本地选择：流式拖选、Alt+拖拽矩形列选、双击选词、三击选行；Shift 修饰扩展
  - 远端上报：DECSET 1000（按钮）/1002（按钮+移动）/1003（全部移动）+ SGR 1006；滚轮编码 64/65；修饰位 Ctrl=+16；Shift 按下时抑制上报让位本地选择——vim/htop/mc 内鼠标可用
- **release 构建**：隐藏控制台窗口、静态链接 CRT、体积优化 profile，单 exe 零依赖

### 9.3 pt-term（终端模型）
- 网格/属性/光标/回看（默认 2000 行）/备用屏/滚动区/制表位/插入删除行/擦除
- SGR 16/256/真彩；宽字符（CJK 双宽、组合符零宽占位）
- DECSET 模式跟踪：autowrap、insert、app-cursor、bracketed-paste（2004）、鼠标 1000/1002/1003、SGR 1006、焦点事件 1004
- DSR 应答、OSC 标题；双击选词边界（`word_span`）

### 9.4 测试与质量
- `cargo test --workspace`：**45 项全绿**（known_hosts 匹配矩阵/通配符/否定、指纹向量、端口转发解析、终端网格/SGR/备用屏/宽字符/滚动区/鼠标模式跟踪/词边界、GUI 键位映射/鼠标序列编码/凭据存取往返）
- `cargo clippy --workspace --all-targets`：0 警告
- 端到端：GitHub 公钥认证、本机 MSYS2 sshd（exec/PTY/window-change）、真实云服务器（Tab 补全、vim ESC/:wq、鼠标上报）、`-L`/`-D` 隧道 HTTP 200
