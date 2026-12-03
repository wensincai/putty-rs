# putty-rs

**PuTTY 的 Rust 改写项目** —— 基于对 [PuTTY](https://www.chiark.greenend.org.uk/~sgtatham/putty/) **0.85** 源码（约 22.5 万行 C，MIT 许可）的研读与逆向分析，用 Rust 重写的 SSH 客户端。目标是得到一个**可长期扩展**的代码库：分层清晰、无 `unsafe`、每个子系统都有测试，方便在此基础上加新功能。

> **项目来源说明**：本项目不是 PuTTY 的 fork，而是一次独立的**重写（rewrite）**。协议线格式与密码学交由成熟的 crate（`russh`）负责，本项目实现的是会话编排、主机密钥策略、终端仿真语义、SFTP 传输语义、端口转发与前端——也就是原版中"用户能感知"的部分。原版为 MIT 许可，本项目沿用 MIT 并在 `LICENSE` 中保留 Simon Tatham 的版权声明。

## 特性

| 能力 | 状态 | 对应原版模块 |
|---|---|---|
| SSH-2 传输、密钥交换、加密 | ✅ 通过 `russh`（curve25519/aes-gcm/chacha20-poly1305…） | `ssh/transport2.c` `ssh/kex2-client.c` `ssh/bpp2.c` |
| 主机密钥校验（known_hosts + TOFU）、SHA256/MD5 指纹 | ✅ 自研 `pt-core/known_hosts.rs`；首连指纹在 GUI 弹窗 / CLI 交互确认后才写入 | `ssh/…` + `windows/…` host key 对话框 |
| 认证：公钥 / 密码 / ssh-agent / keyboard-interactive | ✅ | `ssh/userauth2-client.c` `ssh/agentf.c` |
| 单命令执行（退出码透传，stdout/stderr 分离） | ✅ | `unix/plink.c` |
| 交互式会话（PTY、窗口尺寸、raw 键盘） | ✅ | `ssh/sesschan.c` `unix/pty.c` |
| 终端仿真（VT100/xterm 子集、256 色/真彩、备用屏、滚动区、宽字符） | ✅ 自研 `pt-term` | `terminal/terminal.c`（8,185 行） |
| Shell 集成（OSC 133 A/B/C/D + OSC 7/9;9 CWD、prompt token 隔离、1004 焦点上报） | ✅ 自研 `pt-term/shell_integration.rs` | 原版无对应能力 |
| 命令历史 + 灰字内联建议（脱敏：不记录密码、含密钥命令、粘贴与备用屏内容） | ✅ 自研 `pt-core/cmdhistory.rs`，保存到 `command_history.json` | 原版无对应能力 |
| SFTP：ls/get/put/mkdir/rm，递归、续传、进度 | ✅ | `ssh/sftp.c` |
| SFTP 原子传输（`.part` + 续传前缀校验 + 原子改名，`pt sftp get/put --atomic`） | ✅ 自研 `pt-core/sftp.rs` | 原版无对应能力 |
| 端口转发 `-L` / `-D`（SOCKS5） | ✅ | `ssh/portfwd.c` |
| 端口转发 `-R` | ⚠️ 见「已知差异」 | `ssh/portfwd.c` |
| 代理（HTTP CONNECT / SOCKS5） | ✅ | `proxy/` |
| GUI（egui）：终端渲染、会话管理、主题、多标签 | ✅ | `unix/window.c` `windows/window.c` |
| GUI 内置 SFTP 浏览器：拖入上传（多文件/目录、递归、队列进度、整批取消）、拖出下载、冲突策略（替换/跳过）、失败项重试 | ✅ 自研 `pt-gui/sftp_ui.rs` + `pt-dragout`（CF_HDROP） | 原版无对应能力（PuTTY 用 pscp） |
| 内置 192 套 Xresources 配色（MIT），GUI 顶栏切换 | ✅ `assets/schemes/` | 原版无对应能力 |
| 可配保活 `ServerAliveInterval`/`ServerAliveCountMax`（全局 + 按主机覆盖） | ✅ `-o`/`--keepalive-*`、会话表单 | `ssh/…` keepalive |
| 鼠标：选择复制（松开即复制）、右键粘贴、双击选词、三击选行、Shift/中键扩展、Alt 拖拽列选、Ctrl+C 语义 | ✅ | `windows/window.c` |
| 鼠标上报远端（xterm 1000/1002/1003 + SGR 1006）：vim/htop/mc 里鼠标可用 | ✅ 自研 `pt-term` 模式跟踪 | `terminal/ldisc.c` `windows/window.c` |
| Telnet / Serial / Rlogin / Raw 后端 | ❌ 未实现 | `telnet.c` `unix/serial.c` 等 |
| SSH 服务端、连接共享、Pageant 服务端、bidi | ❌ 未实现 | `ssh/server.c` `ssh/sharing.c` `terminal/bidi.c` |

## 架构

```
crates/
  pt-core/   会话与协议核心（无 UI 依赖）
    session.rs    连接 → 主机密钥 → 认证 → 通道
    known_hosts.rs  OpenSSH known_hosts 解析/匹配/追加 + 指纹
    auth.rs       认证编排与失败诊断
    proxy.rs      HTTP CONNECT / SOCKS5 拨号
    exec.rs       单命令执行
    shell.rs      PTY 会话与输入泵
    sftp.rs       SFTP 语义（递归/续传/原子提交/进度）
    forward.rs    -L / -D / -R
    config.rs     会话配置（JSON）
    cmdhistory.rs 命令历史与灰字建议（脱敏规则）
  pt-term/   终端模型（零 I/O）
    screen.rs     网格、光标、滚动区、备用屏、VT 解析适配（vte）
    cell.rs       单元格与 SGR 属性
    shell_integration.rs  OSC 133 / OSC 7 / OSC 9;9 事件
  pt-cli/    `pt`：plink 风格命令行 + `pt sftp` 子命令
  pt-gui/    `pt-gui`：egui 前端（会话列表、终端网格、选择复制、配色、主机密钥确认、SFTP 面板）
  pt-dragout/ 原生拖出（`DoDragDrop` + `CF_HDROP`），唯一的 FFI crate；其余 crate 保持 `#![forbid(unsafe_code)]`
assets/schemes/  192 套 MIT Xresources 配色 + LICENSE
```

依赖方向单向：`pt-cli`/`pt-gui` → `pt-core` + `pt-term`；`pt-core` 与 `pt-term` 互不依赖。

设计文档见 `docs/`：

- [需求与功能分析](docs/PuTTY改写_需求与功能分析.md)
- [架构设计](docs/PuTTY改写_架构设计.md)
- [研发计划](docs/PuTTY改写_研发计划.md)

## 构建

需要 Rust 1.85+。

```bash
cargo build --release     # Windows: target/release/pt.exe 与 pt-gui.exe；macOS/Linux: 无 .exe 后缀
cargo test                # 139 个单元测试
```

### Windows 安装包（NSIS）

仓库内附带 NSIS 3.x 安装包脚本，可生成单文件安装程序：

```powershell
& "C:\Program Files (x86)\NSIS\makensis.exe" "installer\putty-rs.nsi"
# 产物：installer/output/putty-rs-0.1.0-x64-setup.exe
```

安装包已随仓库一并提交，可直接下载 `installer/output/putty-rs-0.1.0-x64-setup.exe` 使用；构建方法、组件说明与卸载行为见 [`installer/README.md`](installer/README.md)。

### macOS 安装包（dmg）

macOS 生成**拖放安装式 dmg**（双击后带背景图与 Applications 快捷方式）。打包需要 `dmgbuild`：

```bash
python3 -m pip install dmgbuild
bash installer/macos/package-macos.sh             # 本机架构（arm64 或 x86_64）
bash installer/macos/package-macos.sh --universal # 同时包含 arm64 + x86_64
# 产物：installer/output/putty-rs-0.1.0-<arch>.dmg
```

dmg 内含 `putty-rs.app`（图形界面，拖到 Applications 即安装）、隐藏的 `Extras/`（独立 `pt` 命令行工具与 `安装 CLI.command`）。默认 ad-hoc 签名，可本地运行；对外分发请用 Developer ID 签名并公证，详见 [`installer/README.md`](installer/README.md)。

## 使用

```powershell
# 单命令（等价 plink user@host cmd）
pt user@host -- uname -a
pt -P 2222 user@host -- "systemctl status nginx"

# 交互式 shell（需要真实终端；--force-pty 供脚本测试）
pt user@host
pt -i C:\Users\me\.ssh\id_ed25519 user@host

# 通过代理连接
pt --proxy socks5://127.0.0.1:1080 user@host
pt --proxy http://user:pass@proxy:3128 user@host

# 主机密钥策略（首次连接在 TTY 上会打印指纹并确认）
pt --host-key-policy strict user@host      # 只信任 known_hosts 中已有的
pt -o UserKnownHostsFile=C:\tmp\kh user@host

# 保活（等价 ServerAliveInterval / ServerAliveCountMax）
pt --keepalive-secs 60 --keepalive-max 3 user@host
pt --no-keepalive user@host

# 端口转发
pt -N -L 8080:db.internal:5432 user@host   # 本地转发
pt -N -D 1080 user@host                    # SOCKS5 动态转发

# SFTP
pt sftp ls   user@host:/var/log
pt sftp get  user@host:/var/log/syslog .\syslog --resume
pt sftp put  .\build.zip user@host:/tmp/ -r --atomic   # 写 .part 后原子改名
pt sftp mkdir user@host:/tmp/releases
pt sftp rm   user@host:/tmp/releases -r

# GUI
pt-gui
```

认证顺序默认 `publickey,agent,password,keyboard-interactive`（keyboard-interactive 的密码型提示同样走密码回调），可用 `-o PreferredAuthentications=password` 调整；密码优先取 `$PT_PASSWORD`，否则交互提示（不回显）。

命令历史需要 shell 发出 OSC 133 提示符标记（iTerm2/bash-preexec 等的标准做法；可用 `ESC ] 133 ; A/B/C/D BEL`）。标记可附带本会话 token（`ESC ] 133 ; B ; motty=<token> BEL`），配置后其它程序的伪造标记会被忽略。GUI 在提示符后显示灰字建议，按 **Right** 或 **End** 接受。密码提示、含凭据的命令、粘贴内容和备用屏输出都不会被记录。

配置与会话保存在 `%APPDATA%\pt-rs\sessions.json`（Windows）、`~/Library/Application Support/pt-rs/sessions.json`（macOS）或 `~/.config/pt-rs/sessions.json`（Linux）；命令历史保存在同目录的 `command_history.json`。GUI 顶栏可选择 192 套内置配色（默认 PuTTY 16 色）。GUI 的密码**不写入 sessions.json**（该文件为明文 JSON），而是按需存入系统凭据管理器（Windows 凭据管理器 / macOS 钥匙串）：会话表单里输入密码后 "Save & connect"、或在连接时密码框勾选 "Remember password" 即记忆，之后点 ▶ 直接免密连接；若服务端拒绝已记忆的密码会自动清除并重新询问。删除会话时同步删除其凭据。CLI 的密码仍只在内存/环境变量。

## 验证

- `cargo test --workspace`：**142 项全绿**（known_hosts 匹配矩阵与通配符/否定、指纹向量、端口转发解析、终端网格/SGR/备用屏/宽字符/滚动区、Shell 集成 OSC 序列与 token 隔离、命令历史脱敏与建议、SFTP 原子路径与续传前缀、保险库加密与字段 AAD、TOTP 向量与 otpauth 解析、重连退避决策、脱敏规则、SFTP 批量规划/冲突策略/重试集、拖出 `DROPFILES` 字节布局、鼠标模式跟踪/词边界、GUI 键位映射、配色解析、凭据存取往返）
- `cargo clippy --workspace --all-targets`：**0 警告**
- 真实环境端到端：
  - GitHub（`git@github.com`）：公钥认证成功，`--host-key-policy strict` 正确拒绝未知主机，篡改 known_hosts 后报 `HOST KEY CHANGED` 并给出新旧指纹
  - 本机 MSYS2 sshd：`exec` 返回远端退出码；PTY 会话申请成功（`SSH_TTY=/dev/pty0`），`stty size` 与服务端窗口尺寸一致，`window-change` 生效
  - SFTP：2 MB 文件 `put` → `get` 往返 MD5 一致；`ls/mkdir/rm` 可用
  - 拖出：`DROPFILES` 数据对象经单元测试按字节回读校验（路径含空格、多文件）；`DoDragDrop` 需真实鼠标手势，未做自动化端到端
  - 转发：`-L 18080→http:8099` 与 `-D`（SOCKS5，IP 与域名两种）均返回 HTTP 200
  - GUI：启动正常，窗口标题/会话列表/终端网格渲染

## 已知差异（相对 PuTTY 0.85）

| 差异 | 说明 |
|---|---|
| `-R` 远程转发未实现 | 当前 SSH 传输 crate 未向客户端暴露 `forwarded-tcpip` 入站通道；错误信息会提示改用对端 `-L` |
| 无 Telnet / Serial / Rlogin / Raw 后端 | 架构预留 `Backend` 分层，未实现 |
| 无 SSH 服务端 | PuTTY 0.85 新增的服务端不在本期范围 |
| 无 bidi（双向文本） | 阿拉伯/希伯来排版未实现 |
| 无连接共享（sharing.c） | 与 PuTTY 特有 IPC 强绑定 |
| 无 Pageant 服务端 | 走 OpenSSH agent 协议 / Pageant 客户端 |
| 终端不做 reflow | 改变窗口宽度时按行截断/补空，不做自动重排 |
| 配置格式为 JSON | 不兼容 PuTTY 注册表/`~/.putty/sessions` |
| 键盘交互认证仅支持密码型提示 | keyboard-interactive 已实现（RFC 4256）：非回显提示统一用密码应答；多因素 OTP 的附加文本提示暂不能交互输入 |
| 在 mintty / Git Bash 中运行 CLI 没有 PTY | 这类终端给子进程的是管道而非控制台，`pt` 检测到 stdin 非终端后不会申请 PTY（行为同 `ssh -T`）：Tab 补全失效、vim 无法切换模式。会打印警告；可改用 Windows Terminal / cmd / PowerShell，或加 `--force-pty` |

## 许可证

MIT，见 [`LICENSE`](LICENSE)。本项目为 PuTTY 的独立改写，不是 fork，也不包含 PuTTY 源码；原版版权归 **Simon Tatham** 及贡献者所有，其原始许可声明完整保留在 [`LICENSE-PUTTY`](LICENSE-PUTTY) 中。

新增功能的设计参考了 [Motty](https://github.com/t8y2/motty)（Apache-2.0，Copyright 2026 Motty contributors）的 OSC 133/CWD 处理、命令历史脱敏规则与 SFTP 原子提交流程；代码为独立 Rust 实现，未复制其源码。`assets/schemes/` 下的 192 套配色来自 iTerm2-Color-Schemes 与 Tabby（MIT），完整版权与许可见 [`assets/schemes/LICENSE`](assets/schemes/LICENSE)。
