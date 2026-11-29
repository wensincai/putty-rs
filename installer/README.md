# Windows 安装包（NSIS）

`putty-rs.nsi` 使用 NSIS 3.x 生成单文件安装包，安装：

- `pt.exe`（命令行客户端）
- `pt-gui.exe`（egui 图形界面）
- `LICENSE`、`LICENSE-PUTTY`、`README.md` 与配色方案许可证
- 开始菜单快捷方式、卸载程序、注册表卸载信息
- 可选：桌面快捷方式、把安装目录加入系统 `PATH`

## 构建步骤

```powershell
# 1. 编译 release 二进制（workspace 根目录下）
cargo build --release

# 2. 生成安装包（脚本会切换到 installer 目录解析相对路径）
& "C:\Program Files (x86)\NSIS\makensis.exe" "installer\putty-rs.nsi"
```

产物：`installer/output/putty-rs-0.1.0-x64-setup.exe`

## 注意事项

- 脚本文件必须是 **UTF-8 with BOM**（中文界面文本需要 NSIS Unicode 模式）。
- 需要 64 位 Windows；安装默认进入 `$PROGRAMFILES64\putty-rs`，需要管理员权限。
- 安装包的版本信息由脚本顶部的 `APP_VERSION` / `VIProductVersion` 控制，升级时请同步修改。
- 卸载会删除程序文件、快捷方式和 `PATH` 条目，**不会删除** `%APPDATA%\pt-rs\` 下的会话、凭据与命令历史。
- 本安装包已随源码一同提交到仓库，方便直接下载使用；源码构建仍推荐自行 `cargo build --release`。
