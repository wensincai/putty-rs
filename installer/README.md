# 安装包构建

- [Windows（NSIS）](#windows-nsis)
- [macOS（dmg）](#macos-dmg)

## Windows（NSIS）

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

## macOS（dmg）

`installer/macos/package-macos.sh` 生成**拖放安装式 dmg**：双击后会打开一个带背景图与箭头的 Finder 窗口，把 `putty-rs.app` 拖到 `Applications` 图标即完成安装。

前置依赖（仅打包时需要）：

```bash
python3 -m pip install dmgbuild     # 用于写入 .DS_Store 背景与图标布局
```

背景图 `installer/macos/background.png` 已随仓库提供（中文引导文案）；只有需要重新生成它时才需要 Pillow 和 macOS 中文字体：

```bash
python3 -m pip install Pillow
python3 installer/macos/make_background.py installer/macos/background.png
```

```bash
# 从仓库根目录执行
bash installer/macos/package-macos.sh
# 同时打包 arm64 + x86_64（Universal），适合分发给 Intel 与 Apple Silicon 用户
bash installer/macos/package-macos.sh --universal

# 产物：installer/output/putty-rs-<version>-<arch>.dmg
```

脚本自动完成：

1. `cargo build --release`（`--universal` 时额外构建另一种架构并用 `lipo` 合并）
2. 生成 `AppIcon.icns`（源图 `installer/macos/AppIcon.png`，可用 `make_icon.py` 重新生成）
3. 组装 `putty-rs.app`：GUI 二进制、CLI 二进制、Info.plist、图标与许可证
4. `codesign` 签名并校验
5. `dmgbuild` 写入 `.DS_Store`（背景图、图标位置、Applications 快捷方式），生成压缩 dmg 并校验

dmg 内容（打开后可见）：

- `putty-rs.app` — 图形界面，拖到旁边的 `Applications` 图标即可
- `Applications` — 指向 `/Applications` 的快捷方式
- `Extras/`（默认隐藏）— 命令行客户端 `pt`、`安装 CLI.command`、`安装说明.txt`、`LICENSE.txt`

说明：拖放界面依赖 `.DS_Store` 中的视图配置。这里用 `dmgbuild` 直接写入该文件，不依赖 Finder 自动化，因此在无图形权限的环境（如 CI、沙箱）也能生成。若未安装 `dmgbuild`，脚本会回退生成普通 dmg。

### 签名与公证

- 默认使用 **ad-hoc 签名**（`codesign -s -`）：本机可直接运行，首次打开若被 Gatekeeper 拦截，右键 → 打开即可。
- 对外分发需要 Apple Developer ID Application 证书并经过公证：

```bash
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
APPLE_ID="you@example.com" APPLE_TEAM_ID="TEAMID" \
APPLE_APP_PASSWORD="xxxx-xxxx-xxxx-xxxx" \
bash installer/macos/package-macos.sh --notarize
```

`--notarize` 会调用 `xcrun notarytool submit --wait` 与 `xcrun stapler staple`。entitlements 见 `installer/macos/entitlements.plist`（egui/wgpu 需要 JIT 与未签名可执行内存权限）。

### 已知限制

- 密码记忆使用系统钥匙串：源码中 `pt-gui` 的 keyring 已同时启用 `apple-native` 与 `windows-native`，两个平台都能持久化凭据。
- GUI 需要 macOS 11.0+（见 Info.plist 的 `LSMinimumSystemVersion`）。
