# 全民枪战 iOS 3.16.2 原生怀旧联机版 (Crisis Action iOS 3.16.2)

> **By. yixin** · 告别模拟器与转译卡顿，让 2018 年的原生 iOS 3.16.2 客户端在现代全面屏高刷 iPhone / iPad 上复活并直连我的云端腾讯私服。

---

## 项目简介

早期版本采用在 iOS 上通过 Husk 运行安卓 3.3 APK 的方案，存在依赖 JIT、耗电发热与兼容限制等问题。现在本项目已全面转向 **iOS 原生 3.16.2 客户端（`.ipa`）** 深度修复与云端私服适配：

- **无需越狱 / 无需 JIT / 无需手机挂本地后端**：常规自签（AltStore / SideStore / Sideloadly / 个人证书）或 TrollStore 巨魔安装即可直接游玩。
- **现代 iOS 全面屏 + ProMotion 120Hz**：彻底解除老版本 IPA 在现代 iOS 系统下的 16:9 黑边兼容框、状态栏错位与 30/60 帧限制。
- **停服 SDK 绕过 + 云端私服直连**：内置动态库自动完成本机账号登录，直连独立云端 3.16.2 服务端，真机可登录大厅、自定义配装与开局对战。

---

## 核心特性与技术实现

### 1. 现代 iOS 全面屏与 ProMotion 120Hz 解锁
针对 2018 年老版本 Unity/IL2CPP 应用在现代 iOS（含 iOS 18 及后续大版本）上强行套用 16:9 兼容框、左侧竖排状态栏及锁帧的问题，进行了底层二进制级现代化改造：

- **Mach-O SDK 升级**：使用 Apple `vtool` 将主程序 `cmge` 从旧版 `LC_VERSION_MIN_IPHONEOS (min=7.0, sdk=12.1)` 升级为现代 `LC_BUILD_VERSION (IOS, minos=13.0, sdk=18.5)`，在不触发新系统 `UIScene` 闪退的前提下正式解锁现代全面屏与 iOS 15+ ProMotion **120Hz** 高刷新率。
- **原生全面屏启动配置**：重写 `Info.plist`，改用 Apple 原生 `UILaunchScreen = {}` 空字典（移除旧 `LaunchScreen.nib`），同步更新 `MinimumOSVersion=13.0` 与 `arm64` 声明，并采用独立 Bundle ID（`com.crisisfire.cmge.full2`）彻底规避系统对旧兼容窗口尺寸的缓存。
- **沉浸式横屏显示**：通过注入动态库 `libqmqz_display.dylib` Hook `UIViewController` 与 Unity 视图控制器，强制横屏、自动隐藏顶部状态栏与底部 Home 指示条（默认关闭调试 HUD）。

### 2. 停服官服 SDK 绕过与云端直连
- **无损元数据重定向**：安全重写 IL2CPP v16 `global-metadata.dat`，将原官服 CDN、`/appstore56` 节点入口及备用地址全部重定向至独立云端服务端。
- **免 SDK 自动登录**：在 `libqmqz_display.dylib` 中 Hook `GamePlatform`（`enterLoginView` / `logoutAndSowLoginView` / `showLoginWindow` / `getSdkId` / `getUserName` / `isLogined`），绕过已失效的 Hero / CMGE 登录弹窗，自动生成并持久化本机独立账号 `ios_xxxxxxxx`，直接派发登录成功回调进入游戏大厅。

### 3. 配套 3.16.2 云端服务端适配（持续迭代中）
服务端基于 Python 独立部署，与 3.3 怀旧服通过独立端口和独立 SQLite 存档库并行共存：

| 协议与端口 | 用途说明 |
| :--- | :--- |
| `TCP 18081` | 3.16.2 登录鉴权、版本检测与节点下发（`/appstore56/connectionInfo`） |
| `TCP 12000` | 游戏大厅主服（角色存档、背包/武器强化、商城、邮件、在线奖励、机甲车库） |
| `TCP 12001` | 房间控制信令（建房、选图、开局、结算） |
| `UDP 12001` | 局内实时位置、射击与动作同步通道（**注意为 UDP**） |

当前服务端已实现与真机验证：
- 完整登录流程、新手教程跳过持久化与本机账号存档
- 对战大厅建房、人机局实战、UDP 实时位置同步与弹药 HUD 正常显示
- 3.16.2 经典地图编号别名系统（已映射 26 张经典地图与 51 条客户端规则编号）
- 邮件可堆叠物品（碎片/材料）入账、在线奖励倒计时同步、机甲车库与武器配置持续补齐

---

## 快速安装与游玩（iOS 端）

1. **下载安装包**：前往本仓库 [Releases](../../releases)，下载最新版 **`iOS 3.16.2 Online Client v3 (Fullscreen + 120Hz)`**（Tag: `ios-online-v3`）中的 `CA-3.16.2-ios-online-120fps-v3.ipa`。
2. **签名并安装**：
   - **巨魔（TrollStore）用户**：直接导入安装即可。
   - **自签用户**（Sideloadly / AltStore / SideStore / 证书签名工具）：正常签名安装。
   - > **注意**：签名时请勿勾选“修改最低系统版本”或覆盖 `Info.plist` 启动配置，否则可能导致全面屏或 120Hz 失效。
3. **启动游玩**：首次打开游戏会自动生成本机专属账号 `ios_xxxxxxxx` 并直连云端私服，无需注册或弹窗登录。

---

## Release 版本归档说明

| Release Tag | 版本名称 | 说明 |
| :--- | :--- | :--- |
| `ios-online-v3` | **iOS 3.16.2 Online Client v3** | **【推荐】** 原生 iOS 3.16.2 联机版（全面屏 + 120Hz + 自动登录 + 云端私服直连） |
以下为Legacy版本，无法正常游玩，放出来仅供参考修改
| `ios-display-test` | iOS 3.16.2 Display Test v2 | 仅含全面屏 / 横屏 / 120Hz 与顶部诊断 HUD 的纯显示验证包（未改联机地址） |
| `IOSipa` | ipa3.16 | 3.16.2 原始基础砸壳 IPA 归档 |
以下apk介绍在本文下面
| `v2` | Cloud 60FPS Mod (APK) | 早期历史方案：面向 iOS Husk 转译环境的 3.3 安卓改包（60FPS + 作弊器菜单修复，对应本仓库 `scripts/` 与 GitHub Actions 构建流） |

---

## 仓库目录说明

本仓库目前同时保留早期 3.3 APK 云端自动化改包工具链（`scripts/`、`java/`、`.github/workflows/`）及 iOS 3.16.2 各阶段发布包（位于 Releases）：

- `Releases`：存放原生 iOS 3.16.2 各版本 `.ipa` 产物与基础归档包
- `scripts/` & `java/` & `.github/workflows/`：早期 3.3 安卓端（Husk 兼容版）自动化补丁与构建流水线

---

## 免责声明

本项目仅供yixin个人技术研究、老版本软件现代化适配学习与怀旧体验使用。游戏原始客户端资源、美术及知识产权均归原著作权方所有，请勿将本项目用于任何商业用途或违规分发。

以下为apk版本3.3【兼容Husk】全民枪战3.3版本介绍
在Husk上运行的全民枪战修改单机版程序
谷歌反重力编辑
# Crisis Action 3.3 Cloud Mod (Husk iOS Edition)
By.yixin
《全民枪战》（3.3 怀旧版）安卓客户端自动化云端改包与构建项目，专为 iOS Husk（github上很火的ios运行apk）转译环境 优化 【安卓玩家也可安装】

原版单机端依赖手机本地终端（a-Shell / iSH）挂后台运行 `127.0.0.1` 服务端，不仅耗电、容易被 iOS 杀后台，而且存在锁 30 帧和作弊器菜单无法使用的问题。本项目通过外科手术式 APK 局部补丁与自动化构建流水线，实现**直连云端私服、解锁高帧率、修复作弊器 UI 与一键出包**。-作弊器目前只支持英文-

---

## 核心新增与更新内容

### 1. 云端私服直连（告别手机本地挂后台）（其实是我没招了，直接租了个服务器，腾讯服务器，稳定性放心）
- **参数化服务端地址**：将原包内写死的本地回环地址（`127.0.0.1:18080/android13`）替换为自定义云端公网 IP，彻底摆脱对手机本地 iSH / a-Shell 的依赖。
- **二进制安全替换**：针对新 IP 长度大于 `127.0.0.1` 的场景，安全重写字符串与偏移表（如 `global-metadata.dat` / `dex`），避免原地覆盖导致截断或闪退。

### 2. 高帧率解锁（60 FPS / 自定义帧率）
- 解除 Unity 安卓端默认的 30 帧锁定，支持通过工作流参数自由指定目标帧率（默认 `60`，在 Husk 开启 ProMotion 高刷权限时可尝试更高帧率）。
- 同步处理 `vSyncCount` 限制，避免垂直同步锁帧。

### 3. iOS Husk 作弊器菜单兼容修复
- 解决原版安卓悬浮窗作弊器在 Husk 环境下只显示空白小气泡、无文字、点不开的问题。
- 完整保留底层内存修改 / JNI / Hook 功能，仅重构 UI 挂载与交互逻辑：
  - 移除独立悬浮窗权限（`SYSTEM_ALERT_WINDOW`）依赖，改为直接挂载至主 Activity 根布局。
  - 修复字体渲染缺失，为入口按钮添加高对比度深底白字（`MOD`）并避开 iOS 顶部安全区。
  - 替换 Husk 下易失灵的复杂拖拽触摸事件，改为标准点击展开/收起并防止点击穿透。

### 4. 外科手术式打包与自动化 CI/CD
- **无损局部回写**：不执行破坏性全量 `apktool b` 重打包，完整保留原包的 `libunity.so`、`LocalBootstrap.getStartupState` 等 Husk 核心兼容补丁。
- **规范对齐与签名**：保持 `lib/*/*.so` 与 `resources.arsc` 为未压缩（`STORE`），自动执行 16 KiB 页对齐（`zipalign`）与 `apksigner` v1 + v2 双重签名，并通过脚本断言校验。
- **手机端一键直下**：构建产物自动发布至 Release `v2`（同时备份至 Actions Artifacts），iPhone Safari 可直接下载 `.apk` 导入 Husk，无需二次解压。

---

## 配套云端服务端架构

客户端需配合运行在云端 VPS（如 Ubuntu 24.04）上的 Python 服务端使用，服务器防火墙需放行以下端口：

| 协议与端口 | 用途说明 |
| :--- | :--- |
| `TCP 18080` | 登录鉴权、版本检测与节点信息下发（`/android13/connectionInfo`） |
| `TCP 11000` | 游戏大厅主服（角色数据、背包、商城、聊天） |
| `TCP 11001` | 房间控制信令（建房、选图、开局、结算） |
| `UDP 11001` | 局内实时位置与动作同步通道 |（这个是UDP别看错了）

---

## 快速构建与使用

1. **上传基础原包**：在仓库创建 Tag 为 `v1` 的 Release，并将基础包 `CA-3.3-ashell.apk` 作为附件上传。
2. **触发云端构建**：进入仓库 **Actions** → 选择 `build-cloud-apk` → 点击 **Run workflow**，按需填写参数：
   - `server_ip`：云端服务端公网 IP
   - `target_fps`：目标帧率（默认 `60`）
3. **下载安装**：等待构建变绿后，进入 Release `v2` 下载生成的 `CA-3.3-cloud-<fps>fps-mod.apk`，导入Husk即可直连开玩。（Husk必须要jit，证书不太行）

---

## 更新日志

- **v2（Cloud + FPS + Mod Fix）**
  - 新增 GitHub Actions 自动化改包、对齐、验签与 Release 自动发布流水线
  - 支持将服务端地址参数化切换为云端公网 IP
  - 解锁 60 FPS（支持参数自定义帧率）
  - 修复作弊器菜单在 iOS Husk 下的文字缺失与无法点击问题
- **v1（Base）**
  - 归档适配 Husk 启动的基础客户端 `CA-3.3-ashell.apk`（默认连接本地 `127.0.0.1`）
