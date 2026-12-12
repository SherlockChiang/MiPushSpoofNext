# Changelog

## 0.1.3 - 2026-12-13

**升级后请重新扫描一次**，旧版扫描得到的自动名单在此之前不会生效。

### 默认行为

- 扫描后，注册了 MiPush 接收器的应用默认开启，应用更新后无需重新确认。只含 SDK 字符串、没有接收器的应用
  保持关闭，可手动开启。
- 出厂配置改为仅 Build，不再默认安装 `SystemProperties` 钩子。已有的 `options.conf` 不会自动修改，
  可在 WebUI 点“恢复稳妥默认”或执行 `mipushctl reset-config`。
- 新增内置黑名单 `defaults/blacklist.conf`，其中的应用扫描到也保持关闭，手动也不能开启。目前包含 Keeta。
- 手动开启可选择整个应用、仅主进程或一个子进程。扫描未确认接收器的应用会绑定当时安装的 APK，更新后需重新确认。

### WebUI

- 修复应用名称不显示的问题，支持按名称或包名筛选。
- 提示扫描可能耗时较长，以及应用打开异常时应手动关闭。“关闭”会停止伪装并强停该应用。
- 新增“默认配置”面板，可修改 profile、全局开关和扫描选项，并恢复出厂配置。
- 显示扫描用时和缓存复用数量、加固类型、进程范围，以及系统属性与 vendor 分区记录的差异。

### 扫描

- 只匹配完整限定的 MiPush SDK 标识，减少误报。默认检查系统应用、拆分 APK、resources 和 native 库。
- 复用未变化应用的扫描结果，再次扫描明显加快。`scan --full` 跳过缓存，`scan --append` 保留范围外的应用。
- 单个应用读取失败时保留原有状态，已卸载或确认不再命中的应用会被清理。
- 修复 BusyBox awk 兼容问题，扫描期间输出进度。

### 其他

- Action 按钮改为直接执行一次追加扫描，不再使用音量键菜单。应用管理请使用 WebUI 或 `mipushctl`。
- 新增取自小米 15 的 `hyperos4` profile。
- `mipushctl` 新增 `config`、`option`、`reset-config` 和 `verify` 命令。

## 0.1.2 - 2026-11-04

- 新增 `package_modes.conf` 包级能力模式：`inherit`、`full`、`properties`、`build`、`observe`、
  `excluded`，以及 `mipushctl mode <规则> [模式] [--apply]`。模式只决定选中后的能力，不会单独
  选中包；`excluded` 与未知模式值都会排除进程。
- WebUI 每个应用新增“伪装模式”按钮，点按后从底部弹出带说明的模式面板；“跟随全局”直接显示
  当前等效模式（如“完整伪装”），加固应用显示标签并在“仅 Build”上标注推荐，被排除的已启用应用
  标注“不注入”。`mipushctl apps` 增加模式、加固类型和进程级模式数三列，新增
  `mipushctl inherit-mode` 输出 options.conf 下“跟随全局”的等效模式。
- companion 为每个进程输出最终策略日志（`policy ... mode= reason= source=`），区分内置 deny、
  显式 deny、无 allow、模式排除、手工 allow 与自动 allow。
- `SystemProperties` 改为逐签名挂钩，清理 provider 遗留的 JNI 异常，记录每个签名的结果，并防止
  原函数未知时自递归；每进程只安装一次。
- 没有任何 JNI hook 生效（例如 `build` 模式）时在 specialize 后卸载模块库。
- Build 日志增加 applied/missing/failed 计数。
- 扫描器记录发现原因、人工规则与模式下的最终动作，并在 `scan.log` 和输出中标注 360 加固、
  乐固、梆梆、爱加密、百度加固等商用壳（仅提示，不改变策略）。
- 记录 Android 17 上起点读书（360 加固）注入后被杀的问题与 A/B 结果：任何 `SystemProperties`
  hook 都会触发加固杀进程，`build` 模式可正常启动并连接 XMSF；扫描提示优先建议 `build`。

## 0.1.1 - 2026-08-06

- Action 按钮新增音量键应用管理：自动、始终启用、始终禁用三态，并可选择立即强停应用使设置生效。
- KernelSU/APatch 模块 WebUI 新增图形化扫描、筛选、手动添加和三态开关。
- 新增事务化 `app` / `app-status` 命令；整包切换会清理冲突的包级与子进程手工规则。
- `enable` / `disable` / `auto` 成为清晰的精确规则命令，保留 `add` / `deny` / `remove` 兼容别名。
- `list` 改为带状态标签的可读输出，内置保护包会拒绝通过整包入口修改。
- 增加标准 `updateJson`，从 GitHub Release 获取版本 ZIP 与更新说明。
- 推送版本标签时，GitHub Actions 自动创建或更新 Release 并上传已验证的安装包/源码包。

## 0.1.0 - 2026-08-05

- 首个纯 Zygisk MVP。
- 按包/子进程精确 allow/deny 与内置安全排除。
- root companion 配置快照，支持 String/primitive/handle SystemProperties JNI。
- 可配置安全 Build 字符串字段。
- MIUI 14、HyperOS 1 与历史 Riru 兼容 profile。
- APK MiPush 标记扫描、CLI、观察模式与扫描日志。
- 四 ABI、16 KiB 最大页对齐、CI、静态校验和精确 ZIP/源码验证。
- BusyBox standalone CLI、失败保留 last-known-good 扫描规则、许可证随包交付和对应源码包。
- FastNative 观察记录改为无锁队列，companion IPC 增加截止时间与协议边界校验。
- 默认扫描改用 PackageManager 组件标记快速预筛选；深扫显式启用并受 APK 大小上限约束，
  修复 dexlist/ZIP 失败误报、重启后 PID 复用锁和跨目录 SELinux 标签问题。
- 在 Sony XQ-CQ72 / Android 16 / KernelSU + ReZygisk 515 上完成首轮 MiPush/XMSF 冒烟。
