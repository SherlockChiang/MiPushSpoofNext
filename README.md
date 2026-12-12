# MiPush Spoof Next

面向类原生 Android 的按进程 Xiaomi/MIUI 身份虚拟化模块，用于配合
[NihilityT/MiPushFramework](https://github.com/NihilityT/MiPushFramework)（原组织仓库的活跃 fork）
或兼容 XMSF 服务，
让集成了 MiPush SDK 的应用在非小米 ROM 上选择系统级 MiPush 通道。

这是纯 Zygisk 实现：不依赖 LSPosed、LSPlant、Dobby 或 ByteHook，不全局修改真实
`ro.*` 属性，也不会修改 `/system`。

维护者：SherlockChiang。

> 本模块只负责目标应用进程内的“机型/系统判定”。它不包含 XMSF，不实现 MiPush
> 注册、长连接、消息转发或通知服务。没有可用的 MiPushFramework/XMSF 服务时，单装本模块
> 不会产生推送能力。

## 相比旧实现

| 能力 | MiPushEnhancement / MiPushFaker | MiPush Spoof Next |
|---|---|---|
| 注入后端 | Xposed/LSPosed | 直接 Zygisk |
| 目标选择 | 全局 scope 或简单探测 | 手工规则 + APK 自动扫描，精确包/子进程语义 |
| 配置读取 | 目标 UID 读取 world-readable 私有文件 | root companion 读取 `0600` 配置并发送快照 |
| SystemProperties | 三个旧签名 | String/int/long/boolean、旧 String 重载、现代 handle 重载 |
| primitive 类型 | 旧实现可能返回 String | 严格解析为 `int`/`long`/`boolean`，失败回原值 |
| Build 字段 | BRAND、MANUFACTURER | 安全白名单、可配置、逐字段 fail-open |
| 新系统 profile | 固定 MIUI 12 | 保守 MIUI 14 默认 + HyperOS 1/4 可选 |
| 诊断 | 很少 | 生命周期日志、唯一 property key 观察模式、扫描日志 |
| 更新配置 | 常需重启 | 改规则/profile 后只需强停并重启目标应用 |

## 要求

- Android 8.0+（API 26+）。
- Magisk 26.0+ 且启用内置 Zygisk；或 KernelSU/APatch 搭配兼容公开 Zygisk API v4
  的 provider。第三方 provider 不随本模块分发。
- KernelSU/APatch 请使用各自的 Manager 安装模块（两者不支持 recovery 安装）；KernelSU
  还需要 ZygiskNext 或其他兼容 provider 提供 Zygisk API。
- 已安装并可工作的 MiPushFramework/兼容 XMSF 服务。
- 首发 ABI：`arm64-v8a`、`armeabi-v7a`、`x86_64`、`x86`。同时包含 32 位 ABI，
  因为部分 64 位设备仍会启动 32 位应用进程。

## 安装

1. 在 root 管理器中安装 `MiPushSpoofNext-v0.1.3.zip`。
2. 确保 Zygisk provider 已启用，然后重启。
3. 在 KernelSU/APatch 管理器中打开模块的 WebUI，即可图形化扫描和管理应用；Magisk
   管理器没有通用 WebUI 入口时，点击模块的“操作/Action”按钮作为兼容入口。Action 只执行
   一次按当前配置的追加扫描，无需按音量键。

需要精确管理三态规则时，可执行以下命令：

```sh
# 查看状态
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl list'
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl app-status com.example.app'

# 整个应用：恢复默认、开启、关闭
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl app com.example.app auto'
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl app com.example.app enable --apply'
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl app com.example.app disable --apply'
```

`--apply` 会在规则原子保存后强停应用；省略时可稍后自行重启。若应用处于 Magisk 强制
DenyList/卸载列表，需先将其移出，否则 Zygisk 模块不会进入该进程。

**扫描后，注册了 MiPush 接收器的应用默认开启“仅 Build”伪装。** 扫描可能需要几分钟，请等待完成。
结果在应用重新打开后生效。**如果某个应用打开异常，请在 WebUI 中点它的“关闭”**，模块会停止伪装并强停该应用。

以下应用即使被扫描到也不会默认开启：

- 内置黑名单 `module/defaults/blacklist.conf` 中的应用。它们已知在伪装后无法正常使用，手动也不能开启。
  目前包含 Keeta：它的安装包里没有 MiPush SDK，伪装没有收益，且在仅 Build 模式下无法正常打开。
  模块更新会替换这个文件，自己要长期关闭的应用请用“关闭”。
- 只含 SDK 字符串、没有注册 MiPush 接收器的应用，显示为“未开启”。没有接收器就收不到 MiPush 消息，
  伪装只会带来风险。确有需要时可手动开启。

升级前的旧自动名单需要重新扫描一次才会开启。

WebUI 的“范围”可改为仅主进程、一个冒号子进程或整个应用，并替换该包原有的手动规则。扫描已确认接收器的应用
在更新后继续沿用所选范围。其他手动开启的应用会记录当时的基础 APK，文件被替换或不可读时暂停，并显示
“需重新确认”。“标记兼容”用于记录自己测试过的应用版本。“恢复默认”清除手动规则。

```sh
# 设置模式后，仅开启包名对应的主进程
mipushctl mode com.example.app build
mipushctl app com.example.app main
# 将范围改为仅 :push 子进程
mipushctl app com.example.app :push
# 记录已实测兼容的版本
mipushctl verify com.example.app
# 立即停止并持续禁用
mipushctl app com.example.app disable --apply
```

扫描器默认检查系统与第三方包（受保护核心包除外）的 PackageManager 标记、所有 split APK 的
manifest/resources、dex、native library 字符串，并运行 ART `dexlist`（可用时）。只有完整限定的
MiPush SDK 标识才算命中（`com.xiaomi.mipush.`/`com.xiaomi.push.`、`MiPushClient`、
`XMPushService`、`permission.MIPUSH_RECEIVE`），区分大小写；单独出现的 `mipush`、`xmpush`、
`RECEIVE_MESSAGE` 不再算命中。`scan_deep=false` 只检查包信息、manifest 和 dex，不看 resources、
native 库，也不运行 dexlist；默认不限制单个 split APK 大小。扫描器是安全的候选
生成器，不是绝对判断；运行时解密、完全字符串加密或网络下发的 SDK 仍可能漏报。单个包读取
失败会记录到 `scan.log`（`unverified=`），不会阻断其他包；这类包如果原本就在自动候选里会原样保留，
不会因为一次读取失败被移除。Action 使用 `scan --append` 按当前配置扫描，保留范围外仍安装的历史候选，
移除已卸载或已检查确认未命中的包并追加新发现。需要检查全部 APK 时可手动执行 `scan --full`。普通
`scan` 会重建自动候选列表，用来清掉不再命中的包。高级用户仍可精确管理单个
子进程；旧版 `add/deny/remove` 命令也继续兼容：

Action 和 CLI 每 10 条记录输出进度。WebUI 显示计时和复用数量。
普通扫描和追加扫描会复用基础 APK 与拆分包均未变化的检查结果。安装、更新、移除拆分包或调整深度和大小限制后，
受影响的应用会重新检查。接收器、手动授权和模式每次重新读取。`scan --full` 跳过缓存并解除扫描范围和大小限制。

```sh
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl disable com.example.app:camera'
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl auto com.example.app:camera'
```

整包 `app` 命令会清理该包已有的包级和子进程手工规则，再写入唯一的新状态，避免 allow 与
deny 同时残留。`auto` 清除手工规则，回到扫描决定的默认状态。

WebUI 显示应用名称（由 root 管理器提供，读取不到时只显示包名），支持按名称或包名筛选、添加漏扫包和修改
伪装模式。开启范围与伪装模式独立。“跟随全局”使用当前 options.conf 的开关，出厂配置下为仅 Build。
仅 Build 仍会改变所选进程中所有代码看到的品牌和制造商，个别应用可能因此登录或打开异常。
仅观察会安装属性读取钩子。原始环境模式排除本模块的全部修改和观察。
当 vendor 分区文件中的品牌或制造商与对应的运行值不一致时，WebUI 显示差异，具体来源需要查阅启动日志。
所有状态和测试记录均保存在本机。

## 更新

从 `v0.1.1` 起，`module.prop` 提供标准 `updateJson`，由支持该字段的 root 管理器比较
`versionCode` 并从 GitHub Release 下载对应 ZIP。`module.prop` 读取最新 Release 内的
`update.json` 附件；其中的下载与更新说明链接再固定到同一版本标签，避免 `main` 分支先更新、
Release 附件尚未就绪时误报更新。该格式与 Magisk 官方模块更新格式一致，KernelSU 模块指南
也声明支持 `updateJson`。推送 `v*` 标签后，GitHub Actions 会从已通过验证的同一构建任务
创建或更新 Release，并上传安装包、对应源码包、[`update.json`](update.json) 与
[`CHANGELOG.md`](CHANGELOG.md)。

## 规则语义

配置保存在 `/data/adb/mipush-spoof-next`，权限为 `0700/0600`：

- `packages.txt`：手工规则，升级保留。
- `packages.auto.txt` 由扫描器生成。`包名 #receiver` 表示默认开启，`#review 包名` 表示发现但不开启。
- `scan.cache` 保存 APK 文件信息、扫描命中类型和加固标记，删除后下次扫描自动重建。
- `package_modes.conf`：可选的包级能力模式，升级保留。
- `options.conf`：功能和日志开关。
- `profile.properties`：当前 profile 快照。
- `profiles/`：可切换的 profile 模板。
- `logs/scan.log`：最近一次扫描摘要；`logs/action.log` 记录 Action 的开始和退出状态。

WebUI 的“默认配置”面板可修改全局开关，也可用 `mipushctl reset-config` 恢复出厂 options.conf 和 MIUI 14
profile；该操作保留手动规则和自动扫描候选。

规则 `com.example.app` 匹配从 app data dir 识别出的该包全部进程（包括自定义名称和常见的
`com.example.app:*` 子进程），但不会误匹配 `com.example.application`。包含冒号的规则只精确
匹配一个进程。以 `!` 开头的 deny 规则优先于允许规则。请通过 WebUI 或 CLI 生成带安装记录的授权。

系统核心 UID、`system_server`、Android 核心包、GMS/Vending、XMSF、历史上游标记为不兼容的
微信/旧 MiPush Manager 以及常见 root/模块管理器有不可关闭的保护性 deny，内置黑名单同样优先于所有规则；Zygisk 虽会调用 server specialization 回调，但模块不会在
`system_server` 安装 hook 或保留自身 so。

### 包级能力模式

规则文件决定“是否选中”，`package_modes.conf` 决定“选中后给什么”，且不会单独选中任何包：

```sh
# 只写 Build 字段（不装 JNI hook，模块在进程启动后卸载）
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl mode com.example.app build --apply'
# 其余模式：inherit（默认，跟随 options.conf）、full、properties、observe、excluded
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl mode com.example.app'
# 查看 inherit 按当前 options.conf 等效于哪种模式（默认配置为 build）
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl inherit-mode'
```

包级模式同样覆盖冒号子进程，`包名:进程` 条目可单独覆盖；`excluded` 优先于其他模式，未知模式值
按排除处理。每个进程启动时 companion 会输出一行最终策略，例如
`policy package=... mode=excluded reason=explicit_deny source=manual`，可直接判断该进程是否被注入。

使用 360 加固、腾讯乐固等商用壳的应用可能因反篡改初始化在注入后被直接杀死（无 Java 崩溃栈）。
扫描器标注加固信息。若出现异常，可执行 `mipushctl app <包名> disable --apply` 恢复原始环境。

## Profile 与观察模式

默认 `miui14` profile 只修改 MiPush 判定常见的 MIUI 属性、product 分区品牌/厂商属性以及
`Build.BRAND/MANUFACTURER`。它刻意不改 SDK、ABI、序列号、安全补丁和 fingerprint。
另附 `hyperos1`、从真实小米 15 读取的 `hyperos4`，以及复现历史 Riru 行为的 `legacy-v11`；后者包含历史兼容所需的合成
`Build.PRODUCT=Xiaomi`，只建议旧 MiPush SDK 无法被默认 profile 触发时使用。
为保证跨 ABI 的稳定性，profile 中的字符串值目前限制为可打印 ASCII；需要非 ASCII
`Build.MODEL` 等字段时请先验证目标 ROM，再扩展配置校验。

```sh
# 查看并切换 profile
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl profile'
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl profile hyperos1'
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl profile hyperos4'

# 记录目标进程读取过的唯一 property key（不记录值）
su -c '/data/adb/modules/mipush-spoof-next/bin/mipushctl observe on'
adb logcat -s MiPushSpoofNext
```

修改 profile、规则或观察开关后，强停并重启目标应用即可。已有进程不会热更新，因为配置在
specialize 时被冻结成每进程快照。

## 已验证设备

2026-08-06 在 Sony XQ-CQ72（Android 16 / API 36、4 KiB 页、KernelSU + ReZygisk 515，
arm64/arm32）完成冒烟。XMSF 为 `0.3.11-366-g40ba88c`；`com.qidian.QDReader` 主进程与
`:pushcore` 均成功注入，`com.coolapk.market` 也命中手工规则。日志确认 String/int/long/
boolean/handle hooks、MIUI 属性和 Build profile 均生效；XMSF 观察到
`com.xiaomi.mipush.SEND_MESSAGE`、`SECMSG` 收发及 `normal_client_config_update`。本轮未发现
FATAL EXCEPTION、ANR 或模块错误。该结果是单机冒烟，不代表所有 ROM、Zygisk provider 或
MiPush SDK 版本均兼容；请按 [测试清单](docs/TESTING.md) 补做自己的矩阵验证。

已知问题：同一设备升级到 Android 17/API 37 后，起点读书 7.9.482（360 加固）只要装了
`SystemProperties` hook（包括只观察不改值的 `observe`）就会在启动时被 `signal 9` 杀死。
`mipushctl mode com.qidian.QDReader build` 只写 Build 字段、不装 hook，起点读书可正常启动并
连接 XMSF。A/B 记录见测试清单。

卸载脚本会同时删除 `/data/adb/mipush-spoof-next` 中的规则、profile 快照和日志；如需保留配置，
请在卸载前自行导出该目录。

## 安全设计

- 仅 allowlist 应用进程生效；真实系统属性不变。
- 未命中目标时立即请求卸载模块 so。
- 安装持久 JNI hook 的进程不会卸载 so，避免悬空函数指针。
- 配置、IPC、JNI 签名或字段写入失败时 fail-open，继续调用系统实现。
- Build 只接受源码内安全字符串字段白名单；`SDK_INT` 等危险字段无法通过配置开启。
- `native_find` 只有在整套 handle getter 均成功挂钩时才返回合成 handle。
- 观察模式只记录 property key，不记录真实或伪装值。

## 当前边界

- MVP 覆盖 Java `android.os.SystemProperties` 和预加载的 `android.os.Build`。若某个 SDK 的
  native so 直接调用 bionic `__system_property_*`，本版本不会拦截；先用观察模式和实机日志
  证明需求，再考虑加入目标限定的 native backend。
- 为避免 app zygote 级伪装被其所有子进程继承、绕过单进程 deny，本版会主动跳过
  `android:useAppZygote` 的 child-zygote；依赖该机制的 isolated service 暂不受支持。
- 不伪装 PackageManager、Telephony、Settings、设备标识符或 Play Integrity。若未来实测新
  MiPush SDK 确实依赖这些面，建议作为独立、可选 LSPosed adapter，而不是扩大默认 Zygisk
  攻击面。
- 目前只有上述 XQ-CQ72 的单机冒烟，尚未形成跨 ROM/页大小/SDK 的兼容矩阵。`v0.1.3` 仍是
  实验性工程基线；报告实机结果时应附 Android 版本、root/Zygisk provider、目标包、XMSF
  版本及 `MiPushSpoofNext` 日志。

更多实现细节见 [架构文档](docs/ARCHITECTURE.md)，上游审计和迁移依据见
[上游审计](docs/UPSTREAM_AUDIT.md)。

## 构建

需要 Android NDK r27d（r28+ 也应可用）和 Python 3。Windows 可先在当前 PowerShell 会话加载项目配置：

```powershell
./scripts/android-env.ps1
./scripts/build.ps1
```

脚本会识别 `ANDROID_SDK_ROOT`、`ANDROID_HOME` 和 `%LOCALAPPDATA%\Android\Sdk`，然后查找 SDK side-by-side 的 NDK；r27d 的
SDK revision 为 `27.3.13750724`。也支持把对应版本解压到 `%USERPROFILE%\ndk\27.3.13750724`。如果 NDK 尚未安装，可运行
`./scripts/android-env.ps1 -InstallR27d`，该命令需要 SDK Manager 能访问 Google 下载源。

或：

```bash
export ANDROID_NDK_HOME=/opt/android-ndk-r27d
bash scripts/build.sh
```

构建会先运行 profile/打包规则检查和单元测试，再在隔离目录生成四 ABI so，使用 16 KiB
最大页对齐。发布前会逐文件核对安装 ZIP 与模块源码/本次 native 输出，检查 ELF
class/machine、导出入口和动态依赖，并同时生成同版本的 `-source.zip`。CI 工作流执行同一流程。

## 许可证

项目采用 GPL-3.0-or-later。Zygisk API v4 头文件来自官方 sample 的 `7bb941a`，采用 0BSD；
详见 [NOTICE](NOTICE.md)。安装 ZIP 内也附带 LICENSE、NOTICE 与对应源码包说明。
