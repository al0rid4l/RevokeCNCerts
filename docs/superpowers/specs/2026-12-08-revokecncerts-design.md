# RevokeCNCerts 设计文档

- **日期**：2026-12-08（2026-12-30 已按复审决策同步修订）
- **状态**：已全部实现并验证（Phase 1–4 均已合并至 `main`；配套词汇表见 [GLOSSARY.md](../../../GLOSSARY.md)，架构决策记录见 [docs/adr/](../../adr/)，实现踩坑复盘见 [lessons-learned.md](../../lessons-learned.md)）
- **参考遗产**：RevokeChinaCerts（开发期参考目录已于全部阶段完成后按规范移除）

---

## 1. 背景、目标用户与核心动机

`RevokeChinaCerts` 因历史原因长期停止维护，其证书清单已严重过时（缺失近年新进入国际根库的大陆 CA，且包含大量过期叶证书与非目标地区证书），底层实现也停留在批处理/Shell 拼凑外部工具的年代，无法覆盖现代浏览器的独立根证书库（Chrome Root Store / Firefox NSS）、不可变声明式系统（NixOS）以及自带根证书包的现代编程语言运行时。

**RevokeCNCerts** 是 `RevokeChinaCerts` 的现代化继任工具：
- **目标用户与使用场景**：面向**个人 PC 用户**，核心使用时机是**重装系统、完成基础软件环境配置后执行一遍拉黑操作**（并支持随时幂等对账重跑与可选的轻量定期漂移巡检）。
- **核心威胁模型（按优先级排序）**：
  1. **第一优先级（防中间人攻击）**：防范中国大陆及香港/澳门运营商或相关机构利用主流操作系统、浏览器、运行时信任的 CA 根证书/中间证书实施 TLS/HTTPS 中间人攻击（MITM）。
  2. **第二优先级（降低不信任软件风险）**：降低中国大陆及港澳大型互联网/软件公司带来的安全与信任风险——跨平台拉黑其自签根/风险 TLS 证书，并在 Windows 上额外拉黑其 Authenticode 代码签名证书。

### 1.1 对旧版 `RevokeChinaCerts` 的继承与改进

- **保留并升级的可取之处**：
  1. **数据与执行代码分离**：继承 `Shared/Certificates` 集中管理证书并按风险与类型分类的思路，升级为结构化 `catalog/index.json` + PEM 文件 + CCADB 自动同步。
  2. **非破坏性合并原则**：继承 macOS `import-trust-settings.sh` 先导出、合并再导回的做法，推广到所有策略与配置文件写入（macOS plist、Chrome 托管策略、环境变量片段等），绝不粗暴覆盖用户已有配置。
  3. **可恢复与可验证并重**：继承旧版内置 `Restore` 与各平台验证脚本的工程意识，升级为快照级精确回滚、统一 `verify` 状态机与真实进程 CI 验证。
  4. **兼具 TLS CA 与本地私有 CA / Windows 代码签名视野**：同时防御公信 CA MITM、软件静默植入的本地自签根（`local_ca` / `org_tls`）以及 Windows 流氓/大厂代码签名（`code_signing`）。
- **明确修复的旧版不足与硬伤**：
  1. **修复 Windows 吊销/恢复不对称缺陷**：旧版 `RevokeChinaCerts_Online.bat` 拉黑时会删除 `Root`/`AuthRoot`/`CA` 证书，但 `:RESTORE` 仅清理 `Disallowed` 而不还原原库，且缺少归属追踪可能误删用户原有拉黑项。新版利用 `Disallowed` 天然高优先级避免破坏性删根，并以 `state.json` 归属账本 + 变更前快照实现精确可逆恢复。
  2. **消除脆弱的外部二进制与弃用机制依赖**：彻底摆脱旧版 `CertMgr.exe`、逆向拼接注册表 Blob 的 `.NET 4.0` `SoftCertPolicyAppender`（依赖 Win11 22H2+ 已弃用的 SRP）以及裸机缺失的 Mozilla `certutil`，统一为 C# NativeAOT 原生实现与带 `key4.db` HMAC 签名的 `NssEngine`。
  3. **升级主键、交叉签名防线与多维分组**：弃用 SHA-1 主键与混杂台湾/外国/港澳的扁平三档列表（旧版排除单证书甚至需手动改 `.txt`），改为 SHA-256 主键 + `spki_sha256` 交叉签名关联 + 多维标签 + 本地 `allowlist` 白名单例外。
  4. **补齐当代桌面与开发生态覆盖**：新增现代 Chrome Root Store 策略与继承核查、NixOS 声明式模块、主流语言运行时（JDK/Python/Node/Deno/Bun 等）、常用开发软件（Git for Windows、MSYS2、Thunderbird、JetBrains JBR）及可选轻量定时防回滚。
  5. **建立可信持续更新链路**：替代旧版长期停更导致的遗漏新根（`vTrus`/`BJCA`）与过期叶证书堆积，提供内置 ECDSA P-256 离线验签与单调版本防降级的 `db update`。

---

## 2. 目标、非目标与反目标

### 2.1 目标（Goals）
1. **四大类目标分级覆盖（按阶段实现）**：操作系统 → 浏览器 → 常见编程语言运行时 → 常用桌面与开发软件。
2. **解耦的底层引擎 + 适配器架构**：抽离可复用的证书库操作引擎，使未来新增第三类（运行时）或第四类（常用软件）适配只需编写薄适配层。
3. **外置可维护证书数据库**：通过结构化多维标签表管理目标证书，增删证书无需修改应用代码；支持本地白名单例外、可配置源的在线更新（默认 GitHub Release）、离线非对称公钥验签与版本号防降级。
4. **期望状态对账 + 原生持久化优先**：优先使用各平台跨升级持久生效的原生策略/拒绝库；基于归属账本支持安全的期望状态对账（增删改白名单或切预设后自动补齐/解除本工具写入项）；提供可选的轻量系统原生定时巡检；NixOS 走声明式模块。
5. **安全备份与精确恢复**：每次变更前生成结构化快照，支持一键回滚到变更前状态，不破坏用户原有的其他证书和浏览器策略。
6. **双模式 CLI 交付**：单一原生二进制（C# `.NET NativeAOT`），支持非交互子命令与交互式终端向导。

### 2.2 非目标（Non-Goals）
1. **不在 macOS / Linux / NixOS 上通过 X.509 证书强行阻止客户端软件运行**：Unix 系软件不依赖 X.509 Authenticode 签名，证书吊销无法跨平台阻止二进制执行。
2. **v1 不在 Windows 上实施内核级可执行文件强制拦截（WDAC / SRP / AppLocker）**：v1 仅使用原生 `Disallowed` 证书库废除签名信任（拦截内核驱动加载、使 `WinVerifyTrust` 失败并触发 UAC/SmartScreen/MSI/PowerShell 签名告警；对于无提权普通 `.exe`，若用户主动绕过 SmartScreen 告警，内核 `CreateProcess` 不会强行阻止进程启动），预留 `IWindowsCodeSigningPolicyProvider` 扩展接口供后续版本专项评估 WDAC 仅拒绝策略。
3. **不引入 Linux eBPF 或 JA3/JA4 TLS 指纹拦截**：TLS 1.3 加密了服务端证书消息，内核网络 eBPF 看不到证书；TLS 指纹无法标识 CA 或软件厂商。
4. **不引入 24/7 常驻高权限后台 Daemon**。
5. **不拉黑台湾地区 CA（`C=TW`）**：明确信任并排除中华电信 `ePKI`、TWCA、台湾政府 GRCA 等台湾 CA。
6. **不穿透隔离沙箱与静态链接程序**：
   - 不修改 Docker 容器镜像内部证书库，不介入 Windows/macOS Docker Desktop 内部 Linux VM；
   - 不修改 Flatpak 沙箱内部只读 runtime；
   - 不适配 Windows 上来源混乱的独立 `curl`；
   - 不处理静态链接/硬编码根证书的程序（如 Rust `webpki-roots`、静态链接 TLS 根库的 C/C++/Zig 二进制）。
7. **v1 不提供桌面图形界面（GUI）**。

### 2.3 反目标（Anti-Goals：即便功能能跑也视为失败）
- **损坏系统或不可逆破坏**：误删关键系统根证书导致系统更新或正常 HTTPS 访问失效、破坏 Firefox/Thunderbird `cert9.db`（含 `sudo` 写坏属主或写入未签名无效记录）或损坏 JDK `cacerts` 且无法完整恢复。
- **虚假安全感**：对未覆盖、被主密码锁定或仅支持正向根列表而无法拦截从属中间 CA 的目标谎报“已完全保护”。`verify` 必须如实区分 `Protected`、`Inherited`、`PartiallyProtected`、`Drifted`、`NotInstalled`、`Unsupported`。
- **覆盖用户已有策略或非本工具拉黑项**：绝不删除用户原本就手动拉黑的证书，绝不覆盖用户或企业已有的其他浏览器托管策略。
- **把证书清单硬编码进 C# 源码**。

---

## 3. 约束与技术栈

- **开发语言与运行时**：**C# 15 / .NET 11 NativeAOT**（`TrimMode=full`、`JsonSerializerIsReflectionEnabledByDefault=false`、`InvariantGlobalization=true`）。
  - 核心库与工具链：`RestFetch.Core`（替代原始 `HttpClient`）、`ZString`（替代 `StringBuilder`）、`XenoAtom.CommandLine`（CLI 参数解析与 `completion` 自动补全）、`XenoAtom.Terminal.UI`（交互向导）、`Microsoft.Data.Sqlite`、`xunit.v3`（Microsoft.Testing.Platform）；子进程执行采用 `.NET 11` `Process.RunAndCaptureText` + `InheritedHandles = []`。
  - **AOT 纪律**：代码严格兼容 NativeAOT / 全裁剪——JSON 序列化使用 `System.Text.Json` Source Generator（`CoreJsonContext`），适配器注册使用显式静态清单（`AdapterRegistry`），禁止依赖运行时反射扫描程序集。
- **供应链最小依赖基线**：核心 PKI（X.509、PEM/DER、SHA-256、ECDSA P-256 离线验签）、Windows `X509Store`/`Registry`、XML `.plist`、JSON、文件 IO 均优先使用 .NET BCL 与微软官方包；NSS `cert9.db`/`key4.db` 直接操作引入 `Microsoft.Data.Sqlite` + `SQLitePCLRaw`。
- **作用域与权限模型（`--scope`）** *(设计者工程决策)*：
  - 支持 `--scope all|system|user`：提权运行时默认 `all`，非提权运行时默认 `user`。
  - **Linux/macOS `sudo` 属主保护**：当以 root 权限且存在 `SUDO_USER` 环境变量运行时，所有用户态目标路径（Firefox/Thunderbird Profile、`~/.pki/nssdb`、用户态配置与 shell profile、`sdkman`/`mise`）均解析到 `SUDO_USER` 的主目录，并在写入后严格保持/还原 `SUDO_USER:SUDO_GID` 属主，严禁将用户文件写成 `root:root`。
  - **系统态与用户态状态隔离（按实例作用域严格分区）**：
    - 系统态：Windows `%ProgramData%\RevokeCNCerts\`；Linux/macOS 配置 `/etc/revokecncerts/config.json`（`0644` 只读可见），状态与备份 `/var/lib/revokecncerts/`（状态摘要可读，备份权限受控）。
    - 用户态：Windows `%LOCALAPPDATA%\RevokeCNCerts\`；Linux/macOS 配置 `~/.config/revokecncerts/config.json`，状态与备份 `~/.local/share/revokecncerts/`。
    - **按 `TargetInstance.Scope` 路由账本与基线**：即便在提权 `--scope all` 模式下，所有 `TargetScope.System` 实例也始终读写系统态 `state.json` 与 `baseline/`，所有 `TargetScope.User` 实例（Firefox/Thunderbird/用户态 NSS/用户目录 JDK 等）始终读写用户态 `state.json` 与 `baseline/`（`sudo` 下统一还原 `SUDO_USER:SUDO_GID` 属主），并兼容自动迁移 `v0.1.0`–`v0.1.2` 遗留在系统态 `state.json` 中的用户实例记录，彻底杜绝跨作用域对账失效与基线污染。
    - 非提权执行 `verify` 时可同时只读核查系统态与用户态目标，无需强制提权。
  - **Windows `Disallowed` 写入规则**：提权/系统态仅写 `LocalMachine\Disallowed`（对全机所有用户生效，避免与 `CurrentUser` 重复）；`CurrentUser\Disallowed` 仅在 `--scope user` 非提权模式下使用。
- **网络代理**：在线 `db update` 必须遵循标准环境变量（`HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`）并支持配置文件/命令行代理覆盖。
- **代码变更约束**：遵循仓库 [AGENTS.md](../../../AGENTS.md) 规范（单次提交聚焦单一职责，业务代码变更控制在 250–350 行、严禁超过 500 行，不含证书表/锁文件/生成文件）。

---

## 4. 架构方案对比与选型（Approaches）

讨论阶段评估了三种针对 C# NativeAOT 的实现方案：

1. **方案 1：分层引擎 + 静态注册适配器架构（已选定）**
   - 将项目拆为 `Core`（证书表/验签/筛选/对账与归属账本/备份回滚/统一契约）、`Engines`（7 个可复用底层引擎）、`Adapters`（按四类划分的薄适配层，静态注册）、`Cli`（非交互子命令 + 交互向导）；外部证书表采用 `catalog/index.json` + `catalog/certs/<sha256>.pem` + `catalog/base-roots.pem`。
   - **权衡**：供应链依赖极少、100% NativeAOT 友好、新增第三/四类软件适配器成本极低、所有目标共享统一对账/备份/回滚/校验流水线；代价是新增*新软件适配器*需重编译发版（增删*证书*无需改代码），直接操作 NSS `cert9.db`/`key4.db` 需针对真实 Firefox 做集成验证。
2. **方案 2：纯编排器（零三方依赖，全靠调用外部命令行工具）**
   - 所有平台/浏览器/运行时操作全部通过子进程调用系统或厂商 CLI（`certutil`、`keytool`、`security`、`reg.exe` 等）。
   - **权衡**：虽然彻底零社区依赖，但 Windows 和 macOS 裸机均不自带 Mozilla NSS `certutil`（Windows 自带的 `certutil.exe` 不兼容 NSS），直接破坏装机后开箱即用体验，故放弃。
3. **方案 3：外置脚本/配置驱动的动态适配器插件**
   - 将适配器逻辑外置为描述文件与外部 Shell/PowerShell 钩子。
   - **权衡**：以高权限执行外置脚本会显著扩大提权与供应链攻击面，且难以保证原子备份回滚与结构化校验，过度设计，故放弃。

**选型结论**：采用 **方案 1**，兼顾最小供应链风险、跨平台裸机可用性、四类适配器高度解耦与按阶段稳步交付。

---

## 5. 证书范围、分类体系与外置数据库设计

### 5.1 机构与公司范围界定

| 分组标识 (`region`) | 包含机构与公司范围 | 默认策略 |
| :--- | :--- | :--- |
| **`cn`（中国大陆）** | **国际主流根库活跃大陆 CA**：CFCA、GDCA（数安时代）、UniTrust / SHECA（上海 CA）、vTrus / iTrusChina（天威诚信）、BJCA（北京数字认证）等（持续对齐 Mozilla CCADB）；<br>**历史高危、交叉签名及从属中间 CA**（`category: cross_signed_ca` / `intermediate_ca`）：CNNIC、WoSign、StartCom、WoTrus，以及国际大 CA（DigiCert、GlobalSign、Sectigo、Entrust 等）签发给大陆机构的交叉签名证书与专属中间 CA；<br>**政企/银行/地方自签 CA**（`category: local_ca`）：SRCA (12306)、SARFT/JGZXCA、OSCCA、公安 eID、主要银行自签 CA、各省市地方 CA；<br>**大陆大厂自签/风险 TLS 证书**（`category: org_tls`）：阿里/支付宝、腾讯/财付通、百度、360、巨人网络等；<br>**Windows 代码签名**（`category: code_signing`，仅 Windows）：拆为 `tier: intrusive`（360、2345、百度系、搜狗、金山猎豹、鲁大师、驱动精灵、迅雷、重庆重橙等）与 `tier: bigtech`（腾讯、阿里、字节、网易、小米、华为、联想、WPS、拼多多、美团、快手、B站等）。 | 默认启用 `root_ca`、`cross_signed_ca`、`intermediate_ca`、`org_tls` 与 `code_signing(intrusive)`；`local_ca` 与 `code_signing(bigtech)` 通过预设档位或开关启用 |
| **`hk_mo`（香港与澳门合并为一组）** | **港澳 CA**：Hongkong Post（Root CA 1/2/3）、Certizen / Digi-Sign、Macao Post（`eSignTrust`）；<br>**港澳大型互联网/软件公司**：自签/TLS 证书及 Windows 代码签名证书。 | 作为可选分组（`--include-hk-mo` 或在 `strict` 预设默认包含） |
| **`global_malicious`（其他国家已知恶意/MITM CA）** | 有明确历史 MITM 或严重安全黑历史的非中国 CA：阿联酋 DarkMatter / UAE Gov、哈萨克斯坦 Qaznet、土耳其 TÜRKTRUST、联想 Superfish、Blue Coat MITM 中间 CA 等。独立分组，不与 `cn` 混标。 | **纳入默认拉黑范围**（可独立关闭） |
| **明确排除** | 台湾地区 CA（`C=TW`：中华电信 `ePKI`、TWCA、台湾政府 GRCA）。 | 永不纳入 |

> *[设计者工程决策]* 初始证书库构建与持续同步策略（**含防交叉签名防线**）：通过仓库 `tools/` 下的 **.NET 11 File-Based C# 应用**（`tools/BuildCatalog.cs` + `tools/CcadbRules.cs` + `tools/GenerateSigningKey.cs`，零 Python、零外部 `openssl` CLI 依赖，直接复用 `RevokeCNCerts.Core`）抓取 **Mozilla CCADB 三份实时 PEM CSV 报告**（`IncludedCACertificateReportPEMCSV`、`RemovedCACertificateReportPEMCSV`、`PublicAllIntermediateCertsWithPEMCSV`）并支持 `--manual-entries` 合并手工补充清单。构建流程**先建立全量目标自签名根的 `spki_sha256 -> (region, root_org)` 索引表**，再处理非自签名证书与同公钥关联：凡是非自签名且 `spki_sha256` 命中任一目标自签名根的证书，均统一归类为 `cross_signed_ca` 并将 `org` 规范化绑定为目标根 CA 的机构名（而非 CCADB 中间表记录的外国签发方 `CA Owner`），防止仅拉黑自签名根后被 `Leaf → C_cross → 国际根 CA` 链绕过，同时确保 `--org` 白名单对自签名根与其交叉签名证书语义一致。

### 5.2 外置目录结构、分发与解析优先级
证书库完全外置于应用代码（二进制内不嵌入证书），线上默认托管在独立的滚动 GitHub Release 标签 `https://github.com/al0rid4l/RevokeCNCerts/releases/download/catalog-latest/`（与 CLI `v*` 发版彻底解耦，并设置 `--latest=false` 避免抢占 CLI 的 Latest 标签）。默认查找优先级：`--catalog <path>` 显式参数 → `config.json` 指定的 `catalog_path` → 自动在「系统数据目录 / 用户数据目录 / 程序同级目录」中选择**完整性校验通过且 `serial` 最高**的那份目录；若均不存在，CLI 明确提示指定 `--catalog` 或运行 `revokecncerts db update`。

```text
catalog/
├── release-manifest.json      # 版本号、单调递增 serial、签名 key_id、发布时间、各核心文件与 catalog.zip 的 SHA-256
├── release-manifest.json.sig  # ECDSA P-256 离线签名（RFC 3279 DER Base64）
├── catalog.zip                # 确定性单包归档（用于 GitHub Releases 等扁平资产源单次下载）
├── index.json                 # 证书元数据、多维标签、内置预设定义
├── checksums.sha256           # index.json、base-roots.pem 与全部 .pem 的校验清单
├── base-roots.pem             # Mozilla CCADB Included Websites 基准受信任根集合（用于跨平台离线生成干净 ca-bundle.pem）
└── certs/
    ├── <sha256_lower>.pem     # 标准 PEM 格式 X.509 证书，文件名即 DER SHA-256
    └── ...
```

`index.json` 单条证书元数据核心字段：
- `id`（稳定逻辑 ID，如 `cn-cfca-ev-root`）
- `name`（可读名称）
- `org`（所属机构/公司规范名，支持按组织加入白名单）
- `sha256`（DER 字节流 SHA-256 小写十六进制，**主键**）
- `sha1`（SHA-1 小写十六进制，用于兼容历史对照与 Windows 旧接口）
- `spki_sha256`（SubjectPublicKeyInfo SHA-256，用于 CCADB 同公钥交叉签名关联索引及 `p11-kit` 等公钥级拒绝引擎；注意 Chrome `CADistrustedCertificates` 传证书 DER 的 Base64 编码，并由 Chrome 内部按 SPKI 自动匹配同公钥交叉签名证书）
- `region`：`cn` | `hk_mo` | `global_malicious`
- `category`：`root_ca` | `cross_signed_ca` | `intermediate_ca` | `local_ca` | `org_tls` | `code_signing`
- `severity`：`high` | `medium` | `low`
- `tier`（仅 `code_signing` 有效）：`intrusive` | `bigtech` | `null`
- `platforms`：`["all"]` 或 `["windows"]`
- `not_before` / `not_after`（ISO-8601 UTC）
- `cert_path`（相对路径，如 `certs/<sha256>.pem`）
- `source` / `notes`（来源说明，如 CCADB URL 或事件说明）

### 5.3 正交策略组合、过期证书处理与单一真相源
- **正交预设模型与 CLI 合并规则**：`preset`（`balanced` / `strict` / `ca-only`）仅作为快捷方式为各正交维度赋初值，所有维度（`regions`、`include_local_ca`、`code_signing_mode: none|intrusive|all`、`include_expired`）均可在 `config.json` 与 CLI 参数中独立自由覆盖（CLI 提供成对显式正向/否定开关，如 `--include-hk-mo`/`--no-hk-mo`、`--include-local-ca`/`--no-local-ca`、`--include-global-malicious`/`--no-global-malicious`、`--include-expired`/`--no-expired`、`--force-browser-policy`/`--no-force-browser-policy`）：
  - **显式 `--preset` 重置语义**：命令行显式传入 `--preset <name>` 时，以新 `preset` 作为干净初值（清空旧 `config.json` 中残留的正交覆写，仅叠加本次命令行同时传入的正交开关）；未传 `--preset` 时，在 `config.json` 现有策略上增量合并。
  - **交互向导稀疏持久化**：TUI 向导写回 `config.json` 时，仅将与所选 `preset` 默认值不同的正交项持久化为具体值，其余保持 `null`，避免固化冗余覆写。
  - **`balanced`（默认）**：`cn`（`root_ca`、`cross_signed_ca`、`intermediate_ca`、`org_tls`）+ `global_malicious`（全部）+ Windows `code_signing(intrusive)`。
  - **`strict`**：`cn` + `hk_mo` + `global_malicious` 全量（含 `local_ca` 与 Windows `code_signing(all)`）。
  - **`ca-only`**：仅 TLS/CA 信任链（`cn` + `global_malicious` 的 `root_ca`、`cross_signed_ca`、`intermediate_ca`、`org_tls`，可选 `--include-hk-mo`），`code_signing_mode: none`。
- **过期证书（`NotAfter < now`）策略**：
  - `code_signing` 证书及 `severity: high` / `global_malicious` 证书**永不因过期跳过**（防范 Windows RFC 3161 时间戳代码签名绕过与时钟回拨攻击）；
  - 其余已过期的 `medium`/`low` TLS 证书默认跳过写入，提供 `--include-expired` 按需开启。
- **`config.json` 作为唯一用户策略真相源（不随 `db update` 覆盖）**：
  - 保存 `catalog_url`（默认 GitHub Release，可配置自建源）、`catalog_path`（可选）、`catalog_public_key_pem`、`verify_signature`（默认 `true`）、`preset` 与各正交维度覆盖项、`allowlist.sha256` / `allowlist.orgs`、`disabled_adapters`、`proxy`。
  - **作用域读取规则**：标量策略按作用域单源读取（`all`/`system` 读系统配置，`user` 读用户配置，并打印当前生效配置文件路径）；`allowlist` 在 `all`/提权模式下取「系统白名单 ∪ 用户白名单」并集，避免误杀用户个人例外。
  - **`apply` 自动持久化**：`apply` 执行成功后默认将本次生效的策略写回 `config.json`（提供 `--no-save` 仅作一次性试跑），保证后续 `verify` 与定时 `sync` 一致沿用。
- **`state.json` 纯作机器归属账本（`OwnedLedger`）**：
  - 仅保存按适配器记录的本工具写入/移除指纹（`OwnedEntries`）、从破坏性正向库（如 JVM `cacerts`）移除的原始证书 DER 归档、以及上次同步时间戳与 `catalog_serial`。
  - 当白名单或策略变更后再次 `apply`/`sync` 时，仅基于 `OwnedLedger` 撤销本工具此前写入的条目（`ToRemove`），**绝不触碰非本工具写入的系统/用户原有拒绝项**。

### 5.4 在线更新流程（`db update`）
1. 请求 `catalog_url` 下的 `release-manifest.json` 与 `release-manifest.json.sig`。
2. **离线多公钥验签（支持轮换）**：按 `release-manifest.json` 中的 `key_id` 匹配二进制内置的官方 **ECDSA P-256 公钥表**（主公钥 + 预备轮换公钥；或 `config.json` 指定的自建源公钥，纯 .NET BCL `ECDsa`，零三方依赖）校验签名。
3. **防降级校验**：验证远端 `serial` 严格大于本地已安装版本的 `serial`（首次无本地库时 `localSerial = 0` 允许直接初始化；除非显式传 `--allow-downgrade`）。
4. 若 `release-manifest.json` 的 `files_sha256` 包含 `catalog.zip`（默认 GitHub Releases 扁平资产模式），则单次 HTTP 请求下载 `catalog.zip`，严格校验其 SHA-256 并防 ZipSlip 与 Zip Bomb（128 MiB / 20,000 条目上限）安全解压至临时目录；否则回退逐文件下载以兼容静态目录自建镜像。随后校验 `index.json`、`base-roots.pem`、`checksums.sha256` 哈希与 manifest 一致，并调用 `CatalogLoader.LoadAndVerify` 逐一验证每个 `.pem` 解析后的真实 DER SHA-256 与零 `C=TW` 约束。
5. 全部通过后按当前 `--scope` 落盘（提权默认系统目录，非提权写用户目录并在系统目录更旧时给出提示），保留旧目录为 `catalog.prev` 并原子切换；任一步失败立即中止且保持原目录完好。

---

## 6. 核心软件架构与模块边界

### 6.1 分层设计
```text
RevokeCNCerts.Core       # 域模型、Catalog 加载/验签/筛选、X.509 解析、期望状态对账与归属账本、Backup/Restore 协调器、ITargetAdapter 契约
RevokeCNCerts.Engines    # 7 个可复用底层信任库与构建引擎（无具体软件路径硬编码）
RevokeCNCerts.Adapters   # 按 4 大类组织的薄适配层（Os / Browsers / Runtimes / Apps），AOT 静态注册
RevokeCNCerts.Cli        # 命令入口（非交互子命令 + 交互向导）与输出渲染
```

### 6.2 统一适配器契约（`ITargetAdapter`）
每个适配目标实现统一接口，保证核心编排器与具体软件完全解耦：
- **元数据**：
  - `Id`、`Category`（`Os` | `Browser` | `Runtime` | `App`）、`DisplayName`、`SupportedPlatforms`、`Scope`（`System` | `User` | `Both`）
  - `Mode`（`Mutating` | `VerifyOnly` | `DeclarativeExport`）
  - `TrustStoreModel` *(设计者工程决策)*：`ExplicitDistrust`（支持对任意根/中间/叶证书显式拒绝）或 `PositiveTrustOnly`（仅支持从正向根列表剔除匹配的根证书，无法在不删上游根的前提下拒绝特定 `intermediate_ca` / `org_tls`）
- **生命周期方法**：
  - `Detect(DetectContext)`：发现本机安装实例（如多版本 JDK、多 Firefox Profile、MSYS2 根目录）；未安装返回 `NotInstalled`。
  - `Plan(TargetInstance, DesiredRevocationSet, OwnedLedger)`：按 `TrustStoreModel` 过滤适用条目，对照当前状态与归属账本计算精确增量（`ToAdd`、`ToRemove`、`AlreadySatisfied`、`UnsupportedEntries`）。
  - `Apply(TargetPlan, BaselineBackupSession, OwnedLedger)`：首次触碰目标文件前留存 `baseline/` 原始副本，再执行增量写入/移除，并仅在该适配器完全成功时更新归属账本（多适配器采用**最佳努力 + 按适配器独立记账**：若某个适配器如 Firefox 因进程锁失败，不影响已成功的其他适配器入账，整体返回退出码 `1` 并提示关浏览器后跑 `sync` 补齐）。
  - `Verify(TargetInstance, DesiredRevocationSet)`：独立核查当前状态，返回：
    - `Protected`：全部适用证书均已生效；
    - `Inherited`：由上游 OS 信任库提供保护且 OS 层已达标；
    - `PartiallyProtected`：`PositiveTrustOnly` 存储的匹配根证书均已移除（Anchor Removal），但如实列出无法表达 Distrust 的 `cross_signed_ca` / `intermediate_ca` / `org_tls` 条目（不触发漂移退出码 `2`）；
    - `Drifted`：存在应覆盖但缺失/回滚的条目（触发退出码 `2`）；
    - `NotInstalled` / `Unsupported(reason)`（如主密码锁定的 Firefox Profile）。
  - `Restore(AdapterLedgerEntry, BaselineBackupManager, bool rawBaseline, bool force)`：默认按 `OwnedLedger` 执行逻辑精准逆操作，彻底撤掉本工具历史写入项并保留使用期间用户/系统的其他改动；仅在显式 `--raw-baseline` 时走首次基线文件覆写兜底。

### 6.3 核心底层可复用引擎（`Engines`）
核心 7 大信任库/生成引擎，外加 `EnvVarEngine`、`NativeScheduleEngine` 与 `.NET 11 ProcessRunner` 三个基础设施引擎：
1. **`WindowsStoreEngine`**
   - 通过 BCL `X509Store(StoreName.Disallowed, LocalMachine)`（系统态）或 `CurrentUser`（仅 `--scope user`）写入与移除证书（同时覆盖 TLS CA 与 Windows Authenticode 代码签名）；
   - 通过 `Microsoft.Win32.Registry` 仅在显式开启 `--force-browser-policy` 时写入 Chromium 托管策略（Base64 DER 列表）；
   - 预留 `IWindowsCodeSigningPolicyProvider` 扩展点（v1 仅实现 `Disallowed` 基础提供者，后续可接入 WDAC 仅拒绝策略）。
2. **`MacOsTrustEngine`**
   - 通过 `/usr/bin/security add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain` 与对应移除命令操作 Admin Trust Settings；
   - 仅在显式开启 `--force-browser-policy` 时通过 BCL `System.Xml.Linq` 合并读写 `/Library/Managed Preferences/<bundle-id>.plist`（保留无关策略键）。
3. **`LinuxPkiEngine`**
   - 自动识别发行版机制：
     - Arch / Fedora / RHEL / openSUSE（`p11-kit`，`ExplicitDistrust`）：写入 `/etc/ca-certificates/trust-source/blacklist/` 或 `/etc/pki/ca-trust/source/blacklist/`（优先使用 `.p11-kit` 扩展格式同时覆盖精确证书与 `public-key-info` 公钥级拒绝，防同公钥交叉签名绕过），并执行 `update-ca-trust` / `trust extract-compat`；
     - Debian / Ubuntu（`PositiveTrustOnly`）：维护 `/etc/ca-certificates.conf` 排除项并执行 `update-ca-certificates`。
   - `verify` 在核查源目录/配置文件之外，若发行版提取产物（`/etc/ssl/certs/ca-certificates.crt` 或 `tls-ca-bundle.pem`）存在，则交叉校验目标根证书无残留，防止 `/usr/local/share/ca-certificates/` 旁路注入或刷新未执行导致漏报。
4. **`CaBundleEngine`** *(设计者工程决策：独立跨平台引擎，解决新装 Windows `authroot.stl` 懒加载陷阱)*
   - 负责**按需物化**并刷新本工具托管的干净 `ca-bundle.pem`（Phase 1 仅在 `export bundle` 或 Linux 依赖时生成，不在 Windows/macOS 静默生成无消费者使用的文件；Phase 3 接入 Python/Node/Bun 适配器时按需启用）：
     - **Windows / macOS**：严禁直接导出 `LocalMachine\Root`（新装 Windows 因 CTL 懒加载仅含少量根证书，导出后会导致 `pip`/Node 大面积 TLS 失败）；改以 `catalog/base-roots.pem`（随证书库验签分发的 Mozilla CCADB 基准根集合）为底稿，剔除目标黑名单生成，**100% 离线可用**；
     - **Linux**：默认以发行版系统 CA bundle（过滤后）或 `base-roots.pem` 为基准生成。
   - `TrustStoreModel = PositiveTrustOnly`。
5. **`NssEngine`** *(设计者工程决策：解决 `cert9.db` `metaData` HMAC 验签问题)*
   - **认证写入要求**：Mozilla NSS 要求 `cert9.db` 中的 `CKO_NSS_TRUST` 信任对象在 `metaData` 表具备由 `key4.db` 密钥计算的合法 HMAC 签名，否则 Firefox/Thunderbird 启动时会因 `CKR_SIGNATURE_INVALID` 静默忽略拒绝记录。因此严禁只写未签名的 `nssPublic` 行。
   - **实现策略**：基于 `Microsoft.Data.Sqlite` + `SQLitePCLRaw` + .NET BCL 加密原语（同时内置纯托管 FIPS 46-3 `TripleDesCbcDecryptor` 兼容老旧 Firefox/Thunderbird Profile 的遗留 3DES `key4.db`）实现完整的 `key4.db` 空主密码密钥解包与 `cert9.db` `metaData` PBMAC1 签名写入（跨架构、兼容 Native/Snap/Flatpak 且无需外部 `certutil`）；已通过 Debian 12 真实 `certutil` 验证无 `CKR_SIGNATURE_INVALID`。
   - **主密码处理**：检测到非空主密码（Primary Password）锁定的 Profile 时，非交互模式跳过并标记为 `Unsupported(PrimaryPasswordLocked)`（交互向导给出明确提示），绝不静默伪报成功。
   - **进程锁保护与属主保护**：写入前检查 Profile 锁文件/占用进程，运行中拒绝写入并提示关闭；修改前整文件备份 `cert9.db` 与 `key4.db`，`sudo` 模式下还原 `SUDO_USER` 属主。
6. **`JvmCacertsEngine`**
   - 优先调用目标 JDK/JRE/JBR 同目录的 `bin/keytool` 执行枚举、删除与恢复导入（原生兼容 PKCS#12 与 JKS）；
   - 内置纯 BCL JKS 二进制读写器作为无 `keytool` 时的后备及离线夹具单测能力；
   - 删除条目前将原证书 DER 存入归属账本归档，支持后续白名单对账导回与整文件备份恢复；`TrustStoreModel = PositiveTrustOnly`。
7. **`DeclarativeGeneratorEngine`**
   - 生成 **NixOS 声明式模块**（`.nix` 文件，覆盖 `security.pki` / 过滤 `cacert` 包与 Chromium/Firefox 策略声明）；
   - 生成 Linux Chromium 独立托管策略 JSON（`/etc/opt/chrome/policies/managed/revokecncerts.json` 等，值为 Base64 DER 证书列表，独立文件名天然不冲突）；
   - 生成受控环境变量配置片段（Windows 环境变量 / Unix shell profile 独立片段文件）。

---

## 7. 四大类适配清单与分阶段实现顺序

严格按照 **第一类 → 第二类 → 第三类 → 第四类** 分阶段交付，每个阶段都可独立编译、测试并交付可用价值。

| 阶段与类别 | 目标对象 | 适配模式 / 存储模型 | 底层引擎与具体机制 |
| :--- | :--- | :--- | :--- |
| **Phase 1：第一类（OS）** | Windows 10/11 | `Mutating` / `ExplicitDistrust` | `WindowsStoreEngine`：系统态 `LocalMachine\Disallowed`（用户态回退 `CurrentUser\Disallowed`），含可选 Authenticode 代码签名 |
| | macOS | `Mutating` / `ExplicitDistrust` | `MacOsTrustEngine`：System Admin Trust Settings (`deny`) |
| | Linux（Arch/Fedora/RHEL、Debian/Ubuntu；**WSL 复用**） | `Mutating` / `p11-kit: ExplicitDistrust`、`Debian: PositiveTrustOnly` | `LinuxPkiEngine`：`p11-kit` blacklist 或 `ca-certificates.conf` + `CaBundleEngine` 生成受控 PEM |
| | NixOS | `DeclarativeExport` / `PositiveTrustOnly` | `DeclarativeGeneratorEngine`：`apply` 将模块写入固定托管路径（`/etc/revokecncerts/revokecncerts.nix` 或 `~/.config/revokecncerts/revokecncerts.nix`）并输出 `imports` 与 `nixos-rebuild switch` 指引；`verify` 实际校验生效的 `/etc/ssl/certs/ca-bundle.crt`（未重建报 `Drifted`，重建后报 `PartiallyProtected`） |
| **Phase 2：第二类（浏览器）** | Chrome / Chromium / Edge / Brave / Vivaldi | Win/macOS 个人机默认 `VerifyOnly(Inherited)`；Linux 系统态 `Mutating(ExplicitDistrust)` | *(设计者工程决策)* 个人非域控/非 MDM 的 Win/macOS 上，Chrome Root Store 已原生遵循 OS `Disallowed`/`deny`，默认不写托管策略以避免无效且触发“由组织管理”提示（支持 `--force-browser-policy` 供受管机强制写 Base64 DER 策略）；Linux 系统态写独立策略 JSON，用户态通过 `LinuxUserNssAdapter` 覆盖 `~/.pki/nssdb` |
| | Firefox（及 LibreWolf / Zen 等同构分支） | `Mutating` / `ExplicitDistrust` | `NssEngine`：扫描全部 Profile 写入带 HMAC 签名的 `p,p,p` 拒绝记录 |
| | Safari | `VerifyOnly` | 随 macOS Admin Trust Settings 生效，`verify` 核查 OS 层状态 |
| **Phase 3：第三类（语言 Runtime）** | JRE / JDK（系统安装、sdkman/mise/Homebrew/Scoop 等） | `Mutating` / `PositiveTrustOnly` | `JvmCacertsEngine`：从 `cacerts` 移除目标根 CA，并归档原证书支持对账导回 |
| | Python（`certifi` / `requests` / `pip` / `conda` / `uv`） | `Mutating` / `PositiveTrustOnly` | 仅配置 `REQUESTS_CA_BUNDLE` 与 `PIP_CERT` 指向 `CaBundleEngine` 产出的干净 `ca-bundle.pem`（有意不写入全局 `SSL_CERT_FILE` 以避免对未安装 Node.js 的机器扩大其他 OpenSSL 工具的静态 PEM 降级面；v1 暂不直接修补 `certifi/cacert.pem`，并在说明中提示 `uv`/stdlib `ssl`/`httpx` 对 `SSL_CERT_FILE` 的依赖） |
| | Node.js | `Mutating` / `PositiveTrustOnly` | 实测确认 Node `--use-system-ca` 仅追加 OS 根而不移除内置 Mozilla 根，因此统一配置 `NODE_OPTIONS` 注入 `--use-openssl-ca`（主动剥离冲突的 `--use-system-ca`/`--use-bundled-ca`，并记录归属标记避免 `restore` 误删用户原有标志）并设置 `SSL_CERT_FILE` 指向托管干净 bundle（文档明确提示其跨进程 OpenSSL 静态 bundle 效应与定期 `db update` 建议） |
| | Deno | `Mutating` | 配置 `DENO_TLS_CA_STORE=system`（记录归属标记，仅当本工具实际写入或覆盖时在 `restore` 阶段还原，绝不误删用户原有配置） |
| | Bun | `VerifyOnly` | Bun 编译期内置 Mozilla CA 根库且无安全非破坏性拒绝覆写机制，v1 诚实上报 `Unsupported` |
| | .NET / Go / Haskell / Zig / 动态链接 Rust / 动态链接 C & C++ | `VerifyOnly` | 默认继承 OS / OpenSSL 信任库；实测确认 Zig `std.crypto.Certificate.Bundle.rescanWindows` 仅枚举 Windows `ROOT` 忽略 `Disallowed`，因此 `runtime-zig` 在 Windows/macOS 诚实报 `Unsupported`、在 Linux 审计系统 bundle |
| **Phase 4：第四类（常用软件）** | Thunderbird | `Mutating` / `ExplicitDistrust` | 复用 `NssEngine`（新增 Thunderbird Profile 路径发现，支持原生/Snap/Flatpak 与 `SUDO_USER`） |
| | Linux 共享用户 NSS（`~/.pki/nssdb`） | `Mutating` / `ExplicitDistrust` | 复用 `NssEngine`（`browser-linux-nss`），覆盖 Evolution、LibreOffice 及用户态 Chromium/NSS 应用 |
| | Git | `Mutating` / `VerifyOnly` | Windows（Git for Windows）：设置 `http.sslBackend=schannel`（`all` 作用域先修 `--global` 覆盖再修 `--system`，检测 `GIT_SSL_BACKEND` 环境变量覆盖且绝不误删既有 `schannel`）并交叉核查 Windows `Disallowed`；Linux/macOS 为 `VerifyOnly` |
| | MSYS2（Windows） | `Mutating` / `ExplicitDistrust` | 复用 `LinuxPkiEngine` 的 `p11-kit` 黑名单模式覆盖 MSYS2 根目录及 MinGW 子系统（`ucrt64`/`mingw64`/`clang64`/`mingw32`/`clangarm64`），使用非登录 `bash.exe -c "PATH=... update-ca-trust"` 刷新（绕开上游空壳 `trust-extract-compat`）并校验提取后的 `tls-ca-bundle.pem` |
| | Docker（仅宿主机 Linux Engine） / Flatpak（仅宿主机侧） | `VerifyOnly` | 明确排除容器内、Win/macOS VM 内与 Flatpak 沙箱内；宿主机拉取走 OS 库，纳入 `verify` 检查 |
| | JetBrains 全家桶 & Android Studio（优先级靠后） | `Mutating` / `PositiveTrustOnly` | 复用 `JvmCacertsEngine` 扫描常见安装目录与 Toolbox 目录下的 `jbr/lib/security/cacerts`；无本机安装时使用模拟目录与夹具 `cacerts` 完成全量单测 |

---

## 8. 备份、恢复与轻量定时防回滚

### 8.1 一键还原初始态（Baseline Restore）与基线备份
- **逻辑逆操作为主（默认）**：`revokecncerts restore` 基于 `state.json` 的 `OwnedLedger` 一次性精准撤销本工具在历史所有执行中写入的条目（从 `Disallowed`/`p11-kit`/`cert9.db` 移除归属项、在 `ca-certificates.conf` 仅还原被本工具注释的行、向 JVM `cacerts` 导回归档原 DER 证书），并清空 `OwnedLedger`——**完整保留使用期间用户和系统的正常更新（如新增 Firefox 证书、`apt upgrade`、JDK 升级）**。
- **首次基线原始副本兜底**：每个目标文件在**首次**被本工具修改前，在 `baseline/` 目录下保存一份不可覆盖的原始副本及 `baseline/manifest.json`（含 SHA-256），仅供极端文件损坏时显式传 `restore --raw-baseline` 兜底（若目标文件已偏离修改后哈希则默认提示冲突并要求 `--force`）。
- **联动清理定时任务（无条件停用）**：执行 `restore` 时**无论本次是否存在个别失败适配器（如运行中的 Firefox 进程锁），均无条件自动卸载对应作用域已安装的定时巡检任务**（输出明确提示，并在存在部分失败时仍返回退出码 `1` 提示关闭占用进程后重跑 `restore`），彻底杜绝后台定时任务将已还原的目标重新拉黑（策略复活）。

### 8.2 轻量防回滚机制（无常驻 Daemon）
- 默认不安装任何后台任务。
- 提供可选命令 `revokecncerts schedule install|remove|status`：
  - **Windows**：注册 Windows Task Scheduler 任务（开机延迟 + 每周一次执行 `revokecncerts sync --quiet`）；
  - **Linux**：生成并启用 `systemd` timer + oneshot service；
  - **macOS**：生成并加载 `launchd` `StartCalendarInterval` plist；
  - **NixOS**：不安装定时任务，引导用户通过声明式 `.nix` 模块在 `nixos-rebuild` 时持久生效。
- `sync` 基于 `config.json` 执行幂等对账与漂移补齐，且**默认纯离线运行**（绝不擅自在后台联网拉取 `db update`，仅当用户显式执行 `db update` 或 `sync --with-db-update` 时联网）；若 Firefox/Thunderbird 正在运行占用 `cert9.db`，跳过该 Profile 并写入日志，绝不强杀浏览器进程。

---

## 9. CLI 交互形态与命令接口

- **非交互子命令（适合装机脚本与自动化）**：
  - `revokecncerts plan [--preset balanced|strict|ca-only] [--include-hk-mo|--no-hk-mo] [--include-local-ca|--no-local-ca] [--include-global-malicious|--no-global-malicious] [--code-signing none|intrusive|all] [--include-expired|--no-expired] [--scope all|system|user] [--target <id>...] [--force-browser-policy|--no-force-browser-policy]`：只读预演，展示将影响的适配器、新增/移除条目与不受支持项。
  - `revokecncerts apply [同上筛选参数] [--yes] [--no-save]`：首次留存基线副本、按适配器最佳努力执行期望状态对账，默认将确认后的有效策略写回 `config.json`（传 `--no-save` 仅临时执行）并更新 `state.json` 归属账本。
  - `revokecncerts sync [--quiet] [--with-db-update] [--scope all|system|user] [--catalog <path>] [--proxy <url>]`：默认纯离线按 `config.json` 执行幂等对账（供手动快速重跑与定时任务调用）。
  - `revokecncerts verify [--format text|json] [--catalog <path>] [--target <id>...]`：只读校验系统态与用户态全量目标保护状态（支持非提权运行；在从未执行过 `apply` 的裸机上按默认 `balanced` 策略执行只读基线体检并顶部注明提示）。
  - `revokecncerts restore [--raw-baseline] [--force] [--scope all|system|user]`：一键按 `OwnedLedger` 逻辑逆操作还原至装机初始态，并自动卸载定时巡检任务。
  - `revokecncerts db update|list|check`：ECDSA P-256 多公钥离线验签 + 防降级在线更新（优先 `catalog.zip` 单包归档）、按标签检索、校验本地证书库完整性。
  - `revokecncerts allowlist list|add|remove [--sha256 <hex>...] [--org <name>...] [--scope system|user] [--format text|json]`：管理本地 `config.json` 白名单例外。
  - `revokecncerts schedule install|remove|status`：管理轻量系统定时巡检。
  - `revokecncerts export nixos [-o|--output <path>] [同 plan 策略筛选参数]` / `export bundle [-o|--output <path>] [同 plan 策略筛选参数]`：导出 NixOS 声明式模块或干净 `ca-bundle.pem`。
  - `revokecncerts completion bash|zsh|fish|powershell`：通过 `XenoAtom.CommandLine.CompletionCommands` 输出 Shell 自动补全脚本。
- **交互式向导（默认面向普通个人 PC 用户）**：
  - 无子命令直接运行（或在 TTY 下带 `--interactive`）进入分步终端向导：
    1. 自动探测本机系统、权限状态、已安装浏览器、运行时与常用软件；
    2. 选择预设档位与是否包含港澳（`hk_mo`）、政企地方 CA、Windows 大厂代码签名；
    3. 展示预演摘要（含仅正向存储的能力边界提示）并确认执行；
    4. 完成后询问是否注册轻量定时巡检。
- **退出码规范**：`0` 正常/已达标（含 `Inherited` 与 `PartiallyProtected`）；`1` 运行或系统错误；`2` `verify` 检测到漂移（`Drifted`）；`3` 权限不足需提权。

---

## 10. 测试与验证策略

1. **纯单元测试（跨平台、零本机依赖）**：
   - 证书库解析、ECDSA P-256 离线验签、单调 `serial` 防降级、多维标签筛选、白名单优先级与期望状态对账（含 `ToRemove` 归属账本）；
   - `NssEngine` 针对真实 `cert9.db` + `key4.db` 夹具测试带 HMAC 签名的写入/验证/回滚与主密码锁定识别；
   - `JvmCacertsEngine` 针对夹具 `cacerts` 与模拟 JetBrains/Android Studio 目录完成发现、移除、归档导回与恢复测试；
   - `CaBundleEngine` 与 `DeclarativeGeneratorEngine` 快照测试（`base-roots.pem` 减法过滤、NixOS `.nix`、Chrome Base64 DER JSON、macOS `.plist` 合并保留已有键）；
   - `BackupSession` / `Restore` 冲突检测与回滚往返测试。
2. **平台集成测试（GitHub Actions Windows / macOS / Linux 矩阵 + 本地隔离验证）**：
   - **严禁依赖安装真实大陆商业软件**：所有 TLS CA 与 Windows 代码签名集成测试均通过代码动态签发**临时测试根 CA / 中间 CA / 代码签名测试证书**（配合本地环回 HTTPS 服务端与测试用空壳可执行文件签名），在隔离环境中验证真实拒绝行为，零污染且 100% 可复现；
   - 在隔离 CI Runner 或一次性容器/沙盒/VM 上实际验证 Windows `CurrentUser\Disallowed` / `LocalMachine\Disallowed` 写入与删除、Linux `p11-kit` / `ca-certificates` 流程、macOS `security` 调用，以及 NativeAOT 发布二进制冒烟测试；
   - **关键真机/真实进程验证**：用真实 Firefox/NSS 验证 `NssEngine` 写入的拒绝记录不被 `CKR_SIGNATURE_INVALID` 忽略；实测 Zig Windows `Disallowed` 行为与 Bun 当前版本系统 CA 标志。

---

## 11. 实现阶段已敲定的工程细节

以下原留待实现阶段确定的事项均已落地并验证通过：
- **运行时与解决方案**：采用 `.NET 11` / C# 15 与 `RevokeCNCerts.slnx`（`Directory.Packages.props` 中央包管理），依赖 `RestFetch.Core`、`ZString`、`XenoAtom.CommandLine`、`XenoAtom.Terminal.UI`、`Microsoft.Data.Sqlite`、`xunit.v3`。
- **目录构建维护工具**：已实现为 `.NET 11` File-Based C# Apps（`tools/GenerateSigningKey.cs`、`tools/BuildCatalog.cs`、`tools/CcadbRules.cs`），对接 Mozilla CCADB 三份实时 PEM CSV 报告并输出确定性 `catalog.zip` 与 ECDSA P-256 签名。
- **CI/CD 与发布体系**：
  - `.github/workflows/lint.yml`：增量构建与 `tools/*.cs` 零警告校验；
  - `.github/workflows/cli.yml`：4 平台（`win-x64` / `osx-arm64` / `linux-x64` / `linux-arm64`）测试矩阵 + NativeAOT `dotnet tool` 打包与实装冒烟；
  - `.github/workflows/release.yml`：NuGet OIDC 可信发布（`NuGet/login@v1`）+ GitHub Releases 四平台免 SDK 独立原生归档与 `SHA256SUMS.txt`；
  - `.github/workflows/catalog.yml`：每周定时 + 手动拉取实时 Mozilla CCADB 签名发布至滚动标签 `catalog-latest`。
