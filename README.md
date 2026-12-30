# RevokeCNCerts

**RevokeCNCerts** 是 [RevokeChinaCerts](https://github.com/masquey/RevokeChinaCerts) 的现代化继任工具，使用 **C# / .NET 11 NativeAOT** 构建，用于在 **Windows、Linux、macOS、NixOS** 上对主流操作系统、浏览器、编程语言运行时与常用开发软件的信任库执行中国大陆及可选港澳 CA / 风险证书的吊销（拉黑），并支持**期望状态对账、只读审计、安全基线备份与一键无损恢复**。

## 核心特性

- **分层覆盖 25 个目标适配器**：操作系统（Windows / macOS / Linux `p11-kit` & Debian / NixOS）→ 浏览器（Firefox / Chromium 系 / Safari / Linux User NSS）→ 语言运行时（JVM / Python / Node.js / Deno / Bun / .NET / Go / Haskell / Zig / 动态链接 Rust & C/C++）→ 常用软件（Thunderbird / Git / MSYS2 / Docker & Flatpak Host / JetBrains & Android Studio）。
- **外置签名证书目录**：应用二进制内不硬编码任何证书或指纹；支持离线 ECDSA P-256 多公钥验签、单调 `serial` 防降级、`catalog.zip` 单包原子更新与 `spki_sha256` 交叉签名 CA 关联。
- **严格排除台湾 CA（`C=TW`）**：在构建与加载阶段双重 fail-closed 拦截任何 Subject 含 `C=TW` 的证书。
- **非破坏性与可逆恢复**：基于 `state.json` 归属账本（`OwnedLedger`）精确撤销本工具写入项，绝不误删用户原有拒绝项或第三方策略；`restore` 时自动卸载定时巡检任务。
- **零虚假安全感**：`verify` 如实区分 `Protected`、`Inherited`、`PartiallyProtected`、`Drifted`、`NotInstalled`、`Unsupported`。

---

## 安装方式

### 1. 下载独立原生二进制（推荐普通用户，免安装 .NET SDK）

从 [GitHub Releases](https://github.com/al0rid4l/RevokeCNCerts/releases) 下载对应平台的压缩包并解压（保留包内全部文件，包括原生 `e_sqlite3` 动态库）：

- Windows (x64): `revokecncerts-win-x64.zip`
- macOS (Apple Silicon): `revokecncerts-osx-arm64.tar.gz`
- Linux (x64): `revokecncerts-linux-x64.tar.gz`
- Linux (ARM64): `revokecncerts-linux-arm64.tar.gz`

### 2. 通过 `.NET Global Tool` 安装（已安装 .NET SDK 的开发者）

```bash
dotnet tool install -g RevokeCNCerts
```

安装后即可直接使用 `revokecncerts` 命令（自动解析对应平台的 NativeAOT 原生工具包，或回退到 `any` 便携包）。

### 3. 从源码运行

```bash
dotnet run --project src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj -- --help
```

---

## 快速上手

### 交互式向导（面向个人 PC 用户）

在终端中直接无参数运行（或传入 `--interactive`），进入基于 `XenoAtom.Terminal.UI` 的分步交互向导，自动探测本机目标并提示主密码锁定的浏览器 Profile：

```bash
revokecncerts
# 或显式启动
revokecncerts --interactive
```

### 非交互式命令行流程（适合装机脚本与自动化）

```bash
# 1. 拉取并离线验签最新外置证书目录（首次或更新时）
revokecncerts db update

# 2. 只读预演（查看将影响的目标、新增/移除条目与不受支持项）
revokecncerts plan --preset balanced

# 3. 正式应用策略（系统级目标需管理员 / sudo 权限）
revokecncerts apply --preset balanced --yes

# 4. 只读审计当前系统态与用户态保护状态（无需提权）
revokecncerts verify

# 5. 一键无损还原至初始态（同时自动移除已注册的定时同步任务）
revokecncerts restore
```

---

## CLI 使用说明

### 全局选项

```text
revokecncerts [全局选项] [子命令] [子命令选项]
```

| 选项 | 说明 |
| :--- | :--- |
| `-h`, `-?`, `--help` | 显示命令帮助信息并退出 |
| `--version` | 输出当前 CLI 版本号并退出 |
| `--interactive` | 启动交互式终端配置向导 |

### 通用策略参数与合法值说明

`plan`、`apply` 与 `export` 命令共享以下正交策略参数。显式传入 `--preset <val>` 时会以该预设作为干净初值（清空 `config.json` 中残留的旧正交覆写，仅叠加本次命令行同时传入的开关）；未传 `--preset` 时则在 `config.json` 当前策略上增量合并。所有布尔开关均提供成对正向/否定标志以便随时撤销：

| 参数 | 支持的值 | 默认值 | 作用说明 |
| :--- | :--- | :--- | :--- |
| `--preset <val>` | `balanced`、`strict`、`ca-only` | `balanced` | 策略预设档位（显式传入时重置旧覆写）：<br>• `balanced`：中国大陆（`root_ca`/`cross_signed_ca`/`intermediate_ca`/`org_tls`）+ `global_malicious` + Windows `code_signing(intrusive)`<br>• `strict`：`cn` + `hk_mo` + `global_malicious` 全量（含 `local_ca` 与 Windows `code_signing(all)`）<br>• `ca-only`：仅 TLS/CA 信任链（`cn` + `global_malicious`），不拉黑代码签名（`code_signing=none`） |
| `--include-hk-mo` / `--no-hk-mo` | 开关（无需传值） | 依预设（`strict` 开启） | 开启或关闭香港与澳门（`hk_mo`）CA 及机构证书分组 |
| `--include-local-ca` / `--no-local-ca` | 开关（无需传值） | 依预设（`strict` 开启） | 开启或关闭政企、银行及地方自签根 CA（`local_ca`，如 12306 SRCA 等） |
| `--include-global-malicious` / `--no-global-malicious` | 开关（无需传值） | 默认开启 | 开启或排除非中国地区的已知恶意/MITM CA 分组（`global_malicious`，如 DarkMatter、Qaznet、Superfish 等） |
| `--code-signing <val>` | `none`、`intrusive`、`all` | 依预设（`balanced` 为 `intrusive`） | 仅 Windows 生效，控制 Authenticode 代码签名拉黑范围：<br>• `none`：不拉黑任何代码签名证书<br>• `intrusive`：仅拉黑高风险/流氓系软件代码签名<br>• `all`：拉黑 `intrusive` + 大型互联网厂商（`bigtech`）代码签名 |
| `--include-expired` / `--no-expired` | 开关（无需传值） | 关闭 | 开启或关闭已过期的 `medium`/`low` 级 TLS 证书（注：`code_signing`、`severity: high` 及 `global_malicious` 证书永不因过期跳过） |
| `--scope <val>` | `all`、`system`、`user` | 提权时默认 `all`，非提权默认 `user` | 执行作用域（账本与基线始终按目标实例自身作用域分区存放）：<br>• `all`：同时覆盖系统态与用户态目标（需管理员/root 权限）<br>• `system`：仅操作系统态目标（需管理员/root 权限；Windows 仅写 `LocalMachine\Disallowed`）<br>• `user`：仅操作用户态目标（无需提权；Windows 写 `CurrentUser\Disallowed`） |
| `--target <id>` | 见下方 [适配器 ID 列表](#目标适配器-id-列表)（可重复指定） | 全部适用目标 | 将本次操作限定在指定的一个或多个适配器 ID，例如 `--target os-windows --target browser-firefox` |
| `--catalog <path>` | 本地目录路径 | 自动解析最高 `serial` 目录 | 显式指定外置 `catalog/` 目录（最高优先级，覆盖 `config.json` 与自动发现） |
| `--format <val>` | `text`、`json` | `text` | 输出格式：`text`（人类可读文本）或 `json`（结构化机器可读 JSON） |
| `--force-browser-policy` / `--no-force-browser-policy` | 开关（无需传值） | 关闭 | 开启或关闭在 Windows / macOS 上强制写入 Chromium 系浏览器企业托管策略（个人机默认关闭以避免触发「由组织管理」提示，仅建议域控/MDM 受管机开启） |

---

### 子命令详解

#### 1. `plan` — 只读策略预演

在不修改任何系统或软件信任库的前提下，评估期望吊销集合与当前状态差异（新增、移除、已满足、不支持项）。

```bash
revokecncerts plan [--preset balanced|strict|ca-only] [--include-hk-mo|--no-hk-mo] \
  [--include-local-ca|--no-local-ca] [--include-global-malicious|--no-global-malicious] \
  [--code-signing none|intrusive|all] [--include-expired|--no-expired] \
  [--scope all|system|user] [--target <id>...] [--catalog <path>] [--format text|json] \
  [--force-browser-policy|--no-force-browser-policy]
```

#### 2. `apply` — 执行吊销与状态对账

基于期望状态对所有目标执行最佳努力（best-effort）增量写入/撤销：每个适配器首次改写前自动保存基线备份，仅完全成功的适配器记入 `state.json` 归属账本。

```bash
revokecncerts apply [所有 plan 选项] [-y|--yes] [--no-save]
```

| 专属参数 | 支持的值 | 默认值 | 作用说明 |
| :--- | :--- | :--- | :--- |
| `-y`, `--yes` | 开关 | 关闭 | 非交互确认，跳过 `[y/N]` 交互询问直接执行 |
| `--no-save` | 开关 | 关闭 | 一次性试跑，不将本次生效策略持久化回 `config.json`（默认成功 `apply` 后会回写 `config.json` 作为后续 `verify`/`sync` 的真相源） |

#### 3. `sync` — 按 `config.json` 离线幂等对账

读取 `config.json` 中已保存的策略执行幂等对账与漂移修复，默认**纯离线零网络请求**，适合手动快速重跑或由系统定时任务静默调用。

```bash
revokecncerts sync [-q|--quiet] [--with-db-update] [--scope all|system|user] \
  [--catalog <path>] [--proxy <url>]
```

| 参数 | 支持的值 | 默认值 | 作用说明 |
| :--- | :--- | :--- | :--- |
| `-q`, `--quiet` | 开关 | 关闭 | 静默模式，抑制常规摘要输出（仅在错误时输出 stderr） |
| `--with-db-update` | 开关 | 关闭 | 在同步前联网检查并下载验签最新外置证书目录 |
| `--scope <val>` | `all`、`system`、`user` | 依权限自动推断 | 覆盖同步作用域 |
| `--catalog <path>` | 本地目录路径 | 自动解析 | 显式指定证书目录路径 |
| `--proxy <url>` | HTTP/HTTPS 代理 URL | 读取环境变量或 `config.json` | 配合 `--with-db-update` 使用时临时覆盖网络代理（如 `http://127.0.0.1:23333`） |

#### 4. `verify` — 只读合规审计

无需提权即可同时只读审计系统态与用户态全部目标。在从未执行过 `apply` 的干净机器上，会自动按默认 `balanced` 策略输出基线体检报告并给出提示。

```bash
revokecncerts verify [--format text|json] [--catalog <path>] [--target <id>...]
```

`verify` 返回的各状态含义：

| 状态 | 含义 | 是否触发退出码 `2` |
| :--- | :--- | :--- |
| `Protected` | 目标存储支持显式拒绝或正向剔除且所有适用证书均已生效 | 否（`0`） |
| `Inherited` | 目标继承自上游 OS 信任库且 OS 层已达标 | 否（`0`） |
| `PartiallyProtected` | 正向根库（如 Debian `ca-certificates`、JVM `cacerts`、NixOS）已移除所有匹配根证书，但无法表达对中间/交叉签名证书的显式拒绝 | 否（`0`） |
| `Drifted` | 存在应覆盖但缺失或被外部更新回滚的证书/配置 | **是（`2`）** |
| `NotInstalled` | 本机未检测到该目标软件 | 否（`0`） |
| `Unsupported` | 目标存在结构性限制（如主密码锁定的 Firefox/Thunderbird Profile、Bun 内置根库、Windows/macOS 上的 Zig stdlib） | 否（`0`） |

#### 5. `restore` — 一键恢复初始态

默认依据 `state.json` 归属账本执行**逻辑逆操作**（仅撤销本工具写入项、导回归档的 JVM 根证书，完整保留使用期间用户与系统的正常更新），并**无条件检测并移除对应作用域已注册的定时同步任务**（即便个别适配器因浏览器进程锁等原因暂时失败，也会先停用定时任务以防策略复活，并返回退出码 `1` 提示解决后重跑 `restore`）。

```bash
revokecncerts restore [--raw-baseline] [--force] [--scope all|system|user]
```

| 参数 | 支持的值 | 默认值 | 作用说明 |
| :--- | :--- | :--- | :--- |
| `--raw-baseline` | 开关 | 关闭 | 使用首次修改前保留在 `baseline/` 下的原始文件整文件覆写兜底（默认冲突时中止） |
| `--force` | 开关 | 关闭 | 配合 `--raw-baseline` 使用，在目标文件被外部修改出现哈希冲突时强制覆盖 |
| `--scope <val>` | `all`、`system`、`user` | 依权限自动推断 | 限定恢复作用域 |

#### 6. `db` — 外置证书目录管理

```bash
# 下载、ECDSA P-256 离线验签、防降级校验并原子切换证书目录
revokecncerts db update [--allow-downgrade] [--scope all|system|user] [--proxy <url>]

# 检索并列出本地已验签目录中的证书条目
revokecncerts db list [--catalog <path>] [--region cn|hk_mo|global_malicious] \
  [--category root_ca|cross_signed_ca|intermediate_ca|local_ca|org_tls|code_signing]

# 校验本地目录完整性（checksums.sha256、真实 PEM DER SHA-256、路径安全与零台湾证书）
revokecncerts db check [--catalog <path>]
```

| 子命令 / 参数 | 支持的值 | 默认值 | 作用说明 |
| :--- | :--- | :--- | :--- |
| `db update --allow-downgrade` | 开关 | 关闭 | 允许安装 `serial` 低于本地当前版本的目录（默认严格拒绝降级） |
| `db update --scope <val>` | `all`、`system`、`user` | 依权限自动推断 | 决定落盘到系统数据目录还是用户数据目录 |
| `db update --proxy <url>` | 代理 URL | 读取环境变量或 `config.json` | 临时覆盖下载代理 |
| `db list --region <val>` | `cn`、`hk_mo`、`global_malicious`（同时兼容 `Cn`/`HkMo`/`GlobalMalicious`，大小写不敏感） | 全部 | 按地区分组过滤输出 |
| `db list --category <val>` | `root_ca`、`cross_signed_ca`、`intermediate_ca`、`local_ca`、`org_tls`、`code_signing`（同时兼容 PascalCase，大小写不敏感） | 全部 | 按证书类别过滤输出 |
| `db list/check --catalog <path>` | 本地目录路径 | 自动解析 | 显式指定要检查/列出的证书目录 |

#### 7. `allowlist` — 本地白名单例外管理

白名单优先级高于所有预设档位（在 `all`/提权模式下自动取「系统白名单 ∪ 用户白名单」并集）。修改白名单后执行 `apply` 或 `sync` 即可将本工具此前写入的对应条目自动撤销。

```bash
# 查看已配置的白名单
revokecncerts allowlist list [--scope all|system|user] [--format text|json]

# 添加豁免证书指纹或机构名（可重复传参）
revokecncerts allowlist add [--sha256 <64位十六进制>...] [--org <机构名>...] [--scope system|user]

# 移除豁免项（可重复传参）
revokecncerts allowlist remove [--sha256 <64位十六进制>...] [--org <机构名>...] [--scope system|user]
```

| 参数 | 支持的值 | 作用说明 |
| :--- | :--- | :--- |
| `--sha256 <hex>` | 64 位十六进制 DER SHA-256（支持带 `:` 分隔与大小写，自动规范化为小写） | 豁免指定单张证书（可重复指定） |
| `--org <name>` | 证书目录中的机构规范名（如 `CFCA`、`Hongkong Post`） | 豁免该机构下全部证书（可重复指定） |
| `--scope <val>` | `list` 支持 `all`/`system`/`user`；`add`/`remove` 支持 `system`/`user` | 指定读取或写入的 `config.json` 作用域（修改 `system` 需提权） |
| `--format <val>` | `text`、`json`（仅 `list`） | 输出格式 |

#### 8. `schedule` — 轻量原生定时巡检

不驻留任何常驻后台 Daemon，直接注册操作系统原生定时任务以定期离线运行 `revokecncerts sync --quiet`（Windows Task Scheduler / Linux `systemd` timer / macOS `launchd`；NixOS 不注册定时任务）。

```bash
revokecncerts schedule install [--scope all|system|user]
revokecncerts schedule remove  [--scope all|system|user]
revokecncerts schedule status  [--scope all|system|user]
```

#### 9. `export` — 导出声明式模块与干净 CA Bundle

```bash
# 导出 NixOS 声明式 .nix 模块（配置 security.pki / 过滤 cacert，支持完整策略筛选参数）
revokecncerts export nixos [-o|--output <file>] [--preset balanced|strict|ca-only] \
  [--include-hk-mo|--no-hk-mo] [--include-local-ca|--no-local-ca] \
  [--include-global-malicious|--no-global-malicious] [--code-signing none|intrusive|all] \
  [--include-expired|--no-expired] [--scope all|system|user] [--catalog <path>]

# 基于验签后的 base-roots.pem 减法生成干净 ca-bundle.pem
revokecncerts export bundle [-o|--output <file>] [--preset balanced|strict|ca-only] \
  [--include-hk-mo|--no-hk-mo] [--include-local-ca|--no-local-ca] \
  [--include-global-malicious|--no-global-malicious] [--code-signing none|intrusive|all] \
  [--include-expired|--no-expired] [--scope all|system|user] [--catalog <path>]
```

#### 10. `completion` — Shell 自动补全脚本生成

由 `XenoAtom.CommandLine` 原生提供，支持 `bash`、`zsh`、`fish`、`powershell` 四种 Shell：

```bash
# Bash
source <(revokecncerts completion bash)

# Zsh
source <(revokecncerts completion zsh)

# Fish
revokecncerts completion fish | source

# PowerShell
revokecncerts completion powershell | Out-String | Invoke-Expression
```

---

### 安全边界与使用须知

- **Windows `Disallowed` 代码签名边界**：v1 不启用 WDAC/SRP，仅通过原生 `Disallowed` 证书库废除签名信任（会拦截内核驱动加载、令 `WinVerifyTrust` 失败并触发 UAC/SmartScreen/MSI/PowerShell 告警；但对无提权普通 `.exe`，若用户主动绕过 SmartScreen 告警，内核 `CreateProcess` 不会强行阻止进程启动）。
- **Python 环境变量范围与 Node.js 全局 `SSL_CERT_FILE` 权衡**：`runtime-python` 仅写入 `REQUESTS_CA_BUNDLE` 与 `PIP_CERT`，有意不写入全局 `SSL_CERT_FILE` 以避免在未安装 Node.js 的机器上影响其他 OpenSSL 工具（因此纯 Python 环境下标准库 `ssl` / `urllib`、`httpx`、`aiohttp`、`uv` 不会消费 `REQUESTS_CA_BUNDLE`）；安装 Node.js 时，`runtime-nodejs` 因 `--use-openssl-ca` 刚需会设置 `SSL_CERT_FILE` 指向托管静态 `ca-bundle.pem`，请定期执行 `revokecncerts db update && revokecncerts sync` 以随最新 `base-roots.pem` 同步新晋公信根证书。
- **原生 SQLite 伴随动态库**：独立原生二进制归档包含与 `revokecncerts` 同级的原生 SQLite 动态库（`e_sqlite3.dll` / `libe_sqlite3.so` / `libe_sqlite3.dylib`），解压或移动时请保持同目录存放。

---

### 退出码规范

| 退出码 | 含义 |
| :--- | :--- |
| `0` | 操作成功，或 `verify` 审计全部达标（含 `Protected`、`Inherited`、`PartiallyProtected`） |
| `1` | 运行时错误、参数错误、证书库校验/验签失败，或 `apply`/`restore` 存在部分适配器失败 |
| `2` | `verify` 检测到至少一个目标处于 `Drifted`（漂移/未覆盖）状态 |
| `3` | 权限不足（例如未提权执行 `--scope system` 或 `--scope all` 的写操作，零写入退出） |

---

### 目标适配器 ID 列表（`--target <id>`）

| 类别 | 适配器 ID | 适用平台 | 模式 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| **OS** | `os-windows` | Windows | `Mutating` | `LocalMachine\Disallowed`（系统态）或 `CurrentUser\Disallowed`（用户态） |
| | `os-macos` | macOS | `Mutating` | System Admin Trust Settings (`deny`) |
| | `os-linux` | Linux | `Mutating` | `p11-kit` 黑名单（`.p11-kit` 含 `public-key-info`）或 Debian `ca-certificates.conf` |
| | `os-nixos` | Linux (NixOS) | `DeclarativeExport` | 输出托管 `.nix` 模块并由 `verify` 校验 `/etc/ssl/certs/ca-bundle.crt` |
| **Browser** | `browser-firefox` | 全部 | `Mutating` | 扫描 Firefox / LibreWolf / Zen Profile，写入带 `key4.db` HMAC 签名的 `cert9.db` 拒绝项 |
| | `browser-chromium` | 全部 | `VerifyOnly` / `Mutating` | Win/macOS 个人机默认 `VerifyOnly(Inherited)`（`--force-browser-policy` 可强写）；Linux 系统态写独立策略 JSON |
| | `browser-safari` | macOS | `VerifyOnly` | 继承 macOS Admin Trust Settings |
| | `browser-linux-nss` | Linux | `Mutating` | 用户共享 NSS 数据库 `~/.pki/nssdb`（覆盖用户态 Chromium / Evolution / LibreOffice 等） |
| **Runtime** | `runtime-jvm` | 全部 | `Mutating` | 系统与多版本管理工具下的 JDK/JRE `cacerts`（自动归档原 DER 支持导回） |
| | `runtime-python` | 全部 | `Mutating` | 配置 `REQUESTS_CA_BUNDLE` 与 `PIP_CERT` 指向托管干净 `ca-bundle.pem` |
| | `runtime-nodejs` | 全部 | `Mutating` | 配置 `NODE_OPTIONS`（`--use-openssl-ca`）+ `SSL_CERT_FILE` |
| | `runtime-deno` | 全部 | `Mutating` | 配置 `DENO_TLS_CA_STORE=system` |
| | `runtime-bun` | 全部 | `VerifyOnly` | 如实报告 `Unsupported`（内置编译期 Mozilla CA 根库） |
| | `runtime-dotnet` | 全部 | `VerifyOnly` | 审计 OS 信任库继承状态 |
| | `runtime-go` | 全部 | `VerifyOnly` | 审计 OS 信任库继承状态 |
| | `runtime-haskell` | 全部 | `VerifyOnly` | 审计 OS / OpenSSL 信任库继承状态 |
| | `runtime-zig` | 全部 | `VerifyOnly` | Linux 审计系统 bundle；Windows/macOS 如实报告 `Unsupported` |
| | `runtime-rust-native` | 全部 | `VerifyOnly` | 审计动态 `native-tls` / `rustls-platform-verifier`（静态 `webpki-roots` 除外） |
| | `runtime-cpp-native` | 全部 | `VerifyOnly` | 审计动态 SChannel / SecureTransport / 系统 OpenSSL（静态链接除外） |
| **App** | `app-thunderbird` | 全部 | `Mutating` | 扫描 Thunderbird Profile，复用 `NssEngine` 写入带签名拒绝项 |
| | `app-git` | 全部 | `Mutating` / `VerifyOnly` | Windows 配置 `http.sslBackend=schannel` 并校验 Windows `Disallowed`；Unix 为 `VerifyOnly` |
| | `app-msys2` | Windows | `Mutating` | 操作 MSYS2 根目录及 MinGW 子系统（`ucrt64`/`mingw64`/`clang64` 等）`p11-kit` 黑名单并执行 `update-ca-trust` |
| | `app-docker-host` | Linux | `VerifyOnly` | 仅审计宿主机拉取镜像所依赖的 OS 信任库（不介入容器镜像内部） |
| | `app-flatpak-host` | Linux | `VerifyOnly` | 仅审计宿主机侧（不穿透 Flatpak 只读沙箱 runtime） |
| | `app-jetbrains` | 全部 | `Mutating` | 扫描 JetBrains IDE / Toolbox 与 Android Studio 的 `jbr/lib/security/cacerts` |

---

### 配置文件与数据目录路径

| 平台 | 作用域 | 配置文件（`config.json`） | 状态 / 基线 / 目录 / Bundle 数据目录 |
| :--- | :--- | :--- | :--- |
| **Windows** | `system` / `all` | `%ProgramData%\RevokeCNCerts\config.json` | `%ProgramData%\RevokeCNCerts\` |
| | `user` | `%LOCALAPPDATA%\RevokeCNCerts\config.json` | `%LOCALAPPDATA%\RevokeCNCerts\` |
| **Linux / macOS** | `system` / `all` | `/etc/revokecncerts/config.json` | `/var/lib/revokecncerts/` |
| | `user` | `~/.config/revokecncerts/config.json`（支持 `XDG_CONFIG_HOME` 与 `SUDO_USER`） | `~/.local/share/revokecncerts/`（支持 `XDG_DATA_HOME` 与 `SUDO_USER`） |

**目录查找优先级**：`--catalog <path>` ＞ `config.json` 中的 `catalog_path` ＞ 自动在「系统数据目录 / 用户数据目录 / 程序同级 `catalog/` 目录」中选取校验通过且 `serial` 最高的一份。

`config.json` 示例：

```json
{
  "catalog_url": "https://github.com/al0rid4l/RevokeCNCerts/releases/download/catalog-latest/",
  "catalog_path": null,
  "catalog_public_key_pem": null,
  "verify_signature": true,
  "policy": {
    "preset": "balanced",
    "include_hk_mo": false,
    "include_local_ca": false,
    "include_global_malicious": true,
    "code_signing": "intrusive",
    "include_expired": false
  },
  "allowlist": {
    "sha256": [],
    "orgs": []
  },
  "disabled_adapters": [],
  "proxy": null,
  "force_browser_policy": false
}
```

---

## `tools/` 单文件证书目录维护工具（.NET 11 File-Based Apps）

`tools/` 目录下提供了纯 C# 实现的 [.NET 11 File-Based C# Apps](https://learn.microsoft.com/en-us/dotnet/core/sdk/file-based-apps)，**仅需安装 .NET 11 SDK**（零 Python、零外部 `openssl` CLI 依赖，全部 X.509 ASN.1 解析、SPKI 计算、ZIP 归档与 ECDSA P-256 签名均由 .NET BCL 进程内完成）。

在 Linux / macOS 上添加了 `chmod +x` 后也可直接通过 shebang（`./tools/BuildCatalog.cs`）执行。

### 1. 生成 ECDSA P-256 签名密钥对（`tools/GenerateSigningKey.cs`）

```bash
dotnet tools/GenerateSigningKey.cs -- \
  --private-out ./signing-private.pem \
  --public-out  ./signing-public.pem
```

| 参数 | 必填 | 说明 |
| :--- | :--- | :--- |
| `--private-out <path>` | 是 | 输出 PKCS#8 格式的 ECDSA P-256 私钥 PEM 文件（务必离线妥善保管） |
| `--public-out <path>` | 是 | 输出 SubjectPublicKeyInfo 格式的公钥 PEM 文件（用于写入自建源 `config.json` 的 `catalog_public_key_pem` 或注册到官方公钥表） |
| `-h`, `--help` | 否 | 显示帮助信息 |

### 2. 从 Mozilla CCADB PEM CSV 构建签名目录（`tools/BuildCatalog.cs`）

先下载 Mozilla 官方 CCADB PEM CSV 报告（`--ccadb-csv` 支持重复传入）：
- 活跃受信任根证书：`https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV`
- 已移除/历史恶意根证书：`https://ccadb.my.salesforce-sites.com/mozilla/RemovedCACertificateReportPEMCSV`
- 已披露中间与交叉签名 CA：`https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV`

然后运行 `BuildCatalog.cs`（自动通过 `#:project` 复用 `RevokeCNCerts.Core` 并通过 `#:include` 引入 `tools/CcadbRules.cs`）：

```bash
dotnet tools/BuildCatalog.cs -- \
  --ccadb-csv ./included-roots.csv \
  --ccadb-csv ./removed-roots.csv \
  --ccadb-csv ./intermediates.csv \
  --serial 1 \
  --version 2026.12.09 \
  --key-id official-2026-primary \
  --signing-key ./signing-private.pem \
  --output ./catalog
```

| 参数 | 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `--ccadb-csv <csv>` | 与 `--manual-entries` 二选一或同时提供 | 无 | Mozilla CCADB `AllCertificateRecordsCSVFormatv2` CSV 文件路径 |
| `--manual-entries <json>` | 同上 | 无 | 手工补充条目 JSON 文件路径（用于补充 `local_ca`、`org_tls`、Windows `code_signing` 等 CCADB 未收录证书；`pem_file` 相对该 JSON 所在目录解析且严格禁止路径穿越） |
| `--base-roots <pem>` | 否 | 从 CCADB 自动筛选 | 显式提供 `base-roots.pem` 底稿（未提供时自动从 CCADB 筛选 `Mozilla Status=Included`、`Trust Bits` 含 `Websites`、未吊销且未过期的自签名根证书） |
| `--serial <n>` | 是 | 无 | 单调递增的正整数目录版本号（用于防降级校验） |
| `--version <ver>` | 否 | 当前 UTC 日期 `yyyy.MM.dd` | 写入 `release-manifest.json` 的人类可读版本字符串 |
| `--key-id <id>` | 否 | `official-2026-primary` | 写入 `release-manifest.json` 的签名公钥标识 |
| `--signing-key <pem>` | 否 | 无（不签名） | ECDSA P-256 私钥 PEM 文件路径，用于生成 `release-manifest.json.sig` |
| `--output <dir>` | 是 | 无 | 输出目录路径（会清理旧 `certs/*.pem` 并在结束前自动调用 `CatalogLoader.LoadAndVerify` 自检） |
| `-h`, `--help` | 否 | — | 显示帮助信息 |

**输出产物**：`index.json`、`base-roots.pem`、`certs/<sha256>.pem`、`checksums.sha256`、确定性归档 `catalog.zip`、`release-manifest.json`（含 `files_sha256["catalog.zip"]`）与 `release-manifest.json.sig`。向 GitHub Releases 发布目录时，只需上传扁平的三件套：`release-manifest.json`、`release-manifest.json.sig` 与 `catalog.zip`。

**仅编译检查单文件工具（零警告校验）**：

```bash
dotnet build -c Release tools/GenerateSigningKey.cs
dotnet build -c Release tools/BuildCatalog.cs
```

---

## 贡献者指南（Contributing）

欢迎提交 Issue 与 Pull Request！动手前请先阅读仓库基线文档：

- 领域词汇表：[GLOSSARY.md](GLOSSARY.md)
- 架构决策记录：`docs/adr/0001..0005`
- 需求与设计规格：[docs/superpowers/specs/2026-12-08-revokecncerts-design.md](docs/superpowers/specs/2026-12-08-revokecncerts-design.md)
- 代码风格约定：[docs/Style-Conventions.md](docs/Style-Conventions.md)

### 环境要求与技术栈

- **.NET 11 SDK**（C# 15）
- 核心库：`RestFetch.Core`（替代 `HttpClient`）、`ZString`（替代 `StringBuilder`）、`Microsoft.Data.Sqlite`、`XenoAtom.CommandLine`、`XenoAtom.Terminal.UI`、`xunit.v3`
- 所有 NuGet 包版本统一在 `Directory.Packages.props` 中央声明，**严禁**在单个 `.csproj` 中硬编码包版本。
- Release 构建开启 `TreatWarningsAsErrors=true` 与 `CodeAnalysisTreatWarningsAsErrors=true`，**严禁**添加 `#pragma warning disable` 压制警告。

### 架构分层与硬约束

依赖必须严格保持单向无环：

```text
RevokeCNCerts.Core  <──  RevokeCNCerts.Engines  <──  RevokeCNCerts.Adapters  <──  RevokeCNCerts.Cli
```

| 子项目 | 职责 |
| :--- | :--- |
| `src/RevokeCNCerts.Core` | 域模型、外置目录加载与验签、`CatalogUpdater`、策略筛选、期望状态对账、归属账本、基线备份协调器、`ITargetAdapter` 契约 |
| `src/RevokeCNCerts.Engines` | 7 大底层可复用引擎（Windows / macOS / Linux PKI / CaBundle / NSS / JVM `cacerts` / Declarative + EnvVars + Schedule + `.NET 11 ProcessRunner`） |
| `src/RevokeCNCerts.Adapters` | 四大类 25 个目标薄适配器与静态 `AdapterRegistry`（零反射扫描） |
| `src/RevokeCNCerts.Cli` | Pure DI 静态组合根、CLI 命令解析、交互式 TUI 向导、`RestFetchCatalogHttpClient` |
| `src/RevokeCNCerts.Tests` | `xunit.v3`（Microsoft.Testing.Platform）跨平台单元与集成测试套件 |
| `src/Benchmark` | `BenchmarkDotNet` 性能基准工程 |

编码铁律：
- 保持 `PublishAot=true`、`TrimMode=full`、`JsonSerializerIsReflectionEnabledByDefault=false`、`InvariantGlobalization=true`，**零 IL2xxx / IL3xxx 警告**；
- 平台分支使用 `OperatingSystem.IsWindows()` / `IsLinux()` / `IsMacOS()` 与 `[SupportedOSPlatform]`，禁止 `#if WINDOWS` / `#if LINUX` 宏；
- 禁止在 C# 源码中硬编码任何证书或指纹列表；
- 严禁依赖安装真实中国大陆商业软件进行测试，所有证书测试均使用 `EphemeralCertFactory` 动态签发临时自签名证书并自动清理。

---

### 各子项目构建、打包、发布与测试命令

#### 1. 还原依赖与更新 NuGet 锁文件

```bash
# 全解决方案锁定模式还原
dotnet restore --locked-mode -p:Configuration=Release

# 修改 Directory.Packages.props 或增删依赖后，强制刷新全部项目的 packages.lock.json
dotnet restore --use-lock-file --force-evaluate -p:Configuration=Release
```

#### 2. `RevokeCNCerts.Core`

```bash
# Debug / Release 构建
dotnet build -c Debug src/RevokeCNCerts.Core/RevokeCNCerts.Core.csproj
dotnet build -c Release src/RevokeCNCerts.Core/RevokeCNCerts.Core.csproj

# 打包 NuGet (.nupkg + .snupkg)
dotnet pack -c Release src/RevokeCNCerts.Core/RevokeCNCerts.Core.csproj
```

#### 3. `RevokeCNCerts.Engines`

```bash
dotnet build -c Debug src/RevokeCNCerts.Engines/RevokeCNCerts.Engines.csproj
dotnet build -c Release src/RevokeCNCerts.Engines/RevokeCNCerts.Engines.csproj
dotnet pack -c Release src/RevokeCNCerts.Engines/RevokeCNCerts.Engines.csproj
```

#### 4. `RevokeCNCerts.Adapters`

```bash
dotnet build -c Debug src/RevokeCNCerts.Adapters/RevokeCNCerts.Adapters.csproj
dotnet build -c Release src/RevokeCNCerts.Adapters/RevokeCNCerts.Adapters.csproj
dotnet pack -c Release src/RevokeCNCerts.Adapters/RevokeCNCerts.Adapters.csproj
```

#### 5. `RevokeCNCerts.Cli`（开发运行 / NativeAOT 发布 / `dotnet tool` 多 RID 打包）

> Linux 上执行 NativeAOT 发布或打包需预装 `clang` 与 `zlib1g-dev`（例如 `sudo apt-get install -y clang zlib1g-dev`）。

```bash
# Debug / Release 编译
dotnet build -c Debug src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj
dotnet build -c Release src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj

# 本地直接运行 CLI
dotnet run --project src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj -- verify

# 发布当前平台的全裁剪 NativeAOT 独立原生二进制（替换为 win-x64 / linux-x64 / linux-arm64 / osx-arm64）
dotnet publish src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj -c Release -r win-x64

# 打包 dotnet tool（产出 RID 无关指针包 + 当前平台 NativeAOT 工具包）
dotnet pack -c Release -p:RestoreLockedMode=false -o ./artifacts/nupkgs src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj

# 打包指定 RID 或便携 any 回退包
dotnet pack -c Release -p:RestoreLockedMode=false -r win-x64 -o ./artifacts/nupkgs src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj
dotnet pack -c Release -p:RestoreLockedMode=false -r any -o ./artifacts/nupkgs src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj
```

#### 6. `RevokeCNCerts.Tests`（运行测试）

本项目通过 `global.json` 使用 **Microsoft.Testing.Platform**（`xunit.v3`），请使用 `--project` 形式运行测试：

```bash
# 运行完整 Release 测试套件（推荐提交前必跑，零警告校验）
dotnet test --project src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj -c Release

# 运行 Debug 测试套件
dotnet test --project src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj -c Debug

# 按测试类或方法名过滤运行（Microsoft.Testing.Platform 参数置于 -- 之后）
dotnet test --project src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj -c Release -- --filter-class "*CatalogUpdaterTests*"
dotnet test --project src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj -c Release -- --filter-method "*Allowlist*"
```

#### 7. `Benchmark`（性能基准）

```bash
dotnet build -c Release src/Benchmark/Benchmark.csproj
dotnet run -c Release --project src/Benchmark/Benchmark.csproj
```

#### 8. 便捷 CI 构建脚本与检视源生成文件

```bash
# Windows PowerShell
./build.ps1 -z -c src/RevokeCNCerts.Core/RevokeCNCerts.Core.csproj

# Linux / macOS Bash
bash ./build.sh -z 1 -c src/RevokeCNCerts.Core/RevokeCNCerts.Core.csproj

# 导出并查看 Source Generator（System.Text.Json / RestFetch）生成代码（输出到 GeneratedFiles/）
dotnet build -c Release -p:EmitCompilerGeneratedFiles=true src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj
```

---

### 提交与 PR 规范

1. **小粒度提交**：每次提交聚焦单一职责，业务逻辑变更建议控制在 **250–350 行**（严禁超过 500 行，不含锁文件、测试数据与生成文件）。
2. **Conventional Commits**：使用清晰的提交信息前缀（如 `feat(cli): ...`、`fix(nss): ...`、`refactor(engines): ...`、`docs(readme): ...`、`ci(release): ...`）。
3. **提 PR 前本地必检清单**：
   - `dotnet test --project src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj -c Release` 全绿且 0 警告；
   - `dotnet publish src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj -c Release -r <当前RID>` 0 IL2xxx / IL3xxx 警告；
   - `dotnet build -c Release tools/GenerateSigningKey.cs` 与 `dotnet build -c Release tools/BuildCatalog.cs` 0 警告。

---

## 许可证

本项目基于 [LICENSE](LICENSE) 开源。
