# RevokeCNCerts 实现复盘与踩坑记录（Lessons Learned）

> 日期：2026-12-10
> 适用范围：Phase 1 – Phase 4 核心引擎、平台与软件适配器、`.NET 11` File-Based 目录工具链、以及 GitHub Actions CI/CD 流水线。
> 所有条目均来自实际编码、真实环境（Windows 11、Debian 12、NixOS、macOS 15 CI）测试与实测排障记录。

---

## 目录

1. [浏览器与 NSS 底层密码学（`cert9.db` / `key4.db`）](#1-浏览器与-nss-底层密码学cert9db--key4db)
2. [操作系统与语言运行时信任库反直觉行为](#2-操作系统与语言运行时信任库反直觉行为)
3. [桌面/开发工具适配器与跨平台路径陷阱](#3-桌面开发工具适配器与跨平台路径陷阱)
4. [证书目录（Catalog）、CCADB 数据源与 GitHub Releases 分发](#4-证书目录catalogccadb-数据源与-github-releases-分发)
5. [`.NET 11`、NativeAOT、NuGet 锁文件与 GitHub Actions CI/CD](#5-net-11nativeaotnuget-锁文件与-github-actions-cicd)

---

## 1. 浏览器与 NSS 底层密码学（`cert9.db` / `key4.db`）

### 1.1 未签名的 `CKO_NSS_TRUST` 行会被 Firefox 静默忽略（`CKR_SIGNATURE_INVALID`）
- **现象**：早期如果只向 `cert9.db` 的 `nssTrust` 表写入 `CKO_NSS_TRUST` 吊销记录而不附带 HMAC 签名，SQLite 查询看起来记录存在，但 Firefox / `certutil` 读取时会因签名校验失败（`CKR_SIGNATURE_INVALID`）静默丢弃该吊销记录，造成致命的“虚假安全感”。
- **根因**：NSS SQLite 存储（`sql:` 格式）通过 `key4.db` 中保存的对称主密钥（`password-check` / `metaData`）对每条 `nssTrust` 记录计算 `PBMAC1`（HMAC-SHA256）认证标签并写入 `nssPrivate` / 对应签名槽位，以防止外部进程任意篡改信任属性。
- **解法**：
  - 在 `src/RevokeCNCerts.Engines/Nss/NssKey4Reader.cs` 与 `NssEngine.cs` 中完整实现了纯托管的 `key4.db` 解包、`metaData` 密码验证和 `PBMAC1` 信任记录签名写入，并在真实 Debian 12 上用原生 `certutil -L -d sql:<profile>` 实测确认写入的吊销证书被正确识别为 `p,p,p`（explicit distrust）。

### 1.2 旧版 Firefox / Thunderbird Profile 仍使用 3DES-CBC 加密 `key4.db`
- **现象**：部分从早期版本沿用至今的 Firefox / Thunderbird 配置文件，其 `key4.db` 的 PKCS#5/PKCS#12 PBE 算法 OID 为 `1.2.840.113549.1.12.5.1.3` 或 `1.2.840.113549.1.12.1.3`（3DES-CBC），而现代加密库或受限平台策略下容易踩到兼容性与裁剪问题。
- **根因**：旧版 NSS 默认使用 3DES-CBC 保护无主密码（空密码 `""`）的 `password-check` 与私钥材料，即便用户升级了浏览器，历史 `key4.db` 元数据算法也不会自动重加密。
- **解法**：
  - 在 `src/RevokeCNCerts.Engines/Nss/TripleDesCbcDecryptor.cs` 中实现了纯托管、零外部依赖、符合 FIPS 46-3 规范的 3DES-CBC 解密器，直接嵌入 AOT 编译产物，在 Windows / Linux / macOS NativeAOT 下均通过单元测试与实机验证。

### 1.3 主密码锁定与运行中进程导致 SQLite 锁竞争或损坏
- **现象**：
  1. 当用户的 Firefox / Thunderbird 设置了 Primary Password（主密码）时，工具无法用空密码解开 `key4.db` 计算有效签名；
  2. 当浏览器正在运行时直接写 `cert9.db`，可能遭遇 SQLite 锁冲突或与浏览器内存缓存不同步。
- **解法**：
  - 通过 `NssKey4Reader` 验证空密码解密失败即明确判定为主密码锁定，拒绝写入并如实报告 `Unsupported(PrimaryPasswordLocked)`（绝不伪报 `Protected`）；
  - 通过 `NssProfileLockChecker` 检测 `parent.lock` / `.parentlock` / `lock` 锁文件与活跃句柄，检测到运行中实例时拒绝写入并提示用户关闭浏览器后重试。

### 1.4 现代 NSS 3.98+（Firefox 130+ / Ubuntu 24.04）PKCS#11 v3.2 `CKO_TRUST` 优先级与有符号行 ID 陷阱
- **现象**：在 CI 中接入真实 Ubuntu 24.04 `libnss3-tools`（`certutil`）与真实 Firefox 161.0 端到端测试后，连续暴露三个仅靠自研解析器测不出来的底层差异：
  1. `certutil` 写入 `nssPublic.id` 时使用 `sqlite3_bind_int` 随机 32 位有符号整数（约 50% 概率在 SQLite 中为负数），若转换为无符号 `uint` 再转 `long` 去执行 `WHERE id = $id`，会命中 0 行；
  2. NSS 3.98+（PKCS#11 v3.2）优先读取标准 `CKO_TRUST`（`a0 = 0x0000000B`，列 `a62c`/`a62d`/`a62e`/`a62f`/`a635`/`a8c`，拒绝值 `0x00000003`），仅在查无此对象时回退到旧版 `CKO_NSS_TRUST`（`0xCE534353`）。若目标证书此前已有 `CKO_TRUST` 信任记录，只写 `CKO_NSS_TRUST` 会被完全遮蔽；
  3. 新版 `CKO_TRUST` 的 `a8c`（`CKA_NAME_HASH_ALGORITHM`）默认采用 `CKM_SHA256`（`0x00000250`）搭配 32 字节 SHA-256 `a635`；还原快照时若恢复了 `a8c = CKM_SHA256` 却写入 20 字节 SHA-1，NSS 会因摘要不匹配而将信任退化为 `,,`。
- **解法**：
  - 在 `NssEngine.cs` 中保留 SQLite 原始有符号 `long` 行 ID 执行 `WHERE id = $id`（仅在构造 `sig_cert_<hex>` 与 PBMAC1 MAC 时取 32 位无符号位模式 `unchecked((uint)rowId)`）；
  - 启动时通过 `PRAGMA table_info(nssPublic)` 探测 `a62c` 列，双模完整支持现代 `CKO_TRUST` 与传统 `CKO_NSS_TRUST` 的读写、6/7 字段 PBMAC1 签名与快照还原，并严格对齐 `CKM_SHA256` ↔ 32 字节 SHA-256 与 `CKM_SHA_1` ↔ 20 字节 SHA-1；
  - 将真实 `certutil` 集成测试与真实无头 Firefox 161.0 环回 HTTPS 拒绝测试固化进 `.github/workflows/cli.yml`（`linux-x64`），每次推送自动复现验证。

---

## 2. 操作系统与语言运行时信任库反直觉行为

### 2.1 Node.js `--use-system-ca` 只“追加”不“移除”内置 Mozilla CA（实测陷阱）
- **现象**：原设计曾预期 Node.js 22+ 可以通过 `NODE_OPTIONS=--use-system-ca` 直接继承操作系统信任库并自动生效 OS 侧的 `Disallowed` 策略。但在本机实测 `Node v26.13.1` 时发现：即使在 Windows `LocalMachine\Disallowed` 中拉黑了目标 CA，带上 `--use-system-ca` 的 Node.js 依然信任该 CA。
- **根因**：Node.js 的 `--use-system-ca` 语义是将操作系统根证书**并集追加**到编译内置的 Mozilla CA 列表上，既不会移除内置列表中的目标 CA，也不会消费操作系统自带的负面吊销存储（`Disallowed`）。
- **解法**：
  - 修改 `src/RevokeCNCerts.Adapters/Runtimes/NodeJsAdapter.cs`：改为托管 `NODE_OPTIONS` 中的 `--use-openssl-ca` 并同步指向托管 CA Bundle 的 `SSL_CERT_FILE`；
  - 写入前自动剥离 `NODE_OPTIONS` 中会覆盖或干扰行为的旧 `--use-system-ca` / `--use-bundled-ca` 参数，并在 `Verify` 时将其标为 `Drifted`。

### 2.2 Zig 在 Windows 下忽略 `Disallowed` 存储，且 Bun 编译内置根不可安全吊销
- **现象**：早期原以为系统语言运行时（如 Zig、Bun）在 Windows/macOS 上会自动尊重系统吊销策略。源码审计后发现并非如此：
  - **Zig**：标准库 `std.crypto.Certificate.Bundle.rescanWindows` 仅枚举 Windows `ROOT` 存储区，完全不查询 `Disallowed`（也未走 CryptoAPI `CertGetCertificateChain` 校验）；
  - **Bun**：静态编译内置 Mozilla 根证书，缺少非破坏性的独立吊销机制。
- **解法**：
  - 遵循“绝不制造虚假安全感”铁律：`OsTrustInheritanceChecker.cs` 对 Windows/macOS 下的 Zig 以及全平台的 `BunAdapter.cs` 均如实报告 `Unsupported`（附带清晰的工程原因说明），仅在 Linux 上当 Zig 实际读取系统 `ca-bundle.crt` 时按系统包状态报告审计结果。

### 2.3 Windows 洁净系统 `LocalMachine\Root` 懒加载导致不能直接导出 CA Bundle
- **现象**：在刚装好的 Windows 10/11 机器上，`LocalMachine\Root` 中往往只有十余张根证书——微软依赖 `authroot.stl` 与 Windows Update 按需联网延迟下载其余可信根。如果通过导出 `LocalMachine\Root` 来生成 `ca-bundle.pem`，会导致 Python / Node.js / Deno 访问正常 HTTPS 站点大量报 `CERT_UNTRUSTED`。
- **解法**：
  - 确立 [ADR 0002](adr/0002-offline-base-roots-for-ca-bundle.md)：随证书目录附带经 ECDSA P-256 签名校验的 Mozilla NSS 全量根证书基线 `catalog/base-roots.pem`，`CaBundleEngine` 在 Windows/macOS 上采用**纯离线减法模型**（`base-roots.pem` 减去目标集合），彻底消除冷启动断网与残缺根列表风险。

### 2.4 JVM `cacerts`（JKS 二进制格式）的编码、完整性校验与 Allowlist 还原
- **现象与难点**：
  1. 为了保持 NativeAOT 单文件且不强依赖外部 `keytool` 进程，`JksKeyStore.cs` 需要原生读写 JKS v2 二进制格式，但 JKS 字符串使用 **Java Modified UTF-8**（而非标准 UTF-8），末尾还附带覆盖全文件前缀加上固定盐 `"Mighty Aphrodite"` 的 SHA-1 完整性摘要；
  2. 用户的 `cacerts` 中可能混有自定义 `PrivateKeyEntry`（tag = `1`）与可信证书（tag = `2`），不可误删私钥项；
  3. 当用户后续把某个 CA 加入 `allowlist` 或执行 `restore` 时，必须把当初移除的原始根证书无损恢复回去，而不能破坏非本工具删除的条目；
  4. Linux 上 `/usr/bin/java` 往往经过多级 `update-alternatives` 符号链接，需解析到真实 `JAVA_HOME/lib/security/cacerts`。
- **解法**：
  - `src/RevokeCNCerts.Engines/Jvm/JksKeyStore.cs` 完整实现 Modified UTF-8 编解码、`PrivateKeyEntry` 原字节透传保留、SHA-1 摘要校验与原子写回；
  - `JvmCacertsEngine.cs` 在删除任何根证书前先将其原始 DER 字节（Base64）与原始 alias 归档到 `OwnedLedger`（`state.json`），后续 allowlist 放行或 `restore` 时精确按原 DER/alias 重新导入。

### 2.5 Windows 注册表 `REG_EXPAND_SZ` 类型退化与环境变量广播失效
- **现象**：在 Windows 上直接调用 .NET `Environment.SetEnvironmentVariable` 或简单写 `REG_SZ` 时，会把原本包含 `%SystemRoot%` / `%USERPROFILE%` 的 `REG_EXPAND_SZ` 值覆盖为纯字符串 `REG_SZ`，导致依赖环境变量展开的进程路径失效；同时如果仅修改注册表不广播 `WM_SETTINGCHANGE`，新打开的 Explorer / 终端进程无法及时感知变化。
- **解法**：
  - 在 `src/RevokeCNCerts.Engines/EnvVars/WindowsEnvironmentStore.cs` 中显式保留原值的 `RegistryValueKind.ExpandString` 类型，并通过 `[LibraryImport("user32.dll")]` 调用 `SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, ..., "Environment", ...)` 通知桌面会话刷新（零反射、AOT 兼容）。

### 2.6 Linux / macOS 下 `sudo` 写用户目录遗留 `root:root` 属主
- **现象**：用户执行 `sudo revokecncerts apply --scope all` 时，如果直接把 `Environment.GetFolderPath(UserProfile)` 当作用户主目录，不仅会写到 `/root` 下，即便改写到了 `/home/<user>`，新建的 `config.json`、`state.json`、shell profile 或 `ca-bundle.pem` 也会变成 `root:root`，导致用户后续无 `sudo` 运行 CLI 时报 `UnauthorizedAccessException`。
- **解法**：
  - `PathLayout.cs` 检测 `SUDO_USER` 并解析其真实主目录；
  - `IFileOwnershipRestorer` 在 Linux/macOS 下使用 `[LibraryImport]` P/Invoke 调用 `chown`（按 `SUDO_UID` / `SUDO_GID`）将写入用户目录的每个文件与父目录属主还原为真实用户。

---

## 3. 桌面/开发工具适配器与跨平台路径陷阱

### 3.1 MSYS2 `trust-extract-compat` 是空桩脚本、`bash -lc` 副作用与多 MinGW 子系统
- **现象**：实机检查 `C:\Devtools\Msys2` 时发现三个与文档直觉完全不同的事实：
  1. `/usr/libexec/p11-kit/trust-extract-compat` 是上游打包残留的未定制空桩脚本，直接调用不会刷新任何 CA Bundle；真正生效的是 `/usr/bin/update-ca-trust`；
  2. 使用登录 shell `bash.exe -lc "update-ca-trust"` 会加载用户的 `.bash_profile` / `.bashrc`，不仅慢，还可能触发交互式脚本、输出污染或非零退出码；
  3. MSYS2 下的 MinGW 子系统（`ucrt64`、`mingw64`、`clang64`、`mingw32`、`clangarm64`）各自维护独立的 `etc/pki/ca-trust/` / `ssl/certs/` 布局，只处理根目录会遗漏子系统工具链。
- **解法**：
  - `src/RevokeCNCerts.Adapters/Apps/Msys2Adapter.cs` 改为非登录调用 `bash.exe -c "PATH=/usr/bin:/bin /usr/bin/update-ca-trust"`；
  - `Msys2InstallationLocator.cs` 枚举并覆盖所有已安装的 MinGW 子系统；
  - 当外部调用抛出 `Win32Exception`（如 `bash.exe` 缺失/被杀软拦截）时回滚本次写入的 `.p11-kit` 文件，并在 `Verify` 时检测被外部破坏或置空的 `tls-ca-bundle.pem` 以便下次 `sync` 自愈。

### 3.2 Git for Windows：`--global` 遮蔽 `--system` 与 `GIT_SSL_BACKEND` 覆盖
- **现象**：在 `TargetScope.All` 模式下，如果先写 `git-windows-system` 再写 `git-windows-user`，且用户原有的 `~/.gitconfig` 里显式配了 `http.sslBackend = openssl`，则系统级写入后的即时生效校验会因为 `--global` 遮蔽 `--system` 而报错；此外，如果进程环境中设置了 `GIT_SSL_BACKEND=openssl`，即便两层配置都是 `schannel`，实际 Git 仍会走 OpenSSL。
- **解法**：
  - 在 `src/RevokeCNCerts.Adapters/Apps/GitAdapter.cs` 中：
    - `Detect(TargetScope.All)` 固定先返回 `git-windows-user` 再返回 `git-windows-system`，避免遮蔽冲突；
    - 仅执行 `--scope system` 但被 `--global openssl` 遮蔽时显式报错拒绝，避免产生“已应用却未生效”的假象；
    - `Verify` 显式检查 `GIT_SSL_BACKEND` 环境变量，若覆盖为非 `schannel` 则标为 `Drifted`；
    - 通过在 `OwnedLedger` 中记录 `git:owned-schannel` 归档标记区分“本工具写入的 `schannel`”与“用户原本就配好的 `schannel`”，确保 `restore` 绝不误删用户原有配置。

### 3.3 macOS `/var` → `/private/var` 符号链接导致路径比对失败
- **现象**：单元测试在 Windows 与 Linux 全绿，但推上 GitHub Actions `macos-15` 后，`JetBrainsAdapterTests` 失败：测试中用 `Path.GetTempPath()` 构造的预期路径以 `/var/folders/...` 开头，而适配器内部做过符号链接规范化（`ResolveCanonicalFilePath`）后返回 `/private/var/folders/...`。
- **根因**：macOS 上 `/var` 是指向 `/private/var` 的符号链接，.NET 的 `Path.GetTempPath()` 保留逻辑路径 `/var/...`，而 `FileInfo.ResolveLinkTarget` / `realpath` 解析为物理路径 `/private/var/...`。
- **解法**：
  - 统一对实际路径与测试预期路径做规范化解析后再比对，并在全平台 4-OS CI 矩阵中强制跑通验证。

### 3.4 Windows CryptoAPI 与 Linux 托管 `X500DistinguishedName` 解析差异
- **现象**：测试构造包含多值 RDN（`CN=Test + C=TW`）或含逗号的 Subject 证书时，Windows 与 Linux 出现相反的解析结果。
- **根因**：
  - Windows 底层委托给 CryptoAPI `CertStrToNameW`，会把 `+` 解析为多值 RDN，且用双引号 `"` 而非反斜杠 `\` 转义逗号；
  - Linux 下的 .NET 托管 `X500DistinguishedName` 字符串解析器把 `+` 当作普通字符处理，且遵循 RFC 2253 反斜杠转义；
  - 若业务代码靠正则去切分 `cert.Subject` 字符串来判断 `C=TW`，极易被特殊字符或跨平台格式差异绕过或误判。
- **解法**：
  - 在生产代码（`X509CertificateHelper.cs` 与 `tools/CcadbRules.cs`）中全部改为**直接用 `System.Formats.Asn1.AsnReader` 解析 DER 编码的 `SubjectName.RawData` RDN 序列**，按 OID `2.5.4.6` (`countryName`) 精确提取 `C` 属性值，彻底免疫 RFC 2253 转义与平台差异；
  - 在单元测试中直接用 `AsnWriter(AsnEncodingRules.DER)` 构造真实多值 RDN 字节，确保 Windows / Linux / macOS 行为完全一致。

---

## 4. 证书目录（Catalog）、CCADB 数据源与 GitHub Releases 分发

### 4.1 CCADB 过滤中的子串误匹配漏洞
- **现象**：初版 CCADB 分类规则在真实数据上冒出两个经典子串 bug：
  1. 过滤已吊销证书时写了类似 `"revoked" not in status.lower()`，结果把状态为 `"Not Revoked"` 的正常证书全部过滤掉了，导致生成的 `base-roots.pem` 为空；
  2. 机构名匹配使用了裸子串 `"epki"`，误将某无关 CA 的 `"EnterprisePKI"` 匹配进待拉黑列表。
- **解法**：
  - 在 `tools/CcadbRules.cs` 中彻底弃用宽泛子串判断：吊销状态改用精确枚举/集合比对；所有机构关键字全部改为 `\b...\b` 词边界正则，并补充 GDCA / BJCA 等官方完整英文注册名；
  - 同时强化 `C=TW` fail-closed 断言，在构建端（`BuildCatalog.cs`）与加载端（`CatalogLoader.cs`）双重拦截任何台湾地区证书。

### 4.2 GitHub Releases 扁平资产 URL 限制与 `catalog.zip` 单包分发
- **现象**：最初设想 `db update` 直接按相对路径拉取 `<baseUrl>/certs/<sha256>.pem`。但 GitHub Releases 的下载 URL 全部是扁平结构（`.../releases/download/<tag>/<filename>`），不支持子目录层级，逐个上传数百个散落 `.pem` 文件不仅会触发 404 或命名冲突，还会产生数百次 HTTP 请求。
- **解法**：
  - 引入确定性压缩包 `catalog.zip`（固定条目顺序与时间戳，确保可复现构建），并在经 ECDSA P-256 签名的 `release-manifest.json` 中通过 `archive` + `archive_sha256` 字段锁定其 SHA-256；
  - `CatalogUpdater.cs` 优先通过单次 HTTP 请求下载 `catalog.zip`（保留非 GitHub 自托管源的逐文件回退路径），在内存/暂存目录解压前严格校验 **ZipSlip 路径穿越** 与 **Zip-Bomb 上限**（总解压体积 ≤ 128 MiB、条目数 ≤ 20,000）。

### 4.3 `releases/latest/download/` 会被 CLI 发版覆盖
- **现象**：如果默认目录源指向 `releases/latest/download/`，每当发布新的 CLI 版本（如 `v0.1.0`）时，GitHub 会把 `latest` 指针切换到 CLI Release，导致所有客户端执行 `db update` 全部 404。
- **解法**：
  - 将目录发布彻底解耦到独立的滚动预发布 Tag `catalog-latest`（`gh release create/edit catalog-latest --latest=false`），并将 `CatalogUpdater.DefaultCatalogUrl` 固定指向 `https://github.com/al0rid4l/RevokeCNCerts/releases/download/catalog-latest/`；
  - 配合 `CatalogUpdater` 的 `remoteSerial < localSerial` 防降级检查，即便滚动更新也能保证单调递增与防回滚。

### 4.4 Mozilla CCADB 旧 CSV 端点 404 与 `v4` 去除 `PEM Info` 列
- **现象**：首次跑真实网络的 `catalog.yml` 演练时，Mozilla CCADB 旧的单一聚合端点 `AllCertificateRecordsCSVFormatv2` 直接返回 `404 Not Found`；切换到 `v4` 后又发现官方为了精简体积，已从总表中移除了 `PEM Info` 字段。
- **解法**：
  - 改造 `tools/BuildCatalog.cs` 支持可重复参数 `--ccadb-csv <path>`，在 `.github/workflows/catalog.yml` 中拉取 Mozilla 官方当前仍在维护的 3 份含 PEM 报表并联合摄取：
    1. `IncludedCACertificateReportPEMCSV`（当前受信根 CA，参与生成 `base-roots.pem` 与目标筛选）；
    2. `RemovedCACertificateReportPEMCSV`（历史移除根 CA，仅参与目标筛选，排除出 `base-roots.pem`）；
    3. `PublicAllIntermediateCertsWithPEMCSV`（全部公开中间 CA，参与 SPKI 关联与交叉签名筛选，排除出 `base-roots.pem`）。
  - 真实 CI 实跑验证成功产出 497 张真实证书（0 张 `C=TW`）、948 KB `catalog.zip`，且通过 NativeAOT `revokecncerts db check` 全链路校验。

### 4.5 从 Python + OpenSSL 迁移到 `.NET 11` File-Based C# Apps
- **现象**：早期 `tools/` 下使用 Python 脚本调用外部 `openssl` CLI 生成密钥与签名，带来了额外运行时依赖、跨平台 OpenSSL 路径差异，且 C# 侧的分类模型不得不在 Python 中重复写一遍。
- **坑与解法**：
  1. 迁移到 `.NET 11` File-Based C# Apps（`dotnet run tools/BuildCatalog.cs`）后，直接用 `#:project ../src/RevokeCNCerts.Core/RevokeCNCerts.Core.csproj` 复用核心模型与 `CatalogSignatureVerifier`，用 `#:include CcadbRules.cs` 拆分规则逻辑，并用 BCL `ECDsa.Create(ECCurve.NamedCurves.nistP256)` 彻底淘汰外部 `openssl` CLI；
  2. **踩坑 1（`CA1707` 警告变错误）**：仓库启用了 `TreatWarningsAsErrors=true`，File-Based App 会用文件名作为默认程序集名，如果文件命名带下划线（如 `build_catalog.cs`），会直接触发 `CA1707`（标识符不应包含下划线）编译失败 → 改为 PascalCase 文件名 `BuildCatalog.cs`、`GenerateSigningKey.cs`、`CcadbRules.cs`；
  3. **踩坑 2（继承仓库根目录 `Directory.Build.props`）**：仓库根目录启用了 `RestorePackagesWithLockFile=true` 与 `PublishAot=true`，导致单文件脚本运行时因缺少独立 lockfile 或尝试 AOT 链接而报错 → 在单文件头部通过 `#:property RestorePackagesWithLockFile=false`、`#:property RestoreLockedMode=false`、`#:property PublishAot=false` 显式覆写。

---

## 5. `.NET 11`、NativeAOT、NuGet 锁文件与 GitHub Actions CI/CD

### 5.1 浮动 `.NET 11.0.x` SDK 补丁版本触发 `NU1004` Lockfile 失配
- **现象**：本地开发机安装的是 `.NET 11.0.100`，而 GitHub Actions `actions/setup-dotnet` 拉到了最新的 `11.0.101`。因为 `Directory.Build.props` 在 `CI=true` 时无条件开启了 `RestoreLockedMode=true`，SDK 补丁升级隐式抬高了 `Microsoft.NET.ILLink.Tasks` / `Microsoft.DotNet.ILCompiler` 的包版本范围，导致 CI 直接报 `NU1004` 失败；另外 `src/Benchmark` 最初漏掉了 `packages.lock.json`。
- **解法**：
  - 将 `Directory.Build.props` 中的条件收紧为 `Condition="'$(CI)' == 'true' And '$(RestoreLockedMode)' == ''"`，允许 CI 工作流在预览版/浮动补丁 SDK 阶段显式传入 `RestoreLockedMode: 'false'`；
  - 补全 `src/Benchmark/packages.lock.json`，确保本地与 CI 一致。

### 5.2 Windows 专属 `Nuget.Config` 在 macOS APFS 上炸 `NU1301`（Linux 却静默通过）
- **现象**：仓库根目录的 `Nuget.Config`（注意大小写为 `Nuget.Config` 而非 `NuGet.Config`）里残留了一行指向 `C:\Program Files (x86)\Microsoft SDKs\NuGetPackages\` 的本地包源。Linux Runner 因为文件系统大小写敏感，根本没去读 `Nuget.Config` 所以绿了；而 macOS（APFS 默认大小写不敏感）读到了该文件，解析 Windows 盘符路径失败直接报 `NU1301`。
- **解法**：
  - 从 `Nuget.Config` 中彻底移除 Windows 本机绝对路径源，仅保留跨平台标准的 `nuget.org` 源。

### 5.3 NativeAOT 独立打包误删 `e_sqlite3` 原生动态库
- **现象**：`RevokeCNCerts.Cli` 启用 `PublishAot=true` 生成原生可执行文件，但 `Microsoft.Data.Sqlite`（经 `SQLitePCLRaw.bundle_e_sqlite3`）仍会在发布目录下生成同级原生库（Windows `e_sqlite3.dll`、Linux `libe_sqlite3.so`、macOS `libe_sqlite3.dylib`）。如果打包脚本只收集单一可执行文件而忽略同级原生库，运行时操作 `cert9.db` 会直接抛 `DllNotFoundException`。
- **解法**：
  - 在 `.github/workflows/release.yml` 中将整个 publish 输出目录打包进归档，仅剔除调试符号与文档文件（`*.pdb`、`*.dbg`、`*.xml`），完整保留 `e_sqlite3` 原生库，并输出 `SHA256SUMS.txt`。

### 5.4 `NuGet/login@v1` OIDC 跨 Job 作用域丢失与 `dry_run` 失败
- **现象**：迁移至 NuGet OIDC 可信发布时，最初仅在 `release` Job 中调用了一次 `NuGet/login@v1`，却试图在另一个独立 Job（`publish-cli`）中引用 `steps.login.outputs.NUGET_API_KEY`——在 GitHub Actions 中 `steps.*` 输出无法跨 Job 访问，导致推包时 API Key 为空；同时 `dry_run=true` 演练模式下无条件执行 `NuGet/login@v1` 会因测试分支/缺少 OIDC 绑定而失败。
- **解法**：
  - 在 `publish-cli` Job 中独立配置 `id-token: write` 权限并单独执行 `NuGet/login@v1`（仅在 `!dry_run` 时触发）；
  - 在 `release` Job 中为 `NuGet/login@v1` 补上 `if: ${{ inputs.dry_run != true }}` 守卫，同时确认彻底移除冗余的长期 `NUGET_TOKEN` Secret。

### 5.5 Windows Git Bash 路径转换与 `mktemp -d` 陷阱
- **现象**：CI 的跨平台冒烟测试在 Windows `shell: bash` 下连续踩了两个 MSYS2 路径转换坑：
  1. `openssl req ... -subj "/C=CN/..."` 被 Git Bash 自动把 `/C=CN/...` 转写成了 `C:/Program Files/Git/C=CN/...`；
  2. `mktemp -d` 返回 `/tmp/tmp.XXXXXX`，传给 Windows 原生 `.exe` / `.cmd`（如 `dotnet` 与打包后的 `revokecncerts.exe`）时无法识别 POSIX `/tmp` 路径。
- **解法**：
  - 调用涉及 `/`-prefix 参数的命令时显式注入 `MSYS_NO_PATHCONV=1`（同时将工具链本身迁移为纯 C# 后不再依赖 Git Bash 调 `openssl`）；
  - CI 临时目录统一改用当前工作目录下的相对路径 `./ci-smoke-tmp`（用完 `trap` 清理），在 Windows / Linux / macOS 三个平台上路径语义完全一致。

### 5.6 `.NET 11` 新 `Process` API 与 NativeAOT 裁剪陷阱
- **现象**：重构 `src/RevokeCNCerts.Engines/Process/ProcessRunner.cs` 升级到 `.NET 11` 新 `Process` API 时发现两个细节：
  1. 旧式 `StandardOutput.ReadToEndAsync()` + `StandardError.ReadToEndAsync()` + `WaitForExitAsync()` 模板代码冗长且容易在超时/取消边界上留存死锁或句柄泄漏；
  2. 显式赋值 `psi.UseShellExecute = false` 在 .NET 11 中属于多余设置，且保留不必要的 `UseShellExecute` 路径访问不利于 NativeAOT 裁剪。
- **解法**：
  - 采用 `.NET 11` 新增的 `Process.RunAndCaptureText(psi)`（或带取消/超时的等价调用）一次性安全捕获 stdout/stderr 与退出码；
  - 设置 `psi.InheritedHandles = []` 严格禁止子进程继承父进程无关句柄（避免持有文件锁或敏感句柄泄漏），并省略多余的 `UseShellExecute` 赋值。

### 5.7 `XenoAtom.CommandLine` 可变选项集合跨次调用污染与补全 Shell 命名
- **现象**：
  1. 编写 CLI 端到端单元测试时，发现连续两次通过同一个 `CommandApp` 解析包含重复选项（如 `--target` / `--allowlist-sha256`）的命令行时，第二次调用会带着第一次残留的列表项；
  2. 生成 PowerShell 补全脚本时误传了 `pwsh`，触发参数校验失败。
- **解法**：
  - 在 `src/RevokeCNCerts.Cli/Commands/CommandLineFactory.cs` 的回调内每次取出闭包捕获的 `List<string>` 后立即复制快照并调用 `.Clear()`，保证 CLI 解析器在多次调用与并发测试中保持无状态；
  - 对齐 `XenoAtom.CommandLine` `CompletionCommands` 约定，在 CLI 与 `README.md` 中统一使用 `bash`、`zsh`、`fish`、`powershell` 四种标准名称。

### 5.8 子项目 NuGet 包 README 遗留模板占位符
- **现象**：发布前检查 `.csproj` 打包配置时发现，`src/RevokeCNCerts.{Cli,Core,Engines,Adapters}/README.md` 仍保留着脚手架初期的 `# cs-cli-template` 占位内容，直接推上 NuGet.org 会展示错误文档。
- **解法**：
  - 将 `RevokeCNCerts.Cli.csproj` 的 `<PackageReadmeFile>` 直接指向仓库根 `README.md`（保证与 CLI 使用文档同源，不再重复维护）；
  - 为 `Core`、`Engines`、`Adapters` 三个类库子项目分别编写准确的职责说明与包内 `README.md`。

### 5.9 GitHub Actions 无 `actions/checkout` 的 Job 中调用 `gh release` 失败
- **现象**：首次打 `v0.1.0` Tag 触发 `release.yml` 时，`publish-github-release` Job 仅下载构建产物未检出代码仓库，导致 `gh release view` / `create` / `upload` 直接报 `failed to run git: fatal: not a git repository`。
- **解法**：
  - 在 `Upload Standalone Archives to GitHub Release` 步骤的 `env:` 中显式注入 `GH_REPO: ${{ github.repository }}`，无需多余 `actions/checkout` 即可稳定操作目标仓库的 GitHub Release。
