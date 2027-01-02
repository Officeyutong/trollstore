# TrollStore 3（iOS 26.x）技术剖析：CoreTrust K52 多签名链回指漏洞

> 作者：Officeyutong（产品化与动态验证）  
> 日期：2027-01-02  
> 适用版本：iOS 26.0 – 26.7.5（全部 build）  
> 修复版本：iOS 27.0 起（含 27.0.1、27.2、27.3）  
> 目标设备：iPhone 13 (iPhone14,5) / iOS 26.1 (23B85)，以及所有 iOS 26.x 设备  
> 产品版本：TrollStore 3.1.0（含 TrollStoreBootstrap 安装器）

---

## 0. TL;DR

我们在 iOS 26 的 CoreTrust 旧单趟 CMS 接口（内部称为 **K52**）中发现了一条完整的策略绕过链，并把它落地成了可用的 TrollStore 3：

1. **CoreTrust K52 在验证 CMS 签名之前就调用 `CMSBuildPath` 建链**；验签失败时只把错误写入 signer record 的 status 字段并返回 0，不会中止整个 CMS 解析。
2. `CMSParseSignerInfos` 的输出 signer record 容量为 1，且只有新 signer 的 digestType **严格大于** 已有记录时才替换（同强度先到先得）。
3. `X509ChainCheckPathWithOptions` 做最终锚点检查时，从链顶证书的 `back` 指针取待检查证书：
   `v26 = **(_QWORD **)(chain[1] + 8)`。
4. 通过构造三个 signer（A 有效、B 以链顶 T 为 leaf、C 以真实 Apple Root CA E 为 leaf 但签名无效），可以让最终锚点检查读到 `E`，通过 SKI 查 Apple root 表 + SPKI 相等放行，返回攻击者链的 `policyFlags = 0x100`。
5. 该利用依赖 **kext K52 的栈布局**：死掉的本地 chain 字段恰好位于 `X509_SP + 0x18`，而 AMFI 传入的 options（`byte16=1`、无 anchor key）走的 X509 分支不会写 `sp+0x18`。
6. **iOS 26.0 – 26.7.5 全部 20 个 build 均受影响**；**iOS 27.0 起修复**（AMFI 改用 `cmsBlobInit / cmsBlobVerify / cmsBlobVerifyPolicy` 三段式，并在策略趟按选中 signer 序号过滤，另有 `chainPolicyFlags & ~leafCertFlags` 检查）。

我们同时完成了 TrollStore 产品化：

- 原生 arm64 iOS 签名器 `ct261_sign.c`（ldid 签名 + 我们的 26.x CMS，保留 XML/DER entitlements）；
- 重建 `trollstorehelper`，用 `ct261_sign` 替换旧的 fastPathSign；
- 内置已签名 `ldid`，重签 `TrollStore.app`、`PersistenceHelper`、`trollstorehelper`；
- 重建 `TrollHelper/PersistenceHelper`（内嵌 root helper + 内置 `TrollStore.tar`）；
- 复刻 Pwnify 的 fat-slice 注入方案，用于不重签二进制路径下的直接安装验证（3.0.0 历史产物；AltStore/Sideloadly/Xcode 会重签所有 slice，因此不兼容）；
- 新增 `TrollStoreBootstrap` 安装器（3.1.0）：helper 以加头数据资源内嵌，使用公开 `hotd0g` 沙盒逃逸获取 mobile-owned 文件写权限，劫持 LaunchServices csstore 中 `com.apple.tips` 的 Alias 路径指向 `/private/var/mobile/Media/` 下的 exploit-signed 假 bundle，重启后以 System App 启动 helper；
- 版本号升至 **3.1.0**。

在 iPhone 13 iOS 26.1 VM 上，我们验证了完整链路：

- TrollStore 3.1.0 安装、启动、UI 正常，TXM 无 CodeSignature 错误；
- TrollStore 通过重建的 `trollstorehelper`（ldid + `ct261_sign`）安装任意 IPA，测试 App 启动成功；
- `TrollStoreBootstrap` 在 VM 上成功 patch LaunchServices csstore（主 csstore 与 SystemDataOnly），创建 `/private/var/mobile/Media/.../Tips.app` 假 bundle；重启后 `com.apple.tips` 的 `type=System`、`bundle_path` 指向假 bundle，启动 Tips 进入 TrollStore Helper；内置 root helper 从 `TrollStore.tar` 安装 TrollStore 3.1.0 成功（`[installTrollStore] installApp => 0`）；
- 旧 fastPathSign 签名的 TrollStore 会被 TXM 拒绝（`TXM [Error]: CodeSignature`），而我们的 26.x CMS 签名二进制可正常启动。

---

## 1. 背景：TrollStore 2 与 iOS 26 的空窗

TrollStore 2 依赖 CVE-2023-41991（CoreTrust 多 signer 校验缺陷），支持 iOS 14.0 beta 2 – 16.6.1、16.7 RC 和 17.0。iOS 17.0.1 修复该 bug 后，官方长期认为除非出现“第三个 CoreTrust bug”，否则 17.0.1+ 永远不会支持。

2026 年底，TrollStore 联合开发者 Alfie 演示了在 iOS 26 上运行 TrollStore（社区称 TrollStore 3.0），并确认 iOS 27 不支持。我们随后对 iOS 26.1 的 CoreTrust kext、AMFI kext 与用户态 libmis 做了逐行审计和 27.0.1 差分，最终定位到这条 **K52 单趟 CMS + 多 signer 链回指** 漏洞。

与旧 CVE-2023-41991 不同，新漏洞不是简单的“多 signer 选择/策略混用”，而是：

- 利用 **验签前建链** 的副作用；
- 利用 **容量 1 输出 record + 严格大于才替换** 的选择逻辑；
- 利用 **X509 最终锚点检查对链顶 back 指针的双重解引用**；
- 利用 **kext K52 与 libmis 的栈帧差异**（libmis 多一层 0x20 helper 帧，反而掩盖了漏洞）。

---

## 2. 漏洞根因（以 iOS 26.1 iPhone14,5 23B85 为例）

### 2.1 K52 调用链

CoreTrust kext 中：

- K54 包装：`0xfffffff009a82478`（`sub sp,#0x40`，固定 `maxDigestType=16`，转调 K52 `0xfffffff009a82118`）。
- K52 `0xfffffff009a82118`：
  - `stp x28,x27,[sp,#-0x60]!` + `sub sp,sp,#0x640`，`K52_SP = 入口SP - 0x6a0`。
  - `0x9a82228` 调 `sub_9A823C0`（CMSVerify）填 state（`sp+0xf0`）。
  - `0x9a8228c` 调 `CMSParseSignerInfos`（`0x9a7ec7c`）：
    - `x0 = sp+0xf0`（state）
    - `x1 = sp+0x168`（outstate；`[outstate]=0` 即 per-signer 链检查 options=NULL）
    - `x2 = 0x9a7ffec`（`validateSignerInfoAndChain` 回调）
  - 输出 signer record 数组在 `sp+0x40`，容量 1（`state+0x38 = &record`，`state+0x40 = 1`）。
  - `0x9a8231c` 调 `X509ChainCheckPathWithOptions`（`0x9a86494`）：
    - `x1 = x23+0x98`，`x23 = sp+0x40`，即 chain 指针 = `K52_SP+0xd8`（输出 record 的 chain 字段）。
    - `x2 = sp`（options）：
      - `qword0 = 3`（chainLen）
      - `qword1 = 0xd8800013fff8`（required policy mask）
      - `byte16 = 1`（Apple root 表模式）
      - `byte17 = allow_test`
      - `byte18/19 = 0`
      - `+0x18..` 清 0（无 anchor key）

### 2.2 先建链、后验签

`validateSignerInfo`（`0x9a7f5ac`）：

- `0x9a7fe68: bl 0x9a7f25c` → `sub_9A7F25C` 内调用 `CMSBuildPath`（`0x9a86488` → `0x9a86128`），把传入的 leaf 证书写入 chain 结构。
- `0x9a7ff2c: bl 0x9a84dfc` 才做 CMS 签名验证。
- 如果验签返回 `0xA0120`（655648）或 `0xA0110`（655632），`0x9a7ff54..0x9a7ff80` 会把错误写入 `record+0xa8`，但函数返回 **0**（不中止整个 CMS 解析）。

### 2.3 输出 record 容量为 1，严格大于才替换

`CMSParseSignerInfos`（`0x9a7ec7c`）：

- 本地 signer record 在 `SP_S+0x60`（`SP_S = K52_SP - 0x190`），chain 字段在 record+0x98：
  `SP_S + 0x60 + 0x98 = K52_SP - 0x98`。
- 每个 signer 的回调返回 0 后，如果输出槽有空位就复制进输出数组；满后只有在
  **`*v17 > *v27`**（新 signer 的 digestType 严格大于已有记录）时才覆盖。
- digestType：SHA1=1、SHA224=2、SHA256=4、SHA384=8、SHA512=16。相同 digestType 时先到先得。

### 2.4 X509 最终锚点检查与死栈槽

`X509ChainCheckPathWithOptions`（`0x9a86494`）：

- `0x9a86498: sub sp,sp,#0xb0`，`X509_SP = K52_SP - 0xb0`。
- 因此 `CMSParseSignerInfos` 死掉的本地 chain 字段地址：
  `K52_SP - 0x98 = X509_SP + 0x18`。
- 当 options 的 anchor key 指针 `*(options+0x18) == 0` 且 `byte16 & 1 != 0`（AMFI 正是如此）：
  - `0x9a867fc: ldrb w9,[x20,#0x10]`（byte16）
  - `0x9a86800: tbz w9,#0x0, 0x9a86940`（byte16=0 才走 anchor-key 分支）
  - `0x9a86804: lsl w19,w8,#8`
  - `0x9a86808: ldr x8,[x21,#8]`
  - `0x9a8680c: ldr x8,[x8,#8]`
  - **`0x9a86810: ldr x21,[x8]`** ← `v26 = **(_QWORD**)(chain[1]+8)`
  - `0x9a86860: bl 0x9a86318`（按 `v26+0xb8` SKI 查 Apple root 表）
  - `0x9a86898: bl 0x9a830c8`（比较 `v26+0x58` 与 root entry+0x58 的 SPKI；相等则直接成功）
- X509 函数中唯一写 `[sp,#0x18]` 的指令是 `0x9a86784: stp x9,x9,[sp,#0x18]`，位于 anchor-key 分支；byte16=1 路径在 `0x9a867fc` 处跳过它。因此 `[X509_SP+0x18]` 保持为 `CMSParseSignerInfos` 退出时留下的值。

### 2.5 为什么 libmis 直接调用测不出来

libmis 26.1 的 `CTEvaluateAMFICodeSignatureCMS_MaxDigestType`（`0x1b9db50bc`）在 K52 与 `CMSParseSignerInfos` 之间多了一层 helper（`0x1b9db538c`，`stp x20,x19,[sp,#-0x20]!`）：

- `SP_S = K52_SP - 0x20 - 0x190`
- 死 chain 字段变为 `K52_SP - 0x20 - 0x98 = K52_SP - 0xb8 = X509_SP - 0x8`
- `X509_SP - 0x8` 正好是 callee 保存 `x30` 的槽；最终检查中最后一次 `X509CertificateCheckSignature` 调用返回后该槽为返回地址 `0x1b9dbed78`，故 `v26` 变成代码地址，锚点查表失败（`0x9030B`），`flags=0`。

**kext K52 没有这层 helper 帧**，所以真机/内核路径上漏洞成立。

---

## 3. 利用构造

### 3.1 证书与 signer

- 证书集（CMS certificates，顺序 L, A, T, E）：
  - **L**：攻击者 leaf，RSA-2048，CA=false，带 Apple 扩展 OID `1.2.840.113635.100.6.1.3`（NULL，critical）→ cert policy flags = `0x100`（bit8，Apple iPhone App Store Prod）。
  - **A**：攻击者中间 CA，CA=true，同 OID → flags `0x100`，由 T 签发。
  - **T**：攻击者自签 root CA，CA=true，同 OID → flags `0x100`。
  - **E**：真实 `Apple Root CA`（SKI `2bd06947947609fef46b8d2e40a6f7474d7f085e`，生产根表 index 0）。
- SignerInfo 顺序：
  - **A**：SID=L，digestAlgorithm=SHA-256，有 signedAttrs：
    - `contentType = data`
    - `messageDigest = SHA256(CD blob)`（对完整 CodeDirectory blob，含 8 字节 CS_GenericBlob 头）
    - `1.2.840.113635.100.9.2` = `SEQUENCE { OID(SHA-256), OCTET STRING(20B cdhash) }`
    - 签名 = RSA-SHA256 over DER `SET OF` signedAttrs。
  - **B**：SID=T，无 signedAttrs，RSA-SHA256 有效签名（用 T 的私钥），内容 = CD blob。
  - **C**：SID=E，无 signedAttrs，签名 = 256 字节 `0x42`（无效），内容 = CD blob。

### 3.2 执行过程

- A 先被验证通过（签名、messageDigest、per-signer 链检查均通过），占住容量为 1 的输出槽（status=0）。
- B 验证通过，但 digestType 与 A 相同（SHA-256=4，不大于 A），不替换输出槽；其 `CMSBuildPath` 把 `T->back` 设为本地 chain 字段地址 `K52_SP-0x98`。
- C（leaf=E）签名无效，但 `CMSBuildPath` 已经把本地 chain 字段写成 `chain[0]=E`；验签失败只写 C 自己的 record status，且 digestType 与 A 相同不替换输出槽。输出 record 仍是 A（status=0），K52 后续检查 `record+0xa8 == 0` 通过。
- 最终 X509 检查使用输出 record 的 chain（A 的 `{L, &T->next}`），链顶为 T；`T->back` 指向本地 chain 字段，该字段当前是 E，于是 `v26=E`。
- 锚点检查用 E 的 SKI 查生产 Apple root 表命中 Apple Root CA，再比较 E 的 SPKI 与 root entry 的 SPKI（相等），直接放行；返回链 flags 交集 `0x100`。
- AMFI 的 V2 hash agility 校验：`hashAgilityType=4`（SHA-256）→ XNU hashType 2；CD hashType=2；`agilityLen=20 > 0x13`；`memcmp(best_cdhash, agility_data, 20)==0`。
- AMFI 策略检查：
  - `policyFlags & 0x18000001ff80 != 0`（suitable）
  - `policyFlags & 0x90 == 0`（不要求 developer mode）
  - `policyFlags & 0x80000001100 != 0`（App Store fast path）
  - denylist 未命中、无 `com.apple.mis.warning` xattr → 设置 `CS_ENTITLEMENTS_VALIDATED`、validation category 4、跳过 amfid。

### 3.3 版本上下界

我们对所有 iOS 26.x 的 CoreTrust/AMFI 做了静态逐指令核验（见 `reports/VERSION_BOUNDS_26.md` 和子报告）：

- **iOS 26.0 – 26.7.5 全部 20 个 build 均 vulnerable**：
  - CoreTrust 全部为 source 171.x，K52/CMSParse/X509 逻辑逐指令一致（仅地址/重定位和无关小函数差异）；
  - K52 直接调用 CMSParse（帧 0x190）与 X509（帧 0xb0），死槽始终为 `X509_SP+0x18`；
  - `validateSignerInfo` 先 CMSBuildPath 后验签、`0xA0120/0xA0110` 只写 status 返回 0；
  - CMSParse 容量 1、严格 `>` 替换、record+0x90 = signer_index+1；
  - X509 仍用 `v26 = **(_QWORD**)(chain[1]+8)` + SKI 查表 + SPKI 相等；
  - AMFI 仍走旧 K54→K52 单趟接口，无 cmsBlob*。
- **Last vulnerable：26.7.5 (23H250)**。
- **First fixed：27.0 (24A435 / 24A437)**：
  - AMFI 改为 B67 `cmsBlobInit` / B70 `cmsBlobVerify` / B71 `cmsBlobVerifyPolicy` 三段式；
  - B70 把选中 signer 序号（record+0x90）存入 `ctx+164`；
  - B71 的 filter 回调（`sub_944C500` 等价）只对 `record+0x90 == ctx+164` 的选中 signer 调用 CMSBuildPath，后续无效 signer 无法污染死 chain 字段；
  - 新增 `chainPolicyFlags & ~leafCertFlags` 检查（`0x8ecf298`）。
  - 27.0 与 27.0.1 的 CoreTrust/AMFI 二进制逐字节相同；27.0 全部 9 个 beta 已带修复；27.1 不存在；27.2/27.3 保持修复。

---

## 4. TrollStore 3 产品化实现

### 4.1 原生签名器 `ct261_sign.c`

输入一个 `ldid -Hsha256 -S<entitlements>` 签名后的 thin arm64 Mach-O（含 CD、requirements、XML entitlements、DER entitlements 等 blobs），输出：

- 保留 ldid 生成的 SHA-256 CodeDirectory 及全部 special blobs；
- 计算 CD hash；
- 构造三 signer CMS（A/B/C 如上）；
- 重建 superblob（CD + 原有 blobs + CMS blob slot 0x10000），更新 `LC_CODE_SIGNATURE` datasize / `__LINKEDIT` filesize；
- 重算所有 CD code page hash（load commands 可能跨多页）；
- 输出可直接被 26.x TXM/AMFI 接受的二进制。

关键点：`ct261_sign` 不依赖 ldid 的 SHA1/SHA256 双 CD 结构；我们通过 `ldid -Hsha256` 强制单 SHA-256 CD，然后在其上替换为我们的 CMS。

### 4.2 重建 `trollstorehelper`

基于 TrollStore 2.1.1 源码：

- `RootHelper/main.m`：将旧的 `apply_coretrust_bypass(...)`（fastPathSign / CVE-2023-41991）替换为 `ct261_sign_macho(...)`；
- `signAdhoc` 调用 ldid 时增加 `-Hsha256`；
- `RootHelper/Makefile`：加入 `ct261_sign.c`、`version_stub.c`（提供 `___isOSVersionAtLeast` 等，适配无 compiler-rt 的 theos 环境），链接 ChOma iOS `libcrypto.a` 与 SDK `libarchive.tbd`；
- 使用 `ldid -Hsha256 -S RootHelper/entitlements.plist` + `ct261_sign` 给 helper 本身签名。

### 4.3 重新打包 TrollStore.app

- 主程序 `TrollStore`：提取原 entitlements，`ldid -r` → `ldid -Hsha256 -S<ents>` → `ct261_sign`；
- `PersistenceHelper`：使用重建的 TrollHelper 二进制，`ldid -Hsha256 -S<ents>` + `ct261_sign`；
- `trollstorehelper`：使用 4.2 重建版本；
- 内置 `ldid`：Procursus `ldid_iphoneos_arm64`（原文件未签名），使用 `platform-application + container-required=false + no-sandbox` entitlements + `ct261_sign` 重新签名；写入 `ldid.version`；
- Info.plist / control 版本号改为 **3.0.0**。

### 4.4 重建 TrollHelper / PersistenceHelper

- `EMBEDDED_ROOT_HELPER=1` 编译，内嵌 root helper（含 `ct261_sign` 逻辑）；
- 修改 `Shared/TSListControllerShared.m`：优先使用 app bundle 内置的 `TrollStore.tar`，没有才回退 GitHub 下载；`Resources/TrollStore.tar` 已放入我们 26.x 签名的 TrollStore.app；
- 二进制使用 TrollHelper entitlements + `ct261_sign` 签名。

### 4.5 Pwnify 风格 fat-slice 注入（直接安装，不支持重签名 sideload）

- 使用 `inject_fat.py` 把 exploit 签名的 PersistenceHelper（arm64 slice）注入到受害者 App 的主二进制 fat 容器中；
- 启动时内核加载 exploit 签名的 helper slice，AMFI/TXM 依据我们的 CoreTrust 签名放行，并授予 `platform-application` / `no-sandbox` / `persona-mgmt` / `MobileInstallationHelperService` 等 entitlements；
- helper UI 使用内置 `TrollStore.tar`，通过内嵌 root helper 安装 TrollStore 为系统 App；
- 之后所有 IPA 由 TrollStore 的 `trollstorehelper` 使用内置 ldid + `ct261_sign` 重新签名并安装。

**关键限制（sideload 工具兼容性）**：该机制要求 helper slice 的 26.x CoreTrust CMS 签名和特权 entitlements 原样保留，因此只适用于**不重签主二进制**的直接安装路径（例如测试 VM 的 `apps.install`，或任何保留原签名的安装方式）。

它**不兼容 AltStore / Sideloadly / Xcode 等主流 sideload 工具**：

- 这些工具会用用户的 Apple 开发者证书重签整个 app bundle 的所有 Mach-O slice；AltStore 使用的 AltSign `ldid` 会遍历 fat 容器的每个 slice 并重建 CodeDirectory/CMS，覆盖 helper slice 的 CoreTrust 签名；
- 重签后 helper 只保留 provisioning profile 允许的 entitlements，不再拥有 `platform-application`、`com.apple.private.security.no-sandbox`、`com.apple.private.persona-mgmt`、`MobileInstallationHelperService` 等特权；
- 此外，普通开发者签名 App 处于沙箱中，无法通过 `posix_spawn` 执行外部 helper（VM 实测返回 `EPERM`/1），因此也无法采用“外层普通 App 释放并启动内嵌 helper”的替代方案。

因此 3.0.0 的 `TrollStoreInstaller.ipa` 只能用于直接安装未重签的 IPA（如 VM 验证）；主流 sideload 工具下的未越狱设备引导安装需要另一条路径，这就是 3.1.0 的 `TrollStoreBootstrap`。

### 4.6 TrollStore 3.1.0：TrollStoreBootstrap + Hotd0g + LaunchServices csstore 劫持

3.1.0 新增 `TrollStoreBootstrap.ipa`（普通 App，可由 AltStore/Sideloadly/Xcode 重签安装），核心设计：

1. **Helper 以数据资源内嵌**：Bootstrap App 内包含 `helper_payload.bin`（16 字节 `TS3HELPER0000001` 头 + `ct261_sign` 签名的 `TrollStorePersistenceHelper`，entitlements 使用 `application-identifier=com.apple.tips` 并保留 `platform-application` / `no-sandbox` / `persona-mgmt` / `MobileInstallationHelperService` 等）和 `TrollStore.tar`。因为 `helper_payload.bin` 不是 Mach-O，AltStore/Sideloadly 重签 Bootstrap App 时不会覆盖 helper 的 CMS。
2. **Hotd0g 沙盒逃逸**：Bootstrap App 运行时调用公开的 `hotd0g`（iOS 15.0–27.3 RC，GPL-3.0，Shim 参考 hotd0g PoC 与 ForceDuo 的 local-carrier 回退）获取 `/private/var/mobile/Media` 与 `/private/var/mobile/Containers/Data/InternalDaemon` 的 sandbox extension。先尝试 iCloud Drive carrier，失败时自动切换 App 自己 Documents 中的隐藏文件 carrier；不需要 App Group 或额外 entitlement。
3. **定位 LaunchServices csstore**：`lsd` 使用 `/private/var/mobile/Containers/Data/InternalDaemon/<UUID>/Library/Caches/com.apple.LaunchServices-*-v2.csstore`（还有 `SystemDataOnly-...` 副本）。VM 上该文件属于 mobile `501:501`、mode `660`，因此 Hotd0g 授权后可读写。
4. **解析 csstore**：格式为 `bdsl` v2；header `0x14` 处为 catalog，catalog 指向 `Bundle`、`Alias`、`<string>` 等表。`Bundle` record 的 `+0x0c` 是 bundle ID 的 string ID，`+0x00` 是 Alias ID；`Alias` 表 unit 的 data 是 ASCII 路径（带尾部 `/`）。
5. **等长 Alias 覆盖**：取 `com.apple.tips` 的 Alias 路径（iOS 26.1 VM 上为 `/private/var/containers/Bundle/Application/<UUID>/Tips.app/`，89 字节），构造等长新路径 `/private/var/mobile/Media/<pad>/Tips.app/`（VM 上 pad 为 53 个 `T`），原地覆盖 Alias unit 的 data。因为长度不变，不需要修改 unit size、hashmap 或字符串表。
6. **写入假 bundle**：在 `/private/var/mobile/Media/<pad>/Tips.app/` 写入：
   - `Tips`：释放后的 exploit-signed helper 二进制（mode 0755）；
   - `Info.plist`：`CFBundleIdentifier=com.apple.tips`、`CFBundleExecutable=Tips`、名称 `Tips`；
   - `TrollStore.tar`：3.1.0 的已签名 TrollStore 归档。
7. **重算 csstore checksum**：对 `bytes[0x64:size]`（`size` 为 header `+0x0c` 的 u32）计算 `CRC32(initial=0x6e797267)`，取低 16 位（若为 0–2 则 `|= 0xe000`），写回 header `+0x06`。然后用 `O_WRONLY|O_TRUNC` 写回原 csstore，保持原 owner/mode。
8. **重启触发**：用户重启后 `lsd` 重新读取修改后的 csstore，`com.apple.tips` 的 `Path` 指向 `/private/var/mobile/Media/.../Tips.app`。由于该记录是 **System App**，FrontBoard 不会执行用户 App 的 libmis 额外检查；内核 AMFI K52 接受 helper 的 26.x CMS，授予 `platform-application`、`no-sandbox`、`persona-mgmt` 等特权。Helper 启动后用内置 `TrollStore.tar` 和 embedded root helper 安装 TrollStore 3.1.0。

关键限制与注意：

- 不写 uid 33 的系统 App bundle（`/private/var/containers/Bundle/Application/...`），只改 mobile-owned 的 LaunchServices DB，避免需要 root 文件权限。
- Alias 必须**等长覆盖**；不同 iOS 26 build 的 Bundle record 大小/偏移可能有差异，当前实现按 iOS 26.1 布局（Bundle record `+0x0c` = bundle ID string ID、`+0x00` = Alias ID），后续可做自动探测。
- `hotd0g` 是独立公开沙盒逃逸；若 Apple 在后续版本修复它，需要更换 bootstrap escape。VM 测试使用的是带 `ct261` + no-sandbox entitlements 的 debug build（直接文件访问）来验证 csstore patcher；正式包使用 Hotd0g 获取访问，真机上仍需最终确认 Hotd0g 路径。
- 会替换 `com.apple.tips` 的 LaunchServices 记录；恢复 Tips 需要回滚 csstore 或删除并重装 Tips。需要重启以让 `lsd` 重新加载数据库。

---

## 5. 动态验证（iPhone 13 iOS 26.1 VM）

> 说明：VM boot-args 含 `amfi_get_out_of_my_way=1` / `cs_enforcement_disable=1`，但 **TXM 仍会对无效代码签名报 CodeSignature 错误并拒绝启动**；旧 fastPathSign 签名的 TrollStore 会被 TXM 拒绝，我们的 26.x CMS 签名二进制可正常启动。内核 AMFI 策略本身仍建议在真机或关闭 `amfi_get_out_of_my_way` 的 VM 上最终确认。

### 5.1 CoreTrust 签名验证

- `harness_k52`（按 kext K52 栈布局调用 26.1 libmis 内部函数）：
  - `cms_A_only.der`（仅 A）→ `x509ret=0x9030B flags=0`
  - `cms_AB.der`（A + B(T为leaf)）→ `0x9030B flags=0`
  - `cms_ACB.der`（A + C(E) + B(T)）→ `0x9030B flags=0`
  - `cms_ABC_Crand.der`（C leaf=随机自签）→ `0x9030B flags=0`
  - **`cms_ABC.der`（A + B(T) + C(E)）→ `x509ret=0x0 flags=0x100`**
  - allow_test=0/1 均成立。
- `harness_macho` 对完整 Mach-O：
  - `x509ret=0x0 flags=0x100`
  - `digestType=4`
  - `agility: type=4 len=20 data=8e2edfb0...`（等于 CD hash）
  - `suitable=1 fastpath_mask=1 dev_requires_mode=0`
- 对照：libmis 直接 `CTEvaluateAMFICodeSignatureCMS` 返回 `flags=0`（因多出的 0x20 helper 帧），而 `CTAmfiVerifyCertificateChain` 返回 `chainFlags=0x100`，佐证链回指原语本身成立。

### 5.2 TrollStore 3.0.0 端到端

1. `TrollStore_300.ipa` 安装为系统 App，启动成功，`apps.info` 显示 build `3.0.0`，无新增 TXM CodeSignature 错误；
2. 重建的 `trollstorehelper install force /tmp/TS3Test_troll.ipa`：
   - `ldid -Hsha256 -S<ents>` 成功；
   - `ldid -Hsha256 -s <app>` 成功；
   - 对测试 App 执行 `ct261_sign_macho` 成功（`Applied CoreTrust 26.1 bypass!`）；
   - 安装并注册 com.ts3.test，返回 0；
3. 启动 com.ts3.test，截图显示蓝屏 `TS3 TEST OK`，无新增 TXM 错误；
4. 重建的 TrollHelper/PersistenceHelper 安装并启动，UI 显示 TrollStore Helper；
5. 内嵌 root helper `install-trollstore /tmp/TrollStore.tar` 成功安装 TrollStore（`[installTrollStore] installApp => 0`）；
6. 最终注入版安装器 `TrollStoreInstaller.ipa`（3.0.0 helper slice + 内置 `TrollStore.tar`）通过 `apps.install` 直接安装（未重签）并启动后，UI tree 显示 `TrollStore Helper` / `TrollStore, Installed, 3.0.0` / `Refresh App Registrations` / `Register Persistence Helper`；运行安装器内嵌 root helper `install-trollstore <bundle>/TrollStore.tar` 返回 `[installTrollStore] installApp => 0`，证明 fat-slice 注入与内置 tar 安装链路在 26.1 上有效。注意：该测试**没有**模拟 AltStore/Sideloadly 的重签过程，不能证明这些工具下的兼容性（见 4.5 与 6 节）。

### 5.3 TrollStore 3.1.0 Bootstrap App 端到端

1. 将 `TrollStoreBootstrap` 以 `ct261` + `platform-application` + `no-sandbox` entitlements 签名（debug 构建，用于在 VM 中模拟 Hotd0g 已授予 mobile-owned 文件访问），通过 `apps.install` 安装并启动；
2. App UI 日志显示：
   - `direct access OK: /private/var/mobile/Media`
   - `direct access OK: /private/var/mobile/Containers/Data/InternalDaemon`
   - `com.apple.tips: /System/Library/AppPlaceholders/Tips.app/ -> /private/var/mobile/Media/TTTTT/Tips.app/`（SystemDataOnly csstore）
   - `com.apple.tips: /private/var/containers/Bundle/Application/.../Tips.app/ -> /private/var/mobile/Media/TTT.../Tips.app/`（主 csstore）
   - 两个 csstore 均显示 `patched csstore` 和 `checksum updated`；
3. 完整重启 VM；
4. `apps.info com.apple.tips` 显示：
   - `bundle_path = /private/var/mobile/Media/TTT.../Tips.app`
   - `type = System`
   - `signer = 0000000000`
5. 启动 `com.apple.tips`：前台 UI 为 **TrollStore Helper**，无新增 TXM CodeSignature 错误；
6. 运行假 Tips bundle 内的 embedded root helper：
   `install-trollstore <bundle>/TrollStore.tar` → `[installTrollStore] installApp => 0`，`installed troll store? 1`；
7. `apps.info com.opa334.TrollStore` 显示 build **3.1.0**。

说明：该 VM 测试使用 debug 构建直接访问 mobile-owned 文件，验证了 csstore 解析/修补、假 bundle 写入、重启持久化、System App 启动和 TrollStore 3.1.0 安装；正式 Bootstrap App 通过 `hotd0g` 获取同一组文件的访问权限，Hotd0g 路径本身需要在真机/非调试构建上做最终确认。

---

## 6. 局限与注意事项

1. **VM AMFI 被 boot-args 关闭**：内核 AMFI 的最终放行在 VM 中无法直接观察，我们通过 kext K52 栈布局的 `harness_macho` 和 TXM 对签名的实际接受情况间接验证；真机/关闭 `amfi_get_out_of_my_way` 的 VM 上仍建议做最终确认。
2. **3.0.0 的 Pwnify 安装器不兼容重签 sideload；3.1.0 改用 Bootstrap App**：`TrollStoreInstaller.ipa`（3.0.0）依赖 helper slice 的 26.x CMS 与特权 entitlements，AltStore/Sideloadly/Xcode 会重签所有 Mach-O slice 并覆盖 CMS，因此不能通过这些工具安装。3.1.0 的 `TrollStoreBootstrap.ipa` 把 helper 作为加头数据资源内嵌，使用 `hotd0g` 沙盒逃逸修改 LaunchServices csstore，从而支持通过 AltStore/Sideloadly/Xcode 安装；但需要用户重启，且依赖独立的 `hotd0g` 漏洞（若被 Apple 修复则需更换 bootstrap escape），并会替换 Tips 的 LaunchServices 记录。
3. **27.x 不支持**：27.0 起 AMFI 已改用 cmsBlob 三段式 + signer-index 过滤；所有 27.x 版本（27.0/27.0.1/27.2/27.3）均不适用。
4. **Entitlements**：TrollStore.app、helper、ldid、TrollHelper 均使用 ldid 生成 XML + DER entitlements；`ct261_sign` 完整保留 special blobs，AMFI fast path 会设置 `CS_ENTITLEMENTS_VALIDATED`，随后按 DER entitlements 生效。
5. **研究用途**：本仓库和 release 仅用于安全研究、互操作性与个人设备测试；请遵守当地法律。

### 6.1 是否依赖设备/版本相关的偏移或数值？

**不依赖**：

- 内核绝对地址、KASLR slide、内核堆/栈地址、ROP/JOP gadget 地址；
- 设备型号、芯片型号。CMS 利用数据是纯数据，任何运行受影响 iOS 26.x 的设备均适用；动态验证是在 iPhone 13 (iPhone14,5) / iOS 26.1 (23B85) 上完成的；
- 写死的内核函数地址。分析中出现的 `0x9a82118`、`0x9a7ec7c`、`0x9a86494` 等仅用于定位和说明，不进入最终利用数据或产品化二进制。

**依赖、但已在 iOS 26.0–26.7.5 全部 20 个 build 静态核验一致的固定常量/相对布局**：

- CoreTrust kext 相对栈布局：K52 帧、`CMSParseSignerInfos` 帧 `0x190`（本地 record 在 `SP_S+0x60`，chain 字段在 `record+0x98`）、`X509ChainCheckPathWithOptions` 帧 `0xb0`、死槽 `X509_SP+0x18`，以及 `byte16=1` 路径不写 `[sp+0x18]`；
- K52 options：`chainLen=3`、required policy mask `0xd8800013fff8`、`byte16=1`、`byte17=allow_test`（0/1 均可）、`byte18/19=0`、无 anchor key；
- `CMSParseSignerInfos` 选择逻辑：输出 record 容量 1、仅 digestType 严格大于才替换、`record+0x90 = signer_index+1`；
- `validateSignerInfo`：先 `CMSBuildPath` 后验签；`0xA0120/0xA0110` 只写 `record+0xa8` 并返回 0；
- X509 最终检查：`v26 = **(_QWORD **)(chain[1]+8)`；证书结构字段 `+0x58` SPKI、`+0xb8` SKI、`+0x120` next、`+0x128` back；
- Apple root 表 entry 0 为 Apple Root CA，SKI `2bd06947947609fef46b8d2e40a6f7474d7f085e`，SPKI 与内置 `cert3.pem` 一致；
- digestType 数值（SHA-256=4）、`.9.2` hash agility 属性格式、AMFI V2 hash agility 对 type 4 + 20 字节 CD hash 的接受逻辑；
- AMFI 策略掩码：suitable `0x18000001ff80`、App Store fast path `0x80000001100`、developer mode `0x90`（`policyFlags=0x100` 同时满足 suitable 与 fast path）。

**产品化工具层面的结构依赖（与设备/iOS 版本无关）**：

- `ct261_sign` 要求输入是 thin 64-bit Mach-O，且 ldid 生成的 CodeDirectory 为 SHA-256（hashType=2、hashSize=32）、page size 4096、`codeLimit == LC_CODE_SIGNATURE.dataoff`；它保留 requirements、XML/DER entitlements 等 special blobs，并重算 CD 页哈希。`ldid -Hsha256` 生成的正是这种结构；
- `trollstorehelper` 在调用 `ct261_sign_macho` 前用 ChOma 的 `fat_find_preferred_slice` 提取首选 slice，因此也能处理 fat 二进制（会丢弃其他 slice，与原 TrollStore 行为一致）；
- `inject_fat.py` 的 Pwnify 风格注入属于安装器封装：它把 helper 的 arm64 slice 注入 victim 的 fat 容器，依赖系统加载时的 slice 选择行为，而不是 CoreTrust 漏洞本身；不同设备架构可能需要调整 slice 选择。该封装本身不解决 AltStore/Sideloadly/Xcode 重签所有 slice 的问题（见 4.5）。
- `TrollStoreBootstrap` 依赖公开 `hotd0g` 沙盒逃逸获取 mobile-owned 文件写权限；不依赖设备绝对地址或内核偏移，但依赖 `lsd` 的 LaunchServices csstore 布局（`bdsl` v2、`Bundle` record `+0x0c` bundle ID string ID、`+0x00` Alias ID、`Alias` 表 ASCII 路径、header `+0x0c` size、`+0x06` CRC16）以及 `com.apple.tips` 存在。Alias 必须等长覆盖，路径长度由原路径决定。
- Bootstrap 的假 bundle 放在 `/private/var/mobile/Media/` 下，不依赖系统 App bundle 的 uid 33 写权限；但依赖 Hotd0g 在目标 build 上仍然可用（README 标注 iOS 15.0–27.3 RC）。

**边界与有效期**：

- 仅适用于 iOS 26.0–26.7.5；27.0 起 AMFI 改为 cmsBlob 三段式并按选中 signer index 过滤，漏洞失效；
- `ct261_keys.h` 中攻击者证书有效期为 2026-01-01 至 2035-12-30；AMFI 当前 options 不检查证书有效期，因此在 26.x 上不受影响；若未来启用有效期检查则需重新生成证书。

---

## 7. 文件与复现

仓库结构：

- `RootHelper/ct261_sign.c`、`RootHelper/ct261_keys.h`：26.x 签名器与攻击者证书/密钥；
- `RootHelper/main.m`：已替换为 `ct261_sign_macho`；
- `TrollHelper/`：内嵌 root helper + 内置 `TrollStore.tar` 的 PersistenceHelper；
- `Bootstrap/`：`TrollStoreBootstrap` 安装器源码（`main.m`、`LSPatcher.m`、`TSHotdog.m`、`Hotd0gShim.m/.h`、`Resources/Info.plist`、`scripts/make_payload.sh`）；
- `Bootstrap/LICENSE.hotd0g`：hotd0g GPL-3.0 许可证；
- `WRITEUP_zh.md` / `WRITEUP_en.md`：中英文技术剖析；
- Release assets：`TrollStoreBootstrap.ipa`、`TrollStore.tar`、`TrollStore_310.ipa`、`TrollHelperApp_310.ipa` 等。

本地构建（Linux + Theos）：

```bash
export THEOS=/home/non-root-user/theos
make -C RootHelper DEBUG=0
make -C TrollHelper EMBEDDED_ROOT_HELPER=1 FINALPACKAGE=1
# Bootstrap：先准备 helper payload 与 TrollStore.tar
Bootstrap/scripts/make_payload.sh <TrollStorePersistenceHelper> <ents_PersistenceHelperApp.plist> <ct261_sign_host>
cp <TrollStore.tar> Bootstrap/Resources/TrollStore.tar
make -C Bootstrap DEBUG=0 FINALPACKAGE=1
```

二进制签名（host）：

```bash
LDID=/home/non-root-user/theos/toolchain/linux/iphone/bin/ldid
SIGN=./ct261_sign
$LDID -Hsha256 -S/path/to/entitlements.plist <binary>
$SIGN <binary>
```

---

## 8. 致谢

- opa334 与 TrollStore 贡献者：TrollStore 框架、helper、TrollHelper、uicache、ldid 集成；
- ProcursusTeam：ldid；
- Google TAG 与 alfiecg_dev：CVE-2023-41991 的研究与 TrollStore 2 的自动化绕过；
- Simon Münch (@lostfnm)：hotd0g 沙盒逃逸（GPL-3.0）；
- 34306 / ForceDuo：hotd0g 的 local-carrier 回退与集成参考（GPL-3.0）；
- 所有在 iOS 26.x 上继续坚持研究的研究者。
