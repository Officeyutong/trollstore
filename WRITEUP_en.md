# TrollStore 3 (iOS 26.x) Technical Write-up: CoreTrust K52 Multi-Signer Chain Back-Pointer Vulnerability

> Author: Officeyutong (productization and dynamic verification)  
> Date: 2027-01-02  
> Affected versions: iOS 26.0 – 26.7.5 (all builds)  
> Fixed in: iOS 27.0 and later (27.0.1, 27.2, 27.3)  
> Target device: iPhone 13 (iPhone14,5) / iOS 26.1 (23B85), and all iOS 26.x devices  
> Product version: TrollStore 3.1.0 (with TrollStoreBootstrap installer)

---

## 0. TL;DR

We discovered a complete policy-bypass chain in the legacy single-pass CMS interface of CoreTrust on iOS 26 (internally called **K52**), and turned it into a working TrollStore 3:

1. **CoreTrust K52 calls `CMSBuildPath` before verifying the CMS signature**; when signature verification fails, it only writes an error into the signer record's status field and returns 0, without aborting the CMS parse.
2. `CMSParseSignerInfos` has an output signer record capacity of 1 and replaces the existing record only when the new signer's digestType is **strictly greater** (ties keep the first signer).
3. `X509ChainCheckPathWithOptions` obtains the certificate for the final anchor check from the chain top's `back` pointer:
   `v26 = **(_QWORD **)(chain[1] + 8)`.
4. By crafting three signers (A valid, B using chain top T as its leaf, C using the real Apple Root CA E as its leaf but with an invalid signature), the final anchor check reads `E`, matches the Apple root table by SKI and SPKI equality, and returns the attacker chain's `policyFlags = 0x100`.
5. The exploit relies on the **kext K52 stack layout**: the dead local chain field is located at `X509_SP + 0x18`, and the X509 branch used by AMFI (`byte16=1`, no anchor key) does not write `sp+0x18`.
6. **All 20 builds of iOS 26.0 – 26.7.5 are affected**; **iOS 27.0 and later are fixed** (AMFI switches to the three-stage `cmsBlobInit / cmsBlobVerify / cmsBlobVerifyPolicy` pipeline, filters the policy pass by the selected signer index, and adds a `chainPolicyFlags & ~leafCertFlags` check).

We also productized TrollStore:

- Native arm64 iOS signer `ct261_sign.c` (ldid-signed binary + our 26.x CMS, preserving XML/DER entitlements);
- Rebuilt `trollstorehelper`, replacing the old fastPathSign with `ct261_sign`;
- Bundled a signed `ldid`; re-signed `TrollStore.app`, `PersistenceHelper`, and `trollstorehelper`;
- Rebuilt `TrollHelper/PersistenceHelper` (embedded root helper + bundled `TrollStore.tar`);
- Replicated the Pwnify-style fat-slice injection for direct-install validation without re-signing (historical 3.0.0 artifact; AltStore/Sideloadly/Xcode re-sign every slice, so it is not compatible);
- Added the `TrollStoreBootstrap` installer (3.1.0): the helper is embedded as a header-prefixed data resource, a public `hotd0g` sandbox escape obtains write access to mobile-owned files, and the `com.apple.tips` Alias in the LaunchServices csstore is redirected to an exploit-signed fake bundle under `/private/var/mobile/Media/`; after reboot the helper launches as a System app;
- Bumped the version to **3.1.0**.

On an iPhone 13 iOS 26.1 VM we verified the complete chain:

- TrollStore 3.1.0 installs, launches, and renders its UI with no TXM CodeSignature errors;
- TrollStore installs arbitrary IPAs through the rebuilt `trollstorehelper` (ldid + `ct261_sign`), and the test app launches;
- `TrollStoreBootstrap` successfully patches the LaunchServices csstores (main csstore and SystemDataOnly) on the VM and creates the `/private/var/mobile/Media/.../Tips.app` fake bundle; after reboot `com.apple.tips` reports `type=System` and a fake `bundle_path`, launching Tips opens TrollStore Helper, and the embedded root helper installs TrollStore 3.1.0 from the bundled `TrollStore.tar` (`[installTrollStore] installApp => 0`);
- The old fastPathSign-signed TrollStore is rejected by TXM (`TXM [Error]: CodeSignature`), while our 26.x CMS-signed binaries launch normally.

---

## 1. Background: TrollStore 2 and the iOS 26 gap

TrollStore 2 relied on CVE-2023-41991 (a CoreTrust multi-signer validation flaw) and supported iOS 14.0 beta 2 – 16.6.1, 16.7 RC, and 17.0. After Apple fixed it in iOS 17.0.1, the official stance was that versions 17.0.1+ would never be supported unless a "third CoreTrust bug" appeared.

In late 2026, TrollStore co-developer Alfie demonstrated TrollStore running on iOS 26 (the community called it TrollStore 3.0) and confirmed iOS 27 would not be supported. We audited the iOS 26.1 CoreTrust kext, AMFI kext, and userland libmis line by line, diffed against 27.0.1, and located this **K52 single-pass CMS + multi-signer chain back-pointer** vulnerability.

Unlike CVE-2023-41991, the new bug is not simple "multi-signer selection/policy confusion". It abuses:

- the side effects of **chain building before signature verification**;
- the **capacity-1 output record + strict-greater replacement** selection logic;
- the **double dereference of the chain top's back pointer** in the final X509 anchor check;
- the **stack-frame difference between kext K52 and userland libmis** (libmis has an extra 0x20 helper frame that hides the bug).

---

## 2. Root Cause (iPhone 13 iOS 26.1 23B85)

### 2.1 K52 call chain

In the CoreTrust kext:

- K54 wrapper: `0xfffffff009a82478` (`sub sp,#0x40`, fixes `maxDigestType=16`, tail-calls K52 `0xfffffff009a82118`).
- K52 `0xfffffff009a82118`:
  - `stp x28,x27,[sp,#-0x60]!` + `sub sp,sp,#0x640`; `K52_SP = entry_SP - 0x6a0`.
  - `0x9a82228` calls `sub_9A823C0` (CMSVerify) to fill state at `sp+0xf0`.
  - `0x9a8228c` calls `CMSParseSignerInfos` (`0x9a7ec7c`):
    - `x0 = sp+0xf0` (state)
    - `x1 = sp+0x168` (outstate; `[outstate]=0` means per-signer chain check options=NULL)
    - `x2 = 0x9a7ffec` (`validateSignerInfoAndChain` callback)
  - The output signer record array is at `sp+0x40` with capacity 1 (`state+0x38 = &record`, `state+0x40 = 1`).
  - `0x9a8231c` calls `X509ChainCheckPathWithOptions` (`0x9a86494`):
    - `x1 = x23+0x98`, `x23 = sp+0x40`; the chain pointer is `K52_SP+0xd8` (the output record's chain field).
    - `x2 = sp` (options):
      - `qword0 = 3` (chainLen)
      - `qword1 = 0xd8800013fff8` (required policy mask)
      - `byte16 = 1` (Apple root table mode)
      - `byte17 = allow_test`
      - `byte18/19 = 0`
      - `+0x18..` zeroed (no anchor key)

### 2.2 Chain build before signature verification

`validateSignerInfo` (`0x9a7f5ac`):

- `0x9a7fe68: bl 0x9a7f25c` → `sub_9A7F25C` calls `CMSBuildPath` (`0x9a86488` → `0x9a86128`), writing the supplied leaf certificate into the chain structure.
- Only afterwards, at `0x9a7ff2c: bl 0x9a84dfc`, is the CMS signature verified.
- If verification returns `0xA0120` (655648) or `0xA0110` (655632), `0x9a7ff54..0x9a7ff80` stores the error into `record+0xa8` but returns **0** (does not abort the CMS parse).

### 2.3 Capacity-1 output record, strict-greater replacement

`CMSParseSignerInfos` (`0x9a7ec7c`):

- The local signer record is at `SP_S+0x60` (`SP_S = K52_SP - 0x190`), and its chain field is at record+0x98:
  `SP_S + 0x60 + 0x98 = K52_SP - 0x98`.
- After a signer callback returns 0, the record is copied into the output array if there is a free slot; once full, it is replaced only when **`*v17 > *v27`** (the new signer's digestType is strictly greater).
- digestType: SHA1=1, SHA224=2, SHA256=4, SHA384=8, SHA512=16. Ties keep the first signer.

### 2.4 X509 final anchor check and the dead stack slot

`X509ChainCheckPathWithOptions` (`0x9a86494`):

- `0x9a86498: sub sp,sp,#0xb0`, so `X509_SP = K52_SP - 0xb0`.
- Therefore the dead local chain field left by `CMSParseSignerInfos` is at:
  `K52_SP - 0x98 = X509_SP + 0x18`.
- When options anchor-key pointer `*(options+0x18) == 0` and `byte16 & 1 != 0` (exactly what AMFI passes):
  - `0x9a867fc: ldrb w9,[x20,#0x10]` (byte16)
  - `0x9a86800: tbz w9,#0x0, 0x9a86940` (byte16=0 takes the anchor-key branch)
  - `0x9a86804: lsl w19,w8,#8`
  - `0x9a86808: ldr x8,[x21,#8]`
  - `0x9a8680c: ldr x8,[x8,#8]`
  - **`0x9a86810: ldr x21,[x8]`** ← `v26 = **(_QWORD**)(chain[1]+8)`
  - `0x9a86860: bl 0x9a86318` (look up `v26+0xb8` SKI in the Apple root table)
  - `0x9a86898: bl 0x9a830c8` (compare `v26+0x58` with root entry+0x58 SPKI; equality succeeds immediately)
- The only instruction in X509 that writes `[sp,#0x18]` is `0x9a86784: stp x9,x9,[sp,#0x18]`, inside the anchor-key branch; the byte16=1 path skips it at `0x9a867fc`. Thus `[X509_SP+0x18]` keeps the value left by `CMSParseSignerInfos`.

### 2.5 Why calling libmis directly does not trigger it

libmis 26.1's `CTEvaluateAMFICodeSignatureCMS_MaxDigestType` (`0x1b9db50bc`) inserts a helper (`0x1b9db538c`, `stp x20,x19,[sp,#-0x20]!`) between K52 and `CMSParseSignerInfos`:

- `SP_S = K52_SP - 0x20 - 0x190`
- The dead chain field becomes `K52_SP - 0x20 - 0x98 = K52_SP - 0xb8 = X509_SP - 0x8`
- `X509_SP - 0x8` is exactly the callee x30 save slot; after the last `X509CertificateCheckSignature` call in the final check, that slot holds return address `0x1b9dbed78`, so `v26` becomes a code address and the anchor lookup fails (`0x9030B`, `flags=0`).

**The kext K52 has no such helper frame**, so the vulnerability is reachable on the kernel path.

---

## 3. Exploit Construction

### 3.1 Certificates and signers

- Certificate set (CMS certificates, order L, A, T, E):
  - **L**: attacker leaf, RSA-2048, CA=false, with Apple extension OID `1.2.840.113635.100.6.1.3` (NULL, critical) → cert policy flags = `0x100` (bit8, Apple iPhone App Store Prod).
  - **A**: attacker intermediate CA, CA=true, same OID → flags `0x100`, issued by T.
  - **T**: attacker self-signed root CA, CA=true, same OID → flags `0x100`.
  - **E**: real `Apple Root CA` (SKI `2bd06947947609fef46b8d2e40a6f7474d7f085e`, production root table index 0).
- SignerInfo order:
  - **A**: SID=L, digestAlgorithm=SHA-256, with signedAttrs:
    - `contentType = data`
    - `messageDigest = SHA256(CD blob)` (over the full CodeDirectory blob including the 8-byte CS_GenericBlob header)
    - `1.2.840.113635.100.9.2` = `SEQUENCE { OID(SHA-256), OCTET STRING(20B cdhash) }`
    - signature = RSA-SHA256 over the DER `SET OF` signedAttrs.
  - **B**: SID=T, no signedAttrs, valid RSA-SHA256 signature (with T's key) over the CD blob.
  - **C**: SID=E, no signedAttrs, signature = 256 bytes of `0x42` (invalid) over the CD blob.

### 3.2 Execution

- A validates first (signature, messageDigest, per-signer chain check), occupying the single output slot (status=0).
- B validates, but has the same digestType as A (SHA-256=4, not greater), so it does not replace the output slot; its `CMSBuildPath` sets `T->back` to the local chain field address `K52_SP-0x98`.
- C (leaf=E) has an invalid signature, but `CMSBuildPath` has already written `chain[0]=E` into the local chain field; the verification failure only writes C's own record status, and its digestType ties A so it does not replace the output slot. The output record remains A (status=0), and K52's subsequent `record+0xa8 == 0` check passes.
- The final X509 check uses the output record's chain (A's `{L, &T->next}`), whose top is T. `T->back` points to the local chain field, which currently holds E, so `v26=E`.
- The anchor check looks up E's SKI in the production Apple root table, finds Apple Root CA, compares E's SPKI with the root entry's SPKI (equal), and succeeds; the returned chain flag intersection is `0x100`.
- AMFI V2 hash-agility check: `hashAgilityType=4` (SHA-256) → XNU hashType 2; CD hashType=2; `agilityLen=20 > 0x13`; `memcmp(best_cdhash, agility_data, 20)==0`.
- AMFI policy checks:
  - `policyFlags & 0x18000001ff80 != 0` (suitable)
  - `policyFlags & 0x90 == 0` (developer mode not required)
  - `policyFlags & 0x80000001100 != 0` (App Store fast path)
  - denylist miss and no `com.apple.mis.warning` xattr → sets `CS_ENTITLEMENTS_VALIDATED`, validation category 4, skips amfid.

### 3.3 Version bounds

We statically verified every iOS 26.x CoreTrust/AMFI build instruction by instruction (see `reports/VERSION_BOUNDS_26.md` and sub-reports):

- **All 20 builds of iOS 26.0 – 26.7.5 are vulnerable**:
  - CoreTrust is source 171.x; K52/CMSParse/X509 logic is instruction-identical (only addresses/relocations and unrelated small functions differ);
  - K52 directly calls CMSParse (frame 0x190) and X509 (frame 0xb0); the dead slot is always `X509_SP+0x18`;
  - `validateSignerInfo` builds the chain before verification; `0xA0120/0xA0110` only writes status and returns 0;
  - CMSParse capacity 1, strict `>` replacement, `record+0x90 = signer_index+1`;
  - X509 still uses `v26 = **(_QWORD**)(chain[1]+8)` + SKI lookup + SPKI equality;
  - AMFI still uses the legacy K54→K52 single-pass path, no cmsBlob*.
- **Last vulnerable: 26.7.5 (23H250)**.
- **First fixed: 27.0 (24A435 / 24A437)**:
  - AMFI switches to B67 `cmsBlobInit` / B70 `cmsBlobVerify` / B71 `cmsBlobVerifyPolicy`;
  - B70 stores the selected signer index (record+0x90) into `ctx+164`;
  - B71's filter callback (`sub_944C500` equivalent) only calls CMSBuildPath for the selected signer with `record+0x90 == ctx+164`, so later invalid signers can no longer pollute the dead chain field;
  - adds a `chainPolicyFlags & ~leafCertFlags` check (`0x8ecf298`).
  - 27.0 and 27.0.1 CoreTrust/AMFI binaries are byte-identical; all 9 27.0 betas already contain the fix; 27.1 does not exist; 27.2/27.3 remain fixed.

---

## 4. TrollStore 3 Productization

### 4.1 Native signer `ct261_sign.c`

Input: a thin arm64 Mach-O signed by `ldid -Hsha256 -S<entitlements>` (with CD, requirements, XML entitlements, DER entitlements, etc.). Output:

- Keeps ldid's SHA-256 CodeDirectory and all special blobs;
- Computes the CD hash;
- Builds the three-signer CMS (A/B/C as above);
- Rebuilds the superblob (CD + original blobs + CMS blob slot 0x10000), updates `LC_CODE_SIGNATURE` datasize and `__LINKEDIT` filesize;
- Recomputes all CD code page hashes (load commands may span multiple pages);
- Produces a binary accepted by 26.x TXM/AMFI.

`ct261_sign` does not rely on ldid's SHA1+SHA256 dual-CD layout; we force a single SHA-256 CD via `ldid -Hsha256` and replace the signature with our CMS.

### 4.2 Rebuilt `trollstorehelper`

Based on TrollStore 2.1.1 source:

- `RootHelper/main.m`: replace the old `apply_coretrust_bypass(...)` (fastPathSign / CVE-2023-41991) with `ct261_sign_macho(...)`;
- `signAdhoc`: add `-Hsha256` to the ldid invocation;
- `RootHelper/Makefile`: add `ct261_sign.c` and `version_stub.c` (provides `___isOSVersionAtLeast`, etc., for the compiler-rt-less theos environment), link ChOma iOS `libcrypto.a` and SDK `libarchive.tbd`;
- Sign the helper itself with `ldid -Hsha256 -S RootHelper/entitlements.plist` + `ct261_sign`.

### 4.3 Repackaged TrollStore.app

- Main `TrollStore`: extract original entitlements, `ldid -r` → `ldid -Hsha256 -S<ents>` → `ct261_sign`;
- `PersistenceHelper`: rebuilt TrollHelper binary, signed with `ldid -Hsha256 -S<ents>` + `ct261_sign`;
- `trollstorehelper`: the rebuilt helper from 4.2;
- Bundled `ldid`: Procursus `ldid_iphoneos_arm64` (originally unsigned), re-signed with `platform-application + container-required=false + no-sandbox` entitlements + `ct261_sign`; `ldid.version` written;
- Info.plist / control version bumped to **3.0.0**.

### 4.4 Rebuilt TrollHelper / PersistenceHelper

- Built with `EMBEDDED_ROOT_HELPER=1`, embedding the root helper (with `ct261_sign` logic);
- `Shared/TSListControllerShared.m`: prefer a bundled `TrollStore.tar` in the app bundle, falling back to GitHub download only if absent; `Resources/TrollStore.tar` contains our 26.x-signed TrollStore.app;
- Binary signed with TrollHelper entitlements + `ct261_sign`.

### 4.5 Pwnify-style fat-slice injection (direct install, not compatible with re-signing sideload tools)

- `inject_fat.py` injects the exploit-signed PersistenceHelper (arm64 slice) into the victim app's main fat binary;
- On launch, the kernel loads the exploit-signed helper slice; AMFI/TXM accepts it based on our CoreTrust signature and grants `platform-application` / `no-sandbox` / `persona-mgmt` / `MobileInstallationHelperService` entitlements;
- The helper UI uses the bundled `TrollStore.tar` and installs TrollStore as a system app through the embedded root helper;
- Afterwards, all IPAs are re-signed and installed by TrollStore's `trollstorehelper` using the bundled ldid + `ct261_sign`.

**Critical limitation (sideload tool compatibility)**: this mechanism requires the helper slice to retain its iOS 26.x CoreTrust CMS signature and privileged entitlements unchanged, so it only works for **direct installation paths that do not re-sign the main binary** (for example, the test VM via `apps.install`, or any install path that preserves the original signature).

It is **not compatible with mainstream sideload tools such as AltStore, Sideloadly, or Xcode**:

- Those tools re-sign every Mach-O slice in the app bundle with the user's Apple developer certificate. AltStore's AltSign `ldid` walks every slice of a fat container and rebuilds the CodeDirectory/CMS, overwriting the helper slice's CoreTrust signature.
- After re-signing, the helper only keeps the entitlements allowed by the provisioning profile and no longer has `platform-application`, `com.apple.private.security.no-sandbox`, `com.apple.private.persona-mgmt`, `MobileInstallationHelperService`, etc.
- In addition, a normal developer-signed app is sandboxed and cannot execute an external helper via `posix_spawn` (measured on the VM: returns `EPERM`/1). The alternative "normal outer app extracts and launches an embedded helper" approach therefore does not work either.

Consequently, the 3.0.0 `TrollStoreInstaller.ipa` is only usable for direct installation of the pre-signed IPA (as in the VM verification); stock-device bootstrap through mainstream sideload tools needs a different path — which is the 3.1.0 `TrollStoreBootstrap`.

### 4.6 TrollStore 3.1.0: TrollStoreBootstrap + Hotd0g + LaunchServices csstore hijack

3.1.0 adds `TrollStoreBootstrap.ipa`, a normal app that can be re-signed and installed by AltStore/Sideloadly/Xcode. Design:

1. **Helper embedded as a data resource**: the Bootstrap app contains `helper_payload.bin` (16-byte `TS3HELPER0000001` header + `ct261_sign`-signed `TrollStorePersistenceHelper`, with entitlements `application-identifier=com.apple.tips` plus `platform-application` / `no-sandbox` / `persona-mgmt` / `MobileInstallationHelperService`, etc.) and `TrollStore.tar`. Because `helper_payload.bin` is not a Mach-O, AltStore/Sideloadly re-signing the Bootstrap app does not overwrite the helper's CMS.
2. **Hotd0g sandbox escape**: at runtime the Bootstrap app invokes the public `hotd0g` escape (iOS 15.0–27.3 RC, GPL-3.0; shim based on the hotd0g PoC with ForceDuo's local-carrier fallback) to obtain sandbox extensions for `/private/var/mobile/Media` and `/private/var/mobile/Containers/Data/InternalDaemon`. It first tries the iCloud Drive carrier and falls back to a hidden file in the app's own Documents; no App Group or extra entitlement is required.
3. **Locate the LaunchServices csstore**: `lsd` uses `/private/var/mobile/Containers/Data/InternalDaemon/<UUID>/Library/Caches/com.apple.LaunchServices-*-v2.csstore` (plus a `SystemDataOnly-...` copy). On the VM this file is owned by mobile `501:501`, mode `660`, so it is writable after Hotd0g grants access.
4. **Parse the csstore**: format is `bdsl` v2; the catalog at header offset `0x14` points to tables such as `Bundle`, `Alias`, and `<string>`. In a `Bundle` record, `+0x0c` is the string ID of the bundle ID and `+0x00` is the Alias ID; an `Alias` unit's data is the ASCII path (with a trailing `/`).
5. **Same-length Alias overwrite**: take the `com.apple.tips` Alias path (on the iOS 26.1 VM: `/private/var/containers/Bundle/Application/<UUID>/Tips.app/`, 89 bytes) and build an equal-length path `/private/var/mobile/Media/<pad>/Tips.app/` (53 `T`s on the VM). Overwrite the Alias unit data in place; because the length is unchanged, no unit size, hashmap, or string-table update is needed.
6. **Write the fake bundle**: under `/private/var/mobile/Media/<pad>/Tips.app/`, write:
   - `Tips`: the extracted exploit-signed helper binary (mode 0755);
   - `Info.plist`: `CFBundleIdentifier=com.apple.tips`, `CFBundleExecutable=Tips`, name `Tips`;
   - `TrollStore.tar`: the signed 3.1.0 TrollStore archive.
7. **Recompute the csstore checksum**: compute `CRC32(initial=0x6e797267)` over `bytes[0x64:size]` (`size` is the u32 at header `+0x0c`), take the low 16 bits (if 0–2, use `|= 0xe000`), and write it to header `+0x06`. Write the csstore back with `O_WRONLY|O_TRUNC`, preserving owner/mode.
8. **Trigger via reboot**: after the user reboots, `lsd` reads the modified csstore and `com.apple.tips` points to `/private/var/mobile/Media/.../Tips.app`. Because the record is a **System app**, FrontBoard skips the extra libmis check for user apps; kernel AMFI K52 accepts the helper's 26.x CMS and grants `platform-application`, `no-sandbox`, `persona-mgmt`, etc. The helper then installs TrollStore 3.1.0 from the bundled `TrollStore.tar` via the embedded root helper.

Key limitations and notes:

- It does not write the uid-33 system app bundle (`/private/var/containers/Bundle/Application/...`); it only modifies the mobile-owned LaunchServices DB, avoiding the need for root file permissions.
- The Alias must be overwritten with an **equal-length** path. Bundle record size/offsets may vary across iOS 26 builds; the current implementation uses the iOS 26.1 layout (`+0x0c` = bundle ID string ID, `+0x00` = Alias ID) and can be made self-discovering later.
- `hotd0g` is an independent public sandbox escape; if Apple patches it in a future build, a new bootstrap escape is needed. The VM test used a debug build signed with `ct261` + no-sandbox entitlements (direct file access) to validate the csstore patcher; the release build obtains the same access via Hotd0g, so the Hotd0g path still needs final confirmation on a real device.
- The `com.apple.tips` LaunchServices record is replaced; restoring Tips requires rolling back the csstore or deleting/reinstalling Tips. A reboot is required so `lsd` reloads the database.

---

## 5. Dynamic Verification (iPhone 13 iOS 26.1 VM)

> Note: the VM boot-args contain `amfi_get_out_of_my_way=1` / `cs_enforcement_disable=1`, but **TXM still reports CodeSignature errors and refuses invalid binaries**; old fastPathSign-signed TrollStore is rejected by TXM, while our 26.x CMS-signed binaries launch normally. Kernel AMFI policy itself should still be finally confirmed on a real device or a VM without `amfi_get_out_of_my_way`.

### 5.1 CoreTrust signature verification

- `harness_k52` (calls 26.1 libmis internals with kext K52 stack layout):
  - `cms_A_only.der` (A only) → `x509ret=0x9030B flags=0`
  - `cms_AB.der` (A + B(T leaf)) → `0x9030B flags=0`
  - `cms_ACB.der` (A + C(E) + B(T)) → `0x9030B flags=0`
  - `cms_ABC_Crand.der` (C leaf=random self-signed) → `0x9030B flags=0`
  - **`cms_ABC.der` (A + B(T) + C(E)) → `x509ret=0x0 flags=0x100`**
  - works with allow_test=0/1.
- `harness_macho` on the full Mach-O:
  - `x509ret=0x0 flags=0x100`
  - `digestType=4`
  - `agility: type=4 len=20 data=8e2edfb0...` (equals CD hash)
  - `suitable=1 fastpath_mask=1 dev_requires_mode=0`
- Control: libmis `CTEvaluateAMFICodeSignatureCMS` returns `flags=0` (due to the extra 0x20 helper frame), while `CTAmfiVerifyCertificateChain` returns `chainFlags=0x100`, confirming the chain back-pointer primitive itself.

### 5.2 TrollStore 3.0.0 end-to-end

1. `TrollStore_300.ipa` installs as a system app, launches successfully; `apps.info` reports build `3.0.0`; no new TXM CodeSignature errors;
2. Rebuilt `trollstorehelper install force /tmp/TS3Test_troll.ipa`:
   - `ldid -Hsha256 -S<ents>` succeeds;
   - `ldid -Hsha256 -s <app>` succeeds;
   - `ct261_sign_macho` succeeds on the test app (`Applied CoreTrust 26.1 bypass!`);
   - installs and registers com.ts3.test, returns 0;
3. Launching com.ts3.test shows a blue screen with `TS3 TEST OK`, no new TXM errors;
4. Rebuilt TrollHelper/PersistenceHelper installs and launches; UI shows TrollStore Helper;
5. Embedded root helper `install-trollstore /tmp/TrollStore.tar` installs TrollStore successfully (`[installTrollStore] installApp => 0`);
6. The final injected installer `TrollStoreInstaller.ipa` (3.0.0 helper slice + bundled `TrollStore.tar`) was installed directly via `apps.install` (without re-signing) and launched as TrollStore Helper: UI tree shows `TrollStore Helper` / `TrollStore, Installed, 3.0.0` / `Refresh App Registrations` / `Register Persistence Helper`; running its embedded root helper `install-trollstore <bundle>/TrollStore.tar` returns `[installTrollStore] installApp => 0`, proving both fat-slice injection and bundled-tar installation work on 26.1. Note: this test did **not** simulate AltStore/Sideloadly re-signing, so it does not demonstrate compatibility with those tools (see sections 4.5 and 6).

### 5.3 TrollStore 3.1.0 Bootstrap App end-to-end

1. `TrollStoreBootstrap` was signed with `ct261` + `platform-application` + `no-sandbox` entitlements (debug build, simulating Hotd0g's granted access to mobile-owned files in the VM), installed via `apps.install`, and launched.
2. The app log showed:
   - `direct access OK: /private/var/mobile/Media`
   - `direct access OK: /private/var/mobile/Containers/Data/InternalDaemon`
   - `com.apple.tips: /System/Library/AppPlaceholders/Tips.app/ -> /private/var/mobile/Media/TTTTT/Tips.app/` (SystemDataOnly csstore)
   - `com.apple.tips: /private/var/containers/Bundle/Application/.../Tips.app/ -> /private/var/mobile/Media/TTT.../Tips.app/` (main csstore)
   - both csstores reported `patched csstore` and `checksum updated`.
3. The VM was fully rebooted.
4. `apps.info com.apple.tips` reported:
   - `bundle_path = /private/var/mobile/Media/TTT.../Tips.app`
   - `type = System`
   - `signer = 0000000000`
5. Launching `com.apple.tips` showed **TrollStore Helper** in the foreground, with no new TXM CodeSignature errors.
6. Running the fake Tips bundle's embedded root helper:
   `install-trollstore <bundle>/TrollStore.tar` → `[installTrollStore] installApp => 0`, `installed troll store? 1`.
7. `apps.info com.opa334.TrollStore` reported build **3.1.0**.

Note: this VM test used the debug build's direct access to mobile-owned files to validate csstore parsing/patching, fake-bundle writing, reboot persistence, System-app launch, and TrollStore 3.1.0 installation. The release Bootstrap app obtains the same file access via `hotd0g`; the Hotd0g path itself needs final confirmation on a real device / non-debug build.

---

## 6. Limitations and Notes

1. **VM AMFI is disabled by boot-args**: kernel AMFI's final policy decision cannot be directly observed in the VM; we validated it indirectly via the kext-layout `harness_macho` and TXM's actual acceptance of the signatures. Final confirmation on a real device / a VM without `amfi_get_out_of_my_way` is still recommended.
2. **The 3.0.0 Pwnify installer is incompatible with re-signing sideload tools; 3.1.0 uses a Bootstrap app**: `TrollStoreInstaller.ipa` (3.0.0) relies on the helper slice's 26.x CMS signature and privileged entitlements; AltStore/Sideloadly/Xcode re-sign every Mach-O slice and overwrite the CMS, so it cannot be installed with those tools. The 3.1.0 `TrollStoreBootstrap.ipa` embeds the helper as a header-prefixed data resource and uses the `hotd0g` sandbox escape to modify the LaunchServices csstore, enabling installation through AltStore/Sideloadly/Xcode. It requires a reboot, depends on the independent `hotd0g` bug (if Apple patches it, a new bootstrap escape is needed), and replaces the Tips LaunchServices record.
3. **iOS 27.x is not supported**: since 27.0, AMFI uses the three-stage cmsBlob pipeline + signer-index filter; all 27.x versions (27.0/27.0.1/27.2/27.3) are unaffected.
4. **Entitlements**: TrollStore.app, helper, ldid, and TrollHelper all use ldid-generated XML + DER entitlements; `ct261_sign` preserves all special blobs, AMFI fast path sets `CS_ENTITLEMENTS_VALIDATED`, and the DER entitlements then take effect.
5. **Research use only**: this repository and release are for security research, interoperability, and personal device testing. Follow local laws.

### 6.1 Does the exploit depend on any device/version-specific offsets or values?

**No dependency on**:

- absolute kernel addresses, the KASLR slide, kernel heap/stack addresses, or ROP/JOP gadget addresses;
- device model or chip model. The CMS exploit payload is pure data and applies to any device running an affected iOS 26.x build; dynamic verification was performed on an iPhone 13 (iPhone14,5) / iOS 26.1 (23B85);
- hardcoded kernel function addresses. Addresses such as `0x9a82118`, `0x9a7ec7c`, and `0x9a86494` in the analysis are used only for locating and explaining the code; they are not part of the final exploit payload or the productized binaries.

**Depends on, but statically verified identical across all 20 builds of iOS 26.0–26.7.5**:

- Relative stack layout of the CoreTrust kext: K52 frame, `CMSParseSignerInfos` frame `0x190` (local record at `SP_S+0x60`, chain field at `record+0x98`), `X509ChainCheckPathWithOptions` frame `0xb0`, dead slot `X509_SP+0x18`, and the `byte16=1` path not writing `[sp+0x18]`;
- K52 options: `chainLen=3`, required policy mask `0xd8800013fff8`, `byte16=1`, `byte17=allow_test` (either 0 or 1 works), `byte18/19=0`, no anchor key;
- `CMSParseSignerInfos` selection logic: output record capacity 1, replacement only when digestType is strictly greater, `record+0x90 = signer_index+1`;
- `validateSignerInfo`: `CMSBuildPath` before signature verification; `0xA0120/0xA0110` only writes `record+0xa8` and returns 0;
- X509 final check: `v26 = **(_QWORD **)(chain[1]+8)`; certificate struct fields `+0x58` SPKI, `+0xb8` SKI, `+0x120` next, `+0x128` back;
- Apple root table entry 0 is Apple Root CA, SKI `2bd06947947609fef46b8d2e40a6f7474d7f085e`, SPKI matching the bundled `cert3.pem`;
- digestType values (SHA-256=4), the `.9.2` hash-agility attribute format, and AMFI V2 hash-agility acceptance of type 4 + 20-byte CD hash;
- AMFI policy masks: suitable `0x18000001ff80`, App Store fast path `0x80000001100`, developer mode `0x90` (`policyFlags=0x100` satisfies both suitable and fast path).

**Productization tooling dependencies (structural, independent of device/iOS version)**:

- `ct261_sign` requires a thin 64-bit Mach-O input whose ldid-generated CodeDirectory uses SHA-256 (hashType=2, hashSize=32), page size 4096, and `codeLimit == LC_CODE_SIGNATURE.dataoff`; it preserves special blobs such as requirements and XML/DER entitlements and recomputes the CD page hashes. `ldid -Hsha256` produces exactly this layout;
- Before calling `ct261_sign_macho`, `trollstorehelper` uses ChOma's `fat_find_preferred_slice` to extract the preferred slice, so fat binaries are handled as well (other slices are discarded, matching the original TrollStore behavior);
- The Pwnify-style injection in `inject_fat.py` is installer packaging: it injects the helper's arm64 slice into the victim's fat container and depends on OS loader slice-selection behavior, not on the CoreTrust vulnerability itself. Slice selection may need adjustment for different device architectures. This packaging does not solve the problem that AltStore/Sideloadly/Xcode re-sign every slice (see section 4.5).
- `TrollStoreBootstrap` depends on the public `hotd0g` sandbox escape for write access to mobile-owned files; it does not depend on absolute device addresses or kernel offsets, but depends on the `lsd` LaunchServices csstore layout (`bdsl` v2, `Bundle` record `+0x0c` bundle ID string ID, `+0x00` Alias ID, `Alias` table ASCII path, header `+0x0c` size, `+0x06` CRC16) and on `com.apple.tips` existing. The Alias must be overwritten with an equal-length path, determined by the original path length.
- The Bootstrap fake bundle is placed under `/private/var/mobile/Media/`, so it does not need uid-33 write access to the system app bundle; it does depend on Hotd0g remaining usable on the target build (README lists iOS 15.0–27.3 RC).

**Bounds and validity**:

- Supports only iOS 26.0–26.7.5; starting with 27.0, AMFI switches to the three-stage cmsBlob pipeline and filters by the selected signer index, so the vulnerability no longer works;
- The attacker certificates in `ct261_keys.h` are valid from 2026-01-01 to 2035-12-30; AMFI's current options do not check certificate validity, so this has no effect on 26.x. If validity checking is enabled in a future version, the certificates would need to be regenerated.

---

## 7. Files and Reproduction

Repository layout:

- `RootHelper/ct261_sign.c`, `RootHelper/ct261_keys.h`: 26.x signer and attacker certs/keys;
- `RootHelper/main.m`: switched to `ct261_sign_macho`;
- `TrollHelper/`: PersistenceHelper with embedded root helper + bundled `TrollStore.tar`;
- `Bootstrap/`: `TrollStoreBootstrap` installer source (`main.m`, `LSPatcher.m`, `TSHotdog.m`, `Hotd0gShim.m/.h`, `Resources/Info.plist`, `scripts/make_payload.sh`);
- `Bootstrap/LICENSE.hotd0g`: hotd0g GPL-3.0 license;
- `WRITEUP_zh.md` / `WRITEUP_en.md`: Chinese/English technical write-ups;
- Release assets: `TrollStoreBootstrap.ipa`, `TrollStore.tar`, `TrollStore_310.ipa`, `TrollHelperApp_310.ipa`, etc.

Local build (Linux + Theos):

```bash
export THEOS=/home/non-root-user/theos
make -C RootHelper DEBUG=0
make -C TrollHelper EMBEDDED_ROOT_HELPER=1 FINALPACKAGE=1
# Bootstrap: prepare helper payload and TrollStore.tar first
Bootstrap/scripts/make_payload.sh <TrollStorePersistenceHelper> <ents_PersistenceHelperApp.plist> <ct261_sign_host>
cp <TrollStore.tar> Bootstrap/Resources/TrollStore.tar
make -C Bootstrap DEBUG=0 FINALPACKAGE=1
```

Host signing:

```bash
LDID=/home/non-root-user/theos/toolchain/linux/iphone/bin/ldid
SIGN=./ct261_sign
$LDID -Hsha256 -S/path/to/entitlements.plist <binary>
$SIGN <binary>
```

---

## 8. Credits

- opa334 and TrollStore contributors: TrollStore framework, helper, TrollHelper, uicache, ldid integration;
- ProcursusTeam: ldid;
- Google TAG and alfiecg_dev: CVE-2023-41991 research and TrollStore 2 automated bypass;
- Simon Münch (@lostfnm): hotd0g sandbox escape (GPL-3.0);
- 34306 / ForceDuo: local-carrier fallback and integration reference for hotd0g (GPL-3.0);
- Everyone who keeps researching on iOS 26.x.
