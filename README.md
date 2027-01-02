# TrollStore

TrollStore is a permasigned jailed app that can permanently install any IPA you open in it.

This branch is **TrollStore 3.2.0 for iOS 26.x**, powered by a new CoreTrust K52 multi-signer chain back-pointer vulnerability.

> **Initial device support (3.2.0): devices without TXM only.** This release supports A13/A14 iPhones (iPhone SE 2nd generation, iPhone 11 series, iPhone 12 series) and TXM-free iPads (A12/A12X/A12Z/A13/A14/M1 models). A15 and newer iPhones (iPhone 13 and later) and TXM iPads (iPad mini 6, M2/M4 iPad Pro, iPad Air 6, iPad 11th gen, iPad mini 7, etc.) use TXM on iOS 26.x, which currently rejects the helper signature; they are not supported in this initial release. iOS 27.0 and later are fixed and not supported.

Supported versions: **iOS 26.0 – 26.6.x** for the non-jailbroken installer (CVE-2026-84598 file-write primitive). Jailbroken iOS 26.x devices within the supported no-TXM device set are also supported. The installer refuses iOS 26.7 and newer by default.

Legacy TrollStore 2 (CVE-2023-41991) supported iOS 14.0 beta 2 – 16.6.1, 16.7 RC (20H18), and 17.0. Versions 17.0.1 – 25.x remain unsupported.

Detailed technical write-ups:

- [Chinese write-up (WRITEUP_zh.md)](WRITEUP_zh.md)
- [English write-up (WRITEUP_en.md)](WRITEUP_en.md)

## Installing TrollStore

### Non-jailbroken iOS 26.x devices (A13/A14 only)

Use **`TrollStoreInstaller_NonJB_320.zip`**. It contains the host-side Python installer (`install_trollstore.py`), the signed helper (`assets/helper`), and `assets/TrollStore.tar`.

Supported devices (no TXM) on iOS 26.0 – 26.6.x:

- iPhone SE (2nd generation) — iPhone12,8
- iPhone 11 / 11 Pro / 11 Pro Max — iPhone12,1 / iPhone12,3 / iPhone12,5
- iPhone 12 mini / iPhone 12 / iPhone 12 Pro / iPhone 12 Pro Max — iPhone13,1 – iPhone13,4
- iPad Pro 11-inch (1st/2nd/3rd gen) — iPad8,1–8,4 / iPad8,9–8,10 / iPad13,4–13,7
- iPad Pro 12.9-inch (3rd/4th/5th gen) — iPad8,5–8,8 / iPad8,11–8,12 / iPad13,8–13,11
- iPad Air (3rd/4th/5th gen) — iPad11,3–11,4 / iPad13,1–13,2 / iPad13,16–13,17
- iPad (8th/9th/10th gen) — iPad11,6–11,7 / iPad12,1–12,2 / iPad13,18–13,19
- iPad mini (5th gen) — iPad11,1–11,2

Steps:

1. Install the host dependencies: Python 3, `libimobiledevice`, and `libplist` (macOS: `brew install libimobiledevice libplist`; Linux: install the corresponding distribution packages).
2. Connect the device via USB, trust the computer, and unlock it.
3. From the extracted installer directory, run `python3 install_trollstore.py` (add `--udid <UDID>` if multiple devices are connected; `--dry-run` only prints the target path).
4. The script overwrites the Tips executable with the signed helper using CVE-2026-84598 (`mobilebackup2` DeviceLink `DLSendFile`).
5. Unlock the device and open the **Tips** app (`com.apple.tips`). Tap **Install TrollStore**. The helper runs with privileged entitlements and installs TrollStore from the embedded `TrollStore.tar`.
6. Respring and open TrollStore.

> The installer supports only the no-TXM device list above and iOS 26.0–26.6.x. On A15+ iPhones and TXM iPads, TXM currently rejects the helper signature, so do not attempt installation on those devices with this release. `--force` is for development testing only.

### Jailbroken iOS 26.x devices

Use **`TrollStoreInstaller_JB.ipa`** (or `TrollHelperApp_320.ipa` / the RootHide `.deb` package):

1. Install the IPA on the jailbroken device **without re-signing** (Filza, `ipainstaller`, `appinst`, or a jailbreak package manager). The installer needs its pre-applied iOS 26.x CoreTrust signature and privileged entitlements (`platform-application`, `no-sandbox`, `persona-mgmt`, `MobileInstallationHelperService`) to spawn its embedded root helper.
2. Open **TrollStore Installer** (TrollHelper).
3. Tap **Install TrollStore**. It installs TrollStore 3.2.0 from the bundled `TrollStore.tar` using the embedded root helper.
4. Respring and open TrollStore.

> Do **not** install this IPA through AltStore/Sideloadly/Xcode; those tools re-sign the binary and strip the privileged entitlements, so the embedded root helper cannot run. This initial 3.2.0 release targets no-TXM devices (A13/A14 iPhones and A12/A12X/A12Z/A13/A14/M1 iPads); A15+ jailbroken devices and TXM iPads are not yet validated.

Release assets:

- `TrollStoreInstaller_NonJB_320.zip` – non-jailbroken installer package for A13/A14 devices (Python + libimobiledevice installer, signed helper, `TrollStore.tar`)
- `TrollStore.tar` – TrollStore 3.2.0 app archive (used by the installer and updates)
- `TrollStore_320.ipa` – TrollStore 3.2.0 app bundle as an IPA
- `TrollHelperApp_320.ipa` – TrollStore Helper / PersistenceHelper with embedded root helper and bundled `TrollStore.tar`
- `TrollStoreInstaller_JB.ipa` – jailbroken-device installer (same TrollHelper mechanism, display name “TrollStore Installer”)
- `com.opa334.trollstoreinstaller_3.2.0_iphoneos-arm64e.deb` – RootHide package of the jailbroken installer

For a full explanation of the vulnerability, version bounds, and the productization pipeline, see the write-ups above.

## Updating TrollStore

When a new TrollStore update is available, a button to install it will appear at the top in the TrollStore settings. After tapping the button, TrollStore will automatically download the update, install it, and respring.

Alternatively (if anything goes wrong), you can download the TrollStore.tar file under Releases and open it in TrollStore, TrollStore will install the update and respring.

## Uninstalling an app

Apps installed from TrollStore can only be uninstalled from TrollStore itself, tap an app or swipe it to the left in the 'Apps' tab to delete it.

## Persistence Helper

The CoreTrust bug used in TrollStore is only enough to install "System" apps, this is because FrontBoard has an additional security check (it calls libmis) every time before a user app is launched. Unfortunately it is not possible to install new "System" apps that stay through an icon cache reload. Therefore, when iOS reloads the icon cache, all TrollStore installed apps including TrollStore itself will revert back to "User" state and will no longer launch.

The only way to work around this is to install a persistence helper into a system app, this helper can then be used to reregister TrollStore and its installed apps as "System" so that they become launchable again, an option for this is available in TrollStore settings.

On jailbroken iOS 14 when TrollHelper is used for installation, it is located in /Applications and will persist as a "System" app through icon cache reloads, therefore TrollHelper is used as the persistence helper on iOS 14.

## URL Scheme

As of version 1.3, TrollStore replaces the system URL scheme "apple-magnifier" (this is done so "jailbreak" detections can't detect TrollStore like they could if TrollStore had a unique URL scheme). This URL scheme can be used to install applications right from the browser, or to enable JIT from the app itself (only 2.0.12 and above), the format goes as follows:

- `apple-magnifier://install?url=<URL_to_IPA>`
- `apple-magnifier://enable-jit?bundle-id=<Bundle_ID>`

On devices that don't have TrollStore (1.3+) installed, this will just open the magnifier app.

## Features

The binaries inside an IPA can have arbitrary entitlements, fakesign them with ldid and the entitlements you want (`ldid -S<path/to/entitlements.plist> <path/to/binary>`) and TrollStore will preserve the entitlements when resigning them with the fake root certificate on installation. This gives you a lot of possibilities, some of which are explained below.

### Banned entitlements

iOS 15 on A12+ has banned the following three entitlements related to running unsigned code, these are impossible to get without a PPL bypass, apps signed with them will crash on launch.

`com.apple.private.cs.debugger`

`dynamic-codesigning`

`com.apple.private.skip-library-validation`

### Unsandboxing

Your app can run unsandboxed using one of the following entitlements:

```xml
<key>com.apple.private.security.container-required</key>
<false/>
```

```xml
<key>com.apple.private.security.no-container</key>
<true/>
```

```xml
<key>com.apple.private.security.no-sandbox</key>
<true/>
```

The third one is recommended if you still want a sandbox container for your application.

You might also need the platform-application entitlement in order for these to work properly:

```xml
<key>platform-application</key>
<true/>
```

Please note that the platform-application entitlement causes side effects such as some parts of the sandbox becoming tighter, so you may need additional private entitlements to circumvent that. (For example afterwards you need an exception entitlement for every single IOKit user client class you want to access).

In order for an app with `com.apple.private.security.no-sandbox` and `platform-application` to be able to access it's own data container, you might need the additional entitlement:

```xml
<key>com.apple.private.security.storage.AppDataContainers</key>
<true/>
```

### Root Helpers

When your app is not sandboxed, you can spawn other binaries using posix_spawn, you can also spawn binaries as root with the following entitlement:

```xml
<key>com.apple.private.persona-mgmt</key>
<true/>
```

You can also add your own binaries into your app bundle.

Afterwards you can use the [spawnRoot function in TSUtil.m](./Shared/TSUtil.m#L79) to spawn the binary as root.

### Things that are not possible using TrollStore

- Getting proper platformization (`TF_PLATFORM` / `CS_PLATFORMIZED`)
- Spawning a launch daemon (Would need `CS_PLATFORMIZED`)
- Injecting a tweak into a system process (Would need `TF_PLATFORM`, a userland PAC bypass and a PMAP trust level bypass)

### Compilation

To compile TrollStore, ensure [theos](https://theos.dev/docs/installation) is installed. Additionaly ensure [brew](https://brew.sh/) is installed and install [libarchive](https://formulae.brew.sh/formula/libarchive) from brew.

The experimental `Bootstrap/` source remains in the repository for research only; it is not a working installation method and is not shipped in releases.

## Credits and Further Reading

Officeyutong - Found and analyzed the iOS 26.x CoreTrust K52 multi-signer chain back-pointer vulnerability, built the 26.x signer and TrollStore 3 productization.

Simon Münch (@lostfnm) - hotd0g sandbox escape (GPL-3.0).

34306 / ForceDuo - hotd0g local-carrier fallback and integration reference (GPL-3.0).

[@alfiecg_dev](https://twitter.com/alfiecg_dev/) - Found the CoreTrust bug that allows TrollStore to work through patchdiffing and worked on automating the bypass.

Google Threat Analysis Group - Found the CoreTrust bug as part of an in-the-wild spyware chain and reported it to Apple.

[@LinusHenze](https://twitter.com/LinusHenze) - Found the installd bypass used to install TrollStore on iOS 14-15.6.1 via TrollHelperOTA, as well as the original CoreTrust bug used in TrollStore 1.0.

[Fugu15 Presentation](https://youtu.be/rPTifU1lG7Q)

[Write-Up on the first CoreTrust bug with more information](https://worthdoingbadly.com/coretrust/).
