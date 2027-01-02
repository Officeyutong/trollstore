# TrollStore

TrollStore is a permasigned jailed app that can permanently install any IPA you open in it.

This branch is **TrollStore 3.1.2 for iOS 26.x**, powered by a new CoreTrust K52 multi-signer chain back-pointer vulnerability.

Supported versions (TrollStore 3.1.2): **iOS 26.0 – 26.7.5 (all builds)**.

Legacy TrollStore 2 (CVE-2023-41991) supported iOS 14.0 beta 2 – 16.6.1, 16.7 RC (20H18), and 17.0. Versions 17.0.1 – 25.x remain unsupported; **iOS 27.0 and later are fixed and not supported**.

Detailed technical write-ups:

- [Chinese write-up (WRITEUP_zh.md)](WRITEUP_zh.md)
- [English write-up (WRITEUP_en.md)](WRITEUP_en.md)

## Installing TrollStore

### Jailbroken iOS 26.x devices

Use **`TrollStoreInstaller_JB.ipa`** (or `TrollHelperApp_312.ipa`):

1. Install the IPA on the jailbroken device **without re-signing** (Filza, `ipainstaller`, `appinst`, or a jailbreak package manager). The installer needs its pre-applied iOS 26.x CoreTrust signature and privileged entitlements (`platform-application`, `no-sandbox`, `persona-mgmt`, `MobileInstallationHelperService`) to spawn its embedded root helper.
2. Open **TrollStore Installer** (TrollHelper).
3. Tap **Install TrollStore**. It installs TrollStore 3.1.2 from the bundled `TrollStore.tar` using the embedded root helper.
4. Respring and open TrollStore.

> Do **not** install this IPA through AltStore/Sideloadly/Xcode; those tools re-sign the binary and strip the privileged entitlements, so the embedded root helper cannot run. This installer is for iOS 26.x; older iOS versions need legacy TrollStore 2.

### Stock (non-jailbroken) iOS 26 devices

On a stock iOS 26 device, sideload **`TrollStoreBootstrap.ipa`** with AltStore, Sideloadly, SideStore, or Xcode (any normal developer certificate). Then:

1. Open **TrollStore Bootstrap** on the device.
2. Let it patch LaunchServices (it uses the public `hotd0g` sandbox escape to reach mobile-owned files and redirects `com.apple.tips` to an exploit-signed helper bundle under `/private/var/MobileSoftwareUpdate/MobileAsset/AssetsV2/`).
3. Reboot the device.
4. Open the **Tips** app. It is now the exploit-signed TrollStore Helper running as a System app.
5. Tap **Install TrollStore**. The helper uses the bundled `TrollStore.tar` and embedded root helper to install TrollStore 3.1.2.
6. Open TrollStore and install any IPA; `trollstorehelper` re-signs apps with `ldid -Hsha256` + the iOS 26.x CoreTrust CMS signature.

> **Note:** The bootstrap app embeds the exploit-signed helper as an obfuscated data resource (not a Mach-O slice), so AltStore/Sideloadly re-signing does not destroy the helper's CoreTrust signature. The sandbox escape is a separate public bug (`hotd0g`, iOS 15.0–27.3 RC); if Apple patches it in a future build, a new bootstrap escape would be needed. The patch replaces the LaunchServices record for Tips; to restore Tips, revert the csstore change or reinstall Tips.

Release assets:

- `TrollStoreBootstrap.ipa` – bootstrap app to sideload with AltStore/Sideloadly/Xcode
- `TrollStore.tar` – TrollStore 3.1.2 app archive (used by the bootstrap helper / updates)
- `TrollStore_312.ipa` – TrollStore 3.1.2 app bundle as an IPA
- `TrollHelperApp_312.ipa` – TrollStore Helper / PersistenceHelper with embedded root helper and bundled `TrollStore.tar`
- `TrollStoreInstaller_JB.ipa` – jailbroken-device installer (same TrollHelper mechanism, display name “TrollStore Installer”)

Legacy direct-install artifact (only for VM/direct installation without re-signing, **not** compatible with AltStore/Sideloadly/Xcode): `TrollStoreInstaller.ipa` from the 3.0.0 release.

For a full explanation of the vulnerability, version bounds (iOS 26.0–26.7.5 vulnerable, iOS 27.0 first fixed), and the productization pipeline, see the write-ups above.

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

To build the 3.1.2 Bootstrap app:

```bash
export THEOS=/home/non-root-user/theos
# prepare helper_payload.bin (signed with ct261, application-identifier=com.apple.tips)
Bootstrap/scripts/make_payload.sh <TrollStorePersistenceHelper> <ents_PersistenceHelperApp.plist> <ct261_sign_host>
cp <TrollStore.tar> Bootstrap/Resources/TrollStore.tar
make -C Bootstrap DEBUG=0 FINALPACKAGE=1
```

`Bootstrap/Hotd0gShim.m/.h` is derived from hotd0g (GPL-3.0); see `Bootstrap/LICENSE.hotd0g`.

## Credits and Further Reading

Officeyutong - Found and analyzed the iOS 26.x CoreTrust K52 multi-signer chain back-pointer vulnerability, built the 26.x signer and TrollStore 3 productization.

Simon Münch (@lostfnm) - hotd0g sandbox escape (GPL-3.0).

34306 / ForceDuo - hotd0g local-carrier fallback and integration reference (GPL-3.0).

[@alfiecg_dev](https://twitter.com/alfiecg_dev/) - Found the CoreTrust bug that allows TrollStore to work through patchdiffing and worked on automating the bypass.

Google Threat Analysis Group - Found the CoreTrust bug as part of an in-the-wild spyware chain and reported it to Apple.

[@LinusHenze](https://twitter.com/LinusHenze) - Found the installd bypass used to install TrollStore on iOS 14-15.6.1 via TrollHelperOTA, as well as the original CoreTrust bug used in TrollStore 1.0.

[Fugu15 Presentation](https://youtu.be/rPTifU1lG7Q)

[Write-Up on the first CoreTrust bug with more information](https://worthdoingbadly.com/coretrust/).
