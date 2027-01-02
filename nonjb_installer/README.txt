TrollStore 3.2.0 - Non-jailbroken installer (initial release)
============================================================

Supported devices (A13/A14, without TXM) on iOS 26.0-26.6.x:
  - iPhone SE (2nd generation)      (iPhone12,8)
  - iPhone 11 / 11 Pro / 11 Pro Max (iPhone12,1 / iPhone12,3 / iPhone12,5)
  - iPhone 12 mini / 12 / 12 Pro / 12 Pro Max (iPhone13,1-4)

NOT supported in this initial release:
  - A15 and newer devices (iPhone 13 and later): these devices use TXM on
    iOS 26.x, which currently rejects the helper signature.
  - iOS 27.0 and later (fixed).
  - iOS 26.7 and later (rejected by default; the file-write bug is not
    guaranteed there).

Host requirements:
  - Python 3
  - libimobiledevice and libplist shared libraries
    (macOS: brew install libimobiledevice libplist)
    (Linux: install libimobiledevice and libplist packages)

Usage:
  1. Connect the device via USB, trust the computer, and unlock it.
  2. Run: python3 install_trollstore.py
     Optional: --udid <UDID>, --dry-run, --force
  3. The script overwrites the Tips executable with the signed helper
     using CVE-2026-84598 (mobilebackup2 DeviceLink DLSendFile).
  4. Unlock the device and open the Tips app.
  5. Tap "Install TrollStore", then respring and open TrollStore.

usbmuxd_proxy.py is only needed for VM/remote usbmuxd testing.
