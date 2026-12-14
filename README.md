<p align="center">
  <img src=".github/assets/icon.png" width="128" alt="Vigie icon">
</p>

# Vigie

**English** | [Français](README.fr.md)

**On-device** anti-spyware monitoring for Android (rooted, with or without an Xposed framework) and iOS (roothide / rootless jailbreak).

Vigie runs continuously on the phone, detects signs of intrusion as they happen
(domains and IPs of known spyware, rogue Wi-Fi access points, suspicious camera/microphone access,
system modifications, crashes of exposed components) and can **respond**: block, revoke a permission,
turn Wi-Fi off, switch to airplane mode.

Vigie complements [MVT](https://github.com/mvt-project/mvt) (after-the-fact forensic analysis from a computer):
it uses the same indicators of compromise and exports a log that can be analysed separately.

> **Limitations, please read.** An implant that gains kernel privileges can hide its activity from any app
> running on the same device, Vigie included. Vigie stops common threats (stalkerware, malicious apps,
> rogue networks, known campaigns) and leaves usable evidence; against state-grade spyware, the real defences
> remain updates, frequent reboots and expert analysis.

## Layout

```
android/   Android app (Kotlin, Compose) + built-in Xposed module
ios/       daemon + hooks + iOS app (Theos; roothide and rootless)
shared/    common export format, rule documentation
```

## iOS

**roothide** (Dopamine-roothide) or **rootless** (Dopamine, palera1n) jailbreak, iOS 14 to 16: a root daemon (`vigied`),
hooks injected by ElleKit (DNS filtering, sensor access in SpringBoard) and an app.
`.deb` packages are in the [Releases](https://github.com/1992Ade/Vigie/releases); details in [ios/README.md](ios/README.md).

## Android

### Modules

| Module | No root | Root | Xposed framework |
|---|---|---|---|
| DNS filtering (local VPN) + MVT/Amnesty indicators | ✔ | ✔ | ✔ |
| Known spyware/stalkerware apps installed (package ID or signing certificate) | ✔ | ✔ | ✔ |
| Network connections (kernel sockets, open ports, screen-off uploads) | – | ✔ | ✔ |
| Wi-Fi (open network, evil twin, ARP, DNS) | partial | ✔ | ✔ |
| Camera / microphone / location | "something" | who + when (polling) | real time |
| Integrity (root/kernel modules, SELinux, accessibility, CAs, ADB, sideloaded apps, processes) | – | ✔ | ✔ |
| Crashes of exposed components | – | ✔ | ✔ |
| Graduated responses + "Panic" tile | notification | ✔ | ✔ |

The log is stored in a **SQLCipher** database whose key is protected by the Android Keystore.

### Requirements: root and Xposed

Vigie does not depend on **any particular root manager**: it requests root the standard way (libsu),
so any manager works — Magisk, KernelSU, KernelSU-Next, SukiSU-Ultra, ReSukiSU, APatch, FolkPatch…
Likewise, the real-time sensor module uses the classic Xposed API:
**Vector** (recommended, open source) or **LSPosed** both work.

To choose and install a root manager or an Xposed framework, see the reference page
[Root management — awesome-android-root](https://github.com/awesome-android-root/awesome-android-root/blob/main/docs/apps-and-modules/root-management.md).

Without an Xposed framework, Vigie still works (sensors are then checked by polling).
Without root, only DNS filtering, part of the Wi-Fi monitoring and the camera/microphone callbacks remain active.

Vigie also monitors **the root manager itself**: it alerts when a new app is granted root
(adapters for Magisk, the KernelSU family, APatch/FolkPatch) and when a manager is installed or re-signed with another certificate.

### Installation

1. Download the APK from the **[Releases](https://github.com/1992Ade/Vigie/releases)** and check its SHA-256 (`SHA256SUMS.txt`).
2. Install, open, enable protection: grant notifications, the VPN, then root access in your manager.
3. *(Optional)* Enable the "Vigie" module in Vector or LSPosed with the **System Framework** scope, then reboot.
4. If Private DNS is set to a specific provider, switch it back to "Automatic" (otherwise it bypasses filtering).

Automatic responses are **disabled by default**: configure them in the Settings tab.
Notifications are sent from the "medium" level by default (adjustable); everything stays in the log.
Any alert can be marked as normal ("C'est normal") so it is never raised again for that app.

> **Root manager updates.** Updating the root manager or installing/removing a root module replaces its binaries;
> the running daemon keeps the old file until a **full reboot**. The soft reboot offered by Vector/LSPosed only
> restarts zygote: use it for Xposed module changes, and a full reboot for anything done in the root manager.

> The app interface is currently in French.

### Building

```bash
cd android
./gradlew assembleRelease
```

Publishing a version: push a `vX.Y.Z` tag, or run the "Release" workflow (Actions tab) with the desired version;
it builds Android and iOS and publishes the files.

Release signing in CI: repository secrets `VIGIE_KEYSTORE_B64` (base64 PKCS12 keystore, alias `vigie`) and
`VIGIE_KEYSTORE_PASSWORD`. Without them, the APK is signed with a debug key.

Official signing certificate (SHA-256):
`F6:20:31:BE:F5:34:01:F8:80:4C:86:AC:03:53:83:6A:F2:23:04:E6:9D:9D:23:A4:62:F6:64:DF:6D:78:D2:D0`

### Security of the app itself

A root app is a target. Vigie:
- exports no unprotected component (the hook receiver requires `UPDATE_APP_OPS_STATS`, reserved to the system);
- never builds a root command from free text (validated factories in `root/Root.kt`);
- uses no WebView, forbids cleartext traffic and excludes its data from backups.

### Detection accuracy

- Per-app network volumes come from `NetworkStatsManager`, whose buckets last about two hours:
  the "screen-off upload" rule only fires after long idle periods.
- The `dumpsys appops` format varies across Android versions; the Xposed module (Vector, LSPosed) is the reliable source for sensors.
- The first scan records the current state as a **baseline**: installing Vigie on an already compromised device
  will not reveal existing changes by diff (indicators and absolute rules still apply).

## Legal

Vigie is a **defensive** tool meant to protect its user's own device. Any contribution aimed at monitoring
someone else's device or shipping exploitation tools will be rejected.
