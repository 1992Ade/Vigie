# Vigie iOS

**English** | [Français](README.fr.md)

Targets: **roothide** (Dopamine-roothide, primary target) and **rootless** (Dopamine, palera1n), iOS 14 to 16.
One codebase; CI builds one package per scheme.

## Architecture

| Component | Role | Process |
|---|---|---|
| `daemon/` → `vigied` | detectors, log, alerts, responses | root daemon started by launchd |
| `hooks/` → `VigieHooks.dylib` | DNS filtering in every process; sensor access in SpringBoard | injected by ElleKit |
| `app/` → `Vigie.app` | status, log, settings, export, panic button | app (mobile) |

Communication: Darwin notifications (`notify_post`) + files in `<jbroot>/var/mobile/Library/Vigie/`.
No jailbreak path is hard-coded: everything goes through `VJB()` (`common/VigieCommon.h`), which calls `jbroot()` on roothide
and prefixes `/var/jb` on rootless.

## Modules

| Module | Method | Status |
|---|---|---|
| DNS filtering + MVT indicators | hooks `DNSServiceGetAddrInfo` / `DNSServiceQueryRecord` (used by getaddrinfo, CFNetwork, Network.framework); a blocked name is replaced with `blocked.vigie.invalid` | to be validated |
| Processes | `proc_listallpids`: indicator process names, temporary folders, unusual locations | to be validated |
| Persistence | fingerprints of LaunchDaemons, tweaks (`TweakInject`), configuration profiles, trust store, `shutdown.log` | to be validated |
| Crashes | CrashReporter `.ips` headers (iMessage/BlastDoor, media, Wi-Fi, Bluetooth, WebKit…) | to be validated |
| Connections | bootstrap `lsof`: indicator IPs, new listening ports | to be validated |
| Wi-Fi | MobileWiFi (SSID, BSSID, security) + `route`/`arp`: open network, evil twin, ARP spoofing | to be validated |
| Sensors | SpringBoard, `SBSensorActivityDataProvider` (green/orange privacy dots) | **experimental** |
| Responses | kill process, Wi-Fi off (MobileWiFi), airplane mode (RadiosPreferences), panic | to be validated |

The sensor module hooks SpringBoard's "attribution" methods at runtime
and logs the structures it does not understand (`[Vigie-SB]` in the console): that log
is what will allow tuning it on a real device.

## Building

```bash
# roothide's Theos fork (handles both roothide and rootless)
gmake package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=roothide
gmake package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=rootless
```

Package dependencies: ElleKit (or Substrate), `lsof`, `network-cmds`.

## Checking after install

```bash
launchctl list | grep vigie          # the daemon must show up with a PID
tail -f "$(jbroot /var/mobile/Library/Vigie/events.jsonl)"   # rootless: /var/jb/var/mobile/Library/Vigie/events.jsonl
oslog | grep -i vigie                # [Vigie] and [Vigie-SB] messages
```
