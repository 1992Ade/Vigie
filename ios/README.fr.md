# Vigie iOS

[English](README.md) | **Français**

Cibles : **roothide** (Dopamine-roothide, cible principale) et **rootless** (Dopamine, palera1n), iOS 14 à 16.
Un seul code source ; la CI produit un paquet par schéma.

## Architecture

| Composant | Rôle | Processus |
|---|---|---|
| `daemon/` → `vigied` | détecteurs, journal, alertes, réactions | démon root lancé par launchd |
| `hooks/` → `VigieHooks.dylib` | filtrage DNS dans chaque processus ; accès capteurs dans SpringBoard | injecté par ElleKit |
| `app/` → `Vigie.app` | état, journal, réglages, export, bouton panique | app (mobile) |

Communication : notifications Darwin (`notify_post`) + fichiers dans `<jbroot>/var/mobile/Library/Vigie/`.
Aucun chemin de jailbreak en dur : tout passe par `VJB()` (`common/VigieCommon.h`), qui appelle `jbroot()` sous roothide
et préfixe `/var/jb` sous rootless.

## Modules

| Module | Méthode | État |
|---|---|---|
| Filtrage DNS + indicateurs MVT | hook de `DNSServiceGetAddrInfo` / `DNSServiceQueryRecord` (utilisés par getaddrinfo, CFNetwork, Network.framework) ; le nom bloqué est remplacé par `blocked.vigie.invalid` | à valider |
| Processus | `proc_listallpids` : noms des indicateurs, dossiers temporaires, emplacements inhabituels | à valider |
| Persistance | empreintes des LaunchDaemons, tweaks (`TweakInject`), profils de configuration, magasin de certificats, `shutdown.log` | à valider |
| Plantages | en-têtes des `.ips` de CrashReporter (iMessage/BlastDoor, médias, Wi-Fi, Bluetooth, WebKit…) | à valider |
| Connexions | `lsof` du bootstrap : IP des indicateurs, nouveaux ports en écoute | à valider |
| Wi-Fi | MobileWiFi (SSID, BSSID, sécurité) + `route`/`arp` : réseau ouvert, evil twin, usurpation ARP | à valider |
| Capteurs | SpringBoard, `SBSensorActivityDataProvider` (pastilles vertes/orange) | **expérimental** |
| Réactions | arrêt du processus, Wi-Fi coupé (MobileWiFi), mode avion (RadiosPreferences), panique | à valider |

Le module capteurs accroche à l'exécution les méthodes de SpringBoard liées aux « attributions »
et journalise les structures qu'il ne comprend pas (`[Vigie-SB]` dans la console) : c'est ce journal
qui permettra de l'ajuster sur l'appareil.

## Compiler

```bash
# Theos de roothide (gère roothide et rootless)
gmake package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=roothide
gmake package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=rootless
```

Dépendances du paquet : ElleKit (ou Substrate), `lsof`, `network-cmds`.

## Vérifier après installation

```bash
launchctl list | grep vigie          # le démon doit apparaître avec un PID
tail -f "$(jbroot /var/mobile/Library/Vigie/events.jsonl)"   # rootless : /var/jb/var/mobile/Library/Vigie/events.jsonl
oslog | grep -i vigie                # messages [Vigie] et [Vigie-SB]
```
