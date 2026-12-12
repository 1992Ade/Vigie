# Vigie iOS (à venir)

Cibles : **roothide** (Dopamine-roothide, cible principale) et **rootless** (Dopamine, palera1n).

Principes retenus :
- une seule base de code, deux paquets produits par la CI (`THEOS_PACKAGE_SCHEME=roothide` avec le fork Theos de roothide,
  `THEOS_PACKAGE_SCHEME=rootless`) ;
- aucun chemin de jailbreak écrit en dur : tout passe par une macro (`jbroot()` sous roothide, préfixe `/var/jb` sous rootless) ;
- même format d'export que la version Android (`shared/event-format.md`).

Modules prévus : filtrage DNS (NetworkExtension), journal des accès caméra/micro/localisation (hooks tccd / mediaserverd),
surveillance des processus et des LaunchDaemons, plantages (`/var/mobile/Library/Logs/CrashReporter`), Wi-Fi, réactions.
