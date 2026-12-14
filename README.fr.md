<p align="center">
  <img src=".github/assets/icon.png" width="128" alt="Vigie icon">
</p>

# Vigie

[English](README.md) | **Français**

Surveillance anti-espionnage **sur l'appareil**, pour Android (rooté, avec ou sans framework Xposed) et iOS (jailbreak roothide / rootless).

Vigie tourne en continu sur le téléphone, détecte au moment où ils se produisent les signes d'une intrusion
(domaines et IP de logiciels espions connus, faux points d'accès Wi-Fi, accès caméra/micro suspects,
modifications du système, plantages de composants exposés) et peut **réagir** : bloquer, retirer une permission,
couper le Wi-Fi, passer en mode avion.

Vigie complète [MVT](https://github.com/mvt-project/mvt) (analyse forensique *a posteriori* depuis un ordinateur) :
elle utilise les mêmes indicateurs de compromission et exporte un journal analysable à part.

> **Limites, à lire.** Un implant qui obtient les droits noyau peut masquer son activité aux yeux de toute app
> tournant sur le même appareil, Vigie comprise. Vigie arrête les menaces courantes (stalkerwares, apps malveillantes,
> réseaux piégés, campagnes connues) et laisse des traces exploitables ; contre un logiciel espion de niveau étatique,
> les vraies défenses restent les mises à jour, le redémarrage fréquent et une analyse experte.

## Structure

```
android/   application Android (Kotlin, Compose) + module Xposed intégré
ios/       démon + hooks + application iOS (Theos ; roothide et rootless)
shared/    format d'export commun, documentation des règles
```

## iOS

Jailbreak **roothide** (Dopamine-roothide) ou **rootless** (Dopamine, palera1n), iOS 14 à 16 : un démon root (`vigied`),
des hooks injectés par ElleKit (filtrage DNS, accès capteurs dans SpringBoard) et une app.
Paquets `.deb` dans les [Releases](https://github.com/1992Ade/Vigie/releases) ; détails dans [ios/README.fr.md](ios/README.fr.md).

## Android

### Modules

| Module | Sans root | Avec root | Avec un framework Xposed |
|---|---|---|---|
| Filtrage DNS (VPN local) + indicateurs MVT/Amnesty | ✔ | ✔ | ✔ |
| Apps espionnes / stalkerwares installés (identifiant ou certificat de signature) | ✔ | ✔ | ✔ |
| Connexions réseau (sockets noyau, ports ouverts, envois écran éteint) | – | ✔ | ✔ |
| Wi-Fi (réseau ouvert, evil twin, ARP, DNS) | partiel | ✔ | ✔ |
| Caméra / micro / localisation | « quelque chose » | qui + quand (sondage) | temps réel |
| Intégrité (modules root/noyau, SELinux, accessibilité, CA, ADB, apps hors magasin, processus) | – | ✔ | ✔ |
| Plantages de composants exposés | – | ✔ | ✔ |
| Réactions graduées + tuile « Panique » | notification | ✔ | ✔ |

Le journal est stocké dans une base **SQLCipher** dont la clé est protégée par le Keystore Android.

### Prérequis : root et Xposed

Vigie ne dépend d'**aucun gestionnaire root particulier** : il demande l'accès root de façon standard (libsu),
donc tout gestionnaire fait l'affaire — Magisk, KernelSU, KernelSU-Next, SukiSU-Ultra, ReSukiSU, APatch, FolkPatch…
De même, le module de surveillance des capteurs en temps réel utilise l'API Xposed classique :
**Vector** (recommandé, open source) ou **LSPosed** conviennent.

Pour choisir et installer un gestionnaire root ou un framework Xposed, voir la page de référence
[Root management — awesome-android-root](https://github.com/awesome-android-root/awesome-android-root/blob/main/docs/apps-and-modules/root-management.md).

Sans framework Xposed, Vigie fonctionne quand même (les capteurs sont alors relevés par sondage).
Sans root, seuls le filtrage DNS, une partie de la surveillance Wi-Fi et les rappels caméra/micro restent actifs.

Vigie surveille aussi **le gestionnaire root lui-même** : il alerte quand une nouvelle app obtient l'accès root
(adaptateurs Magisk, famille KernelSU, APatch/FolkPatch) et quand un gestionnaire est installé ou re-signé par un autre certificat.

### Installation

1. Télécharger l'APK depuis les **[Releases](https://github.com/1992Ade/Vigie/releases)** et vérifier son SHA-256 (`SHA256SUMS.txt`).
2. Installer, ouvrir, activer la protection : accorder la notification, le VPN, puis l'accès root dans votre gestionnaire.
3. *(Optionnel)* Activer le module « Vigie » dans Vector ou LSPosed avec la portée **Framework système**, puis redémarrer.
4. Si le DNS privé est réglé sur un fournisseur précis, le repasser sur « Automatique » (sinon il contourne le filtrage).

Les réactions automatiques sont **désactivées par défaut** : à régler dans l'onglet Réglages.
Les notifications partent à partir du niveau « moyen » par défaut (réglable) ; le journal garde tout.
Toute alerte peut être marquée « C'est normal » : elle ne sera plus signalée pour cette app.

> **Mises à jour du gestionnaire root.** Mettre à jour le gestionnaire ou installer/retirer un module root remplace
> ses binaires ; le démon en cours garde l'ancien fichier jusqu'au **redémarrage complet**. Le redémarrage léger proposé
> par Vector/LSPosed ne relance que zygote : à utiliser pour les modules Xposed, et le redémarrage complet pour tout
> ce qui passe par le gestionnaire root.

### Compiler

```bash
cd android
./gradlew assembleRelease
```

Publier une version : pousser un tag `vX.Y.Z`, ou lancer le workflow « Release » (onglet Actions) avec le numéro voulu ; il compile Android et iOS et publie les fichiers.

Signature de release dans la CI : secrets du dépôt `VIGIE_KEYSTORE_B64` (keystore PKCS12 en base64, alias `vigie`) et
`VIGIE_KEYSTORE_PASSWORD`. Sans eux, l'APK est signé avec une clé de débogage.

Certificat de signature officiel (SHA-256) :
`F6:20:31:BE:F5:34:01:F8:80:4C:86:AC:03:53:83:6A:F2:23:04:E6:9D:9D:23:A4:62:F6:64:DF:6D:78:D2:D0`

### Sécurité de l'app elle-même

Une app root est une cible. Vigie :
- n'exporte aucun composant sans protection (le récepteur du hook exige `UPDATE_APP_OPS_STATS`, réservée au système) ;
- ne construit aucune commande root à partir de texte libre (fabriques validées dans `root/Root.kt`) ;
- n'utilise pas de WebView, interdit le trafic en clair et exclut ses données des sauvegardes.

### Précision des détections

- Les volumes réseau par app viennent de `NetworkStatsManager`, dont les tranches durent environ deux heures :
  la règle « envoi écran éteint » ne se déclenche qu'après de longues périodes de veille.
- Le format de `dumpsys appops` varie selon les versions d'Android ; le module Xposed (Vector, LSPosed) est la source fiable pour les capteurs.
- La première analyse enregistre l'état actuel comme **référence** : installer Vigie sur un appareil déjà compromis
  ne révélera pas l'existant par différence (les indicateurs et les règles absolues, eux, s'appliquent).

## Cadre légal

Vigie est un outil **défensif** destiné à protéger l'appareil de son utilisateur. Toute contribution visant à surveiller
l'appareil d'un tiers ou à embarquer des outils d'exploitation sera refusée.
