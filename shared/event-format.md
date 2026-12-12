# Format d'export `vigie-events/1`

Format commun à Android et iOS. Il sert à archiver le journal, à l'analyser en complément de MVT,
et plus tard à l'envoyer au serveur « témoin ».

```json
{
  "format": "vigie-events/1",
  "platform": "android | ios",
  "appVersion": "0.1.0",
  "device": "Fairphone FP5",
  "osVersion": "Android 15 (SDK 35), …",
  "exportedAt": 1765537200000,
  "iocCount": 4213,
  "events": [
    {
      "id": 42,
      "ts": 1765537100000,
      "source": "DNS | NETWORK | WIFI | SENSOR | INTEGRITY | CRASH | RESPONSE | SYSTEM",
      "severity": "INFO | LOW | MEDIUM | HIGH | CRITICAL",
      "rule": "ioc_domain",
      "title": "Domaine malveillant connu bloqué",
      "detail": "…",
      "pkg": "com.example.app",
      "target": "evil.example.com",
      "acknowledged": false
    }
  ]
}
```

- Les horodatages sont en millisecondes depuis l'époque Unix (UTC).
- `rule` est une clé stable : elle identifie la règle de détection, indépendamment du texte affiché.
- `pkg` : identifiant d'app (paquet Android ou bundle ID iOS), absent si inconnu.
- `target` : objet de l'alerte (domaine, IP, BSSID, capteur, chemin…), absent si sans objet.

Notifications : seules les alertes au-dessus du seuil choisi (par défaut « moyen ») sont notifiées ; le journal garde tout.
Une alerte peut être marquée « normale » : la clé `règle|paquet` (ou `règle|cible`) n'est alors plus jamais signalée.

## Règles actuelles (Android)

| rule | source | gravité | signification |
|---|---|---|---|
| `ioc_domain` | DNS | critique | requête vers un domaine des indicateurs (bloquée) |
| `ioc_ip_resolved` | DNS | élevée | un domaine résout vers une IP des indicateurs |
| `ioc_ip_conn` | NETWORK | critique | connexion vers une IP des indicateurs |
| `no_dns_conn` | NETWORK | info | connexion TCP sans résolution DNS préalable (fréquent et souvent légitime) |
| `new_listener` | NETWORK | moyenne | nouveau port en écoute sur toutes les interfaces |
| `screen_off_upload` | NETWORK | moyenne | > 50 Mo envoyés écran éteint |
| `open_wifi`, `wep_wifi` | WIFI | moyenne | réseau non chiffré ou WEP |
| `wifi_downgrade` | WIFI | élevée | réseau connu avec une sécurité plus faible (evil twin) |
| `wifi_new_vendor` | WIFI | faible | réseau connu émis par un autre constructeur |
| `wifi_dns_changed` | WIFI | moyenne | DNS annoncé par le réseau modifié |
| `arp_gateway_changed`, `arp_duplicate_mac` | WIFI | élevée | usurpation ARP de la passerelle |
| `sensor_camera`, `sensor_mic`, `sensor_*_location` | SENSOR | info → élevée | accès capteur selon contexte (écran, premier plan) |
| `integrity_*` | INTEGRITY | faible → élevée | différence avec la référence système |
| `integrity_root_grants` | INTEGRITY | élevée | nouvelle app autorisée à devenir root (Magisk, KernelSU et dérivés, APatch) |
| `integrity_root_manager_cert` | INTEGRITY | critique | gestionnaire root nouveau ou signé par un autre certificat |
| `suspicious_process` | INTEGRITY | élevée | exécutable dans un dossier temporaire, ou effacé hors de `/data/adb` (une seule alerte) |
| `deleted_root_binary` | INTEGRITY | moyenne | exécutable effacé sous `/data/adb`, hors binaires du gestionnaire root |
| `root_manager_binary_replaced` | INTEGRITY | info | binaire du gestionnaire root remplacé par une mise à jour (normal ; redémarrage complet conseillé) |
| `ioc_process` | INTEGRITY | critique | nom de processus présent dans les indicateurs |
| `ioc_app` | INTEGRITY | critique | app installée présente dans les indicateurs (identifiant ou certificat) : stalkerware, espion |
| `crash_sensitive`, `crash_burst` | CRASH | moyenne / élevée | plantage(s) d'un composant exposé |
| `panic`, `response:*` | RESPONSE | — | actions déclenchées |

## Règles propres à iOS

| rule | source | gravité | signification |
|---|---|---|---|
| `ioc_domain` | DNS | critique | domaine des indicateurs bloqué par le hook DNS (pkg = processus) |
| `ioc_process` | INTEGRITY | critique | nom de processus des indicateurs (ex. Pegasus) |
| `unknown_process_location` | INTEGRITY | moyenne | exécutable hors système, apps et jailbreak |
| `integrity_persistence` | INTEGRITY | moyenne / élevée | LaunchDaemon, tweak ou profil de configuration ajouté ou modifié |
| `integrity_user_ca` | INTEGRITY | élevée | magasin de certificats modifié |
| `shutdown_log_anomaly` | INTEGRITY | élevée | processus inhabituel dans shutdown.log |

Sur iOS, `pkg` est un identifiant de bundle (capteurs) ou un nom de processus.
