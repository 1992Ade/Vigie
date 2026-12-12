// Vigie iOS — définitions communes au démon, aux hooks et à l'app.
#pragma once
#import <Foundation/Foundation.h>

// ---------------------------------------------------------------------------------------------
// Chemins du jailbreak. AUCUN chemin de jailbreak n'est écrit en dur ailleurs que via ces macros.
//  - roothide : le préfixe est aléatoire, résolu à l'exécution par jbroot() (<roothide.h>).
//  - rootless : préfixe fixe /var/jb.
// ---------------------------------------------------------------------------------------------
#if defined(VIGIE_ROOTHIDE)
  #include <roothide.h>
  #define VJB(path)   jbroot(path)
#else
  #define VJB(path)   ("/var/jb" path)
#endif
#define VJBNS(path)   [NSString stringWithUTF8String:VJB(path)]

#define VIGIE_DIR            VJBNS("/var/mobile/Library/Vigie")
#define VIGIE_EVENTS         [VIGIE_DIR stringByAppendingPathComponent:@"events.jsonl"]
#define VIGIE_SENSOR_INBOX   [VIGIE_DIR stringByAppendingPathComponent:@"sensor-inbox.jsonl"]
#define VIGIE_IOC_CACHE      [VIGIE_DIR stringByAppendingPathComponent:@"iocs.tsv"]
#define VIGIE_IOC_DOMAINS    [VIGIE_DIR stringByAppendingPathComponent:@"ioc-domains.txt"]
#define VIGIE_BLOCKLIST      [VIGIE_DIR stringByAppendingPathComponent:@"blocklist.txt"]
#define VIGIE_BASELINE       [VIGIE_DIR stringByAppendingPathComponent:@"baseline.plist"]
#define VIGIE_PREFS          VJBNS("/var/mobile/Library/Preferences/app.vigie.plist")

// Notifications Darwin (sans données, sauf l'« état » 64 bits).
#define VIGIE_NOTIFY_EVENT      "app.vigie.event"        // démon -> app : nouveau journal
#define VIGIE_NOTIFY_PANIC      "app.vigie.panic"        // app -> démon : tout couper
#define VIGIE_NOTIFY_PREFS      "app.vigie.prefs"        // app -> démon : réglages modifiés
#define VIGIE_NOTIFY_IOC        "app.vigie.ioc-refresh"  // app -> démon : mettre à jour les indicateurs
#define VIGIE_NOTIFY_RELOAD     "app.vigie.dns-reload"   // démon -> hooks : listes DNS modifiées
#define VIGIE_NOTIFY_DNSBLOCK   "app.vigie.dns-block"    // hooks -> démon : état = (index IOC << 32) | pid
#define VIGIE_NOTIFY_SENSOR     "app.vigie.sensor"       // SpringBoard -> démon : nouvel accès capteur

// Gravité : même échelle que sur Android (shared/event-format.md).
typedef NS_ENUM(NSInteger, VGSeverity) {
    VGSeverityInfo = 0, VGSeverityLow, VGSeverityMedium, VGSeverityHigh, VGSeverityCritical,
};

static inline NSString *VGSeverityName(VGSeverity s) {
    switch (s) {
        case VGSeverityInfo: return @"INFO";
        case VGSeverityLow: return @"LOW";
        case VGSeverityMedium: return @"MEDIUM";
        case VGSeverityHigh: return @"HIGH";
        default: return @"CRITICAL";
    }
}

static inline NSString *VGSeverityLabel(VGSeverity s) {
    switch (s) {
        case VGSeverityInfo: return @"info";
        case VGSeverityLow: return @"faible";
        case VGSeverityMedium: return @"moyen";
        case VGSeverityHigh: return @"élevé";
        default: return @"critique";
    }
}

static inline VGSeverity VGSeverityFromName(NSString *n) {
    NSArray *all = @[@"INFO", @"LOW", @"MEDIUM", @"HIGH", @"CRITICAL"];
    NSUInteger i = [all indexOfObject:n ?: @""];
    return i == NSNotFound ? VGSeverityInfo : (VGSeverity)i;
}
