// VigieHooks — injecté par ElleKit.
//  * Dans toutes les apps et les démons Foundation : filtrage DNS (DNSServiceGetAddrInfo / DNSServiceQueryRecord).
//    getaddrinfo, CFNetwork et Network.framework passent tous par ces deux fonctions de libsystem_dnssd.
//  * Dans SpringBoard : journal des accès caméra / micro / localisation (indicateurs de confidentialité).
// Règle d'or : ne jamais faire planter le processus hôte. Toute erreur désactive le module concerné.

#import <Foundation/Foundation.h>
#import <dns_sd.h>
#import <notify.h>
#import <unistd.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <substrate.h>
#import "../common/VigieCommon.h"

#pragma mark - DNS

static NSDictionary<NSString *, NSNumber *> *gIocIndex;   // domaine -> index de ligne dans ioc-domains.txt
static NSSet<NSString *> *gManual;                         // liste de blocage manuelle
static dispatch_queue_t gDnsQ;
static int gBlockToken = -1;

static void loadLists(void) {
    @autoreleasepool {
        NSString *txt = [NSString stringWithContentsOfFile:VIGIE_IOC_DOMAINS encoding:NSUTF8StringEncoding error:nil];
        NSMutableDictionary *idx = [NSMutableDictionary new];
        uint32_t i = 0;
        for (NSString *d in [txt componentsSeparatedByString:@"\n"]) { if (d.length) idx[d] = @(i); i++; }
        NSString *man = [NSString stringWithContentsOfFile:VIGIE_BLOCKLIST encoding:NSUTF8StringEncoding error:nil];
        NSMutableSet *m = [NSMutableSet new];
        for (NSString *d in [man componentsSeparatedByString:@"\n"]) if (d.length) [m addObject:d.lowercaseString];
        dispatch_sync(gDnsQ, ^{ gIocIndex = idx; gManual = m; });
    }
}

/** Renvoie l'index IOC (ou UINT32_MAX pour un blocage manuel) si le nom ou un domaine parent est bloqué, sinon -1. */
static dispatch_once_t gListsOnce;

static int64_t blockedIndex(const char *host) {
    if (!host || !gDnsQ) return -1;
    dispatch_once(&gListsOnce, ^{ loadLists(); });
    NSString *d = [[NSString stringWithUTF8String:host] lowercaseString];
    if ([d hasSuffix:@"."]) d = [d substringToIndex:d.length - 1];
    __block NSDictionary *idx; __block NSSet *man;
    dispatch_sync(gDnsQ, ^{ idx = gIocIndex; man = gManual; });
    while (d.length) {
        NSNumber *n = idx[d];
        if (n) return n.unsignedIntValue;
        if ([man containsObject:d]) return UINT32_MAX;
        NSRange r = [d rangeOfString:@"."];
        if (r.location == NSNotFound) break;
        d = [d substringFromIndex:r.location + 1];
        if ([d rangeOfString:@"."].location == NSNotFound) break;   // pas de comparaison sur le TLD seul
    }
    return -1;
}

static const char *kSinkhole = "blocked.vigie.invalid";   // « .invalid » ne résout jamais (RFC 6761)

static void signalBlock(int64_t index) {
    if (gBlockToken < 0) notify_register_check(VIGIE_NOTIFY_DNSBLOCK, &gBlockToken);
    notify_set_state(gBlockToken, ((uint64_t)(uint32_t)index << 32) | (uint32_t)getpid());
    notify_post(VIGIE_NOTIFY_DNSBLOCK);
}

%group DNS
%hookf(DNSServiceErrorType, DNSServiceGetAddrInfo, DNSServiceRef *sdRef, DNSServiceFlags flags, uint32_t ifIndex,
       DNSServiceProtocol protocol, const char *hostname, DNSServiceGetAddrInfoReply callBack, void *context) {
    int64_t b = blockedIndex(hostname);
    if (b >= 0) { signalBlock(b); hostname = kSinkhole; }
    return %orig(sdRef, flags, ifIndex, protocol, hostname, callBack, context);
}

%hookf(DNSServiceErrorType, DNSServiceQueryRecord, DNSServiceRef *sdRef, DNSServiceFlags flags, uint32_t ifIndex,
       const char *fullname, uint16_t rrtype, uint16_t rrclass, DNSServiceQueryRecordReply callBack, void *context) {
    int64_t b = blockedIndex(fullname);
    if (b >= 0) { signalBlock(b); fullname = kSinkhole; }
    return %orig(sdRef, flags, ifIndex, fullname, rrtype, rrclass, callBack, context);
}
%end

#pragma mark - SpringBoard : capteurs

// iOS 14+ : SBSensorActivityDataProvider reçoit les « attributions » d'activité capteur
// (qui utilise caméra, micro, localisation) pour afficher les pastilles vertes/orange.
// Les noms de méthodes varient selon les versions : on accroche à l'exécution toute méthode
// de la classe qui prend un objet et contient « ttribution » ou « ensorActivit », puis on
// lit les objets reçus de façon défensive. MODULE EXPÉRIMENTAL : à valider sur l'appareil
// (les structures inconnues sont journalisées avec le préfixe [Vigie-SB]).

static NSMutableDictionary<NSString *, NSValue *> *gOrigImps;
static NSMutableSet<NSString *> *gActive;

/** App au premier plan, par le runtime (pas de lien à UIKit : SpringBoard l'a déjà chargé). */
static NSString *frontmostBundle(void) {
    @try {
        Class uiapp = objc_getClass("UIApplication");
        id sb = uiapp ? ((id (*)(id, SEL))objc_msgSend)(uiapp, sel_registerName("sharedApplication")) : nil;
        SEL front = sel_registerName("_accessibilityFrontMostApplication");
        if (![sb respondsToSelector:front]) return nil;
        id app = ((id (*)(id, SEL))objc_msgSend)(sb, front);
        return [app valueForKey:@"bundleIdentifier"];
    } @catch (__unused id e) { return nil; }
}

static NSString *sensorFromText(NSString *t) {
    NSString *l = t.lowercaseString;
    if ([l containsString:@"camera"]) return @"camera";
    if ([l containsString:@"microphone"] || [l containsString:@"audio"]) return @"microphone";
    if ([l containsString:@"location"]) return @"location";
    return nil;
}

static void collect(id obj, NSMutableArray *out, int depth) {
    if (!obj || depth > 3) return;
    if ([obj isKindOfClass:NSDictionary.class]) { for (id v in [obj allValues]) collect(v, out, depth + 1); return; }
    if ([obj conformsToProtocol:@protocol(NSFastEnumeration)] && ![obj isKindOfClass:NSString.class]) {
        for (id v in obj) collect(v, out, depth + 1);
        return;
    }
    [out addObject:obj];
}

static void inspectAttributions(id arg) {
    NSMutableArray *objs = [NSMutableArray new];
    collect(arg, objs, 0);
    NSMutableSet *now = [NSMutableSet new];
    NSRegularExpression *bundleRe = [NSRegularExpression regularExpressionWithPattern:
        @"\\b[a-zA-Z][a-zA-Z0-9-]*(\\.[a-zA-Z0-9-]+){2,}\\b" options:0 error:nil];
    for (id o in objs) {
        NSString *desc = [o description] ?: @"";
        NSString *sensor = sensorFromText(desc) ?: sensorFromText(NSStringFromClass([o class]));
        NSString *bundle = nil;
        @try { bundle = [o valueForKeyPath:@"attributedEntity.bundleIdentifier"]; } @catch (__unused id e) {}
        if (![bundle isKindOfClass:NSString.class]) {
            NSTextCheckingResult *m = [bundleRe firstMatchInString:desc options:0 range:NSMakeRange(0, desc.length)];
            bundle = m ? [desc substringWithRange:m.range] : nil;
        }
        if (!sensor || !bundle) { NSLog(@"[Vigie-SB] structure non reconnue : %@", desc); continue; }
        [now addObject:[NSString stringWithFormat:@"%@|%@", bundle, sensor]];
    }
    // On n'écrit que les nouveaux accès (transition inactif -> actif).
    NSMutableSet *fresh = [now mutableCopy];
    [fresh minusSet:gActive];
    gActive = now;
    if (!fresh.count) return;
    NSString *fg = frontmostBundle() ?: @"";
    NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:VIGIE_SENSOR_INBOX];
    if (!h) return;
    [h seekToEndOfFile];
    for (NSString *k in fresh) {
        NSArray *f = [k componentsSeparatedByString:@"|"];
        NSDictionary *e = @{@"ts": @((long long)([NSDate date].timeIntervalSince1970 * 1000)),
                            @"bundle": f[0], @"sensor": f[1], @"foreground": fg};
        NSData *d = [NSJSONSerialization dataWithJSONObject:e options:0 error:nil];
        if (d) { [h writeData:d]; [h writeData:[@"\n" dataUsingEncoding:NSUTF8StringEncoding]]; }
    }
    [h closeFile];
    notify_post(VIGIE_NOTIFY_SENSOR);
}

static void hookedOneArg(id self, SEL _cmd, id arg) {
    void (*orig)(id, SEL, id) = [gOrigImps[NSStringFromSelector(_cmd)] pointerValue];
    if (orig) orig(self, _cmd, arg);
    @try { inspectAttributions(arg); } @catch (__unused id e) {}
}

static void installSensorHooks(void) {
    Class c = objc_getClass("SBSensorActivityDataProvider");
    if (!c) { NSLog(@"[Vigie-SB] SBSensorActivityDataProvider absent : module capteurs inactif"); return; }
    gOrigImps = [NSMutableDictionary new];
    gActive = [NSMutableSet new];
    unsigned int n = 0;
    Method *methods = class_copyMethodList(c, &n);
    for (unsigned int i = 0; i < n; i++) {
        SEL sel = method_getName(methods[i]);
        NSString *name = NSStringFromSelector(sel);
        const char *types = method_getTypeEncoding(methods[i]);
        BOOL oneObjArg = types && method_getNumberOfArguments(methods[i]) == 3 && types[0] == 'v' &&
                         strstr(types, "@0:8@16") != NULL;
        if (!oneObjArg) continue;
        if (![name containsString:@"ttribution"] && ![name containsString:@"ensorActivit"]) continue;
        IMP orig = NULL;
        MSHookMessageEx(c, sel, (IMP)hookedOneArg, &orig);
        gOrigImps[name] = [NSValue valueWithPointer:(const void *)orig];
        NSLog(@"[Vigie-SB] hook installé : %@", name);
    }
    free(methods);
}

#pragma mark - Initialisation

/** Processus où l'on n'injecte rien : démarrage du système, sécurité, réseau de base. */
static BOOL excludedProcess(NSString *name) {
    static NSSet *deny;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        deny = [NSSet setWithObjects:@"vigied", @"launchd", @"backboardd", @"cfprefsd", @"runningboardd", @"installd",
                @"securityd", @"trustd", @"lockdownd", @"mDNSResponder", @"mDNSResponderHelper", @"configd", @"logd",
                @"keybagd", @"UserEventAgent", @"powerd", @"thermalmonitord", @"watchdogd", @"amfid", @"containermanagerd",
                @"fseventsd", @"notifyd", @"syslogd", @"diagnosticd", @"ReportCrash", @"sandboxd", @"opendirectoryd",
                @"jbctl", @"jailbreakd", @"bootstrapd", @"launchdhook", @"Sileo", @"Zebra", @"Dopamine", nil];
    });
    return [deny containsObject:name];
}

%ctor {
    @autoreleasepool {
        NSString *proc = [NSProcessInfo processInfo].processName;
        if (excludedProcess(proc)) return;
        // Interrupteur d'urgence : créer ce fichier désactive tous les hooks au prochain lancement des processus.
        if (access(VJB("/var/mobile/Library/Vigie/hooks-disabled"), F_OK) == 0) return;

        NSString *bundle = [NSBundle mainBundle].bundleIdentifier;
        if ([bundle isEqual:@"com.apple.springboard"]) {
            // Capteurs : installé 15 s après le lancement de SpringBoard, une fois l'interface prête.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
                @try { installSensorHooks(); } @catch (__unused id e) {}
            });
        }

        gDnsQ = dispatch_queue_create("app.vigie.hooks.dns", DISPATCH_QUEUE_SERIAL);
        int t;
        notify_register_dispatch(VIGIE_NOTIFY_RELOAD, &t, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^(int token) { loadLists(); });
        %init(DNS);
    }
}
