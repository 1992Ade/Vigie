// Vigie iOS — détecteurs du démon.
#import "Daemon.h"
#import "Private.h"
#import "MobileWiFi.h"
#import <notify.h>

#pragma mark - Aides

static void every(dispatch_queue_t q, NSTimeInterval seconds, dispatch_block_t block) {
    dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
    dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC),
                              (uint64_t)(seconds * NSEC_PER_SEC), NSEC_PER_SEC);
    dispatch_source_set_event_handler(t, block);
    dispatch_resume(t);
    CFBridgingRetain(t);   // la source vit aussi longtemps que le démon
}

/** Éléments jamais vus pour cette clé (référence cumulative ; vide au tout premier passage). */
static NSSet<NSString *> *newSince(NSString *key, NSSet<NSString *> *current) {
    NSString *stored = [VGBaseline valueFor:key];
    NSMutableSet *seen = stored ? [NSMutableSet setWithArray:[stored componentsSeparatedByString:@"\n"]] : nil;
    NSMutableSet *fresh = [current mutableCopy];
    if (seen) [fresh minusSet:seen]; else [fresh removeAllObjects];
    if (!seen || fresh.count) {
        NSMutableSet *all = seen ?: [NSMutableSet new];
        [all unionSet:current];
        [VGBaseline setValue:[all.allObjects componentsJoinedByString:@"\n"] for:key];
    }
    return fresh;
}

static void report(NSString *src, VGSeverity s, NSString *rule, NSString *title, NSString *detail,
                   NSString *pkg, NSString *target, pid_t pid) {
    [[VGEventLog shared] reportSource:src severity:s rule:rule title:title detail:detail pkg:pkg target:target];
    [VGResponder handleSource:src severity:s rule:rule pid:pid];
}

/** Préfixes où vivent les exécutables légitimes. Le jbroot (roothide : dans Bundle/Application, rootless : /private/preboot) en fait partie. */
static BOOL trustedPath(NSString *p) {
    static NSArray *prefixes;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        prefixes = @[@"/System/", @"/usr/", @"/sbin/", @"/bin/", @"/Applications/", @"/Developer/",
                     @"/private/var/containers/Bundle/", @"/var/containers/Bundle/", @"/private/preboot/",
                     @"/Library/Apple/", [VJBNS("/") stringByStandardizingPath]];
    });
    for (NSString *x in prefixes) if ([p hasPrefix:x]) return YES;
    return NO;
}

static NSArray<NSString *> *kSuspiciousDirs;
static int screenBlanked(void);

/** Écran éteint : on n'exécute qu'un passage sur 4 (économie de batterie). */
static BOOL skipWhileIdle(int *counter) {
    (*counter)++;
    return screenBlanked() != 0 && (*counter % 4) != 0;
}

#pragma mark - Processus

void VGStartProcessMonitor(dispatch_queue_t q) {
    kSuspiciousDirs = @[@"/private/var/tmp/", @"/tmp/", @"/private/tmp/", @"/private/var/mobile/Media/",
                        @"/private/var/mobile/Downloads/", @"/private/var/db/com.apple.xpc.roleaccountd.staging/"];
    __block int tick = 0;
    every(q, [VGPrefs pollSeconds], ^{
        if (skipWhileIdle(&tick)) return;
        int n = proc_listallpids(NULL, 0);
        if (n <= 0) return;
        pid_t *pids = calloc(n * 2, sizeof(pid_t));
        n = proc_listallpids(pids, n * 2 * sizeof(pid_t));
        NSMutableSet *unknown = [NSMutableSet new];
        NSMutableDictionary *pidOf = [NSMutableDictionary new];
        for (int i = 0; i < n; i++) {
            NSString *path = VGProcPath(pids[i]);
            if (!path) continue;
            NSString *name = path.lastPathComponent;

            // Un exécutable du volume système scellé (/System, /usr) ne peut pas être un implant : simple homonyme.
            BOOL sealed = [path hasPrefix:@"/System/"] || [path hasPrefix:@"/usr/"] || [path hasPrefix:@"/sbin/"];
            NSString *camp = sealed ? nil : [[VGIoc shared] campaignForProcess:name];
            if (camp) report(@"INTEGRITY", VGSeverityCritical, @"ioc_process", @"Processus d'un logiciel espion connu",
                [NSString stringWithFormat:@"%@ (PID %d) correspond aux indicateurs « %@ ».", path, pids[i], camp],
                nil, name, pids[i]);

            for (NSString *d in kSuspiciousDirs) if ([path hasPrefix:d]) {
                report(@"INTEGRITY", VGSeverityHigh, @"suspicious_process", @"Processus suspect",
                    [NSString stringWithFormat:@"PID %d s'exécute depuis %@ : les implants se lancent souvent depuis un dossier temporaire.", pids[i], path],
                    nil, path, pids[i]);
            }
            if (!trustedPath(path)) { [unknown addObject:path]; pidOf[path] = @(pids[i]); }
        }
        free(pids);
        for (NSString *p in newSince(@"proc_unknown", unknown)) {
            report(@"INTEGRITY", VGSeverityMedium, @"unknown_process_location", @"Exécutable hors des emplacements habituels",
                [NSString stringWithFormat:@"%@ (PID %@) s'exécute hors du système, des apps et du jailbreak.", p, pidOf[p]],
                nil, p, [pidOf[p] intValue]);
        }
    });
}

#pragma mark - Persistance, tweaks, profils, certificats

/** Fichiers à surveiller dans le dossier des profils : un profil installé apparaît en « profile-….stub »,
 *  une inscription MDM en CloudConfigurationDetails.plist. Les autres fichiers (UserSettings.plist,
 *  MCSettingsEvents.plist…) changent à chaque modification de réglage et ne signalent rien. */
static BOOL profileFileOfInterest(NSString *f) {
    return [f hasSuffix:@".stub"] || [f isEqual:@"CloudConfigurationDetails.plist"];
}

static NSSet<NSString *> *dirFingerprint(NSString *dir) {
    NSMutableSet *s = [NSMutableSet new];
    BOOL profiles = [dir hasSuffix:@"/ConfigurationProfiles"];
    for (NSString *f in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:nil]) {
        if (profiles && !profileFileOfInterest(f)) continue;
        NSString *full = [dir stringByAppendingPathComponent:f];
        BOOL isDir = NO;
        [[NSFileManager defaultManager] fileExistsAtPath:full isDirectory:&isDir];
        if (isDir) continue;
        // Cache (date, taille) -> SHA-256 : on ne relit le fichier que s'il a changé.
        static NSMutableDictionary *cache;
        if (!cache) cache = [NSMutableDictionary new];
        NSDictionary *at = [[NSFileManager defaultManager] attributesOfItemAtPath:full error:nil];
        NSString *stamp = [NSString stringWithFormat:@"%.0f|%llu", at.fileModificationDate.timeIntervalSince1970, at.fileSize];
        NSArray *c = cache[full];
        NSString *h = [c.firstObject isEqual:stamp] ? c.lastObject : nil;
        if (!h) { h = VGSha256File(full) ?: @"illisible"; cache[full] = @[stamp, h]; }
        [s addObject:[NSString stringWithFormat:@"%@#%@", f, [h substringToIndex:MIN((NSUInteger)12, h.length)]]];
    }
    return s;
}

void VGStartPersistenceMonitor(dispatch_queue_t q) {
    NSArray *watched = @[
        @[@"/Library/LaunchDaemons", @(VGSeverityHigh), @"Nouveau service système (LaunchDaemon)"],
        @[VJBNS("/Library/LaunchDaemons"), @(VGSeverityHigh), @"Nouveau service du jailbreak (LaunchDaemon)"],
        @[VJBNS("/Library/LaunchAgents"), @(VGSeverityMedium), @"Nouvel agent du jailbreak (LaunchAgent)"],
        @[VJBNS("/usr/lib/TweakInject"), @(VGSeverityMedium), @"Tweak ajouté ou modifié"],
        @[VJBNS("/Library/MobileSubstrate/DynamicLibraries"), @(VGSeverityMedium), @"Tweak ajouté ou modifié"],
        @[@"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles",
          @(VGSeverityHigh), @"Profil de configuration installé"],
    ];
    __block unsigned long long shutdownOffset = 0;
    every(q, 600, ^{
        for (NSArray *w in watched) {
            NSString *dir = w[0];
            for (NSString *a in [VGBaseline addedFor:[@"dir2:" stringByAppendingString:dir] current:dirFingerprint(dir)]) {
                NSString *file = [a componentsSeparatedByString:@"#"].firstObject;
                report(@"INTEGRITY", [w[1] integerValue], @"integrity_persistence", w[2],
                    [NSString stringWithFormat:@"%@/%@. Ce qui est placé ici se lance ou s'injecte automatiquement.", dir, file],
                    nil, a, 0);
            }
        }
        // Magasin de certificats : un changement peut signaler une autorité ajoutée pour intercepter le HTTPS.
        NSString *ts = @"/private/var/protected/trustd/private/TrustStore.sqlite3";
        NSDictionary *tsAt = [[NSFileManager defaultManager] attributesOfItemAtPath:ts error:nil];
        NSString *tsStamp = [NSString stringWithFormat:@"%.0f|%llu", tsAt.fileModificationDate.timeIntervalSince1970, tsAt.fileSize];
        NSString *h = [tsStamp isEqual:[VGBaseline valueFor:@"truststore_stamp"]] ? [VGBaseline valueFor:@"truststore"] : VGSha256File(ts);
        if (tsAt) [VGBaseline setValue:tsStamp for:@"truststore_stamp"];
        NSString *prev = [VGBaseline valueFor:@"truststore"];
        if (h && prev && ![h isEqual:prev])
            report(@"INTEGRITY", VGSeverityHigh, @"integrity_user_ca", @"Magasin de certificats modifié",
                @"Un certificat a été ajouté ou retiré. Vérifiez Réglages > Général > Informations > Réglages des certificats.", nil, nil, 0);
        if (h) [VGBaseline setValue:h for:@"truststore"];

        // shutdown.log : processus qui retardent l'arrêt depuis un emplacement inhabituel (méthode Kaspersky/MVT).
        NSString *sl = @"/private/var/db/diagnostics/shutdown.log";
        NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:sl];
        if (fh) {
            unsigned long long size = [fh seekToEndOfFile];
            if (shutdownOffset > size) shutdownOffset = 0;
            [fh seekToFileOffset:shutdownOffset];
            NSString *txt = [[NSString alloc] initWithData:[fh readDataToEndOfFile] encoding:NSUTF8StringEncoding];
            shutdownOffset = size;
            [fh closeFile];
            NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"remaining client pid: \\d+ \\(([^)]+)\\)" options:0 error:nil];
            for (NSTextCheckingResult *m in [re matchesInString:txt ?: @"" options:0 range:NSMakeRange(0, txt.length)]) {
                NSString *p = [txt substringWithRange:[m rangeAtIndex:1]];
                // « /kernel/<UUID> » et les chemins système sont normaux ; Pegasus a été vu dans /private/var/db/, /private/var/tmp/.
                BOOL suspicious = [p hasPrefix:@"/private/var/db/"] || [p hasPrefix:@"/private/var/tmp/"] || [p hasPrefix:@"/tmp/"] ||
                                  [p hasPrefix:@"/private/tmp/"] || [p hasPrefix:@"/private/var/mobile/Media/"];
                if (suspicious)
                    report(@"INTEGRITY", VGSeverityHigh, @"shutdown_log_anomaly", @"Processus inhabituel à l'arrêt",
                        [NSString stringWithFormat:@"%@ a retardé un arrêt de l'appareil. Ce signe a servi à repérer des infections Pegasus.", p],
                        nil, p, 0);
            }
        }
    });
}

#pragma mark - Plantages

void VGStartCrashMonitor(dispatch_queue_t q) {
    NSArray *sensitive = @[@"imagent", @"IMDPersistenceAgent", @"MessagesBlastDoorService", @"BlastDoor", @"IMTranscoderAgent",
        @"mediaserverd", @"mediaplaybackd", @"wifid", @"bluetoothd", @"CommCenter", @"identityservicesd", @"apsd",
        @"com.apple.WebKit.WebContent", @"WebContent", @"callservicesd", @"assetsd", @"photoanalysisd", @"mDNSResponder",
        @"MobileSMS", @"FaceTime", @"avconferenced", @"locationd", @"homed", @"searchpartyd"];
    NSMutableArray<NSNumber *> *recent = [NSMutableArray new];
    every(q, 300, ^{
        NSString *dir = @"/private/var/mobile/Library/Logs/CrashReporter";
        double since = [[VGBaseline valueFor:@"crash_last"] doubleValue];
        double newest = since;
        for (NSString *f in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:nil]) {
            if (![f.pathExtension isEqual:@"ips"]) continue;
            NSString *full = [dir stringByAppendingPathComponent:f];
            double mt = [[[NSFileManager defaultManager] attributesOfItemAtPath:full error:nil] fileModificationDate].timeIntervalSince1970;
            newest = MAX(newest, mt);
            if (since == 0 || mt <= since) continue;
            // Première ligne d'un .ips : en-tête JSON {"app_name":…,"bug_type":…}
            NSString *head = [[[NSString stringWithContentsOfFile:full encoding:NSUTF8StringEncoding error:nil]
                               componentsSeparatedByString:@"\n"] firstObject];
            NSDictionary *h = head ? [NSJSONSerialization JSONObjectWithData:[head dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil] : nil;
            NSString *proc = h[@"app_name"] ?: h[@"name"] ?: [f componentsSeparatedByString:@"-"].firstObject;
            NSString *bug = [h[@"bug_type"] description] ?: @"?";
            if (![@[@"109", @"309", @"385"] containsObject:bug]) continue;   // vrais plantages uniquement
            if (![sensitive containsObject:proc]) {
                report(@"CRASH", VGSeverityInfo, @"crash_other", [@"Plantage : " stringByAppendingString:proc], f, nil, proc, 0);
                continue;
            }
            [recent addObject:@(mt)];
            while (recent.count && mt - recent.firstObject.doubleValue > 3600) [recent removeObjectAtIndex:0];
            BOOL burst = recent.count >= 3;
            report(@"CRASH", burst ? VGSeverityHigh : VGSeverityMedium, burst ? @"crash_burst" : @"crash_sensitive",
                burst ? @"Plantages répétés de composants exposés" : @"Plantage d'un composant exposé",
                [NSString stringWithFormat:@"%@ a planté (%@)%@", proc, f,
                    burst ? [NSString stringWithFormat:@". %lu plantages de ce type en une heure : possibles tentatives d'exploitation à distance.", (unsigned long)recent.count] : @"."],
                nil, proc, 0);
        }
        if (newest > since) [VGBaseline setValue:[NSString stringWithFormat:@"%f", newest] for:@"crash_last"];
    });
}

#pragma mark - Connexions (lsof du bootstrap)

/** Sortie « -F pcn » de lsof : lignes p<pid>, c<commande>, n<local->distant>. */
static void lsofSockets(NSArray *filter, void (^each)(pid_t pid, NSString *cmd, NSString *name)) {
    NSString *lsof = VJBNS("/usr/bin/lsof");
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:lsof]) return;
    NSMutableArray *args = [@[@"-nP", @"-F", @"pcn"] mutableCopy];
    [args addObjectsFromArray:filter];
    pid_t pid = 0; NSString *cmd = @"?";
    for (NSString *l in [VGRun(lsof, args) componentsSeparatedByString:@"\n"]) {
        if (l.length < 2) continue;
        unichar t = [l characterAtIndex:0];
        NSString *v = [l substringFromIndex:1];
        if (t == 'p') pid = v.intValue;
        else if (t == 'c') cmd = v;
        else if (t == 'n') each(pid, cmd, v);
    }
}

static NSString *hostPart(NSString *endpoint) {
    NSRange r = [endpoint rangeOfString:@":" options:NSBackwardsSearch];
    NSString *h = r.location == NSNotFound ? endpoint : [endpoint substringToIndex:r.location];
    return [[h stringByReplacingOccurrencesOfString:@"[" withString:@""] stringByReplacingOccurrencesOfString:@"]" withString:@""];
}

static BOOL isLoopback(NSString *h) { return [h hasPrefix:@"127."] || [h isEqual:@"::1"] || [h hasPrefix:@"localhost"]; }

void VGStartNetworkMonitor(dispatch_queue_t q) {
    __block int tick = 0;
    every(q, 180, ^{
        if (skipWhileIdle(&tick)) return;
        lsofSockets(@[@"-iTCP", @"-sTCP:ESTABLISHED", @"-iUDP"], ^(pid_t pid, NSString *cmd, NSString *n) {
            NSArray *lr = [n componentsSeparatedByString:@"->"];
            if (lr.count != 2) return;
            NSString *remote = hostPart(lr[1]);
            NSString *camp = [[VGIoc shared] campaignForIP:remote];
            if (camp) report(@"NETWORK", VGSeverityCritical, @"ioc_ip_conn", @"Connexion vers une IP malveillante connue",
                [NSString stringWithFormat:@"%@ (PID %d) est connecté à %@ (indicateurs « %@ »).", cmd, pid, lr[1], camp],
                cmd, remote, pid);
        });
        NSMutableSet *listeners = [NSMutableSet new];
        lsofSockets(@[@"-iTCP", @"-sTCP:LISTEN"], ^(pid_t pid, NSString *cmd, NSString *n) {
            if (!isLoopback(hostPart(n))) [listeners addObject:[NSString stringWithFormat:@"%@|%@", cmd, n]];
        });
        for (NSString *l in newSince(@"listeners", listeners)) {
            NSArray *f = [l componentsSeparatedByString:@"|"];
            report(@"NETWORK", VGSeverityMedium, @"new_listener", @"Nouveau port ouvert aux connexions entrantes",
                [NSString stringWithFormat:@"%@ écoute sur %@.", f[0], f[1]], f[0], l, 0);
        }
    });
}

#pragma mark - Wi-Fi (MobileWiFi + ARP)

static int securityLevel(WiFiNetworkRef net) {
    if (!net) return -1;
    if (VGWiFi.isEAP && VGWiFi.isEAP(net)) return 4;
    if (VGWiFi.isWPA && VGWiFi.isWPA(net)) return 3;
    if (VGWiFi.isWEP && VGWiFi.isWEP(net)) return 1;
    return 0;
}

void VGStartWifiMonitor(dispatch_queue_t q) {
    VGWiFiLoad();
    __block NSString *sessionSsid = nil, *sessionGwMac = nil;
    __block int tick = 0;
    dispatch_block_t check = ^{
        WiFiNetworkRef net = VGWiFiCopyCurrentNetwork();
        if (!net) { sessionSsid = nil; sessionGwMac = nil; return; }
        NSString *ssid = (__bridge NSString *)VGWiFi.getSSID(net) ?: @"";
        NSString *bssid = [((__bridge NSString *)VGWiFi.getProperty(net, CFSTR("BSSID")) ?: @"") lowercaseString];
        int sec = securityLevel(net);
        CFRelease(net);
        if (!ssid.length) return;

        if (sec == 0) report(@"WIFI", VGSeverityMedium, @"open_wifi", @"Réseau Wi-Fi ouvert",
            [NSString stringWithFormat:@"« %@ » n'est pas chiffré : quiconque à proximité peut observer ou manipuler le trafic.", ssid], nil, ssid, 0);
        if (sec == 1) report(@"WIFI", VGSeverityMedium, @"wep_wifi", @"Chiffrement Wi-Fi obsolète (WEP)",
            [NSString stringWithFormat:@"« %@ » utilise WEP, cassable en quelques minutes.", ssid], nil, ssid, 0);

        // Points d'accès connus : « bssid|niveau » séparés par des virgules.
        NSString *key = [@"ap:" stringByAppendingString:ssid];
        NSArray *known = [[VGBaseline valueFor:key] componentsSeparatedByString:@","] ?: @[];
        int strongest = -1; BOOL sameBssid = NO, sameVendor = NO;
        for (NSString *k in known) {
            NSArray *f = [k componentsSeparatedByString:@"|"];
            if (f.count != 2) continue;
            strongest = MAX(strongest, [f[1] intValue]);
            if ([f[0] isEqual:bssid]) sameBssid = YES;
            if (bssid.length >= 8 && [f[0] hasPrefix:[bssid substringToIndex:8]]) sameVendor = YES;
        }
        if (known.count && sec >= 0 && sec < strongest)
            report(@"WIFI", VGSeverityHigh, @"wifi_downgrade", @"Possible faux point d'accès",
                [NSString stringWithFormat:@"« %@ » est d'habitude mieux protégé. Ce point d'accès (%@) utilise une sécurité plus faible : c'est la signature d'un « evil twin ».", ssid, bssid],
                nil, bssid, 0);
        else if (known.count && !sameBssid && !sameVendor && bssid.length)
            report(@"WIFI", VGSeverityLow, @"wifi_new_vendor", @"Nouveau matériel pour un réseau connu",
                [NSString stringWithFormat:@"« %@ » est émis par un appareil d'un autre constructeur (%@).", ssid, bssid], nil, bssid, 0);
        if (!sameBssid && bssid.length) {
            NSMutableArray *m = [known mutableCopy]; [m removeObject:@""];
            [m addObject:[NSString stringWithFormat:@"%@|%d", bssid, sec]];
            [VGBaseline setValue:[m componentsJoinedByString:@","] for:key];
        }

        // ARP : passerelle par défaut et table ARP (network-cmds du bootstrap).
        NSString *route = VGRun(VJBNS("/sbin/route"), @[@"-n", @"get", @"default"]);
        NSRegularExpression *gwRe = [NSRegularExpression regularExpressionWithPattern:@"gateway: (\\S+)" options:0 error:nil];
        NSTextCheckingResult *gm = [gwRe firstMatchInString:route options:0 range:NSMakeRange(0, route.length)];
        if (!gm) return;
        NSString *gw = [route substringWithRange:[gm rangeAtIndex:1]];
        NSString *arp = VGRun(VJBNS("/usr/sbin/arp"), @[@"-an"]);
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"\\(([0-9.]+)\\) at ([0-9a-f:]+)" options:0 error:nil];
        NSMutableDictionary *table = [NSMutableDictionary new];
        for (NSTextCheckingResult *m in [re matchesInString:arp options:0 range:NSMakeRange(0, arp.length)])
            table[[arp substringWithRange:[m rangeAtIndex:1]]] = [arp substringWithRange:[m rangeAtIndex:2]];
        NSString *gwMac = table[gw];
        if (!gwMac) return;
        if (![sessionSsid isEqual:ssid]) { sessionSsid = ssid; sessionGwMac = gwMac; return; }
        if (sessionGwMac && ![sessionGwMac isEqual:gwMac])
            report(@"WIFI", VGSeverityHigh, @"arp_gateway_changed", @"Usurpation de la passerelle (ARP)",
                [NSString stringWithFormat:@"Sur « %@ », la passerelle %@ a changé d'adresse MAC (%@ → %@). Un appareil du réseau intercepte peut-être votre trafic.", ssid, gw, sessionGwMac, gwMac],
                nil, gw, 0);
        NSMutableArray *clones = [NSMutableArray new];
        [table enumerateKeysAndObjectsUsingBlock:^(NSString *ip, NSString *mac, BOOL *stop) {
            if ([mac isEqual:gwMac] && ![ip isEqual:gw]) [clones addObject:ip];
        }];
        if (clones.count)
            report(@"WIFI", VGSeverityHigh, @"arp_duplicate_mac", @"Usurpation de la passerelle (ARP)",
                [NSString stringWithFormat:@"Sur « %@ », %@ partage(nt) l'adresse MAC de la passerelle %@.", ssid, [clones componentsJoinedByString:@", "], gw],
                nil, gw, 0);
    };
    every(q, 120, ^{ if (!skipWhileIdle(&tick)) check(); });
    // Changement de réseau : contrôle immédiat (nouveau point d'accès, nouvelle passerelle).
    int t;
    notify_register_dispatch("com.apple.system.config.network_change", &t, q, ^(int token) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), q, check);
    });
}

#pragma mark - Événements venant des hooks (DNS, capteurs) et de l'app

static int screenBlanked(void) {
    static int token = -1;
    if (token < 0) notify_register_check("com.apple.springboard.hasBlankedScreen", &token);
    uint64_t state = 0;
    notify_get_state(token, &state);
    return (int)state;
}

static void evaluateSensor(NSDictionary *e) {
    NSString *bundle = e[@"bundle"], *sensor = e[@"sensor"], *fg = e[@"foreground"];
    if (!bundle.length || !sensor.length) return;
    NSSet *expected = [NSSet setWithObjects:@"com.apple.springboard", @"com.apple.InCallService", @"com.apple.mobilephone",
                       @"com.apple.facetime", @"com.apple.camera", @"app.vigie", nil];
    if ([expected containsObject:bundle]) return;
    BOOL off = screenBlanked() != 0;
    BOOL loc = [sensor hasPrefix:@"location"];
    BOOL bg = fg.length && ![fg isEqual:bundle];
    VGSeverity s = off && !loc ? VGSeverityHigh : off ? VGSeverityLow : bg && !loc ? VGSeverityMedium : bg ? VGSeverityLow : VGSeverityInfo;
    NSDictionary *labels = @{@"camera": @"caméra", @"microphone": @"micro", @"location": @"localisation"};
    NSString *label = labels[sensor] ?: sensor;
    NSString *where = off ? @"écran éteint" : bg ? @"en arrière-plan" : @"au premier plan";
    report(@"SENSOR", s, [@"sensor_" stringByAppendingString:sensor],
        [NSString stringWithFormat:@"%@ utilisé(e) par %@", label.capitalizedString, bundle.pathExtension.length ? bundle.pathExtension : bundle],
        [NSString stringWithFormat:@"%@ a accédé à : %@ (%@).", bundle, label, where], bundle, sensor.uppercaseString, 0);
}

void VGStartHookListeners(dispatch_queue_t q) {
    int t;
    // DNS bloqué par un hook : état = (index du domaine << 32) | pid
    notify_register_dispatch(VIGIE_NOTIFY_DNSBLOCK, &t, q, ^(int token) {
        uint64_t st = 0; notify_get_state(token, &st);
        uint32_t idx = (uint32_t)(st >> 32); pid_t pid = (pid_t)(st & 0xffffffff);
        NSString *domain = [[VGIoc shared] domainAtIndex:idx] ?: @"(domaine inconnu)";
        NSString *who = VGProcPath(pid).lastPathComponent ?: [NSString stringWithFormat:@"PID %d", pid];
        report(@"DNS", VGSeverityCritical, @"ioc_domain", @"Domaine malveillant connu bloqué",
            [NSString stringWithFormat:@"%@ a tenté de joindre %@ (indicateurs « %@ »). Requête bloquée.", who, domain,
                [[VGIoc shared] campaignForDomain:domain] ?: @"?"], who, domain, pid);
    });
    // Accès capteur journalisé par SpringBoard dans la boîte de réception
    __block unsigned long long offset = 0;
    notify_register_dispatch(VIGIE_NOTIFY_SENSOR, &t, q, ^(int token) {
        NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:VIGIE_SENSOR_INBOX];
        if (!fh) return;
        unsigned long long size = [fh seekToEndOfFile];
        if (offset > size) offset = 0;
        [fh seekToFileOffset:offset];
        NSString *txt = [[NSString alloc] initWithData:[fh readDataToEndOfFile] encoding:NSUTF8StringEncoding];
        offset = size; [fh closeFile];
        for (NSString *l in [txt componentsSeparatedByString:@"\n"]) {
            if (!l.length) continue;
            NSDictionary *e = [NSJSONSerialization JSONObjectWithData:[l dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
            if ([e isKindOfClass:NSDictionary.class]) evaluateSensor(e);
        }
        if (size > 1024 * 1024) { [@"" writeToFile:VIGIE_SENSOR_INBOX atomically:NO encoding:NSUTF8StringEncoding error:nil]; offset = 0; }
    });
    notify_register_dispatch(VIGIE_NOTIFY_PANIC, &t, q, ^(int token) { [VGResponder panic]; });
    notify_register_dispatch(VIGIE_NOTIFY_IOC, &t, q, ^(int token) {
        NSError *e;
        if (![[VGIoc shared] refreshWithError:&e])
            [[VGEventLog shared] reportSource:@"SYSTEM" severity:VGSeverityInfo rule:@"ioc_update_failed"
                title:@"Mise à jour des indicateurs impossible" detail:e.localizedDescription ?: @"" pkg:nil target:nil];
        notify_post(VIGIE_NOTIFY_EVENT);
    });
}
