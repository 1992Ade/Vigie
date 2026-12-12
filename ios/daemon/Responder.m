// Vigie iOS — réactions graduées (désactivées par défaut, réglées depuis l'app).
#import "Daemon.h"
#import "MobileWiFi.h"
#import <signal.h>
#import <objc/message.h>


@implementation VGResponder

static BOOL enabled(NSString *action, VGSeverity s) {
    NSInteger t = [VGPrefs thresholdFor:action];
    return t >= 0 && s >= t;
}

/** Processus qu'on ne tue jamais, quelle que soit l'alerte. */
static BOOL protectedProcess(NSString *path) {
    if (!path) return YES;
    NSString *n = path.lastPathComponent;
    return [@[@"launchd", @"SpringBoard", @"backboardd", @"vigied", @"kernel_task", @"configd", @"mDNSResponder",
              @"CommCenter", @"wifid", @"securityd", @"trustd", @"lockdownd"] containsObject:n] ||
           ([path hasPrefix:@"/System/Library/"] && ![path containsString:@"/tmp/"]);
}

+ (void)handleSource:(NSString *)source severity:(VGSeverity)sev rule:(NSString *)rule pid:(pid_t)pid {
    if ([source isEqual:@"RESPONSE"]) return;
    void (^log)(VGSeverity, NSString *) = ^(VGSeverity s, NSString *what) {
        [[VGEventLog shared] reportSource:@"RESPONSE" severity:s rule:[@"response:" stringByAppendingString:rule]
                                    title:what detail:[@"Suite à la règle " stringByAppendingString:rule] pkg:nil target:nil];
    };
    if (pid > 1 && enabled(@"KILL", sev)) {
        NSString *path = VGProcPath(pid);
        if (!protectedProcess(path) && kill(pid, SIGKILL) == 0) log(VGSeverityInfo, [@"Processus arrêté : " stringByAppendingString:path]);
    }
    if ([source isEqual:@"WIFI"] && enabled(@"WIFI_OFF", sev) && [self setWiFiPower:NO]) log(VGSeverityMedium, @"Wi-Fi coupé");
    if (enabled(@"AIRPLANE", sev) && [self setAirplaneMode:YES]) log(VGSeverityHigh, @"Mode avion activé");
}

+ (void)panic {
    BOOL ok = [self setAirplaneMode:YES];
    if (!ok) ok = [self setWiFiPower:NO];
    [[VGEventLog shared] reportSource:@"RESPONSE" severity:VGSeverityHigh rule:@"panic" title:@"Mode panique déclenché"
        detail:ok ? @"Communications coupées." : @"Échec : activez le mode avion manuellement." pkg:nil target:nil];
}

+ (BOOL)setWiFiPower:(BOOL)on {
    VGWiFiLoad();
    if (!VGWiFi.manager || !VGWiFi.setPower) return NO;
    VGWiFi.setPower(VGWiFi.manager, on);
    return YES;
}

/** RadiosPreferences (AppSupport, privé) : même mécanisme que le Centre de contrôle. */
+ (BOOL)setAirplaneMode:(BOOL)on {
    dlopen("/System/Library/PrivateFrameworks/AppSupport.framework/AppSupport", RTLD_LAZY);
    Class c = NSClassFromString(@"RadiosPreferences");
    if (!c) return NO;
    id prefs = [c new];
    SEL set = NSSelectorFromString(@"setAirplaneMode:"), sync = NSSelectorFromString(@"synchronize");
    if (![prefs respondsToSelector:set]) return NO;
    ((void (*)(id, SEL, BOOL))objc_msgSend)(prefs, set, on);
    if ([prefs respondsToSelector:sync]) ((void (*)(id, SEL))objc_msgSend)(prefs, sync);
    return YES;
}
@end
