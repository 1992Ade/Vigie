// Vigie iOS — journal, réglages, référence, utilitaires.
#import "Daemon.h"
#import <CommonCrypto/CommonDigest.h>
#import <notify.h>
#import <spawn.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <fcntl.h>
#import <unistd.h>
#import "Private.h"

extern char **environ;

#pragma mark - Journal

@implementation VGEventLog {
    dispatch_queue_t _q;
    NSMutableDictionary<NSString *, NSNumber *> *_last;   // clé de dédoublonnage -> horodatage (ms)
    long long _nextId;
}

+ (instancetype)shared {
    static VGEventLog *s; static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [VGEventLog new]; });
    return s;
}

- (instancetype)init {
    if ((self = [super init])) {
        _q = dispatch_queue_create("app.vigie.log", DISPATCH_QUEUE_SERIAL);
        _last = [NSMutableDictionary new];
        _nextId = (long long)([NSDate date].timeIntervalSince1970 * 1000);   // identifiants croissants
    }
    return self;
}

static long long windowMs(VGSeverity s) {
    if (s >= VGSeverityCritical) return 60000;
    if (s >= VGSeverityHigh) return 5 * 60000;
    return 30 * 60000;
}

- (void)reportSource:(NSString *)source severity:(VGSeverity)sev rule:(NSString *)rule
               title:(NSString *)title detail:(NSString *)detail pkg:(NSString *)pkg target:(NSString *)target {
    dispatch_async(_q, ^{
        long long now = (long long)([NSDate date].timeIntervalSince1970 * 1000);
        NSString *key = [NSString stringWithFormat:@"%@|%@|%@", rule, target ?: @"", pkg ?: @""];
        // États persistants (processus, persistance, ports) : une seule alerte, même après un redémarrage.
        static NSSet *onceRules;
        static dispatch_once_t o;
        dispatch_once(&o, ^{ onceRules = [NSSet setWithObjects:@"suspicious_process", @"unknown_process_location", @"ioc_process",
            @"integrity_persistence", @"new_listener", @"shutdown_log_anomaly", nil]; });
        if ([onceRules containsObject:rule]) {
            NSString *onceKey = [@"once:" stringByAppendingString:key];
            if ([VGBaseline valueFor:onceKey]) return;
            [VGBaseline setValue:@"1" for:onceKey];
        }
        NSNumber *prev = self->_last[key];
        if (prev && now - prev.longLongValue < windowMs(sev)) return;
        self->_last[key] = @(now);

        NSMutableDictionary *e = [@{
            @"id": @(++self->_nextId), @"ts": @(now), @"source": source,
            @"severity": VGSeverityName(sev), @"rule": rule, @"title": title,
            @"detail": detail ?: @"", @"acknowledged": @NO,
        } mutableCopy];
        if (pkg) e[@"pkg"] = pkg;
        if (target) e[@"target"] = target;
        [self append:e];
        notify_post(VIGIE_NOTIFY_EVENT);
        if (sev >= VGSeverityHigh) [self popup:e];
        NSLog(@"[Vigie] %@ %@ : %@", VGSeverityName(sev), title, detail);
    });
}

- (void)append:(NSDictionary *)e {
    NSString *path = VIGIE_EVENTS;
    NSData *line = [NSJSONSerialization dataWithJSONObject:e options:0 error:nil];
    if (!line) return;
    // Rotation simple à 5 Mo : on garde l'ancien fichier en .1
    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
    if ([attrs fileSize] > 5 * 1024 * 1024) {
        NSString *old = [path stringByAppendingString:@".1"];
        [[NSFileManager defaultManager] removeItemAtPath:old error:nil];
        [[NSFileManager defaultManager] moveItemAtPath:path toPath:old error:nil];
    }
    if (![[NSFileManager defaultManager] fileExistsAtPath:path])
        [[NSFileManager defaultManager] createFileAtPath:path contents:nil attributes:@{NSFilePosixPermissions: @0644}];
    NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:path];
    [h seekToEndOfFile];
    [h writeData:line];
    [h writeData:[@"\n" dataUsingEncoding:NSUTF8StringEncoding]];
    [h closeFile];
}

/** Alerte système : CFUserNotification fonctionne depuis un démon root, sans app au premier plan. */
- (void)popup:(NSDictionary *)e {
    NSString *t = [NSString stringWithFormat:@"Vigie [%@]", VGSeverityLabel(VGSeverityFromName(e[@"severity"]))];
    NSString *msg = [NSString stringWithFormat:@"%@\n\n%@", e[@"title"], e[@"detail"]];
    CFUserNotificationDisplayNotice(0, kCFUserNotificationCautionAlertLevel, NULL, NULL, NULL,
                                    (__bridge CFStringRef)t, (__bridge CFStringRef)msg, CFSTR("OK"));
}
@end

#pragma mark - Réglages (écrits par l'app)

@implementation VGPrefs
+ (NSDictionary *)current { return [NSDictionary dictionaryWithContentsOfFile:VIGIE_PREFS] ?: @{}; }
+ (NSInteger)pollSeconds {
    NSInteger v = [[self current][@"pollSeconds"] integerValue];
    return v >= 10 && v <= 600 ? v : 60;
}
+ (NSInteger)thresholdFor:(NSString *)action {
    id v = [self current][[@"auto_" stringByAppendingString:action]];
    return v ? [v integerValue] : -1;
}
@end

#pragma mark - Référence

@implementation VGBaseline
static NSMutableDictionary *gBaseline;
static dispatch_queue_t gBaselineQ;

+ (void)initialize {
    gBaselineQ = dispatch_queue_create("app.vigie.baseline", DISPATCH_QUEUE_SERIAL);
    gBaseline = [[NSDictionary dictionaryWithContentsOfFile:VIGIE_BASELINE] mutableCopy] ?: [NSMutableDictionary new];
}

+ (NSSet<NSString *> *)addedFor:(NSString *)key current:(NSSet<NSString *> *)current {
    __block NSSet *added;
    dispatch_sync(gBaselineQ, ^{
        NSArray *prev = gBaseline[key];
        if (!prev) { added = [NSSet set]; }
        else {
            NSMutableSet *m = [current mutableCopy];
            [m minusSet:[NSSet setWithArray:prev]];
            added = m;
        }
        if (!prev || ![[NSSet setWithArray:prev] isEqualToSet:current]) {
            gBaseline[key] = current.allObjects;
            [gBaseline writeToFile:VIGIE_BASELINE atomically:YES];
        }
    });
    return added;
}

+ (NSString *)valueFor:(NSString *)key {
    __block id v; dispatch_sync(gBaselineQ, ^{ v = gBaseline[key]; });
    return [v isKindOfClass:NSString.class] ? v : nil;
}

+ (void)setValue:(NSString *)v for:(NSString *)key {
    dispatch_sync(gBaselineQ, ^{ gBaseline[key] = v; [gBaseline writeToFile:VIGIE_BASELINE atomically:YES]; });
}
@end

#pragma mark - Utilitaires

NSString *VGRun(NSString *path, NSArray<NSString *> *args) {
    int out[2];
    if (pipe(out) != 0) return @"";
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, out[1], STDOUT_FILENO);
    posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addclose(&fa, out[0]);

    NSMutableArray *all = [NSMutableArray arrayWithObject:path];
    [all addObjectsFromArray:args];
    char **argv = calloc(all.count + 1, sizeof(char *));
    for (NSUInteger i = 0; i < all.count; i++) argv[i] = strdup([all[i] UTF8String]);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, path.fileSystemRepresentation, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(out[1]);
    NSMutableData *data = [NSMutableData new];
    if (rc == 0) {
        char buf[4096]; ssize_t n;
        while ((n = read(out[0], buf, sizeof buf)) > 0) [data appendBytes:buf length:n];
        int st; waitpid(pid, &st, 0);
    }
    close(out[0]);
    for (NSUInteger i = 0; i < all.count; i++) free(argv[i]);
    free(argv);
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
}

NSString *VGSha256File(NSString *path) {
    NSData *d = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!d) return nil;
    unsigned char h[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(d.bytes, (CC_LONG)d.length, h);
    NSMutableString *s = [NSMutableString new];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", h[i]];
    return s;
}

NSString *VGProcPath(pid_t pid) {
    char buf[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath(pid, buf, sizeof buf) <= 0) return nil;
    return [NSString stringWithUTF8String:buf];
}
