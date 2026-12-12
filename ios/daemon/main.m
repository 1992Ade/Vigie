// vigied — démon de surveillance Vigie (root, lancé par launchd).
#import "Daemon.h"
#import <notify.h>
#import <sys/stat.h>
#import <unistd.h>

int main(int argc, char *argv[]) {
    @autoreleasepool {
        // Dossier de travail : root écrit le journal, SpringBoard (mobile) écrit la boîte « capteurs ».
        NSString *dir = VIGIE_DIR;
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        chown(dir.fileSystemRepresentation, 501, 501);
        chmod(dir.fileSystemRepresentation, 0755);
        if (![[NSFileManager defaultManager] fileExistsAtPath:VIGIE_SENSOR_INBOX]) {
            [[NSFileManager defaultManager] createFileAtPath:VIGIE_SENSOR_INBOX contents:nil attributes:nil];
            chown(VIGIE_SENSOR_INBOX.fileSystemRepresentation, 501, 501);
        }

        [[VGIoc shared] loadCache];
        dispatch_queue_t q = dispatch_queue_create("app.vigie.detectors", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_t net = dispatch_queue_create("app.vigie.net", DISPATCH_QUEUE_SERIAL);

        VGStartHookListeners(q);
        VGStartProcessMonitor(q);
        VGStartPersistenceMonitor(q);
        VGStartCrashMonitor(q);
        VGStartWifiMonitor(q);
        VGStartNetworkMonitor(net);   // lsof peut être lent : file séparée

        // Indicateurs : mise à jour au démarrage si périmés, puis toutes les 24 h.
        dispatch_source_t ioc = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, net);
        dispatch_source_set_timer(ioc, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC), 3600ull * NSEC_PER_SEC, 60 * NSEC_PER_SEC);
        dispatch_source_set_event_handler(ioc, ^{
            double last = [[VGBaseline valueFor:@"ioc_last"] doubleValue];
            if ([NSDate date].timeIntervalSince1970 - last > 24 * 3600) [[VGIoc shared] refreshWithError:nil];
        });
        dispatch_resume(ioc);

        [[VGEventLog shared] reportSource:@"SYSTEM" severity:VGSeverityInfo rule:@"daemon_start" title:@"Vigie démarré"
            detail:[NSString stringWithFormat:@"%lu indicateurs chargés.", (unsigned long)[VGIoc shared].count] pkg:nil target:nil];
        dispatch_main();
    }
    return 0;
}
