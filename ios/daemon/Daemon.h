#pragma once
#import "../common/VigieCommon.h"

@interface VGEventLog : NSObject
+ (instancetype)shared;
- (void)reportSource:(NSString *)source severity:(VGSeverity)sev rule:(NSString *)rule
               title:(NSString *)title detail:(NSString *)detail pkg:(NSString *)pkg target:(NSString *)target;
@end

@interface VGPrefs : NSObject
+ (NSDictionary *)current;
+ (NSInteger)pollSeconds;
/** Seuil de gravité d'une réaction automatique, ou -1 si désactivée. */
+ (NSInteger)thresholdFor:(NSString *)action;
@end

@interface VGIoc : NSObject
+ (instancetype)shared;
- (void)loadCache;
- (BOOL)refreshWithError:(NSError **)err;
- (NSString *)campaignForIP:(NSString *)ip;
- (NSString *)campaignForProcess:(NSString *)name;
- (NSString *)domainAtIndex:(uint32_t)idx;
- (NSString *)campaignForDomain:(NSString *)d;
@property (readonly) NSUInteger count;
@end

@interface VGBaseline : NSObject
/** Compare un ensemble à la référence enregistrée ; renvoie les ajouts (vide au premier passage). */
+ (NSSet<NSString *> *)addedFor:(NSString *)key current:(NSSet<NSString *> *)current;
+ (NSString *)valueFor:(NSString *)key;
+ (void)setValue:(NSString *)v for:(NSString *)key;
@end

@interface VGResponder : NSObject
+ (void)handleSource:(NSString *)source severity:(VGSeverity)sev rule:(NSString *)rule pid:(pid_t)pid;
+ (void)panic;
+ (BOOL)setWiFiPower:(BOOL)on;
+ (BOOL)setAirplaneMode:(BOOL)on;
@end

/** Lance un exécutable avec des arguments fixes (jamais de shell) et renvoie sa sortie. */
NSString *VGRun(NSString *path, NSArray<NSString *> *args);
/** SHA-256 d'un fichier, en hexadécimal (nil si illisible). */
NSString *VGSha256File(NSString *path);
/** Nom (basename) et chemin de l'exécutable d'un processus. */
NSString *VGProcPath(pid_t pid);

// Détecteurs : chacun planifie ses propres vérifications sur une file dédiée.
void VGStartProcessMonitor(dispatch_queue_t q);
void VGStartPersistenceMonitor(dispatch_queue_t q);
void VGStartCrashMonitor(dispatch_queue_t q);
void VGStartNetworkMonitor(dispatch_queue_t q);
void VGStartWifiMonitor(dispatch_queue_t q);
void VGStartHookListeners(dispatch_queue_t q);
