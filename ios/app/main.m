// Vigie — application iOS : état, journal, réglages. Le travail est fait par le démon vigied ;
// l'app lit son journal et lui parle par notifications Darwin.
#import <UIKit/UIKit.h>
#import <notify.h>
#import "../common/VigieCommon.h"

#pragma mark - Données

static NSArray<NSDictionary *> *loadEvents(VGSeverity min) {
    NSMutableArray *out = [NSMutableArray new];
    for (NSString *p in @[[VIGIE_EVENTS stringByAppendingString:@".1"], VIGIE_EVENTS]) {
        NSString *txt = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
        for (NSString *l in [txt componentsSeparatedByString:@"\n"]) {
            if (!l.length) continue;
            NSDictionary *e = [NSJSONSerialization JSONObjectWithData:[l dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
            if ([e isKindOfClass:NSDictionary.class] && VGSeverityFromName(e[@"severity"]) >= min) [out addObject:e];
        }
    }
    return out.reverseObjectEnumerator.allObjects;
}

static NSMutableDictionary *prefs(void) {
    return [[NSDictionary dictionaryWithContentsOfFile:VIGIE_PREFS] mutableCopy] ?: [NSMutableDictionary new];
}
static void savePrefs(NSDictionary *p) {
    [p writeToFile:VIGIE_PREFS atomically:YES];
    notify_post(VIGIE_NOTIFY_PREFS);
}

static UIColor *colorFor(VGSeverity s) {
    switch (s) {
        case VGSeverityCritical: return UIColor.systemRedColor;
        case VGSeverityHigh: return UIColor.systemOrangeColor;
        case VGSeverityMedium: return UIColor.systemYellowColor;
        case VGSeverityLow: return UIColor.systemBlueColor;
        default: return UIColor.systemGrayColor;
    }
}

#pragma mark - État

@interface VGStatusVC : UITableViewController @end
@implementation VGStatusVC {
    NSArray<NSArray<NSString *> *> *_rows;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Vigie";
    int t;
    notify_register_dispatch(VIGIE_NOTIFY_EVENT, &t, dispatch_get_main_queue(), ^(int tok) { [self reload]; });
}
- (void)viewWillAppear:(BOOL)a { [super viewWillAppear:a]; [self reload]; }
- (void)reload {
    NSDictionary *base = [NSDictionary dictionaryWithContentsOfFile:VIGIE_BASELINE];
    NSArray *ev = loadEvents(VGSeverityMedium);
    long long seen = [prefs()[@"lastSeenId"] longLongValue];
    NSUInteger unseen = 0;
    for (NSDictionary *e in ev) if ([e[@"id"] longLongValue] > seen) unseen++;
    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:VIGIE_EVENTS error:nil];
    NSString *daemon = attrs ? [NSString stringWithFormat:@"actif (dernière écriture %@)",
        [NSDateFormatter localizedStringFromDate:attrs.fileModificationDate dateStyle:NSDateFormatterShortStyle timeStyle:NSDateFormatterShortStyle]]
        : @"aucun journal : le démon ne tourne pas ?";
    NSString *ioc = base[@"ioc_count"] ? [NSString stringWithFormat:@"%@ indicateurs", base[@"ioc_count"]] : @"pas encore téléchargés";
    _rows = @[@[@"Démon", daemon], @[@"Indicateurs", ioc], @[@"Alertes non vues", [NSString stringWithFormat:@"%lu", (unsigned long)unseen]]];
    [self.tableView reloadData];
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { return 2; }
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s { return s == 0 ? _rows.count : 2; }
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
    UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    if (ip.section == 0) {
        c.textLabel.text = _rows[ip.row][0]; c.detailTextLabel.text = _rows[ip.row][1];
        c.detailTextLabel.numberOfLines = 0; c.selectionStyle = UITableViewCellSelectionStyleNone;
    } else if (ip.row == 0) {
        c.textLabel.text = @"Mettre à jour les indicateurs"; c.textLabel.textColor = self.view.tintColor;
    } else {
        c.textLabel.text = @"PANIQUE : tout couper"; c.textLabel.textColor = UIColor.systemRedColor;
        c.detailTextLabel.text = @"Active le mode avion immédiatement.";
    }
    return c;
}
- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
    [tv deselectRowAtIndexPath:ip animated:YES];
    if (ip.section != 1) return;
    notify_post(ip.row == 0 ? VIGIE_NOTIFY_IOC : VIGIE_NOTIFY_PANIC);
}
@end

#pragma mark - Journal

@interface VGJournalVC : UITableViewController @end
@implementation VGJournalVC {
    NSArray<NSDictionary *> *_events;
    VGSeverity _min;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Journal";
    _min = VGSeverityLow;
    UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:@[@"≥ info", @"≥ faible", @"≥ moyen", @"≥ élevé"]];
    seg.selectedSegmentIndex = 1;
    [seg addTarget:self action:@selector(filter:) forControlEvents:UIControlEventValueChanged];
    self.navigationItem.titleView = seg;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"Vu" style:UIBarButtonItemStylePlain target:self action:@selector(markSeen)];
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    int t;
    notify_register_dispatch(VIGIE_NOTIFY_EVENT, &t, dispatch_get_main_queue(), ^(int tok) { [self reload]; });
}
- (void)viewWillAppear:(BOOL)a { [super viewWillAppear:a]; [self reload]; }
- (void)filter:(UISegmentedControl *)s { _min = (VGSeverity)s.selectedSegmentIndex; [self reload]; }
- (void)reload { _events = loadEvents(_min); [self.tableView reloadData]; }
- (void)markSeen {
    NSMutableDictionary *p = prefs();
    p[@"lastSeenId"] = _events.firstObject[@"id"] ?: p[@"lastSeenId"] ?: @0;
    savePrefs(p); [self reload];
}
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s { return _events.count; }
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
    NSDictionary *e = _events[ip.row];
    VGSeverity s = VGSeverityFromName(e[@"severity"]);
    UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    NSDate *d = [NSDate dateWithTimeIntervalSince1970:[e[@"ts"] doubleValue] / 1000];
    c.textLabel.text = e[@"title"];
    c.textLabel.numberOfLines = 0;
    c.textLabel.font = [UIFont boldSystemFontOfSize:15];
    c.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@ · %@\n%@",
        [NSDateFormatter localizedStringFromDate:d dateStyle:NSDateFormatterShortStyle timeStyle:NSDateFormatterMediumStyle],
        [e[@"source"] lowercaseString], VGSeverityLabel(s), e[@"detail"]];
    c.detailTextLabel.numberOfLines = 0;
    UIView *bar = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 5, 44)];
    bar.backgroundColor = colorFor(s);
    bar.autoresizingMask = UIViewAutoresizingFlexibleHeight;
    [c.contentView addSubview:bar];
    c.selectionStyle = UITableViewCellSelectionStyleNone;
    return c;
}
@end

#pragma mark - Réglages

@interface VGSettingsVC : UITableViewController @end
@implementation VGSettingsVC {
    NSArray<NSArray<NSString *> *> *_actions;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Réglages";
    _actions = @[@[@"KILL", @"Arrêter le processus en cause"], @[@"WIFI_OFF", @"Couper le Wi-Fi"], @[@"AIRPLANE", @"Mode avion"]];
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { return 3; }
- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)s {
    return @[@"Réactions automatiques", @"Domaines bloqués", @"Journal"][s];
}
- (NSString *)tableView:(UITableView *)tv titleForFooterInSection:(NSInteger)s {
    return s == 0 ? @"Touchez une réaction pour choisir à partir de quelle gravité elle s'applique. Désactivées par défaut." : nil;
}
- (NSArray *)blocklist {
    NSString *t = [NSString stringWithContentsOfFile:VIGIE_BLOCKLIST encoding:NSUTF8StringEncoding error:nil];
    return [[t componentsSeparatedByString:@"\n"] filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"length > 0"]];
}
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s {
    return s == 0 ? _actions.count : s == 1 ? [self blocklist].count + 1 : 1;
}
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
    UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    if (ip.section == 0) {
        NSArray *a = _actions[ip.row];
        id v = prefs()[[@"auto_" stringByAppendingString:a[0]]];
        c.textLabel.text = a[1];
        c.detailTextLabel.text = v ? [@"dès « " stringByAppendingFormat:@"%@ »", VGSeverityLabel([v integerValue])] : @"désactivée";
    } else if (ip.section == 1) {
        NSArray *b = [self blocklist];
        if (ip.row < (NSInteger)b.count) c.textLabel.text = b[ip.row];
        else { c.textLabel.text = @"Ajouter un domaine…"; c.textLabel.textColor = self.view.tintColor; }
    } else {
        c.textLabel.text = @"Exporter le journal (JSON)"; c.textLabel.textColor = self.view.tintColor;
    }
    return c;
}
- (BOOL)tableView:(UITableView *)tv canEditRowAtIndexPath:(NSIndexPath *)ip { return ip.section == 1 && ip.row < (NSInteger)[self blocklist].count; }
- (void)tableView:(UITableView *)tv commitEditingStyle:(UITableViewCellEditingStyle)st forRowAtIndexPath:(NSIndexPath *)ip {
    NSMutableArray *b = [[self blocklist] mutableCopy];
    [b removeObjectAtIndex:ip.row];
    [self writeBlocklist:b];
}
- (void)writeBlocklist:(NSArray *)b {
    [[b componentsJoinedByString:@"\n"] writeToFile:VIGIE_BLOCKLIST atomically:YES encoding:NSUTF8StringEncoding error:nil];
    notify_post(VIGIE_NOTIFY_RELOAD);
    [self.tableView reloadData];
}
- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
    [tv deselectRowAtIndexPath:ip animated:YES];
    if (ip.section == 0) {
        NSString *key = [@"auto_" stringByAppendingString:_actions[ip.row][0]];
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:_actions[ip.row][1] message:nil preferredStyle:UIAlertControllerStyleActionSheet];
        NSArray *opts = @[@(-1), @(VGSeverityMedium), @(VGSeverityHigh), @(VGSeverityCritical)];
        for (NSNumber *o in opts) {
            NSString *t = o.integerValue < 0 ? @"désactivée" : [NSString stringWithFormat:@"dès « %@ »", VGSeverityLabel(o.integerValue)];
            [ac addAction:[UIAlertAction actionWithTitle:t style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
                NSMutableDictionary *p = prefs();
                if (o.integerValue < 0) [p removeObjectForKey:key]; else p[key] = o;
                savePrefs(p); [self.tableView reloadData];
            }]];
        }
        [ac addAction:[UIAlertAction actionWithTitle:@"Annuler" style:UIAlertActionStyleCancel handler:nil]];
        ac.popoverPresentationController.sourceView = [tv cellForRowAtIndexPath:ip];
        [self presentViewController:ac animated:YES completion:nil];
    } else if (ip.section == 1 && ip.row == (NSInteger)[self blocklist].count) {
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Bloquer un domaine" message:@"Ses sous-domaines seront aussi bloqués." preferredStyle:UIAlertControllerStyleAlert];
        [ac addTextFieldWithConfigurationHandler:^(UITextField *f) { f.placeholder = @"exemple.com"; f.keyboardType = UIKeyboardTypeURL; f.autocapitalizationType = UITextAutocapitalizationTypeNone; }];
        [ac addAction:[UIAlertAction actionWithTitle:@"Annuler" style:UIAlertActionStyleCancel handler:nil]];
        [ac addAction:[UIAlertAction actionWithTitle:@"Bloquer" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
            NSString *d = [ac.textFields.firstObject.text.lowercaseString stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            NSRegularExpression *ok = [NSRegularExpression regularExpressionWithPattern:@"^[a-z0-9-]+(\\.[a-z0-9-]+)+$" options:0 error:nil];
            if (![ok firstMatchInString:d options:0 range:NSMakeRange(0, d.length)]) return;
            [self writeBlocklist:[[self blocklist] arrayByAddingObject:d]];
        }]];
        [self presentViewController:ac animated:YES completion:nil];
    } else if (ip.section == 2) {
        [self exportJournal:[tv cellForRowAtIndexPath:ip]];
    }
}
/** Même format que la version Android (shared/event-format.md). */
- (void)exportJournal:(UIView *)src {
    UIDevice *d = UIDevice.currentDevice;
    NSDictionary *base = [NSDictionary dictionaryWithContentsOfFile:VIGIE_BASELINE];
    NSDictionary *export = @{
        @"format": @"vigie-events/1", @"platform": @"ios",
        @"appVersion": [NSBundle mainBundle].infoDictionary[@"CFBundleShortVersionString"] ?: @"?",
        @"device": d.model, @"osVersion": [NSString stringWithFormat:@"%@ %@", d.systemName, d.systemVersion],
        @"exportedAt": @((long long)([NSDate date].timeIntervalSince1970 * 1000)),
        @"iocCount": @([base[@"ioc_count"] integerValue]),
        @"events": loadEvents(VGSeverityInfo).reverseObjectEnumerator.allObjects,
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:export options:NSJSONWritingPrettyPrinted error:nil];
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"vigie-%.0f.json", [NSDate date].timeIntervalSince1970]];
    [json writeToFile:path atomically:YES];
    UIActivityViewController *av = [[UIActivityViewController alloc] initWithActivityItems:@[[NSURL fileURLWithPath:path]] applicationActivities:nil];
    av.popoverPresentationController.sourceView = src;
    [self presentViewController:av animated:YES completion:nil];
}
@end

#pragma mark - Application

@interface VGAppDelegate : UIResponder <UIApplicationDelegate>
@property (strong, nonatomic) UIWindow *window;
@end
@implementation VGAppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    UITabBarController *tabs = [UITabBarController new];
    UIViewController *(^wrap)(UIViewController *, NSString *, NSString *) = ^(UIViewController *vc, NSString *title, NSString *icon) {
        UINavigationController *n = [[UINavigationController alloc] initWithRootViewController:vc];
        n.tabBarItem = [[UITabBarItem alloc] initWithTitle:title image:[UIImage systemImageNamed:icon] tag:0];
        return (UIViewController *)n;
    };
    tabs.viewControllers = @[
        wrap([[VGStatusVC alloc] initWithStyle:UITableViewStyleInsetGrouped], @"État", @"shield.lefthalf.fill"),
        wrap([[VGJournalVC alloc] initWithStyle:UITableViewStylePlain], @"Journal", @"list.bullet"),
        wrap([[VGSettingsVC alloc] initWithStyle:UITableViewStyleInsetGrouped], @"Réglages", @"gearshape"),
    ];
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = tabs;
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(VGAppDelegate.class)); }
}
