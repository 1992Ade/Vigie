// Indicateurs de compromission : même source que la version Android (index officiel de MVT).
#import "Daemon.h"
#import <notify.h>
#import <sys/stat.h>

static NSString *const kIndexURL = @"https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml";

@implementation VGIoc {
    NSDictionary<NSString *, NSString *> *_domains, *_ips, *_procs;   // valeur -> campagne
    NSArray<NSString *> *_domainList;                                // index partagé avec les hooks DNS
}

+ (instancetype)shared {
    static VGIoc *s; static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [VGIoc new]; });
    return s;
}

- (NSUInteger)count { return _domains.count + _ips.count + _procs.count; }

- (void)loadCache {
    NSString *txt = [NSString stringWithContentsOfFile:VIGIE_IOC_CACHE encoding:NSUTF8StringEncoding error:nil];
    if (!txt) return;
    NSMutableDictionary *d = [NSMutableDictionary new], *i = [NSMutableDictionary new], *p = [NSMutableDictionary new];
    for (NSString *line in [txt componentsSeparatedByString:@"\n"]) {
        NSArray *f = [line componentsSeparatedByString:@"\t"];
        if (f.count != 3) continue;
        NSMutableDictionary *t = [f[0] isEqual:@"d"] ? d : [f[0] isEqual:@"i"] ? i : p;
        t[f[1]] = f[2];
    }
    [self installDomains:d ips:i procs:p];
}

- (void)installDomains:(NSDictionary *)d ips:(NSDictionary *)i procs:(NSDictionary *)p {
    _domains = d; _ips = i; _procs = p;
    _domainList = [d.allKeys sortedArrayUsingSelector:@selector(compare:)];
}

- (NSString *)campaignForIP:(NSString *)ip { return _ips[ip]; }
- (NSString *)campaignForProcess:(NSString *)n { return _procs[n]; }
- (NSString *)domainAtIndex:(uint32_t)idx { return idx < _domainList.count ? _domainList[idx] : nil; }

- (NSString *)campaignForDomain:(NSString *)name {
    NSString *d = name.lowercaseString;
    while (d.length) {
        NSString *c = _domains[d];
        if (c) return c;
        NSRange r = [d rangeOfString:@"."];
        if (r.location == NSNotFound) return nil;
        d = [d substringFromIndex:r.location + 1];
        if ([d rangeOfString:@"."].location == NSNotFound) return nil;
    }
    return nil;
}

static NSString *fetch(NSString *url, NSError **err) {
    __block NSString *body; __block NSError *e;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    r.timeoutInterval = 30; [r setValue:@"Vigie" forHTTPHeaderField:@"User-Agent"];
    [[[NSURLSession sharedSession] dataTaskWithRequest:r completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
        if (!error && [(NSHTTPURLResponse *)resp statusCode] == 200)
            body = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        else e = error ?: [NSError errorWithDomain:@"vigie" code:[(NSHTTPURLResponse *)resp statusCode] userInfo:nil];
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC));
    if (err) *err = e;
    return body;
}

/** Entrées « github: owner/repo/branch/path » de indicators.yaml. */
static NSArray<NSArray<NSString *> *> *parseIndex(NSString *yaml) {
    NSMutableArray *out = [NSMutableArray new];
    __block NSString *name = @"", *owner = @"", *repo = @"", *branch = @"main", *path = @"";
    void (^flush)(void) = ^{
        if (owner.length && repo.length && path.length)
            [out addObject:@[name.length ? name : path,
                [NSString stringWithFormat:@"https://raw.githubusercontent.com/%@/%@/%@/%@", owner, repo, branch, path]]];
        owner = @""; repo = @""; path = @""; branch = @"main";
    };
    NSCharacterSet *trim = [NSCharacterSet characterSetWithCharactersInString:@" \"'"];
    for (NSString *raw in [yaml componentsSeparatedByString:@"\n"]) {
        NSString *line = [raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        // Nouvelle entrée : « - » seul sur sa ligne, ou clé « type » (chaque entrée en a une).
        if ([line isEqual:@"-"]) { flush(); continue; }
        if ([line hasPrefix:@"- "]) line = [line substringFromIndex:2];
        NSRange c = [line rangeOfString:@":"];
        if (c.location == NSNotFound) continue;
        NSString *k = [[line substringToIndex:c.location] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSString *v = [[line substringFromIndex:c.location + 1] stringByTrimmingCharactersInSet:trim];
        if ([k isEqual:@"type"]) { flush(); name = @""; }
        else if ([k isEqual:@"name"] && !owner.length && !path.length) name = v;
        else if ([k isEqual:@"owner"]) owner = v;
        else if ([k isEqual:@"repo"]) repo = v;
        else if ([k isEqual:@"branch"]) branch = v;
        else if ([k isEqual:@"path"]) path = v;
    }
    flush();
    return out;
}

- (BOOL)refreshWithError:(NSError **)err {
    NSString *index = fetch(kIndexURL, err);
    if (!index) return NO;
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:
        @"(domain-name|ipv4-addr|ipv6-addr|url|process:name)(?::value)?\\s*=\\s*\\\\?'([^'\\\\]+)\\\\?'" options:0 error:nil];
    NSMutableDictionary *d = [NSMutableDictionary new], *i = [NSMutableDictionary new], *p = [NSMutableDictionary new];
    for (NSArray *src in parseIndex(index)) {
        NSString *body = fetch(src[1], nil);
        if (!body) continue;
        for (NSTextCheckingResult *m in [re matchesInString:body options:0 range:NSMakeRange(0, body.length)]) {
            NSString *type = [body substringWithRange:[m rangeAtIndex:1]];
            NSString *val = [body substringWithRange:[m rangeAtIndex:2]];
            if ([type isEqual:@"domain-name"]) d[val.lowercaseString] = src[0];
            else if ([type hasSuffix:@"-addr"]) i[val] = src[0];
            else if ([type isEqual:@"process:name"]) p[val] = src[0];
            else if ([type isEqual:@"url"]) {
                NSString *h = [NSURL URLWithString:[val containsString:@"://"] ? val : [@"http://" stringByAppendingString:val]].host;
                if (h.length) d[h.lowercaseString] = src[0];
            }
        }
    }
    if (!d.count && !i.count) { if (err) *err = [NSError errorWithDomain:@"vigie" code:1 userInfo:nil]; return NO; }

    NSMutableString *tsv = [NSMutableString new];
    [d enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *s) { [tsv appendFormat:@"d\t%@\t%@\n", k, v]; }];
    [i enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *s) { [tsv appendFormat:@"i\t%@\t%@\n", k, v]; }];
    [p enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *s) { [tsv appendFormat:@"p\t%@\t%@\n", k, v]; }];
    [tsv writeToFile:VIGIE_IOC_CACHE atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [self installDomains:d ips:i procs:p];

    // Liste triée, une ligne par domaine : l'index de ligne est transmis par les hooks DNS.
    [[_domainList componentsJoinedByString:@"\n"] writeToFile:VIGIE_IOC_DOMAINS atomically:YES
                                                     encoding:NSUTF8StringEncoding error:nil];
    chmod(VIGIE_IOC_DOMAINS.fileSystemRepresentation, 0644);
    notify_post(VIGIE_NOTIFY_RELOAD);
    [VGBaseline setValue:[NSString stringWithFormat:@"%.0f", [NSDate date].timeIntervalSince1970] for:@"ioc_last"];
    [VGBaseline setValue:[NSString stringWithFormat:@"%lu", (unsigned long)self.count] for:@"ioc_count"];
    return YES;
}
@end
