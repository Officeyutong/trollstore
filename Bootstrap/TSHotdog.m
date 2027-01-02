#import "TSHotdog.h"
#import "Hotd0gShim.h"
#import "worse_query.h"
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <dlfcn.h>

static NSMutableSet<NSString *> *gOpenTrees;
static NSMutableString *gHotdogLog;
static BOOL gConnected;
static BOOL gConnectTried;
static NSObject *gHotdogLock;
static NSMutableArray<NSNumber *> *gWorseHandles;

static NSObject *TSHotdogLock(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gHotdogLock = [NSObject new]; });
    return gHotdogLock;
}

static NSString *TSCanonicalPath(NSString *path) {
    NSString *clean = path.stringByStandardizingPath;
    NSArray<NSString *> *parts = clean.pathComponents;
    if (parts.count > 1 && [parts[1] isEqualToString:@"var"]) {
        clean = [@"/private" stringByAppendingPathComponent:clean];
    }
    return clean;
}

static BOOL TSInside(NSString *path, NSString *tree) {
    return [path isEqualToString:tree] || [path hasPrefix:[tree stringByAppendingString:@"/"]];
}

static BOOL TSWritable(NSString *path) {
    return access(path.fileSystemRepresentation, R_OK | W_OK) == 0;
}

static void TSLog(NSMutableString *log, NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (log) [log appendFormat:@"%@\n", line];
    NSLog(@"[bootstrap] %@", line);
}

static BOOL TSConnect(NSMutableString *log) {
    if (gConnected) return YES;
    if (gConnectTried) return NO;
    gConnectTried = YES;
    hd_set_logger(^(NSString *line) {
        if (gHotdogLog) [gHotdogLog appendFormat:@"%@\n", line ?: @""];
    });
    NSDictionary *r = hd_connect();
    gConnected = [r[@"ok"] boolValue];
    TSLog(log, @"hotd0g connect: ok=%@ control=%@", r[@"ok"], r[@"control"] ?: r[@"error"] ?: @"?");
    return gConnected;
}

static BOOL TSAlreadyOpen(NSString *target, NSMutableString *log) {
    if (!gOpenTrees) gOpenTrees = [NSMutableSet set];
    for (NSString *tree in gOpenTrees) {
        if (TSInside(target, tree) && TSWritable(target)) {
            TSLog(log, @"sandbox access already open: %@", target);
            return YES;
        }
    }
    return NO;
}

static BOOL TSMarkOpen(NSString *target, NSMutableString *log) {
    if (!gOpenTrees) gOpenTrees = [NSMutableSet set];
    if (TSWritable(target)) {
        [gOpenTrees addObject:target];
        return YES;
    }
    TSLog(log, @"grant returned but path is still not writable: %@", target);
    return NO;
}

static BOOL TSDirectAccess(NSString *target, NSMutableString *log) {
    if (TSWritable(target)) {
        TSLog(log, @"direct access OK: %@", target);
        return YES;
    }
    return NO;
}

static NSString *TSDescribeWorseCode(int64_t code) {
    switch (code) {
        case -1: return @"no group container / consume failed";
        case -2: return @"API missing";
        case -3: return @"query create failed";
        case -4: return @"symlink failed";
        case -5: return @"query rejected";
        case -6: return @"no token";
        case -255: return @"target missing";
        default: return [NSString stringWithFormat:@"%lld", code];
    }
}

NSArray<NSString *> *TSAvailableAppGroups(void) {
    NSMutableArray<NSString *> *groups = [NSMutableArray array];
    void *security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
    if (security) {
        typedef void *(*create_fn)(CFAllocatorRef);
        typedef CFTypeRef (*copy_fn)(void *, CFStringRef, CFErrorRef *);
        create_fn createTask = (create_fn)dlsym(security, "SecTaskCreateFromSelf");
        copy_fn copyValue = (copy_fn)dlsym(security, "SecTaskCopyValueForEntitlement");
        if (createTask && copyValue) {
            void *task = createTask(kCFAllocatorDefault);
            if (task) {
                CFTypeRef raw = copyValue(task, CFSTR("com.apple.security.application-groups"), NULL);
                id value = CFBridgingRelease(raw);
                if ([value isKindOfClass:NSString.class]) [groups addObject:value];
                if ([value isKindOfClass:NSArray.class]) {
                    for (id item in value) {
                        if ([item isKindOfClass:NSString.class] && ![groups containsObject:item]) [groups addObject:item];
                    }
                }
                CFRelease(task);
            }
        }
        dlclose(security);
    }
    // Also include a default group if it is actually available to this process.
    NSString *fallback = @"group.com.officeyutong.trollstorebootstrap";
    if (![groups containsObject:fallback] &&
        [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:fallback]) {
        [groups addObject:fallback];
    }
    NSMutableArray<NSString *> *usable = [NSMutableArray array];
    for (NSString *g in groups) {
        if ([[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:g]) {
            [usable addObject:g];
        } else {
            NSLog(@"[bootstrap] App Group entitlement %@ has no container", g);
        }
    }
    return usable;
}

BOOL TSGrantHotdogPhotos(NSString *path, NSMutableString *log) {
    NSString *target = TSCanonicalPath(path);
    @synchronized (TSHotdogLock()) {
        if (TSAlreadyOpen(target, log)) return YES;
        if (!TSConnect(log)) return NO;
        for (int pass = 0; pass < 2; ++pass) {
            hd_force_local_carrier = (pass == 1);
            NSDictionary *r = hd_photos_grant(target);
            BOOL ok = [r[@"ok"] boolValue] && TSWritable(target);
            TSLog(log, @"hotd0g photos %@ (%@ carrier): ok=%@ token=%@ resolved=%@ err=%@",
                  target, pass == 0 ? @"iCloud" : @"local",
                  r[@"ok"], r[@"tokenClass"] ?: @"-",
                  r[@"standardizedResolvedPath"] ?: @"-", r[@"error"] ?: @"-");
            if (ok && TSMarkOpen(target, log)) return YES;
        }
        return NO;
    }
}

BOOL TSGrantHotdogBookmark(NSString *path, NSMutableString *log) {
    NSString *target = TSCanonicalPath(path);
    @synchronized (TSHotdogLock()) {
        if (TSAlreadyOpen(target, log)) return YES;
        if (!TSConnect(log)) return NO;
        hd_force_local_carrier = NO;
        NSArray<NSString *> *candidates = @[target, @"/private/var"];
        for (NSString *candidate in candidates) {
            NSDictionary *r = hd_grant(candidate);
            BOOL ok = [r[@"ok"] boolValue] && TSWritable(target);
            TSLog(log, @"hotd0g bookmark %@ for %@: ok=%@ stage=%@ token=%@ resolved=%@ err=%@",
                  candidate, target, r[@"ok"], r[@"stage"] ?: @"-",
                  r[@"tokenClass"] ?: @"-", r[@"resolvedPath"] ?: @"-",
                  r[@"error"] ?: @"-");
            if (ok) {
                if (!gOpenTrees) gOpenTrees = [NSMutableSet set];
                [gOpenTrees addObject:candidate];
                if (![candidate isEqualToString:target]) [gOpenTrees addObject:target];
                return YES;
            }
        }
        return NO;
    }
}

BOOL TSGrantHotdogFID(NSString *path, NSMutableString *log) {
    NSString *target = TSCanonicalPath(path);
    @synchronized (TSHotdogLock()) {
        if (TSAlreadyOpen(target, log)) return YES;
        if (!TSConnect(log)) return NO;
        NSDictionary *r = hd_fid_grant(target);
        BOOL ok = [r[@"ok"] boolValue] && TSWritable(target);
        TSLog(log, @"hotd0g fid %@: ok=%@ stage=%@ token=%@ resolved=%@ err=%@",
              target, r[@"ok"], r[@"stage"] ?: @"-", r[@"tokenClass"] ?: @"-",
              r[@"resolved"] ?: @"-", r[@"error"] ?: r[@"detail"] ?: @"-");
        if (ok && TSMarkOpen(target, log)) return YES;
        return NO;
    }
}

BOOL TSGrantWorseQuery(NSString *path, NSMutableString *log) {
    NSString *target = TSCanonicalPath(path);
    @synchronized (TSHotdogLock()) {
        if (TSAlreadyOpen(target, log)) return YES;
        if (TSDirectAccess(target, log)) return YES;
        NSArray<NSString *> *groups = TSAvailableAppGroups();
        TSLog(log, @"worse_query App Groups: %@", groups.count ? [groups componentsJoinedByString:@", "] : @"(none)");
        if (!groups.count) {
            TSLog(log, @"worse_query unavailable: no App Group entitlement/container (sign with App Groups capability)");
            return NO;
        }
        if (!gWorseHandles) gWorseHandles = [NSMutableArray array];
        for (NSString *group in groups) {
            for (int pass = 0; pass < 2; ++pass) {
                BOOL alt = (pass == 1);
                // create_dir=true skips worse_query's lstat(target), which the app sandbox may deny.
                int64_t handle = worse_query(target, group, alt, true);
                BOOL ok = (handle >= 0) && TSWritable(target);
                TSLog(log, @"worse_query %@ group=%@ flags=%@ handle=%lld writable=%@ detail=%@",
                      target, group, alt ? @"alt" : @"std", handle,
                      TSWritable(target) ? @"YES" : @"NO",
                      handle < 0 ? TSDescribeWorseCode(handle) : @"ok");
                if (ok) {
                    [gWorseHandles addObject:@(handle)];
                    if (TSMarkOpen(target, log)) return YES;
                } else if (handle >= 0) {
                    worse_query_release(handle);
                }
            }
        }
        return NO;
    }
}

BOOL TSEnsurePathAccess(NSString *path, NSMutableString *log) {
    NSString *target = TSCanonicalPath(path);
    if (TSDirectAccess(target, log)) return YES;
    @synchronized (TSHotdogLock()) {
        if (TSAlreadyOpen(target, log)) return YES;
    }
    if (TSGrantHotdogPhotos(target, log)) return YES;
    if (TSGrantHotdogBookmark(target, log)) return YES;
    if (TSGrantHotdogFID(target, log)) return YES;
    if (TSGrantWorseQuery(target, log)) return YES;
    TSLog(log, @"all sandbox-escape routes failed for %@", target);
    return NO;
}
