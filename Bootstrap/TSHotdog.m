#import "TSHotdog.h"
#import "Hotd0gShim.h"
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

static NSMutableSet<NSString *> *gOpenTrees;
static NSMutableString *gHotdogLog;
static BOOL gConnected;
static BOOL gConnectTried;
static NSObject *gHotdogLock;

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

BOOL TSEnsurePathAccess(NSString *path, NSMutableString *log) {
    NSString *target = TSCanonicalPath(path);
    if (TSWritable(target)) {
        TSLog(log, @"direct access OK: %@", target);
        return YES;
    }

    @synchronized (TSHotdogLock()) {
        if (!gOpenTrees) gOpenTrees = [NSMutableSet set];
        for (NSString *tree in gOpenTrees) {
            if (TSInside(target, tree) && TSWritable(target)) {
                TSLog(log, @"hotd0g access already open: %@", target);
                return YES;
            }
        }
        if (!TSConnect(log)) {
            TSLog(log, @"hotd0g unavailable; cannot access %@", target);
            return NO;
        }

        // ForceDuo's hotd0g shim supports both the iCloud Drive carrier and a
        // local hidden-file carrier for devices without iCloud Drive.
        for (int pass = 0; pass < 2; ++pass) {
            hd_force_local_carrier = (pass == 1);
            NSDictionary *r = hd_photos_grant(target);
            BOOL ok = [r[@"ok"] boolValue] && TSWritable(target);
            TSLog(log, @"hotd0g grant %@ (%@ carrier): ok=%@ token=%@ resolved=%@ err=%@",
                  target, pass == 0 ? @"iCloud" : @"local",
                  r[@"ok"], r[@"tokenClass"] ?: @"-",
                  r[@"standardizedResolvedPath"] ?: @"-", r[@"error"] ?: @"-");
            if (ok) {
                [gOpenTrees addObject:target];
                return YES;
            }
            // If the iCloud pass failed only because there is no carrier, try local.
            // Otherwise still try local once as a fallback.
        }
        TSLog(log, @"failed to obtain sandbox extension for %@", target);
        return NO;
    }
}
