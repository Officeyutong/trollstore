#import <Foundation/Foundation.h>

/// Individual sandbox-escape routes for a target path.
BOOL TSGrantHotdogPhotos(NSString *path, NSMutableString *log);
BOOL TSGrantHotdogBookmark(NSString *path, NSMutableString *log);
BOOL TSGrantHotdogFID(NSString *path, NSMutableString *log);
BOOL TSGrantWorseQuery(NSString *path, NSMutableString *log);

/// Tries all routes in order: direct access, hotd0g photos/bookmark/fid, then worse_query.
BOOL TSEnsurePathAccess(NSString *path, NSMutableString *log);

/// App Group identifiers present in this process's entitlements (for worse_query).
NSArray<NSString *> *TSAvailableAppGroups(void);
