#import <Foundation/Foundation.h>

/// Ensures this process can read/write `path`.
/// Tries direct access first (useful for debug builds with no-sandbox entitlements),
/// then uses the public hotd0g sandbox escape (iOS 15.0 - 27.3 RC) for mobile-owned trees.
BOOL TSEnsurePathAccess(NSString *path, NSMutableString *log);
