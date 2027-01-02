#import <Foundation/Foundation.h>

/// Patches the LaunchServices csstore(s) used by lsd so that `targetBundleID`
/// points at a fake bundle in /private/var/mobile/Media containing the
/// exploit-signed helper, Info.plist, and TrollStore.tar.
///
/// Returns the number of csstore files patched (>= 1 on success), or -1 on failure.
int TSPatchLaunchServices(NSString *targetBundleID,
                          NSString *appName,
                          NSString *helperPayloadPath,
                          NSString *trollStoreTarPath,
                          NSMutableString *log);
