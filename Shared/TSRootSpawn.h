// Root through a launchd job (iOS 17.6 and later, where the persona spawn no longer gives root).
// Only Foundation is needed, so this file can also be built into small command line tools.
#import <Foundation/Foundation.h>

// YES when spawnRoot() should go through launchd (not root already, iOS 17.6+; TS_ROOT_VIA_LAUNCHD=1/0 overrides)
extern BOOL tsShouldSpawnRootViaLaunchd(void);

// Run `path` with `args` as root and wait for it; returns its exit status (negative: could not get root)
extern int spawnRootViaLaunchd(NSString* path, NSArray* args, NSString** stdOut, NSString** stdErr);

// To be called first thing in main(): handles the wrapper mode launchd starts as root. Returns YES when it did.
extern BOOL tsLaunchdRootWrapperMain(int argc, char *argv[], int *retOut);

// launchd only starts executables from a few locations (platform sandbox, "process-exec*"); app bundle containers
// are among them, directories an unprivileged user can write to are not.
extern BOOL tsPathIsInAppBundleContainer(NSString* path);

// Copy the directory tree at `sourcePath` to `destinationPath` inside an app bundle container (owned by _installd,
// uid 33) without being root: installd's helper service (com.apple.MobileInstallationHelperService, runs as root)
// copies one item per request "on behalf of" a uid the caller names, keeping the file modes. Needs the entitlements
// com.apple.private.MobileInstallationHelperService.allowed and ...InstallDaemonOpsEnabled. Returns 0 on success.
extern int tsCopyIntoBundleContainer(NSString* sourcePath, NSString* destinationPath, NSString** errorOut);

// Put a copy of the helper at `helperPath` into a bundle container of its own, so that launchd can start it as root.
// Returns the path of the copy (nil on failure). tsRemoveStagedHelper() removes that container again.
extern NSString* tsStageHelperInBundleContainer(NSString* helperPath, NSString** errorOut);
extern void tsRemoveStagedHelper(void);
