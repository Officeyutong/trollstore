#import "TSRootSpawn.h"

#import <spawn.h>
#import <dlfcn.h>
#import <signal.h>
#import <mach/mach.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <fcntl.h>
#import <mach/message.h>
#import <objc/runtime.h>
#import <objc/message.h>

// ---------------------------------------------------------------------------------------------------------------
// Root through launchd.
//
// posix_spawn with a persona that overrides the uid stopped giving root in iOS 17.6. launchd, however, still accepts
// a job from a caller that is neither root nor a platform binary when the job is submitted the way RunningBoard
// submits app processes (_launch_job_routine 0x3e8, type 7, "_ManagedBy" com.apple.runningboard), and it honours
// "UserName" = root in that job. (Found by khanhduytran0, see TaskPortHaxxApp "Spawning a binary from launchd with
// root".) The caller needs the entitlements com.apple.private.xpc.launchd.job-manager = com.apple.runningboard and
// com.apple.private.xpc.persona-manager.
//
// The process launchd starts is not our child, so there are no pipes and no waitpid(). The job therefore runs the
// helper in a wrapper mode: as root it spawns the real command as its own child with stdout/stderr going to files,
// waits for it and writes the exit status to a third file; the caller waits for that file.

#define TS_LAUNCHD_WRAPPER_ARG "__ts_launchd_root__"

// XPC: the SDK this project normally builds with has no <xpc/xpc.h>, so declare the few things needed here
#if __has_include(<xpc/xpc.h>)
#import <xpc/xpc.h>
#else
@protocol OS_xpc_object <NSObject>
@end
typedef NSObject<OS_xpc_object> *xpc_object_t;
typedef const struct _xpc_type_s *xpc_type_t;
extern const struct _xpc_type_s _xpc_type_dictionary;
#define XPC_TYPE_DICTIONARY (&_xpc_type_dictionary)
#define XPC_ARRAY_APPEND ((size_t)(-1))
extern xpc_object_t xpc_dictionary_create(const char * const *keys, const xpc_object_t *values, size_t count) __attribute__((ns_returns_retained));
extern xpc_object_t xpc_array_create(const xpc_object_t *objects, size_t count) __attribute__((ns_returns_retained));
extern void xpc_dictionary_set_string(xpc_object_t xdict, const char *key, const char *string);
extern void xpc_dictionary_set_bool(xpc_object_t xdict, const char *key, bool value);
extern void xpc_dictionary_set_int64(xpc_object_t xdict, const char *key, int64_t value);
extern void xpc_dictionary_set_uint64(xpc_object_t xdict, const char *key, uint64_t value);
extern void xpc_dictionary_set_value(xpc_object_t xdict, const char *key, xpc_object_t value);
extern int64_t xpc_dictionary_get_int64(xpc_object_t xdict, const char *key);
extern void xpc_array_set_string(xpc_object_t xarray, size_t index, const char *string);
extern xpc_type_t xpc_get_type(xpc_object_t object);
#endif

typedef kern_return_t (*ts_launch_job_routine_t)(int selector, xpc_object_t request, __strong xpc_object_t *reply);

BOOL tsShouldSpawnRootViaLaunchd(void)
{
	const char *forced = getenv("TS_ROOT_VIA_LAUNCHD");
	if(forced) return forced[0] == '1';
	if(getuid() == 0) return NO;
	NSOperatingSystemVersion v = [NSProcessInfo processInfo].operatingSystemVersion;
	return v.majorVersion > 17 || (v.majorVersion == 17 && v.minorVersion >= 6);
}

// Runs in the process launchd started as root: argv = self, TS_LAUNCHD_WRAPPER_ARG, status file, stdout file, stderr file, command...
BOOL tsLaunchdRootWrapperMain(int argc, char *argv[], int *retOut)
{
	if(argc < 6 || strcmp(argv[1], TS_LAUNCHD_WRAPPER_ARG) != 0) return NO;

	const char *statusPath = argv[2];
	const char *outPath = argv[3];
	const char *errPath = argv[4];
	int status = 250;

	// Tell the caller which process to watch
	NSString *pidPath = [NSString stringWithFormat:@"%s.pid", statusPath];
	[[NSString stringWithFormat:@"%d", getpid()] writeToFile:pidPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
	chmod(pidPath.fileSystemRepresentation, 0644);

	posix_spawn_file_actions_t action;
	posix_spawn_file_actions_init(&action);
	posix_spawn_file_actions_addopen(&action, STDOUT_FILENO, outPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	posix_spawn_file_actions_addopen(&action, STDERR_FILENO, errPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	int childArgc = argc - 5;
	char **childArgv = (char **)malloc((childArgc + 2) * sizeof(char *));
	childArgv[0] = argv[0];
	for(int i = 0; i < childArgc; i++) childArgv[i + 1] = argv[5 + i];
	childArgv[childArgc + 1] = NULL;

	setenv("TS_ROOT_RELAUNCHED", "1", 1);
	extern char **environ;
	pid_t pid = 0;
	int spawnError = posix_spawn(&pid, argv[0], &action, NULL, childArgv, environ);
	posix_spawn_file_actions_destroy(&action);
	free(childArgv);
	if(spawnError == 0)
	{
		int st = 0;
		while(waitpid(pid, &st, 0) == -1 && errno == EINTR) {}
		if(WIFEXITED(st)) status = WEXITSTATUS(st);
		else if(WIFSIGNALED(st)) status = 128 + WTERMSIG(st);
	}
	else
	{
		status = 251;
	}

	NSString *tmpStatusPath = [NSString stringWithFormat:@"%s.tmp", statusPath];
	[[NSString stringWithFormat:@"%d", status] writeToFile:tmpStatusPath atomically:NO encoding:NSUTF8StringEncoding error:nil];
	chmod(tmpStatusPath.fileSystemRepresentation, 0644);
	rename(tmpStatusPath.fileSystemRepresentation, statusPath);

	if(retOut) *retOut = 0;
	return YES;
}

static xpc_object_t tsCreateRootJobRequest(NSString *label, NSArray<NSString *> *programArguments, BOOL withPersona)
{
	xpc_object_t plist = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(plist, "Label", label.UTF8String);
	xpc_dictionary_set_string(plist, "UserName", "root");
	xpc_dictionary_set_string(plist, "ProcessType", "SystemApp");
	xpc_dictionary_set_bool(plist, "EnableTransactions", false);
	xpc_dictionary_set_string(plist, "_ManagedBy", "com.apple.runningboard");
	xpc_dictionary_set_string(plist, "CFBundleIdentifier", "com.opa334.TrollStore");
	xpc_dictionary_set_int64(plist, "ThrottleInterval", 2147483647);
	if(withPersona) xpc_dictionary_set_int64(plist, "PersonaEnterprise", 1000);
	xpc_dictionary_set_bool(plist, "EnablePressuredExit", false);
	xpc_dictionary_set_int64(plist, "InitialTaskRole", 1);
	xpc_dictionary_set_int64(plist, "ExitTimeOut", 1);
	xpc_dictionary_set_bool(plist, "MaterializeDatalessFiles", true);

	xpc_object_t programArgs = xpc_array_create(NULL, 0);
	for(NSString *arg in programArguments)
	{
		xpc_array_set_string(programArgs, XPC_ARRAY_APPEND, arg.UTF8String);
	}
	xpc_dictionary_set_value(plist, "ProgramArguments", programArgs);

	xpc_object_t machServices = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_value(plist, "MachServices", machServices);

	xpc_object_t env = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(env, "TMPDIR", "/var/tmp");
	xpc_dictionary_set_string(env, "HOME", "/var/root");
	xpc_dictionary_set_string(env, "CFFIXED_USER_HOME", "/var/root");
	xpc_dictionary_set_value(plist, "EnvironmentVariables", env);

	xpc_object_t additionalProperties = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_value(plist, "_AdditionalProperties", additionalProperties);

	xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_bool(request, "monitor", false);
	xpc_dictionary_set_uint64(request, "handle", 0);
	xpc_dictionary_set_uint64(request, "type", 7);
	xpc_dictionary_set_value(request, "plist", plist);
	return request;
}

int spawnRootViaLaunchd(NSString* path, NSArray* args, NSString** stdOut, NSString** stdErr)
{
	ts_launch_job_routine_t launchJobRoutine = (ts_launch_job_routine_t)dlsym(RTLD_DEFAULT, "_launch_job_routine");
	if(!launchJobRoutine)
	{
		NSLog(@"[spawnRootViaLaunchd] _launch_job_routine not found");
		return -230;
	}

	// Files the root side reports through. They live in a directory we own, so we can remove them afterwards.
	NSString *tmpDir = NSTemporaryDirectory();
	if(!tmpDir || access(tmpDir.fileSystemRepresentation, W_OK) != 0) tmpDir = @"/var/tmp";
	NSString *basePath = [tmpDir stringByAppendingPathComponent:[NSString stringWithFormat:@"ts-root-%@", [NSUUID UUID].UUIDString]];
	NSString *statusPath = [basePath stringByAppendingString:@".status"];
	NSString *outPath = [basePath stringByAppendingString:@".out"];
	NSString *errPath = [basePath stringByAppendingString:@".err"];
	NSString *pidPath = [statusPath stringByAppendingString:@".pid"];

	NSMutableArray *programArguments = [NSMutableArray arrayWithObjects:path, @TS_LAUNCHD_WRAPPER_ARG, statusPath, outPath, errPath, nil];
	if(args) [programArguments addObjectsFromArray:args];

	// A real device has personas and RunningBoard always names one; a restore environment has none and the spawn
	// fails with ESRCH when one is named. So: first the way RunningBoard does it, then without.
	BOOL submitted = NO;
	for(int attempt = 0; attempt < 2 && !submitted; attempt++)
	{
		NSString *label = [NSString stringWithFormat:@"UIKitApplication:com.opa334.TrollStore[%u]", arc4random_uniform(10000)];
		xpc_object_t request = tsCreateRootJobRequest(label, programArguments, attempt == 0);
		xpc_object_t reply = NULL;
		kern_return_t kr = launchJobRoutine(0x3e8, request, &reply);
		int64_t spawnError = 0;
		if(kr == KERN_SUCCESS && reply && xpc_get_type(reply) == XPC_TYPE_DICTIONARY)
		{
			spawnError = xpc_dictionary_get_int64(reply, "spawn-error");
		}
		NSLog(@"[spawnRootViaLaunchd] submit (%@ persona): kr=%d spawn-error=%lld", attempt == 0 ? @"with" : @"without", kr, spawnError);
		if(kr == KERN_SUCCESS && spawnError == 0) submitted = YES;
	}
	if(!submitted) return -231;

	// Wait for the wrapper to report the exit status
	NSFileManager *fm = [NSFileManager defaultManager];
	pid_t wrapperPid = 0;
	int waitedForPidMs = 0;
	int ret = -232;
	while(1)
	{
		if([fm fileExistsAtPath:statusPath])
		{
			ret = [[NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:nil] intValue];
			break;
		}
		if(wrapperPid == 0)
		{
			wrapperPid = [[NSString stringWithContentsOfFile:pidPath encoding:NSUTF8StringEncoding error:nil] intValue];
			if(wrapperPid == 0)
			{
				waitedForPidMs += 20;
				if(waitedForPidMs > 30000)
				{
					NSLog(@"[spawnRootViaLaunchd] the root process never started");
					ret = -233;
					break;
				}
			}
		}
		else if(kill(wrapperPid, 0) == -1 && errno == ESRCH)
		{
			// Gone: it either just finished or died without reporting
			usleep(300000);
			if([fm fileExistsAtPath:statusPath]) continue;
			NSLog(@"[spawnRootViaLaunchd] the root process went away without reporting a status");
			ret = -234;
			break;
		}
		usleep(20000);
	}

	if(stdOut) *stdOut = [NSString stringWithContentsOfFile:outPath encoding:NSUTF8StringEncoding error:nil] ?: @"";
	if(stdErr) *stdErr = [NSString stringWithContentsOfFile:errPath encoding:NSUTF8StringEncoding error:nil] ?: @"";

	for(NSString *p in @[statusPath, outPath, errPath, pidPath])
	{
		[fm removeItemAtPath:p error:nil];
	}

	return ret;
}



// ---------------------------------------------------------------------------------------------------------------
// Getting a file into an app bundle container without root.
//
// On iOS 26 the platform sandbox lets launchd (and xpcproxy) execute only files in a few places; the directories an
// unprivileged process can write to are not among them, app bundle containers (/private/var/containers/Bundle) are.
// Those belong to _installd. Two system services do the work for an entitled caller:
//  - MobileContainerManager creates (and deletes) the bundle container for an identifier;
//  - installd's root helper service copies an item to a destination "on behalf of" a user: it takes the uid from an
//    audit token the caller passes as an argument, checks that this uid may write to the destination directory, copies
//    the item with its mode and chowns it to that uid. It copies one item per call (a directory comes out empty).

#define TS_STAGED_HELPER_CONTAINER_ID @"com.opa334.TrollStore.helper-stage"
#define TS_INSTALLD_UID 33

@protocol TSMobileInstallationHelperServiceProtocol
- (void)cloneItemAtURL:(NSURL *)src toURL:(NSURL *)dst onBehalfOf:(audit_token_t)token completion:(void (^)(NSError *))completion;
@end

BOOL tsPathIsInAppBundleContainer(NSString* path)
{
	char resolved[PATH_MAX];
	const char *p = realpath(path.fileSystemRepresentation, resolved) ? resolved : path.fileSystemRepresentation;
	return strncmp(p, "/private/var/containers/Bundle/", 31) == 0 || strncmp(p, "/var/containers/Bundle/", 23) == 0;
}

int tsCopyIntoBundleContainer(NSString* sourcePath, NSString* destinationPath, NSString** errorOut)
{
	dlopen("/System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation", RTLD_NOW);
	// -initWithServiceName: exists on iOS but is hidden from the SDK headers
	NSXPCConnection *connection = ((id (*)(id, SEL, id))objc_msgSend)([NSXPCConnection alloc], NSSelectorFromString(@"initWithServiceName:"), @"com.apple.MobileInstallationHelperService");
	if(!connection)
	{
		if(errorOut) *errorOut = @"no connection to com.apple.MobileInstallationHelperService";
		return -1;
	}
	connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(TSMobileInstallationHelperServiceProtocol)];
	[connection resume];

	audit_token_t token;
	memset(&token, 0, sizeof(token));
	token.val[1] = TS_INSTALLD_UID; // euid
	token.val[2] = TS_INSTALLD_UID; // egid
	token.val[3] = TS_INSTALLD_UID; // ruid
	token.val[4] = TS_INSTALLD_UID; // rgid
	token.val[5] = getpid();

	NSFileManager *fm = [NSFileManager defaultManager];
	NSMutableArray<NSString *> *items = [NSMutableArray arrayWithObject:@""];
	BOOL isDirectory = NO;
	if([fm fileExistsAtPath:sourcePath isDirectory:&isDirectory] && isDirectory)
	{
		for(NSString *relativePath in [fm enumeratorAtPath:sourcePath]) [items addObject:relativePath];
	}

	__block NSError *callError = nil;
	__block BOOL replied = NO;
	id proxy = [connection synchronousRemoteObjectProxyWithErrorHandler:^(NSError *error) { callError = error; }];
	int failed = 0;
	NSString *firstError = nil;
	for(NSString *relativePath in items)
	{
		NSString *from = relativePath.length ? [sourcePath stringByAppendingPathComponent:relativePath] : sourcePath;
		NSString *to = relativePath.length ? [destinationPath stringByAppendingPathComponent:relativePath] : destinationPath;
		struct stat st;
		if(lstat(to.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode)) continue; // directory is there already
		callError = nil;
		replied = NO;
		[proxy cloneItemAtURL:[NSURL fileURLWithPath:from] toURL:[NSURL fileURLWithPath:to] onBehalfOf:token completion:^(NSError *error) { callError = error; replied = YES; }];
		if(!replied || callError)
		{
			failed++;
			if(!firstError) firstError = [NSString stringWithFormat:@"%@: %@", to, callError ?: @"no reply"];
		}
	}
	[connection invalidate];
	if(failed && errorOut) *errorOut = [NSString stringWithFormat:NSLocalizedString(@"%d of %lu item(s) not copied, first: %@", nil), failed, (unsigned long)items.count, firstError];
	return failed;
}

static id tsAppContainerForIdentifier(NSString *identifier, BOOL create, NSError **errorOut)
{
	dlopen("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager", RTLD_NOW);
	Class containerClass = NSClassFromString(@"MCMAppContainer");
	SEL selector = NSSelectorFromString(@"containerWithIdentifier:createIfNecessary:existed:error:");
	if(!containerClass || ![containerClass respondsToSelector:selector]) return nil;
	return ((id (*)(id, SEL, id, BOOL, BOOL *, NSError **))objc_msgSend)(containerClass, selector, identifier, create, NULL, errorOut);
}

static void tsDestroyContainer(id container)
{
	SEL selector = NSSelectorFromString(@"destroyContainerWithCompletion:");
	if(!container || ![container respondsToSelector:selector]) return;
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	((void (*)(id, SEL, id))objc_msgSend)(container, selector, ^(id result, NSError *error) { dispatch_semaphore_signal(done); });
	dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
}

void tsRemoveStagedHelper(void)
{
	tsDestroyContainer(tsAppContainerForIdentifier(TS_STAGED_HELPER_CONTAINER_ID, NO, nil));
}

NSString* tsStageHelperInBundleContainer(NSString* helperPath, NSString** errorOut)
{
	NSFileManager *fm = [NSFileManager defaultManager];

	// Always start from an empty container: the copy service refuses to overwrite
	tsRemoveStagedHelper();
	NSError *containerError = nil;
	id container = tsAppContainerForIdentifier(TS_STAGED_HELPER_CONTAINER_ID, YES, &containerError);
	NSURL *containerURL = container ? ((NSURL *(*)(id, SEL))objc_msgSend)(container, NSSelectorFromString(@"url")) : nil;
	if(!containerURL)
	{
		if(errorOut) *errorOut = [NSString stringWithFormat:@"could not create a bundle container: %@", containerError];
		return nil;
	}

	// The name must end in .app: an executable inside an .appex gets the app extension sandbox whatever its entitlements
	NSString *stageRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"ts-helper-stage-%@", [NSUUID UUID].UUIDString]];
	NSString *stagedApp = [stageRoot stringByAppendingPathComponent:@"TrollStoreHelperStage.app"];
	NSString *stagedHelper = [stagedApp stringByAppendingPathComponent:helperPath.lastPathComponent];
	NSError *fileError = nil;
	if(![fm createDirectoryAtPath:stagedApp withIntermediateDirectories:YES attributes:nil error:&fileError] || ![fm copyItemAtPath:helperPath toPath:stagedHelper error:&fileError])
	{
		if(errorOut) *errorOut = [NSString stringWithFormat:@"could not prepare the copy: %@", fileError];
		[fm removeItemAtPath:stageRoot error:nil];
		return nil;
	}
	chmod(stagedApp.fileSystemRepresentation, 0755);
	chmod(stagedHelper.fileSystemRepresentation, 0755);

	NSString *destinationApp = [containerURL.path stringByAppendingPathComponent:stagedApp.lastPathComponent];
	NSString *copyError = nil;
	int failed = tsCopyIntoBundleContainer(stagedApp, destinationApp, &copyError);
	[fm removeItemAtPath:stageRoot error:nil];
	NSString *result = [destinationApp stringByAppendingPathComponent:helperPath.lastPathComponent];
	// access(X_OK) also asks the caller's own sandbox, so a sandboxed caller cannot use it; launchd reports a real failure
	BOOL notExecutable = access(result.fileSystemRepresentation, X_OK) != 0 && errno != EPERM;
	if(failed != 0 || notExecutable)
	{
		if(errorOut) *errorOut = [NSString stringWithFormat:@"copy into %@ failed: %@", containerURL.path, copyError];
		tsRemoveStagedHelper();
		return nil;
	}
	return result;
}
