#import <UIKit/UIKit.h>
#import "LSPatcher.h"
#import "TSHotdog.h"

@interface BootstrapViewController : UIViewController
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, assign) BOOL running;
@end

@implementation BootstrapViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.font = [UIFont boldSystemFontOfSize:20];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.text = @"TrollStore Bootstrap 3.1.0";

    self.logView = [[UITextView alloc] initWithFrame:CGRectZero];
    self.logView.translatesAutoresizingMaskIntoConstraints = NO;
    self.logView.editable = NO;
    self.logView.selectable = YES;
    self.logView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.logView.text = @"Starting...\n";

    [self.view addSubview:self.statusLabel];
    [self.view addSubview:self.logView];

    UILayoutGuide *guide = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.statusLabel.topAnchor constraintEqualToAnchor:guide.topAnchor constant:12],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:12],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-12],
        [self.logView.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:12],
        [self.logView.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:12],
        [self.logView.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-12],
        [self.logView.bottomAnchor constraintEqualToAnchor:guide.bottomAnchor constant:-12],
    ]];
}

- (void)appendLog:(NSString *)line {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.logView.text = [self.logView.text stringByAppendingString:[line stringByAppendingString:@"\n"]];
        [self.logView scrollRangeToVisible:NSMakeRange(self.logView.text.length, 0)];
    });
}

- (void)runPatch {
    if (self.running) return;
    self.running = YES;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableString *log = [NSMutableString string];
        void (^emit)(NSString *) = ^(NSString *line) {
            [log appendFormat:@"%@\n", line];
        };

        emit(@"TrollStore Bootstrap 3.1.0");
        emit(@"Target: com.apple.tips -> /private/var/mobile/Media/.../Tips.app");

        BOOL mediaOK = TSEnsurePathAccess(@"/private/var/mobile/Media", log);
        BOOL daemonOK = TSEnsurePathAccess(@"/private/var/mobile/Containers/Data/InternalDaemon", log);
        [self appendLog:[log copy]];
        if (!mediaOK || !daemonOK) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.text = @"Failed: sandbox escape/access unavailable";
                self.running = NO;
            });
            return;
        }

        NSString *helperPath = [[NSBundle mainBundle] pathForResource:@"helper_payload" ofType:@"bin"];
        NSString *tarPath = [[NSBundle mainBundle] pathForResource:@"TrollStore" ofType:@"tar"];
        emit([NSString stringWithFormat:@"helper payload: %@", helperPath ?: @"MISSING"]);
        emit([NSString stringWithFormat:@"TrollStore.tar: %@", tarPath ?: @"MISSING"]);

        NSMutableString *patchLog = [NSMutableString string];
        int patched = TSPatchLaunchServices(@"com.apple.tips", @"Tips", helperPath, tarPath, patchLog);
        [self appendLog:patchLog];

        dispatch_async(dispatch_get_main_queue(), ^{
            if (patched >= 1) {
                self.statusLabel.text = @"Success. Reboot now, then open Tips to install TrollStore.";
                [self appendLog:@"Done. Reboot the device, then open the Tips app."];
                [self appendLog:@"Tips is now redirected to the exploit-signed TrollStore Helper."];
            } else {
                self.statusLabel.text = @"Failed: LaunchServices patch did not complete";
                [self appendLog:@"Patch failed. Check the log above."];
            }
            self.running = NO;
        });
    });
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [self runPatch];
}

@end

@interface BootstrapAppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation BootstrapAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.rootViewController = [BootstrapViewController new];
    [self.window makeKeyAndVisible];
    return YES;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([BootstrapAppDelegate class]));
    }
}
