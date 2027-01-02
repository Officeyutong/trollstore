#import <UIKit/UIKit.h>
#import "LSPatcher.h"
#import "TSHotdog.h"

typedef NS_ENUM(NSInteger, TSRoute) {
    TSRouteAuto = 0,
    TSRouteHotdogPhotos,
    TSRouteHotdogBookmark,
    TSRouteHotdogFID,
    TSRouteWorseQuery,
};

@interface BootstrapViewController : UIViewController
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) NSArray<UIButton *> *actionButtons;
@property (nonatomic, assign) BOOL running;
@end

@implementation BootstrapViewController

- (UIButton *)makeButton:(NSString *)title action:(SEL)action {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightMedium];
    b.backgroundColor = [UIColor secondarySystemBackgroundColor];
    b.layer.cornerRadius = 6;
    b.contentEdgeInsets = UIEdgeInsetsMake(6, 8, 6, 8);
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    [[b.heightAnchor constraintEqualToConstant:36] setActive:YES];
    return b;
}

- (UIStackView *)rowWithButtons:(NSArray<UIButton *> *)buttons {
    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:buttons];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.distribution = UIStackViewDistributionFillEqually;
    row.spacing = 8;
    return row;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.font = [UIFont boldSystemFontOfSize:17];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.text = @"TrollStore Bootstrap 3.1.3 — 选择测试方式";

    UIButton *autoBtn = [self makeButton:@"自动 (Hotd0g→worse)" action:@selector(runAuto)];
    UIButton *photosBtn = [self makeButton:@"Hotd0g Photos" action:@selector(runPhotos)];
    UIButton *bookmarkBtn = [self makeButton:@"Bookmark" action:@selector(runBookmark)];
    UIButton *fidBtn = [self makeButton:@"Hotd0g FID" action:@selector(runFID)];
    UIButton *worseBtn = [self makeButton:@"worse_query" action:@selector(runWorse)];
    UIButton *copyBtn = [self makeButton:@"复制日志" action:@selector(copyLog)];
    UIButton *clearBtn = [self makeButton:@"清空日志" action:@selector(clearLog)];
    self.actionButtons = @[autoBtn, photosBtn, bookmarkBtn, fidBtn, worseBtn];

    UIStackView *buttonStack = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self rowWithButtons:@[autoBtn, photosBtn]],
        [self rowWithButtons:@[bookmarkBtn, fidBtn]],
        [self rowWithButtons:@[worseBtn, copyBtn]],
        [self rowWithButtons:@[clearBtn]],
    ]];
    buttonStack.translatesAutoresizingMaskIntoConstraints = NO;
    buttonStack.axis = UILayoutConstraintAxisVertical;
    buttonStack.spacing = 8;

    self.logView = [[UITextView alloc] initWithFrame:CGRectZero];
    self.logView.translatesAutoresizingMaskIntoConstraints = NO;
    self.logView.editable = NO;
    self.logView.selectable = YES;
    self.logView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.logView.text = @"";

    [self.view addSubview:self.statusLabel];
    [self.view addSubview:buttonStack];
    [self.view addSubview:self.logView];

    UILayoutGuide *guide = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.statusLabel.topAnchor constraintEqualToAnchor:guide.topAnchor constant:8],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:12],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-12],
        [buttonStack.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:8],
        [buttonStack.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:12],
        [buttonStack.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-12],
        [self.logView.topAnchor constraintEqualToAnchor:buttonStack.bottomAnchor constant:8],
        [self.logView.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:12],
        [self.logView.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-12],
        [self.logView.bottomAnchor constraintEqualToAnchor:guide.bottomAnchor constant:-8],
    ]];
}

- (void)appendLog:(NSString *)line {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.logView.text.length == 0) {
            self.logView.text = line ?: @"";
        } else {
            self.logView.text = [self.logView.text stringByAppendingFormat:@"\n%@", line ?: @""];
        }
        [self.logView scrollRangeToVisible:NSMakeRange(self.logView.text.length, 0)];
    });
}

- (void)setButtonsEnabled:(BOOL)enabled {
    for (UIButton *b in self.actionButtons) b.enabled = enabled;
}

- (void)copyLog {
    UIPasteboard.generalPasteboard.string = self.logView.text ?: @"";
    self.statusLabel.text = @"日志已复制到剪贴板";
}

- (void)clearLog {
    self.logView.text = @"";
    self.statusLabel.text = @"日志已清空";
}

- (void)runAuto { [self runRoute:TSRouteAuto]; }
- (void)runPhotos { [self runRoute:TSRouteHotdogPhotos]; }
- (void)runBookmark { [self runRoute:TSRouteHotdogBookmark]; }
- (void)runFID { [self runRoute:TSRouteHotdogFID]; }
- (void)runWorse { [self runRoute:TSRouteWorseQuery]; }

- (NSString *)routeName:(TSRoute)route {
    switch (route) {
        case TSRouteAuto: return @"Auto (Hotd0g Photos → Bookmark → FID → worse_query)";
        case TSRouteHotdogPhotos: return @"Hotd0g PhotosFileProvider";
        case TSRouteHotdogBookmark: return @"Hotd0g VoiceShortcuts Bookmark";
        case TSRouteHotdogFID: return @"Hotd0g LocalStorage FID";
        case TSRouteWorseQuery: return @"worse_query";
    }
    return @"?";
}

- (void)runRoute:(TSRoute)route {
    if (self.running) return;
    self.running = YES;
    [self setButtonsEnabled:NO];
    self.statusLabel.text = [NSString stringWithFormat:@"运行中: %@", [self routeName:route]];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableString *log = [NSMutableString string];
        void (^emit)(NSString *) = ^(NSString *line) {
            [log appendFormat:@"%@\n", line];
            [self appendLog:line];
        };

        emit([NSString stringWithFormat:@"=== TrollStore Bootstrap 3.1.3 / %@ ===", [self routeName:route]]);
        emit(@"Target: com.apple.tips -> /private/var/MobileSoftwareUpdate/MobileAsset/AssetsV2/.../Tips.app");

        NSString *assetsPath = @"/private/var/MobileSoftwareUpdate/MobileAsset/AssetsV2";
        BOOL assetsOK = NO;
        switch (route) {
            case TSRouteAuto:
                assetsOK = TSEnsurePathAccess(assetsPath, log);
                break;
            case TSRouteHotdogPhotos:
                assetsOK = TSGrantHotdogPhotos(assetsPath, log);
                break;
            case TSRouteHotdogBookmark:
                assetsOK = TSGrantHotdogBookmark(assetsPath, log);
                break;
            case TSRouteHotdogFID:
                assetsOK = TSGrantHotdogFID(assetsPath, log);
                break;
            case TSRouteWorseQuery:
                assetsOK = TSGrantWorseQuery(assetsPath, log);
                break;
        }
        if (!assetsOK) {
            emit([NSString stringWithFormat:@"FAILED: route %@ could not obtain AssetsV2 access", [self routeName:route]]);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.text = @"Failed: AssetsV2 access unavailable (日志已复制)";
                self.logView.text = log;
                UIPasteboard.generalPasteboard.string = log;
                self.running = NO;
                [self setButtonsEnabled:YES];
            });
            return;
        }
        emit(@"AssetsV2 access OK");

        BOOL daemonOK = TSEnsurePathAccess(@"/private/var/mobile/Containers/Data/InternalDaemon", log);
        if (!daemonOK) {
            emit(@"FAILED: could not obtain InternalDaemon access");
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.text = @"Failed: InternalDaemon access unavailable (日志已复制)";
                self.logView.text = log;
                UIPasteboard.generalPasteboard.string = log;
                self.running = NO;
                [self setButtonsEnabled:YES];
            });
            return;
        }
        emit(@"InternalDaemon access OK");

        NSString *helperPath = [[NSBundle mainBundle] pathForResource:@"helper_payload" ofType:@"bin"];
        NSString *tarPath = [[NSBundle mainBundle] pathForResource:@"TrollStore" ofType:@"tar"];
        emit([NSString stringWithFormat:@"helper payload: %@", helperPath ?: @"MISSING"]);
        emit([NSString stringWithFormat:@"TrollStore.tar: %@", tarPath ?: @"MISSING"]);

        NSMutableString *patchLog = [NSMutableString string];
        int patched = TSPatchLaunchServices(@"com.apple.tips", @"Tips", helperPath, tarPath, patchLog);
        [log appendString:patchLog];
        [self appendLog:patchLog];

        dispatch_async(dispatch_get_main_queue(), ^{
            if (patched >= 1) {
                self.statusLabel.text = @"Success. Reboot now, then open Tips. (日志已复制)";
                [log appendString:@"Done. Reboot the device, then open the Tips app.\n"];
                [log appendString:@"Tips is now redirected to the exploit-signed TrollStore Helper.\n"];
            } else {
                self.statusLabel.text = @"Failed: LaunchServices patch did not complete (日志已复制)";
                [log appendString:@"Patch failed. Check the log above.\n"];
            }
            self.logView.text = log;
            UIPasteboard.generalPasteboard.string = log;
            self.running = NO;
            [self setButtonsEnabled:YES];
        });
    });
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
