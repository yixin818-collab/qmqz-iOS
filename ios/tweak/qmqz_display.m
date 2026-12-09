// qmqz_display.m
// Lightweight runtime display tweak for Crisis Action 3.16.2 (iOS ARM64):
// 1. Bridges Unity 4.7 SplashScreen's legacy loadNibNamed:@"LaunchScreen" call
//    to the compiled LaunchScreen.storyboardc so removing LaunchScreen.nib
//    never throws NSInternalInconsistencyException.
// 2. Enforces landscape orientation (Left/Right) across UnityAppController,
//    SplashScreenController, and Unity view controllers.
// 3. Hides the status bar & auto-hides the Home Indicator on modern iOS.
// 4. Unlocks ProMotion 120Hz via CADisplayLink preferredFrameRateRange /
//    preferredFramesPerSecond without tripping Unity 4.7's frameInterval > 0 assert.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>

static NSInteger qmqz_targetFPS(void) {
    static NSInteger cached = 0;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        id val = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"QMQZTargetFPS"];
        NSInteger fps = [val respondsToSelector:@selector(integerValue)] ? [val integerValue] : 120;
        if (fps < 30) fps = 30;
        if (fps > 120) fps = 120;
        cached = fps;
    });
    return cached;
}

static BOOL qmqz_debugHUDEnabled(void) {
    id val = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"QMQZDebugHUD"];
    return [val respondsToSelector:@selector(boolValue)] && [val boolValue];
}

static NSString *qmqz_readMainBinaryBuildInfo(void) {
    const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!hdr || hdr->magic != MH_MAGIC_64) return @"macho=?";
    const uint8_t *ptr = (const uint8_t *)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)ptr;
        if (lc->cmd == LC_BUILD_VERSION) {
            const struct build_version_command *bvc = (const struct build_version_command *)ptr;
            return [NSString stringWithFormat:@"BV(p=%u,%u.%u/%u.%u)",
                    bvc->platform,
                    (bvc->minos >> 16) & 0xffff, (bvc->minos >> 8) & 0xff,
                    (bvc->sdk >> 16) & 0xffff, (bvc->sdk >> 8) & 0xff];
        } else if (lc->cmd == LC_VERSION_MIN_IPHONEOS) {
            const struct version_min_command *vmc = (const struct version_min_command *)ptr;
            return [NSString stringWithFormat:@"VM(%u.%u/%u.%u)",
                    (vmc->version >> 16) & 0xffff, (vmc->version >> 8) & 0xff,
                    (vmc->sdk >> 16) & 0xffff, (vmc->sdk >> 8) & 0xff];
        }
        ptr += lc->cmdsize;
    }
    return @"ver=none";
}

typedef void (*VoidIMP)(id, SEL);
typedef void (*BoolArgIMP)(id, SEL, BOOL);
typedef void (*IntArgIMP)(id, SEL, NSInteger);
typedef void (*BoolIntArgIMP)(id, SEL, BOOL, NSInteger);
typedef NSArray *(*LoadNibIMP)(id, SEL, NSString *, id, NSDictionary *);

static VoidIMP orig_createDisplayLink = NULL;
static IntArgIMP orig_setPreferredFPS = NULL;
static BoolArgIMP orig_setStatusBarHidden = NULL;
static BoolIntArgIMP orig_setStatusBarHiddenAnim = NULL;
static BoolArgIMP orig_unityVCViewDidAppear = NULL;
static LoadNibIMP orig_loadNibNamed = NULL;

static void qmqz_applyHighFPS(CADisplayLink *dl) {
    if (!dl) return;
    NSInteger fps = qmqz_targetFPS();
    if (@available(iOS 15.0, *)) {
        float maxFps = (float)fps;
        float minFps = (maxFps >= 120.0f) ? 60.0f : maxFps;
        CAFrameRateRange range = CAFrameRateRangeMake(minFps, maxFps, maxFps);
        [dl setPreferredFrameRateRange:range];
    } else if (orig_setPreferredFPS) {
        orig_setPreferredFPS(dl, @selector(setPreferredFramesPerSecond:), fps);
    }
}

static CADisplayLink *qmqz_getUnityDisplayLink(id appController) {
    if (!appController) return nil;
    SEL getter = @selector(unityDisplayLink);
    if ([appController respondsToSelector:getter]) {
        id (*fn)(id, SEL) = (id (*)(id, SEL))objc_msgSend;
        id obj = fn(appController, getter);
        if ([obj isKindOfClass:[CADisplayLink class]]) {
            return (CADisplayLink *)obj;
        }
    }
    return nil;
}

// --- CADisplayLink hooks ---

static void qmqz_setFrameInterval(CADisplayLink *self, SEL _cmd, NSInteger interval) {
    (void)_cmd;
    (void)interval;
    // Do NOT call legacy setFrameInterval: after setting preferredFrameRateRange,
    // as setting frameInterval resets preferredFrameRateRange back to 30/60 Hz.
    qmqz_applyHighFPS(self);
}

static void qmqz_setPreferredFramesPerSecond(CADisplayLink *self, SEL _cmd, NSInteger fps) {
    (void)_cmd;
    (void)fps;
    qmqz_applyHighFPS(self);
}

// --- UnityAppController hooks ---

static void qmqz_createDisplayLink(id self, SEL _cmd) {
    if (orig_createDisplayLink) {
        orig_createDisplayLink(self, _cmd);
    }
    CADisplayLink *dl = qmqz_getUnityDisplayLink(self);
    qmqz_applyHighFPS(dl);
}

static void qmqz_callbackFramerateChange(id self, SEL _cmd, NSInteger target) {
    (void)_cmd;
    (void)target;
    CADisplayLink *dl = qmqz_getUnityDisplayLink(self);
    qmqz_applyHighFPS(dl);
}

static UIInterfaceOrientationMask qmqz_appSupportedOrientations(id self, SEL _cmd, UIApplication *app, UIWindow *win) {
    (void)self; (void)_cmd; (void)app; (void)win;
    return UIInterfaceOrientationMaskLandscape;
}

// --- ViewController status bar / orientation / home indicator hooks ---

static BOOL qmqz_prefersStatusBarHidden(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return YES;
}

static BOOL qmqz_prefersHomeIndicatorAutoHidden(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return YES;
}

static UIRectEdge qmqz_preferredScreenEdges(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return UIRectEdgeAll;
}

static UIInterfaceOrientationMask qmqz_vcSupportedOrientations(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return UIInterfaceOrientationMaskLandscape;
}

static BOOL qmqz_shouldAutorotate(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return YES;
}

static void qmqz_unityVCViewDidAppear(UIViewController *self, SEL _cmd, BOOL animated) {
    if (orig_unityVCViewDidAppear) {
        orig_unityVCViewDidAppear(self, _cmd, animated);
    }
    [self setNeedsStatusBarAppearanceUpdate];
    if (@available(iOS 11.0, *)) {
        [self setNeedsUpdateOfHomeIndicatorAutoHidden];
        [self setNeedsUpdateOfScreenEdgesDeferringSystemGestures];
    }
}

// --- UIApplication status bar hooks ---

static void qmqz_appSetStatusBarHidden(id self, SEL _cmd, BOOL hidden) {
    (void)hidden;
    if (orig_setStatusBarHidden) {
        orig_setStatusBarHidden(self, _cmd, YES);
    }
}

static void qmqz_appSetStatusBarHiddenAnim(id self, SEL _cmd, BOOL hidden, NSInteger anim) {
    (void)hidden;
    if (orig_setStatusBarHiddenAnim) {
        orig_setStatusBarHiddenAnim(self, _cmd, YES, anim);
    }
}

// --- NSBundle LaunchScreen.nib -> fullscreen black view / storyboard bridge ---

static NSArray *qmqz_loadNibNamed(NSBundle *self, SEL _cmd, NSString *name, id owner, NSDictionary *options) {
    if ([name isEqualToString:@"LaunchScreen"] && [self pathForResource:name ofType:@"nib"] == nil) {
        UIView *view = nil;
        @try {
            if ([self pathForResource:name ofType:@"storyboardc"] != nil) {
                UIStoryboard *sb = [UIStoryboard storyboardWithName:name bundle:self];
                UIViewController *vc = [sb instantiateInitialViewController];
                view = vc.view;
            }
        } @catch (NSException *ex) {
            (void)ex;
            view = nil;
        }
        if (!view) {
            view = [[UIView alloc] initWithFrame:[UIScreen mainScreen].bounds];
            view.backgroundColor = [UIColor blackColor];
        } else {
            view.frame = [UIScreen mainScreen].bounds;
            view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        }
        return @[view];
    }
    if (orig_loadNibNamed) {
        return orig_loadNibNamed(self, _cmd, name, owner, options);
    }
    return nil;
}

// --- Compact tap-to-hide Diagnostic HUD (only when QMQZDebugHUD=true) ---

static BOOL qmqz_hudDismissed = NO;

@interface QMQZDebugBanner : UILabel
@end

@implementation QMQZDebugBanner
- (void)qmqz_dismiss {
    qmqz_hudDismissed = YES;
    [self removeFromSuperview];
}
@end

static UIWindow *qmqz_findActiveWindow(void) {
    UIApplication *app = [UIApplication sharedApplication];
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in app.connectedScenes) {
            if ([scene isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *ws = (UIWindowScene *)scene;
                for (UIWindow *w in ws.windows) {
                    if (w.isKeyWindow) return w;
                }
                if (ws.windows.count > 0) return ws.windows.firstObject;
            }
        }
    }
    UIWindow *kw = app.keyWindow;
    if (kw) return kw;
    return app.windows.firstObject;
}

static void qmqz_refreshDebugHUD(void) {
    if (qmqz_hudDismissed || !qmqz_debugHUDEnabled()) return;

    UIWindow *win = qmqz_findActiveWindow();
    if (!win) return;

    // Also kick rootViewController status bar / home indicator refresh
    UIViewController *rvc = win.rootViewController;
    if (rvc) {
        [rvc setNeedsStatusBarAppearanceUpdate];
        if (@available(iOS 11.0, *)) {
            [rvc setNeedsUpdateOfHomeIndicatorAutoHidden];
            [rvc setNeedsUpdateOfScreenEdgesDeferringSystemGestures];
        }
    }

    UIScreen *scr = win.screen ?: [UIScreen mainScreen];
    CGRect sb = scr.bounds;
    CGRect nb = scr.nativeBounds;
    CGRect wb = win.bounds;
    NSBundle *mb = [NSBundle mainBundle];
    NSDictionary *info = mb.infoDictionary;
    NSString *bid = mb.bundleIdentifier ?: @"?";
    NSString *minOS = info[@"MinimumOSVersion"] ?: @"-";
    NSString *dtSDK = info[@"DTSDKName"] ?: @"-";
    NSString *lsKey = (info[@"UILaunchScreen"] != nil) ? @"Y" : @"N";
    NSString *sbName = info[@"UILaunchStoryboardName"] ?: @"-";
    NSString *bv = qmqz_readMainBinaryBuildInfo();
    NSInteger maxFPS = 60;
    if (@available(iOS 10.3, *)) {
        maxFPS = scr.maximumFramesPerSecond;
    }

    NSString *text = [NSString stringWithFormat:
        @"QMQZ-v2 | %@ | %@ | maxFPS:%ld\n"
        @"scr:%.0fx%.0f@%.0fx nat:%.0fx%.0f win:%.0fx%.0f | ls:%@ sb:%@ min:%@ dt:%@",
        bid, bv, (long)maxFPS,
        sb.size.width, sb.size.height, scr.scale,
        nb.size.width, nb.size.height,
        wb.size.width, wb.size.height,
        lsKey, sbName, minOS, dtSDK];

    NSLog(@"[qmqz_display] HUD: %@", [text stringByReplacingOccurrencesOfString:@"\n" withString:@" || "]);

    static const NSInteger kHudTag = 0x514D515A;
    QMQZDebugBanner *hud = (QMQZDebugBanner *)[win viewWithTag:kHudTag];
    if (!hud) {
        CGFloat w = MIN(wb.size.width - 16.0, 560.0);
        if (w < 240.0) w = wb.size.width;
        hud = [[QMQZDebugBanner alloc] initWithFrame:CGRectMake((wb.size.width - w) * 0.5, 4.0, w, 30.0)];
        hud.tag = kHudTag;
        hud.numberOfLines = 2;
        hud.textAlignment = NSTextAlignmentCenter;
        hud.font = [UIFont monospacedSystemFontOfSize:9.0 weight:UIFontWeightSemibold];
        hud.textColor = [UIColor colorWithRed:0.25 green:1.0 blue:0.45 alpha:1.0];
        hud.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.75];
        hud.layer.cornerRadius = 6.0;
        hud.layer.masksToBounds = YES;
        hud.userInteractionEnabled = YES;
        hud.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin;
        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:hud action:@selector(qmqz_dismiss)];
        [hud addGestureRecognizer:tap];
        [win addSubview:hud];
    } else {
        CGFloat w = MIN(wb.size.width - 16.0, 560.0);
        if (w < 240.0) w = wb.size.width;
        hud.frame = CGRectMake((wb.size.width - w) * 0.5, 4.0, w, 30.0);
        [win bringSubviewToFront:hud];
    }
    hud.text = text;
}

static IMP qmqz_replaceMethod(Class cls, SEL sel, IMP newImp, const char *types) {
    if (!cls) return NULL;
    Method m = class_getInstanceMethod(cls, sel);
    const char *enc = m ? method_getTypeEncoding(m) : types;
    IMP orig = m ? method_getImplementation(m) : NULL;
    if (!class_addMethod(cls, sel, newImp, enc)) {
        orig = method_setImplementation(m, newImp);
    }
    return orig;
}

static void qmqz_patchViewControllerClass(const char *clsName, BOOL lockLandscape) {
    Class cls = objc_getClass(clsName);
    if (!cls) return;
    class_replaceMethod(cls, @selector(prefersStatusBarHidden), (IMP)qmqz_prefersStatusBarHidden, "B@:");
    class_replaceMethod(cls, @selector(prefersHomeIndicatorAutoHidden), (IMP)qmqz_prefersHomeIndicatorAutoHidden, "B@:");
    class_replaceMethod(cls, @selector(preferredScreenEdgesDeferringSystemGestures), (IMP)qmqz_preferredScreenEdges, "Q@:");
    if (lockLandscape) {
        class_replaceMethod(cls, @selector(supportedInterfaceOrientations), (IMP)qmqz_vcSupportedOrientations, "Q@:");
        class_replaceMethod(cls, @selector(shouldAutorotate), (IMP)qmqz_shouldAutorotate, "B@:");
    }
}

// --- Hero / CMGE SDK Login Bypass (GamePlatform -> kPlatformNotificationLogin) ---

static NSString *qmqz_localAccountID(void) {
    static NSString *cached = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        id plistID = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"QMQZAccountID"];
        if ([plistID isKindOfClass:[NSString class]] && [(NSString *)plistID length] > 0) {
            cached = [(NSString *)plistID copy];
            return;
        }
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        NSString *saved = [ud stringForKey:@"QMQZLocalAccountID"];
        if (saved.length > 0) {
            cached = [saved copy];
            return;
        }
        NSString *raw = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
        if (raw.length == 0) {
            raw = [[NSUUID UUID] UUIDString];
        }
        NSString *hex = [[raw stringByReplacingOccurrencesOfString:@"-" withString:@""] lowercaseString];
        NSString *suffix = (hex.length >= 8) ? [hex substringToIndex:8] : hex;
        cached = [[NSString stringWithFormat:@"ios_%@", suffix] copy];
        [ud setObject:cached forKey:@"QMQZLocalAccountID"];
        [ud synchronize];
    });
    return cached;
}

static void qmqz_triggerLocalSDKLogin(void) {
    // Ensure CMGEIosPlugin singleton exists and is observing kPlatformNotificationLogin
    Class pluginCls = objc_getClass("CMGEIosPlugin");
    SEL sharedSel = NSSelectorFromString(@"sharedHandler");
    if (pluginCls && [pluginCls respondsToSelector:sharedSel]) {
        id (*msgSendCls)(Class, SEL) = (id (*)(Class, SEL))objc_msgSend;
        (void)msgSendCls(pluginCls, sharedSel);
    }

    NSString *uid = qmqz_localAccountID();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSDictionary *payload = @{
            @"login_is_success": @YES,
            @"login_access_code": @"0",
            @"login_herou_access_token": @"qmqz_local_token",
        };
        NSLog(@"[qmqz_display] Bypassing Hero SDK login -> posting kPlatformNotificationLogin (uid=%@)", uid);
        [[NSNotificationCenter defaultCenter] postNotificationName:@"kPlatformNotificationLogin"
                                                            object:payload];
    });
}

static int qmqz_gpEnterLoginView(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    qmqz_triggerLocalSDKLogin();
    return 0;
}

static void qmqz_gpShowLoginWindow(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    qmqz_triggerLocalSDKLogin();
}

static void qmqz_gpNoOp(id self, SEL _cmd) {
    (void)self; (void)_cmd;
}

static BOOL qmqz_gpIsLogined(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return YES;
}

static NSString *qmqz_gpAccountString(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return qmqz_localAccountID();
}

__attribute__((constructor))
static void qmqz_display_init(void) {
    @autoreleasepool {
        // 1. Bridge Unity 4.7 SplashScreen's loadNibNamed:@"LaunchScreen"
        orig_loadNibNamed = (LoadNibIMP)qmqz_replaceMethod(
            [NSBundle class],
            @selector(loadNibNamed:owner:options:),
            (IMP)qmqz_loadNibNamed,
            "@@:@@@"
        );

        // 2. Unlock ProMotion 120Hz via CADisplayLink
        Class dlCls = [CADisplayLink class];
        qmqz_replaceMethod(dlCls, @selector(setFrameInterval:), (IMP)qmqz_setFrameInterval, "v@:q");
        if ([dlCls instancesRespondToSelector:@selector(setPreferredFramesPerSecond:)]) {
            orig_setPreferredFPS = (IntArgIMP)qmqz_replaceMethod(
                dlCls,
                @selector(setPreferredFramesPerSecond:),
                (IMP)qmqz_setPreferredFramesPerSecond,
                "v@:q"
            );
        }

        // 3. Hook UnityAppController display link & orientation mask
        Class appCtrl = objc_getClass("UnityAppController");
        if (appCtrl) {
            orig_createDisplayLink = (VoidIMP)qmqz_replaceMethod(
                appCtrl, @selector(createDisplayLink), (IMP)qmqz_createDisplayLink, "v@:"
            );
            qmqz_replaceMethod(
                appCtrl, @selector(callbackFramerateChange:), (IMP)qmqz_callbackFramerateChange, "v@:q"
            );
            qmqz_replaceMethod(
                appCtrl,
                @selector(application:supportedInterfaceOrientationsForWindow:),
                (IMP)qmqz_appSupportedOrientations,
                "Q@:@@"
            );
        }

        // 4. Force landscape + hide status bar + auto-hide home indicator on UIViewController & Unity/Splash VCs
        qmqz_patchViewControllerClass("UIViewController", NO);
        qmqz_patchViewControllerClass("UnityViewControllerBase", YES);
        qmqz_patchViewControllerClass("UnityDefaultViewController", YES);
        qmqz_patchViewControllerClass("UnityPortraitOnlyViewController", YES);
        qmqz_patchViewControllerClass("UnityPortraitUpsideDownOnlyViewController", YES);
        qmqz_patchViewControllerClass("UnityLandscapeLeftOnlyViewController", NO);
        qmqz_patchViewControllerClass("UnityLandscapeRightOnlyViewController", NO);
        qmqz_patchViewControllerClass("SplashScreenController", YES);

        Class unityVC = objc_getClass("UnityViewControllerBase");
        if (unityVC) {
            orig_unityVCViewDidAppear = (BoolArgIMP)qmqz_replaceMethod(
                unityVC, @selector(viewDidAppear:), (IMP)qmqz_unityVCViewDidAppear, "v@:B"
            );
        }

        // 5. Prevent any legacy SDK from un-hiding the status bar via UIApplication
        Class uiApp = [UIApplication class];
        SEL selHide1 = NSSelectorFromString(@"setStatusBarHidden:");
        SEL selHide2 = NSSelectorFromString(@"setStatusBarHidden:withAnimation:");
        if ([uiApp instancesRespondToSelector:selHide1]) {
            orig_setStatusBarHidden = (BoolArgIMP)qmqz_replaceMethod(
                uiApp, selHide1, (IMP)qmqz_appSetStatusBarHidden, "v@:B"
            );
        }
        if ([uiApp instancesRespondToSelector:selHide2]) {
            orig_setStatusBarHiddenAnim = (BoolIntArgIMP)qmqz_replaceMethod(
                uiApp, selHide2, (IMP)qmqz_appSetStatusBarHiddenAnim, "v@:Bq"
            );
        }

        // 6. Bypass dead Hero/CMGE GamePlatform SDK login & provide stable local account ID
        Class gpCls = objc_getClass("GamePlatform");
        if (gpCls) {
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"enterLoginView"), (IMP)qmqz_gpEnterLoginView, "i@:");
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"logoutAndSowLoginView"), (IMP)qmqz_gpEnterLoginView, "i@:");
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"showLoginWindow"), (IMP)qmqz_gpShowLoginWindow, "v@:");
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"enterUserCenterView"), (IMP)qmqz_gpNoOp, "v@:");
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"isLogined"), (IMP)qmqz_gpIsLogined, "B@:");
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"getSdkId"), (IMP)qmqz_gpAccountString, "@@:");
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"getUserId"), (IMP)qmqz_gpAccountString, "@@:");
            qmqz_replaceMethod(gpCls, NSSelectorFromString(@"getUserName"), (IMP)qmqz_gpAccountString, "@@:");
        }

        // 7. Schedule optional diagnostic HUD after Unity creates its window (off by default in v3)
        if (qmqz_debugHUDEnabled()) {
            [[NSNotificationCenter defaultCenter]
                addObserverForName:UIApplicationDidBecomeActiveNotification
                            object:nil
                             queue:[NSOperationQueue mainQueue]
                        usingBlock:^(NSNotification * _Nonnull note) {
                (void)note;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    qmqz_refreshDebugHUD();
                });
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    qmqz_refreshDebugHUD();
                });
            }];
        }

        NSLog(@"[qmqz_display] Initialized v3: %@ targetFPS=%ld debugHUD=%d sdkBypass=%d uid=%@",
              qmqz_readMainBinaryBuildInfo(), (long)qmqz_targetFPS(),
              qmqz_debugHUDEnabled() ? 1 : 0, gpCls ? 1 : 0, qmqz_localAccountID());
    }
}

