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

// --- NSBundle LaunchScreen.nib -> LaunchScreen.storyboardc bridge ---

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

__attribute__((constructor))
static void qmqz_display_init(void) {
    @autoreleasepool {
        // 1. Bridge Unity 4.7 SplashScreen's loadNibNamed:@"LaunchScreen" to LaunchScreen.storyboardc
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

        // 4. Force landscape + hide status bar + auto-hide home indicator on Unity/Splash VCs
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

        NSLog(@"[qmqz_display] Initialized: fullscreen storyboard bridge, landscape lock, status bar hidden, targetFPS=%ld",
              (long)qmqz_targetFPS());
    }
}
