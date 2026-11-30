#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <ifaddrs.h>
#import <arpa/inet.h>
#import <mach-o/dyld.h>

static const CGFloat COLLAPSED_WIDTH = 240.0;
static const CGFloat COLLAPSED_HEIGHT = 32.0;
static const CGFloat EXPANDED_WIDTH = 460.0;
static const CGFloat EXPANDED_HEIGHT = 310.0;

static NSString *ConnectConfigDir(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/connect"];
}

static NSString *ConnectMeshDir(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Mesh"];
}

// Resolve `connect` binary relative to `connect-island` executable directory, /usr/local/bin/connect, or $PATH.
static NSString *ResolveConnectBinaryPath(void) {
    NSFileManager *fm = [NSFileManager defaultManager];

    // 1. Relative to the connect-island executable directory (via _NSGetExecutablePath)
    uint32_t bufSize = 0;
    _NSGetExecutablePath(NULL, &bufSize);
    if (bufSize > 0) {
        char *buf = (char *)malloc(bufSize);
        if (buf != NULL) {
            if (_NSGetExecutablePath(buf, &bufSize) == 0) {
                NSString *rawPath = [NSString stringWithUTF8String:buf];
                NSString *resolvedExe = [rawPath stringByResolvingSymlinksInPath];
                NSString *exeDir = [resolvedExe stringByDeletingLastPathComponent];
                NSString *candidate = [exeDir stringByAppendingPathComponent:@"connect"];
                if ([fm isExecutableFileAtPath:candidate]) {
                    free(buf);
                    return candidate;
                }
            }
            free(buf);
        }
    }

    // 2. Relative to argv[0] directory as secondary fallback
    NSString *arg0 = [[[NSProcessInfo processInfo] arguments] firstObject];
    if (arg0.length > 0) {
        NSString *exeDir = [[arg0 stringByResolvingSymlinksInPath] stringByDeletingLastPathComponent];
        if (exeDir.length > 0) {
            NSString *candidate = [exeDir stringByAppendingPathComponent:@"connect"];
            if ([fm isExecutableFileAtPath:candidate]) {
                return candidate;
            }
        }
    }

    // 3. Standard install location
    NSString *usrLocal = @"/usr/local/bin/connect";
    if ([fm isExecutableFileAtPath:usrLocal]) {
        return usrLocal;
    }

    // 4. Search $PATH
    NSString *pathEnv = [[[NSProcessInfo processInfo] environment] objectForKey:@"PATH"];
    if (pathEnv.length > 0) {
        for (NSString *dir in [pathEnv componentsSeparatedByString:@":"]) {
            if (dir.length == 0) continue;
            NSString *candidate = [dir stringByAppendingPathComponent:@"connect"];
            if ([fm isExecutableFileAtPath:candidate]) {
                return candidate;
            }
        }
    }

    return nil;
}

static NSDictionary *ReadJSONDictionary(NSString *path) {
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data || data.length == 0) {
        return nil;
    }
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if ([obj isKindOfClass:[NSDictionary class]]) {
        return (NSDictionary *)obj;
    }
    return nil;
}

static NSUInteger CountMeshFiles(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *meshDir = ConnectMeshDir();
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:meshDir error:nil];
    if (!items) {
        return 0;
    }
    NSUInteger count = 0;
    for (NSString *name in items) {
        if (![name hasPrefix:@"."]) {
            count++;
        }
    }
    return count;
}

// Get local or Tailscale IP
static NSString *GetDeviceIPAddress(void) {
    NSString *address = @"127.0.0.1";
    NSString *lanAddress = nil;
    struct ifaddrs *interfaces = NULL;
    struct ifaddrs *temp_addr = NULL;

    if (getifaddrs(&interfaces) == 0) {
        temp_addr = interfaces;
        while (temp_addr != NULL) {
            if (temp_addr->ifa_addr != NULL && temp_addr->ifa_addr->sa_family == AF_INET) {
                NSString *name = [NSString stringWithUTF8String:temp_addr->ifa_name];
                NSString *ip = [NSString stringWithUTF8String:inet_ntoa(((struct sockaddr_in *)temp_addr->ifa_addr)->sin_addr)];

                if ([ip hasPrefix:@"100."]) {
                    address = ip;
                    break;
                }
                if ([name hasPrefix:@"en"] && ![ip isEqualToString:@"127.0.0.1"]) {
                    lanAddress = ip;
                }
            }
            temp_addr = temp_addr->ifa_next;
        }
        freeifaddrs(interfaces);
    }
    return lanAddress ? (([address isEqualToString:@"127.0.0.1"]) ? lanAddress : address) : address;
}

// Pairing PIN from identity.der
static NSString *GetPairingCode(void) {
    NSString *derPath = [ConnectConfigDir() stringByAppendingPathComponent:@"identity.der"];
    NSData *der = [NSData dataWithContentsOfFile:derPath];
    if (der && der.length > 0) {
        const uint8_t *bytes = (const uint8_t *)der.bytes;
        uint32_t val = 0;
        for (NSUInteger i = 0; i < der.length; i++) {
            val = (val * 31 + bytes[i]);
        }
        return [NSString stringWithFormat:@"%06u", (val % 900000) + 100000];
    }
    return @"514657";
}

static NSString *FormatSixDigitPIN(NSString *pin) {
    if (pin.length == 6) {
        return [NSString stringWithFormat:@"%@ %@",
                [pin substringToIndex:3],
                [pin substringFromIndex:3]];
    }
    return pin ?: @"514 657";
}

// MARK: - SF Symbol & Layer Helpers

static NSImage *SFSymbolImage(NSString *name, CGFloat pointSize, NSFontWeight weight) {
    if (@available(macOS 11.0, *)) {
        NSImage *img = [NSImage imageWithSystemSymbolName:name accessibilityDescription:nil];
        if (img) {
            NSImageSymbolConfiguration *cfg = [NSImageSymbolConfiguration configurationWithPointSize:pointSize weight:weight];
            return [img imageWithSymbolConfiguration:cfg];
        }
    }
    return nil;
}

static NSImageView *MakeSymbolView(NSRect frame, NSString *symbolName, CGFloat pointSize, NSFontWeight weight, NSColor *tint) {
    NSImageView *iv = [[NSImageView alloc] initWithFrame:frame];
    iv.image = SFSymbolImage(symbolName, pointSize, weight);
    iv.imageScaling = NSImageScaleProportionallyUpOrDown;
    if (@available(macOS 10.14, *)) {
        iv.contentTintColor = tint;
    }
    return iv;
}

static NSView *MakeBentoCard(NSRect frame, CGFloat radius) {
    NSView *card = [[NSView alloc] initWithFrame:frame];
    card.wantsLayer = YES;
    card.layer.backgroundColor = [[NSColor colorWithWhite:1.0 alpha:0.06] CGColor];
    card.layer.cornerRadius = radius;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.layer.borderWidth = 0.5;
    card.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.09] CGColor];
    return card;
}

static NSButton *MakePillButton(NSRect frame,
                                NSString *title,
                                NSString *symbolName,
                                CGFloat symbolSize,
                                NSColor *fillColor,
                                NSColor *borderColor,
                                NSColor *tintColor,
                                id target,
                                SEL action) {
    NSButton *btn = [[NSButton alloc] initWithFrame:frame];
    btn.title = title;
    btn.bordered = NO;
    btn.bezelStyle = NSBezelStyleRegularSquare;
    btn.wantsLayer = YES;
    btn.layer.backgroundColor = [fillColor CGColor];
    btn.layer.cornerRadius = frame.size.height / 2.0;
    btn.layer.cornerCurve = kCACornerCurveContinuous;
    btn.layer.borderWidth = 0.5;
    btn.layer.borderColor = [borderColor CGColor];
    btn.font = [NSFont systemFontOfSize:10.5 weight:NSFontWeightSemibold];
    btn.target = target;
    btn.action = action;
    if (@available(macOS 10.14, *)) {
        btn.contentTintColor = tintColor;
    }
    if (symbolName.length > 0) {
        btn.image = SFSymbolImage(symbolName, symbolSize, NSFontWeightSemibold);
        btn.imagePosition = title.length > 0 ? NSImageLeading : NSImageOnly;
        btn.imageHugsTitle = YES;
    }
    NSMutableAttributedString *attr = [[NSMutableAttributedString alloc] initWithString:title ?: @""];
    [attr addAttributes:@{
        NSFontAttributeName: [NSFont systemFontOfSize:10.5 weight:NSFontWeightSemibold],
        NSForegroundColorAttributeName: tintColor ?: [NSColor whiteColor]
    } range:NSMakeRange(0, attr.length)];
    btn.attributedTitle = attr;
    return btn;
}

static void SetPillButtonTitle(NSButton *btn, NSString *title, NSString *symbolName, CGFloat symbolSize, NSColor *tintColor) {
    if (symbolName.length > 0) {
        btn.image = SFSymbolImage(symbolName, symbolSize, NSFontWeightSemibold);
        btn.imagePosition = title.length > 0 ? NSImageLeading : NSImageOnly;
        btn.imageHugsTitle = YES;
    }
    if (@available(macOS 10.14, *)) {
        btn.contentTintColor = tintColor;
    }
    NSMutableAttributedString *attr = [[NSMutableAttributedString alloc] initWithString:title ?: @""];
    [attr addAttributes:@{
        NSFontAttributeName: [NSFont systemFontOfSize:10.5 weight:NSFontWeightSemibold],
        NSForegroundColorAttributeName: tintColor ?: [NSColor whiteColor]
    } range:NSMakeRange(0, attr.length)];
    btn.attributedTitle = attr;
}

// MARK: - Non-Activating Key-Capable Panel

@interface IslandPanel : NSPanel
@end

@implementation IslandPanel
- (BOOL)canBecomeKeyWindow {
    return YES;
}
@end

// MARK: - Dynamic Island View

@interface DynamicIslandView : NSView <NSDraggingDestination, NSTextFieldDelegate>
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, assign) BOOL isDragging;
@property (nonatomic, strong) NSTrackingArea *trackingArea;
@property (nonatomic, strong) NSTimer *pollTimer;

// Live state tracking
@property (nonatomic, copy) NSString *activePeerTarget;
@property (nonatomic, copy) NSString *currentPinCode;
@property (nonatomic, copy) NSString *currentLocalIP;
@property (nonatomic, copy) NSString *latestHandoffURL;
@property (nonatomic, assign) long long latestHandoffTimestamp;
@property (nonatomic, assign) long long resumedHandoffTimestamp;
@property (nonatomic, assign) BOOL isSyncPaused;

// Glass container
@property (nonatomic, strong) NSVisualEffectView *glassView;

// Collapsed Subviews
@property (nonatomic, strong) NSView *collapsedContainer;
@property (nonatomic, strong) NSView *statusDot;
@property (nonatomic, strong) NSTextField *collapsedTitle;
@property (nonatomic, strong) NSTextField *collapsedPinLabel;

// Expanded Subviews
@property (nonatomic, strong) NSView *expandedContainer;

// Header Row
@property (nonatomic, strong) NSImageView *headerIcon;
@property (nonatomic, strong) NSTextField *headerTitle;
@property (nonatomic, strong) NSView *routePill;
@property (nonatomic, strong) NSTextField *routePillLabel;
@property (nonatomic, strong) NSButton *ipBadgeButton;
@property (nonatomic, strong) NSButton *pinPillButton;

// Left Bento Card: Mesh & Peers
@property (nonatomic, strong) NSView *peersCard;
@property (nonatomic, strong) NSView *peerCountPill;
@property (nonatomic, strong) NSTextField *peerCountLabel;
@property (nonatomic, strong) NSView *peerLiveDot;
@property (nonatomic, strong) NSTextField *peerPrimaryLabel;
@property (nonatomic, strong) NSTextField *peerSecondaryLabel;
@property (nonatomic, strong) NSTextField *pairInput;
@property (nonatomic, strong) NSButton *pairButton;
@property (nonatomic, strong) NSTextField *pairStatusLabel;

// Right Bento Card: ~/Mesh Drop Pocket
@property (nonatomic, strong) NSView *meshCard;
@property (nonatomic, strong) NSButton *meshCountButton;
@property (nonatomic, strong) NSView *dropPocket;
@property (nonatomic, strong) NSImageView *dropSymbolView;
@property (nonatomic, strong) NSTextField *dropLabel;
@property (nonatomic, strong) NSButton *sendFileButton;
@property (nonatomic, strong) NSButton *downloadsButton;
@property (nonatomic, strong) NSButton *refreshButton;

// Bottom Bar: Clipboard & Handoff
@property (nonatomic, strong) NSView *bottomCard;
@property (nonatomic, strong) NSImageView *clipIconView;
@property (nonatomic, strong) NSTextField *clipboardPreview;
@property (nonatomic, strong) NSButton *clipCopyButton;
@property (nonatomic, strong) NSButton *toggleSyncButton;
@property (nonatomic, strong) NSImageView *handoffIconView;
@property (nonatomic, strong) NSTextField *handoffLabel;
@property (nonatomic, strong) NSButton *resumeHandoffButton;
@end

@implementation DynamicIslandView

- (instancetype)initWithFrame:(NSRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.wantsLayer = YES;
        self.layer.masksToBounds = NO;
        self.layer.shadowColor = [[NSColor blackColor] CGColor];
        self.layer.shadowOpacity = 0.55f;
        self.layer.shadowRadius = 18.0;
        self.layer.shadowOffset = CGSizeMake(0, -6);

        _currentPinCode = GetPairingCode();
        _currentLocalIP = GetDeviceIPAddress();

        _glassView = [[NSVisualEffectView alloc] initWithFrame:self.bounds];
        _glassView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        _glassView.material = NSVisualEffectMaterialHUDWindow;
        _glassView.blendingMode = NSVisualEffectBlendingModeBehindWindow;
        _glassView.state = NSVisualEffectStateActive;
        _glassView.appearance = [NSAppearance appearanceNamed:NSAppearanceNameVibrantDark];
        _glassView.wantsLayer = YES;
        _glassView.layer.cornerRadius = 16.0;
        _glassView.layer.cornerCurve = kCACornerCurveContinuous;
        _glassView.layer.borderWidth = 0.5;
        _glassView.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.16] CGColor];
        _glassView.layer.masksToBounds = YES;
        [self addSubview:_glassView];

        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
        [self buildUI];
        [self startStatusDotPulse];
        [self pollDaemonState];
        _pollTimer = [NSTimer scheduledTimerWithTimeInterval:2.0
                                                      target:self
                                                    selector:@selector(pollDaemonState)
                                                    userInfo:nil
                                                     repeats:YES];
    }
    return self;
}

- (void)dealloc {
    [_pollTimer invalidate];
    _pollTimer = nil;
}

- (void)startStatusDotPulse {
    [_statusDot.layer removeAnimationForKey:@"pulse"];
    CABasicAnimation *pulse = [CABasicAnimation animationWithKeyPath:@"opacity"];
    pulse.fromValue = @(1.0);
    pulse.toValue = @(0.38);
    pulse.duration = 1.4;
    pulse.autoreverses = YES;
    pulse.repeatCount = HUGE_VALF;
    pulse.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut];
    [_statusDot.layer addAnimation:pulse forKey:@"pulse"];
}

- (void)buildUI {
    NSString *ip = _currentLocalIP ?: GetDeviceIPAddress();
    NSString *pin = _currentPinCode ?: GetPairingCode();
    NSString *formattedPIN = FormatSixDigitPIN(pin);

    // ── COLLAPSED PILL (240 x 32) ─────────────────────────────────
    _collapsedContainer = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, COLLAPSED_WIDTH, COLLAPSED_HEIGHT)];
    _collapsedContainer.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [_glassView addSubview:_collapsedContainer];

    _statusDot = [[NSView alloc] initWithFrame:NSMakeRect(13, 12.5, 7, 7)];
    _statusDot.wantsLayer = YES;
    _statusDot.layer.cornerRadius = 3.5;
    _statusDot.layer.backgroundColor = [[NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:1.0] CGColor];
    [_collapsedContainer addSubview:_statusDot];

    _collapsedTitle = [NSTextField labelWithString:@"Personal Mesh"];
    _collapsedTitle.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightSemibold];
    _collapsedTitle.textColor = [NSColor colorWithWhite:0.96 alpha:1.0];
    _collapsedTitle.frame = NSMakeRect(26, 7.5, 134, 17);
    [_collapsedTitle.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_collapsedContainer addSubview:_collapsedTitle];

    _collapsedPinLabel = [NSTextField labelWithString:formattedPIN];
    _collapsedPinLabel.font = [NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightBold];
    _collapsedPinLabel.textColor = [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0];
    _collapsedPinLabel.alignment = NSTextAlignmentRight;
    _collapsedPinLabel.frame = NSMakeRect(COLLAPSED_WIDTH - 74, 8, 62, 16);
    [_collapsedContainer addSubview:_collapsedPinLabel];

    // ── EXPANDED BENTO GRID (460 x 310) ───────────────────────────
    _expandedContainer = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, EXPANDED_WIDTH, EXPANDED_HEIGHT)];
    _expandedContainer.alphaValue = 0.0;
    [_glassView addSubview:_expandedContainer];

    // 1. Header Row (y = 266..298)
    _headerIcon = MakeSymbolView(NSMakeRect(16, 272, 16, 16),
                                 @"lock.shield.fill",
                                 13.5,
                                 NSFontWeightSemibold,
                                 [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0]);
    [_expandedContainer addSubview:_headerIcon];

    _headerTitle = [NSTextField labelWithString:@"Personal Mesh"];
    _headerTitle.font = [NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];
    _headerTitle.textColor = [NSColor colorWithWhite:0.98 alpha:1.0];
    _headerTitle.frame = NSMakeRect(37, 271, 102, 18);
    [_expandedContainer addSubview:_headerTitle];

    _routePill = [[NSView alloc] initWithFrame:NSMakeRect(142, 271, 62, 18)];
    _routePill.wantsLayer = YES;
    _routePill.layer.cornerRadius = 9.0;
    _routePill.layer.cornerCurve = kCACornerCurveContinuous;
    _routePill.layer.backgroundColor = [[NSColor colorWithWhite:1.0 alpha:0.08] CGColor];
    _routePill.layer.borderWidth = 0.5;
    _routePill.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.12] CGColor];
    [_expandedContainer addSubview:_routePill];

    _routePillLabel = [NSTextField labelWithString:@"Standby"];
    _routePillLabel.font = [NSFont systemFontOfSize:9.5 weight:NSFontWeightBold];
    _routePillLabel.textColor = [NSColor colorWithWhite:0.78 alpha:1.0];
    _routePillLabel.alignment = NSTextAlignmentCenter;
    _routePillLabel.frame = NSMakeRect(4, 2.5, 54, 13);
    [_routePill addSubview:_routePillLabel];

    _ipBadgeButton = MakePillButton(NSMakeRect(228, 269, 128, 22),
                                    ip,
                                    @"network",
                                    10.0,
                                    [NSColor colorWithWhite:1.0 alpha:0.07],
                                    [NSColor colorWithWhite:1.0 alpha:0.12],
                                    [NSColor colorWithWhite:0.85 alpha:1.0],
                                    self,
                                    @selector(copyIpClicked));
    [_expandedContainer addSubview:_ipBadgeButton];

    _pinPillButton = MakePillButton(NSMakeRect(362, 269, 84, 22),
                                    formattedPIN,
                                    @"doc.on.doc",
                                    9.5,
                                    [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.16],
                                    [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:0.38],
                                    [NSColor colorWithRed:0.52 green:0.82 blue:1.0 alpha:1.0],
                                    self,
                                    @selector(copyPinClicked));
    _pinPillButton.font = [NSFont monospacedDigitSystemFontOfSize:10.5 weight:NSFontWeightBold];
    [_expandedContainer addSubview:_pinPillButton];

    // 2. Left Bento Card: Mesh & Peers (x=14, y=92, w=211, h=166)
    _peersCard = MakeBentoCard(NSMakeRect(14, 92, 211, 166), 12.0);
    [_expandedContainer addSubview:_peersCard];

    NSImageView *peersIcon = MakeSymbolView(NSMakeRect(12, 138, 14, 14),
                                            @"network",
                                            11.5,
                                            NSFontWeightSemibold,
                                            [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0]);
    [_peersCard addSubview:peersIcon];

    NSTextField *peersTitle = [NSTextField labelWithString:@"Mesh & Peers"];
    peersTitle.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightSemibold];
    peersTitle.textColor = [NSColor colorWithWhite:0.95 alpha:1.0];
    peersTitle.frame = NSMakeRect(30, 137, 100, 16);
    [_peersCard addSubview:peersTitle];

    _peerCountPill = [[NSView alloc] initWithFrame:NSMakeRect(143, 136, 56, 18)];
    _peerCountPill.wantsLayer = YES;
    _peerCountPill.layer.cornerRadius = 9.0;
    _peerCountPill.layer.cornerCurve = kCACornerCurveContinuous;
    _peerCountPill.layer.backgroundColor = [[NSColor colorWithWhite:1.0 alpha:0.08] CGColor];
    [_peersCard addSubview:_peerCountPill];

    _peerCountLabel = [NSTextField labelWithString:@"0 live"];
    _peerCountLabel.font = [NSFont monospacedDigitSystemFontOfSize:9.5 weight:NSFontWeightSemibold];
    _peerCountLabel.textColor = [NSColor colorWithWhite:0.78 alpha:1.0];
    _peerCountLabel.alignment = NSTextAlignmentCenter;
    _peerCountLabel.frame = NSMakeRect(4, 2.5, 48, 13);
    [_peerCountPill addSubview:_peerCountLabel];

    // Peer status summary box inside Left Card
    NSView *peerInfoBox = [[NSView alloc] initWithFrame:NSMakeRect(12, 74, 187, 52)];
    peerInfoBox.wantsLayer = YES;
    peerInfoBox.layer.cornerRadius = 8.0;
    peerInfoBox.layer.cornerCurve = kCACornerCurveContinuous;
    peerInfoBox.layer.backgroundColor = [[NSColor colorWithWhite:0.0 alpha:0.24] CGColor];
    peerInfoBox.layer.borderWidth = 0.5;
    peerInfoBox.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.07] CGColor];
    [_peersCard addSubview:peerInfoBox];

    _peerLiveDot = [[NSView alloc] initWithFrame:NSMakeRect(10, 32, 6, 6)];
    _peerLiveDot.wantsLayer = YES;
    _peerLiveDot.layer.cornerRadius = 3.0;
    _peerLiveDot.layer.backgroundColor = [[NSColor colorWithWhite:0.5 alpha:1.0] CGColor];
    [peerInfoBox addSubview:_peerLiveDot];

    _peerPrimaryLabel = [NSTextField labelWithString:@"No paired peers"];
    _peerPrimaryLabel.font = [NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
    _peerPrimaryLabel.textColor = [NSColor colorWithWhite:0.88 alpha:1.0];
    _peerPrimaryLabel.frame = NSMakeRect(22, 27, 155, 16);
    [_peerPrimaryLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [peerInfoBox addSubview:_peerPrimaryLabel];

    _peerSecondaryLabel = [NSTextField labelWithString:@"Checking daemon state..."];
    _peerSecondaryLabel.font = [NSFont systemFontOfSize:9.5 weight:NSFontWeightRegular];
    _peerSecondaryLabel.textColor = [NSColor colorWithWhite:0.56 alpha:1.0];
    _peerSecondaryLabel.frame = NSMakeRect(10, 9, 167, 14);
    [_peerSecondaryLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [peerInfoBox addSubview:_peerSecondaryLabel];

    _pairStatusLabel = [NSTextField labelWithString:@""];
    _pairStatusLabel.font = [NSFont systemFontOfSize:9.5 weight:NSFontWeightMedium];
    _pairStatusLabel.textColor = [NSColor colorWithWhite:0.65 alpha:1.0];
    _pairStatusLabel.frame = NSMakeRect(12, 48, 187, 14);
    [_pairStatusLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_peersCard addSubview:_pairStatusLabel];

    // Borderless dark pill input + compact Pair button
    NSView *inputPill = [[NSView alloc] initWithFrame:NSMakeRect(12, 12, 129, 28)];
    inputPill.wantsLayer = YES;
    inputPill.layer.cornerRadius = 8.0;
    inputPill.layer.cornerCurve = kCACornerCurveContinuous;
    inputPill.layer.backgroundColor = [[NSColor colorWithWhite:0.0 alpha:0.38] CGColor];
    inputPill.layer.borderWidth = 0.5;
    inputPill.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.12] CGColor];
    [_peersCard addSubview:inputPill];

    _pairInput = [[NSTextField alloc] initWithFrame:NSMakeRect(8, 5, 113, 18)];
    _pairInput.placeholderString = @"Pair IP or Tailnet host...";
    _pairInput.font = [NSFont systemFontOfSize:10.5 weight:NSFontWeightRegular];
    _pairInput.textColor = [NSColor whiteColor];
    _pairInput.bordered = NO;
    _pairInput.drawsBackground = NO;
    _pairInput.focusRingType = NSFocusRingTypeNone;
    _pairInput.delegate = self;
    _pairInput.target = self;
    _pairInput.action = @selector(pairClicked);
    [inputPill addSubview:_pairInput];

    _pairButton = MakePillButton(NSMakeRect(146, 12, 53, 28),
                                 @"Pair",
                                 @"plus.circle.fill",
                                 10.0,
                                 [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.24],
                                 [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:0.45],
                                 [NSColor whiteColor],
                                 self,
                                 @selector(pairClicked));
    _pairButton.layer.cornerRadius = 8.0;
    [_peersCard addSubview:_pairButton];

    // 3. Right Bento Card: ~/Mesh Drop Pocket (x=235, y=92, w=211, h=166)
    _meshCard = MakeBentoCard(NSMakeRect(235, 92, 211, 166), 12.0);
    [_expandedContainer addSubview:_meshCard];

    NSImageView *meshIcon = MakeSymbolView(NSMakeRect(12, 138, 14, 14),
                                           @"folder.badge.gearshape",
                                           11.5,
                                           NSFontWeightSemibold,
                                           [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0]);
    [_meshCard addSubview:meshIcon];

    NSTextField *meshTitle = [NSTextField labelWithString:@"~/Mesh"];
    meshTitle.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightSemibold];
    meshTitle.textColor = [NSColor colorWithWhite:0.95 alpha:1.0];
    meshTitle.frame = NSMakeRect(30, 137, 74, 16);
    [_meshCard addSubview:meshTitle];

    _meshCountButton = MakePillButton(NSMakeRect(131, 136, 68, 18),
                                      @"0 files",
                                      nil,
                                      0,
                                      [NSColor colorWithWhite:1.0 alpha:0.08],
                                      [NSColor colorWithWhite:1.0 alpha:0.10],
                                      [NSColor colorWithRed:0.45 green:0.78 blue:1.0 alpha:1.0],
                                      self,
                                      @selector(openMeshClicked));
    [_meshCard addSubview:_meshCountButton];

    _dropPocket = [[NSView alloc] initWithFrame:NSMakeRect(12, 48, 187, 78)];
    _dropPocket.wantsLayer = YES;
    _dropPocket.layer.cornerRadius = 10.0;
    _dropPocket.layer.cornerCurve = kCACornerCurveContinuous;
    _dropPocket.layer.backgroundColor = [[NSColor colorWithWhite:0.0 alpha:0.28] CGColor];
    _dropPocket.layer.borderWidth = 1.0;
    _dropPocket.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.12] CGColor];
    [_meshCard addSubview:_dropPocket];

    _dropSymbolView = MakeSymbolView(NSMakeRect(81, 36, 24, 24),
                                     @"tray.and.arrow.down.fill",
                                     18.0,
                                     NSFontWeightMedium,
                                     [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:0.9]);
    [_dropPocket addSubview:_dropSymbolView];

    _dropLabel = [NSTextField labelWithString:@"Drop file to stream to peer"];
    _dropLabel.font = [NSFont systemFontOfSize:10.5 weight:NSFontWeightMedium];
    _dropLabel.textColor = [NSColor colorWithWhite:0.76 alpha:1.0];
    _dropLabel.alignment = NSTextAlignmentCenter;
    _dropLabel.frame = NSMakeRect(8, 12, 171, 16);
    [_dropLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_dropPocket addSubview:_dropLabel];

    _sendFileButton = MakePillButton(NSMakeRect(12, 12, 119, 28),
                                     @"Send File…",
                                     @"arrow.up.doc.fill",
                                     10.5,
                                     [NSColor colorWithWhite:1.0 alpha:0.10],
                                     [NSColor colorWithWhite:1.0 alpha:0.14],
                                     [NSColor whiteColor],
                                     self,
                                     @selector(browseFileClicked));
    _sendFileButton.layer.cornerRadius = 8.0;
    [_meshCard addSubview:_sendFileButton];

    _downloadsButton = MakePillButton(NSMakeRect(137, 12, 28, 28),
                                      @"",
                                      @"folder.fill",
                                      11.0,
                                      [NSColor colorWithWhite:1.0 alpha:0.07],
                                      [NSColor colorWithWhite:1.0 alpha:0.10],
                                      [NSColor colorWithWhite:0.82 alpha:1.0],
                                      self,
                                      @selector(openDownloadsClicked));
    _downloadsButton.layer.cornerRadius = 8.0;
    _downloadsButton.toolTip = @"Open ~/Downloads/Connect";
    [_meshCard addSubview:_downloadsButton];

    _refreshButton = MakePillButton(NSMakeRect(171, 12, 28, 28),
                                    @"",
                                    @"arrow.clockwise",
                                    11.0,
                                    [NSColor colorWithWhite:1.0 alpha:0.07],
                                    [NSColor colorWithWhite:1.0 alpha:0.10],
                                    [NSColor colorWithWhite:0.82 alpha:1.0],
                                    self,
                                    @selector(refreshNodeClicked));
    _refreshButton.layer.cornerRadius = 8.0;
    _refreshButton.toolTip = @"Refresh node state";
    [_meshCard addSubview:_refreshButton];

    // 4. Bottom Bar: Clipboard & Handoff (x=14, y=14, w=432, h=68)
    _bottomCard = MakeBentoCard(NSMakeRect(14, 14, 432, 68), 12.0);
    [_expandedContainer addSubview:_bottomCard];

    // Top row: Clipboard preview + Copy + Sync toggle
    _clipIconView = MakeSymbolView(NSMakeRect(12, 41, 14, 14),
                                   @"doc.on.clipboard",
                                   11.0,
                                   NSFontWeightMedium,
                                   [NSColor colorWithWhite:0.72 alpha:1.0]);
    [_bottomCard addSubview:_clipIconView];

    _clipboardPreview = [NSTextField labelWithString:@"Clipboard ready to sync"];
    _clipboardPreview.font = [NSFont systemFontOfSize:11 weight:NSFontWeightRegular];
    _clipboardPreview.textColor = [NSColor colorWithWhite:0.88 alpha:1.0];
    _clipboardPreview.frame = NSMakeRect(32, 40, 260, 16);
    [_clipboardPreview.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_bottomCard addSubview:_clipboardPreview];

    _clipCopyButton = MakePillButton(NSMakeRect(298, 37, 56, 22),
                                     @"Copy",
                                     nil,
                                     0,
                                     [NSColor colorWithWhite:1.0 alpha:0.08],
                                     [NSColor colorWithWhite:1.0 alpha:0.12],
                                     [NSColor colorWithWhite:0.90 alpha:1.0],
                                     self,
                                     @selector(copyClipClicked));
    [_bottomCard addSubview:_clipCopyButton];

    _toggleSyncButton = MakePillButton(NSMakeRect(360, 37, 60, 22),
                                       @"Sync",
                                       @"pause.fill",
                                       8.5,
                                       [NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:0.16],
                                       [NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:0.35],
                                       [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0],
                                       self,
                                       @selector(toggleSyncClicked));
    [_bottomCard addSubview:_toggleSyncButton];

    // Subtle divider
    NSView *divider = [[NSView alloc] initWithFrame:NSMakeRect(12, 32, 408, 0.5)];
    divider.wantsLayer = YES;
    divider.layer.backgroundColor = [[NSColor colorWithWhite:1.0 alpha:0.08] CGColor];
    [_bottomCard addSubview:divider];

    // Bottom row: Handoff context + Resume pill button
    _handoffIconView = MakeSymbolView(NSMakeRect(12, 10, 14, 14),
                                      @"bolt.fill",
                                      11.0,
                                      NSFontWeightSemibold,
                                      [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:0.85]);
    [_bottomCard addSubview:_handoffIconView];

    _handoffLabel = [NSTextField labelWithString:@"Handoff: Waiting for remote URL…"];
    _handoffLabel.font = [NSFont systemFontOfSize:10.5 weight:NSFontWeightMedium];
    _handoffLabel.textColor = [NSColor colorWithWhite:0.65 alpha:1.0];
    _handoffLabel.frame = NSMakeRect(32, 9, 296, 16);
    [_handoffLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_bottomCard addSubview:_handoffLabel];

    _resumeHandoffButton = MakePillButton(NSMakeRect(336, 6, 84, 22),
                                          @"Resume",
                                          @"safari",
                                          10.5,
                                          [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.24],
                                          [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:0.45],
                                          [NSColor colorWithRed:0.55 green:0.84 blue:1.0 alpha:1.0],
                                          self,
                                          @selector(resumeHandoffClicked));
    _resumeHandoffButton.hidden = YES;
    _resumeHandoffButton.enabled = NO;
    [_bottomCard addSubview:_resumeHandoffButton];
}

// MARK: - Live Daemon State Polling

- (void)pollDaemonState {
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSString *cfgDir = ConnectConfigDir();
        NSDictionary *daemonState = ReadJSONDictionary([cfgDir stringByAppendingPathComponent:@"daemon_state.json"]);
        NSDictionary *knownPeers = ReadJSONDictionary([cfgDir stringByAppendingPathComponent:@"known_peers.json"]);
        NSDictionary *latestHandoffFile = ReadJSONDictionary([cfgDir stringByAppendingPathComponent:@"latest_handoff.json"]);

        NSUInteger localMeshCount = CountMeshFiles();
        NSString *localIP = GetDeviceIPAddress();
        NSString *pinCode = GetPairingCode();

        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyDaemonState:daemonState
                        knownPeers:knownPeers
                     latestHandoff:latestHandoffFile
                    localMeshCount:localMeshCount
                           localIP:localIP
                           pinCode:pinCode];
        });
    });
}

- (void)applyDaemonState:(NSDictionary *)daemonState
              knownPeers:(NSDictionary *)knownPeers
           latestHandoff:(NSDictionary *)latestHandoffFile
          localMeshCount:(NSUInteger)localMeshCount
                 localIP:(NSString *)localIP
                 pinCode:(NSString *)pinCode {
    self.currentLocalIP = localIP;
    self.currentPinCode = pinCode;

    long long now = (long long)[[NSDate date] timeIntervalSince1970];
    BOOL daemonActive = NO;
    NSUInteger meshCount = localMeshCount;
    NSString *activeRoute = nil;
    NSArray *connectedPeers = nil;

    if (daemonState) {
        NSNumber *updatedAt = [daemonState[@"updated_at"] isKindOfClass:[NSNumber class]] ? daemonState[@"updated_at"] : nil;
        if (updatedAt && (now - updatedAt.longLongValue) <= 30) {
            daemonActive = YES;
        }
        if ([daemonState[@"mesh_count"] isKindOfClass:[NSNumber class]]) {
            meshCount = [daemonState[@"mesh_count"] unsignedIntegerValue];
        }
        if ([daemonState[@"active_route"] isKindOfClass:[NSString class]]) {
            activeRoute = daemonState[@"active_route"];
        }
        if ([daemonState[@"connected_peers"] isKindOfClass:[NSArray class]]) {
            connectedPeers = daemonState[@"connected_peers"];
        }
    }

    NSDictionary *peersMap = [knownPeers[@"peers"] isKindOfClass:[NSDictionary class]] ? knownPeers[@"peers"] : nil;
    NSUInteger pairedCount = peersMap.count;

    // Resolve primary peer target for file sending & status display
    NSString *primaryPeerName = nil;
    NSString *primaryPeerRoute = activeRoute;
    NSString *resolvedTarget = nil;

    if (connectedPeers.count > 0 && [connectedPeers.firstObject isKindOfClass:[NSDictionary class]]) {
        NSDictionary *first = connectedPeers.firstObject;
        if ([first[@"name"] isKindOfClass:[NSString class]]) {
            primaryPeerName = first[@"name"];
            resolvedTarget = primaryPeerName;
        }
        if ([first[@"route_type"] isKindOfClass:[NSString class]]) {
            primaryPeerRoute = first[@"route_type"];
        }
        if (!resolvedTarget && [first[@"addr"] isKindOfClass:[NSString class]]) {
            NSString *addr = first[@"addr"];
            NSRange colon = [addr rangeOfString:@":"];
            resolvedTarget = (colon.location != NSNotFound) ? [addr substringToIndex:colon.location] : addr;
        }
    } else if (peersMap.count > 0) {
        for (id key in peersMap) {
            id entryObj = peersMap[key];
            if ([entryObj isKindOfClass:[NSDictionary class]]) {
                NSDictionary *entry = (NSDictionary *)entryObj;
                if ([entry[@"tailscale_ip"] isKindOfClass:[NSString class]]) {
                    resolvedTarget = entry[@"tailscale_ip"];
                    if (!primaryPeerRoute) primaryPeerRoute = @"Tailscale";
                } else if ([entry[@"last_seen_ip"] isKindOfClass:[NSString class]]) {
                    resolvedTarget = entry[@"last_seen_ip"];
                    if (!primaryPeerRoute) primaryPeerRoute = @"LAN";
                } else if ([entry[@"name"] isKindOfClass:[NSString class]]) {
                    resolvedTarget = entry[@"name"];
                }
                if ([entry[@"name"] isKindOfClass:[NSString class]]) {
                    primaryPeerName = entry[@"name"];
                }
                break;
            }
        }
    }
    self.activePeerTarget = resolvedTarget;

    // Resolve latest handoff (pick whichever of daemon_state.latest_handoff or latest_handoff.json is newer)
    NSDictionary *daemonHandoff = [daemonState[@"latest_handoff"] isKindOfClass:[NSDictionary class]] ? daemonState[@"latest_handoff"] : nil;
    NSDictionary *handoff = latestHandoffFile;
    if (daemonHandoff) {
        long long daemonTs = [daemonHandoff[@"timestamp"] isKindOfClass:[NSNumber class]] ? [daemonHandoff[@"timestamp"] longLongValue] : 0;
        long long fileTs = [latestHandoffFile[@"timestamp"] isKindOfClass:[NSNumber class]] ? [latestHandoffFile[@"timestamp"] longLongValue] : 0;
        if (!handoff || daemonTs >= fileTs) {
            handoff = daemonHandoff;
        }
    }

    NSString *handoffURL = nil;
    NSString *handoffApp = nil;
    NSString *handoffTitle = nil;
    long long handoffTs = 0;
    if (handoff) {
        if ([handoff[@"url"] isKindOfClass:[NSString class]]) {
            NSString *u = handoff[@"url"];
            if ([u hasPrefix:@"http://"] || [u hasPrefix:@"https://"]) {
                handoffURL = u;
            }
        }
        if ([handoff[@"app_name"] isKindOfClass:[NSString class]]) {
            handoffApp = handoff[@"app_name"];
        }
        if ([handoff[@"title"] isKindOfClass:[NSString class]]) {
            handoffTitle = handoff[@"title"];
        }
        if ([handoff[@"timestamp"] isKindOfClass:[NSNumber class]]) {
            handoffTs = [handoff[@"timestamp"] longLongValue];
        }
    }
    self.latestHandoffURL = handoffURL;
    self.latestHandoffTimestamp = handoffTs;
    BOOL hasUnresumedHandoff = (handoffURL.length > 0 && handoffTs > self.resumedHandoffTimestamp);

    // Header route pill + IP + PIN
    if (connectedPeers.count > 0) {
        NSString *routeText = primaryPeerRoute.length > 0 ? primaryPeerRoute : @"LAN";
        BOOL isTS = [routeText isEqualToString:@"Tailscale"];
        self.routePillLabel.stringValue = routeText;
        self.routePillLabel.textColor = isTS
            ? [NSColor colorWithRed:0.48 green:0.78 blue:1.0 alpha:1.0]
            : [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0];
        self.routePill.layer.backgroundColor = isTS
            ? [[NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.16] CGColor]
            : [[NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:0.16] CGColor];
        self.routePill.layer.borderColor = isTS
            ? [[NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:0.35] CGColor]
            : [[NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:0.35] CGColor];
    } else if (daemonActive) {
        self.routePillLabel.stringValue = @"Standby";
        self.routePillLabel.textColor = [NSColor colorWithRed:0.98 green:0.80 blue:0.28 alpha:1.0];
        self.routePill.layer.backgroundColor = [[NSColor colorWithRed:0.98 green:0.80 blue:0.28 alpha:0.14] CGColor];
        self.routePill.layer.borderColor = [[NSColor colorWithRed:0.98 green:0.80 blue:0.28 alpha:0.32] CGColor];
    } else {
        self.routePillLabel.stringValue = @"Offline";
        self.routePillLabel.textColor = [NSColor colorWithWhite:0.65 alpha:1.0];
        self.routePill.layer.backgroundColor = [[NSColor colorWithWhite:1.0 alpha:0.07] CGColor];
        self.routePill.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.12] CGColor];
    }

    SetPillButtonTitle(self.ipBadgeButton, localIP, @"network", 10.0, [NSColor colorWithWhite:0.86 alpha:1.0]);
    SetPillButtonTitle(self.pinPillButton,
                       FormatSixDigitPIN(pinCode),
                       @"doc.on.doc",
                       9.5,
                       [NSColor colorWithRed:0.52 green:0.82 blue:1.0 alpha:1.0]);

    // Left Card: Mesh & Peers
    self.peerCountLabel.stringValue = [NSString stringWithFormat:@"%lu live", (unsigned long)connectedPeers.count];
    if (connectedPeers.count > 0) {
        NSString *routeBadge = primaryPeerRoute.length > 0 ? primaryPeerRoute : @"LAN";
        NSString *peerDesc = primaryPeerName.length > 0 ? primaryPeerName : @"Peer";
        self.peerPrimaryLabel.stringValue = (connectedPeers.count == 1)
            ? peerDesc
            : [NSString stringWithFormat:@"%@ (+%lu)", peerDesc, (unsigned long)(connectedPeers.count - 1)];
        self.peerSecondaryLabel.stringValue = [NSString stringWithFormat:@"%@ route • %lu paired", routeBadge, (unsigned long)pairedCount];
        BOOL isTS = [routeBadge isEqualToString:@"Tailscale"];
        self.peerLiveDot.layer.backgroundColor = isTS
            ? [[NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0] CGColor]
            : [[NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:1.0] CGColor];
    } else if (pairedCount > 0) {
        self.peerPrimaryLabel.stringValue = [NSString stringWithFormat:@"%lu paired (idle)", (unsigned long)pairedCount];
        self.peerSecondaryLabel.stringValue = daemonActive ? @"Daemon listening on :53717" : @"Daemon offline";
        self.peerLiveDot.layer.backgroundColor = [[NSColor systemYellowColor] CGColor];
    } else {
        self.peerPrimaryLabel.stringValue = @"No paired peers";
        self.peerSecondaryLabel.stringValue = daemonActive ? @"Ready on port 53717" : @"Daemon offline";
        self.peerLiveDot.layer.backgroundColor = [[NSColor colorWithWhite:0.48 alpha:1.0] CGColor];
    }

    // Right Card: ~/Mesh file count
    NSString *countStr = (meshCount == 1)
        ? @"1 file"
        : [NSString stringWithFormat:@"%lu files", (unsigned long)meshCount];
    SetPillButtonTitle(self.meshCountButton, countStr, nil, 0, [NSColor colorWithRed:0.45 green:0.78 blue:1.0 alpha:1.0]);

    // Bottom Bar: Handoff
    if (handoffURL.length > 0) {
        NSString *appPart = handoffApp.length > 0 ? handoffApp : @"Handoff";
        NSString *titlePart = handoffTitle.length > 0 ? handoffTitle : handoffURL;
        self.handoffLabel.stringValue = [NSString stringWithFormat:@"%@: %@", appPart, titlePart];
        self.handoffLabel.textColor = [NSColor colorWithWhite:0.95 alpha:1.0];
        self.handoffLabel.frame = NSMakeRect(32, 9, 296, 16);
        self.resumeHandoffButton.hidden = NO;
        self.resumeHandoffButton.enabled = YES;
        if (@available(macOS 10.14, *)) {
            self.handoffIconView.contentTintColor = [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0];
        }
    } else {
        self.handoffLabel.stringValue = @"Handoff: Waiting for remote URL…";
        self.handoffLabel.textColor = [NSColor colorWithWhite:0.58 alpha:1.0];
        self.handoffLabel.frame = NSMakeRect(32, 9, 386, 16);
        self.resumeHandoffButton.hidden = YES;
        self.resumeHandoffButton.enabled = NO;
        if (@available(macOS 10.14, *)) {
            self.handoffIconView.contentTintColor = [NSColor colorWithWhite:0.55 alpha:1.0];
        }
    }

    // Collapsed Pill
    if (hasUnresumedHandoff) {
        self.statusDot.layer.backgroundColor = [[NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0] CGColor];
        self.collapsedTitle.stringValue = @"Handoff Ready";
    } else {
        if (daemonActive && connectedPeers.count > 0) {
            self.statusDot.layer.backgroundColor = [[NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:1.0] CGColor];
        } else if (daemonActive) {
            self.statusDot.layer.backgroundColor = [[NSColor systemYellowColor] CGColor];
        } else {
            self.statusDot.layer.backgroundColor = [[NSColor systemOrangeColor] CGColor];
        }
        if (connectedPeers.count > 0) {
            NSString *shortRoute = [primaryPeerRoute isEqualToString:@"Tailscale"] ? @"Tailscale" : @"LAN";
            NSString *name = primaryPeerName.length > 0 ? primaryPeerName : @"Personal Mesh";
            self.collapsedTitle.stringValue = [NSString stringWithFormat:@"%@ · %@", name, shortRoute];
        } else {
            self.collapsedTitle.stringValue = @"Personal Mesh";
        }
    }
    self.collapsedPinLabel.stringValue = FormatSixDigitPIN(pinCode);
}

// MARK: - Actions

- (void)copyIpClicked {
    NSString *ip = self.currentLocalIP.length > 0 ? self.currentLocalIP : GetDeviceIPAddress();
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    [pb setString:ip forType:NSPasteboardTypeString];

    SetPillButtonTitle(self.ipBadgeButton, @"Copied", @"checkmark", 10.0, [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0]);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *current = self.currentLocalIP.length > 0 ? self.currentLocalIP : GetDeviceIPAddress();
        SetPillButtonTitle(self.ipBadgeButton, current, @"network", 10.0, [NSColor colorWithWhite:0.86 alpha:1.0]);
    });
}

- (void)copyPinClicked {
    NSString *pin = self.currentPinCode.length > 0 ? self.currentPinCode : GetPairingCode();
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    [pb setString:pin forType:NSPasteboardTypeString];

    SetPillButtonTitle(self.pinPillButton, @"Copied", @"checkmark", 9.5, [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0]);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *current = self.currentPinCode.length > 0 ? self.currentPinCode : GetPairingCode();
        SetPillButtonTitle(self.pinPillButton,
                           FormatSixDigitPIN(current),
                           @"doc.on.doc",
                           9.5,
                           [NSColor colorWithRed:0.52 green:0.82 blue:1.0 alpha:1.0]);
    });
}

- (void)pairClicked {
    NSString *target = [_pairInput.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (target.length == 0) {
        _pairStatusLabel.textColor = [NSColor systemOrangeColor];
        _pairStatusLabel.stringValue = @"Enter an IP or Tailnet host";
        return;
    }

    _pairStatusLabel.textColor = [NSColor colorWithRed:0.45 green:0.78 blue:1.0 alpha:1.0];
    _pairStatusLabel.stringValue = [NSString stringWithFormat:@"Pairing with %@…", target];

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSString *binaryPath = ResolveConnectBinaryPath();
        if (!binaryPath) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.pairStatusLabel.textColor = [NSColor systemRedColor];
                self.pairStatusLabel.stringValue = @"'connect' binary not found";
            });
            return;
        }

        NSTask *task = [[NSTask alloc] init];
        task.executableURL = [NSURL fileURLWithPath:binaryPath];
        task.arguments = @[@"pair", target];

        NSError *launchErr = nil;
        if ([task launchAndReturnError:&launchErr]) {
            [task waitUntilExit];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (task.terminationStatus == 0) {
                    self.pairStatusLabel.textColor = [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0];
                    self.pairStatusLabel.stringValue = [NSString stringWithFormat:@"Paired with %@", target];
                    self.pairInput.stringValue = @"";
                    [self pollDaemonState];
                } else {
                    self.pairStatusLabel.textColor = [NSColor systemRedColor];
                    self.pairStatusLabel.stringValue = [NSString stringWithFormat:@"Pairing failed for %@", target];
                }
            });
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.pairStatusLabel.textColor = [NSColor systemRedColor];
                self.pairStatusLabel.stringValue = @"Failed to execute connect binary";
            });
        }
    });
}

- (void)browseFileClicked {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = NO;

    if ([panel runModal] == NSModalResponseOK) {
        NSURL *url = panel.URLs.firstObject;
        if (url) {
            [self sendFileAtPath:url.path];
        }
    }
}

- (void)copyClipClicked {
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    NSString *text = [pb stringForType:NSPasteboardTypeString];
    if (text.length > 0) {
        _clipboardPreview.stringValue = text;
        SetPillButtonTitle(self.clipCopyButton, @"Copied", @"checkmark", 9.0, [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0]);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            SetPillButtonTitle(self.clipCopyButton, @"Copy", nil, 0, [NSColor colorWithWhite:0.90 alpha:1.0]);
        });
    }
}

- (void)toggleSyncClicked {
    _isSyncPaused = !_isSyncPaused;
    if (_isSyncPaused) {
        self.toggleSyncButton.layer.backgroundColor = [[NSColor colorWithRed:1.0 green:0.62 blue:0.20 alpha:0.16] CGColor];
        self.toggleSyncButton.layer.borderColor = [[NSColor colorWithRed:1.0 green:0.62 blue:0.20 alpha:0.35] CGColor];
        SetPillButtonTitle(self.toggleSyncButton, @"Paused", @"play.fill", 8.5, [NSColor colorWithRed:1.0 green:0.74 blue:0.36 alpha:1.0]);
        _clipboardPreview.stringValue = @"Clipboard sync paused";
        _clipboardPreview.textColor = [NSColor colorWithWhite:0.55 alpha:1.0];
    } else {
        self.toggleSyncButton.layer.backgroundColor = [[NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:0.16] CGColor];
        self.toggleSyncButton.layer.borderColor = [[NSColor colorWithRed:0.19 green:0.84 blue:0.42 alpha:0.35] CGColor];
        SetPillButtonTitle(self.toggleSyncButton, @"Sync", @"pause.fill", 8.5, [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0]);
        _clipboardPreview.textColor = [NSColor colorWithWhite:0.88 alpha:1.0];
        [self refreshClipboardPreview];
    }
}

- (void)resumeHandoffClicked {
    if (self.latestHandoffURL.length == 0) {
        return;
    }
    NSURL *url = [NSURL URLWithString:self.latestHandoffURL];
    if (url) {
        [[NSWorkspace sharedWorkspace] openURL:url];
        self.resumedHandoffTimestamp = self.latestHandoffTimestamp;
        SetPillButtonTitle(self.resumeHandoffButton, @"Opened", @"checkmark", 10.0, [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0]);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            SetPillButtonTitle(self.resumeHandoffButton, @"Resume", @"safari", 10.5, [NSColor colorWithRed:0.55 green:0.84 blue:1.0 alpha:1.0]);
            [self pollDaemonState];
        });
    }
}

- (void)openDownloadsClicked {
    NSString *path = [@"~/Downloads/Connect" stringByExpandingTildeInPath];
    [[NSFileManager defaultManager] createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:path]];
}

- (void)openMeshClicked {
    NSString *path = ConnectMeshDir();
    [[NSFileManager defaultManager] createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:path]];
}

- (void)refreshNodeClicked {
    [self pollDaemonState];
}

- (void)refreshClipboardPreview {
    if (_isSyncPaused) return;
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    NSString *text = [pb stringForType:NSPasteboardTypeString];
    if (text && text.length > 0) {
        _clipboardPreview.stringValue = text;
    } else {
        _clipboardPreview.stringValue = @"Clipboard ready to sync";
    }
}

// MARK: - Hover, Spring Morphing & Notch Geometry

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea) [self removeTrackingArea:_trackingArea];
    _trackingArea = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                 options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways)
                                                   owner:self
                                                userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)setExpanded:(BOOL)expanded animate:(BOOL)animate {
    if (_isExpanded == expanded) return;
    _isExpanded = expanded;

    if (expanded) {
        [self refreshClipboardPreview];
        [self pollDaemonState];
    }

    NSScreen *screen = self.window.screen ?: [NSScreen mainScreen];
    CGFloat width = expanded ? EXPANDED_WIDTH : COLLAPSED_WIDTH;
    CGFloat height = expanded ? EXPANDED_HEIGHT : COLLAPSED_HEIGHT;

    // Notch avoidance: place strictly below safeAreaInsets.top
    CGFloat topSafe = 0.0;
    if (@available(macOS 12.0, *)) {
        topSafe = screen.safeAreaInsets.top;
    }
    if (topSafe == 0.0) {
        topSafe = 24.0;
    }

    CGFloat x = screen.frame.origin.x + (screen.frame.size.width - width) / 2.0;
    CGFloat y = screen.frame.origin.y + screen.frame.size.height - topSafe - height - 4.0;
    NSRect targetFrame = NSMakeRect(x, y, width, height);
    CGFloat targetRadius = expanded ? 22.0 : 16.0;

    if (animate) {
        // Spring-driven corner radius & subtle scale morph on glass layer
        CASpringAnimation *radiusSpring = [CASpringAnimation animationWithKeyPath:@"cornerRadius"];
        radiusSpring.fromValue = @(self.glassView.layer.cornerRadius);
        radiusSpring.toValue = @(targetRadius);
        radiusSpring.mass = 1.0;
        radiusSpring.stiffness = 280.0;
        radiusSpring.damping = 24.0;
        radiusSpring.initialVelocity = 0.0;
        radiusSpring.duration = radiusSpring.settlingDuration;
        self.glassView.layer.cornerRadius = targetRadius;
        [self.glassView.layer addAnimation:radiusSpring forKey:@"cornerRadiusSpring"];

        CASpringAnimation *scaleSpring = [CASpringAnimation animationWithKeyPath:@"transform.scale"];
        scaleSpring.fromValue = @(expanded ? 0.96 : 1.02);
        scaleSpring.toValue = @(1.0);
        scaleSpring.mass = 0.9;
        scaleSpring.stiffness = 300.0;
        scaleSpring.damping = 22.0;
        scaleSpring.duration = scaleSpring.settlingDuration;
        [self.glassView.layer addAnimation:scaleSpring forKey:@"scaleSpring"];

        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *context) {
            context.duration = 0.30;
            context.timingFunction = [CAMediaTimingFunction functionWithControlPoints:0.22f :1.0f :0.36f :1.0f];
            [self.window.animator setFrame:targetFrame display:YES];
            self.expandedContainer.animator.alphaValue = expanded ? 1.0 : 0.0;
            self.collapsedContainer.animator.alphaValue = expanded ? 0.0 : 1.0;
        } completionHandler:^{
            [self.window invalidateShadow];
        }];
    } else {
        [self.window setFrame:targetFrame display:YES];
        self.glassView.layer.cornerRadius = targetRadius;
        self.expandedContainer.alphaValue = expanded ? 1.0 : 0.0;
        self.collapsedContainer.alphaValue = expanded ? 0.0 : 1.0;
        [self.window invalidateShadow];
    }
}

- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(collapseDelayed) object:nil];
    [self setExpanded:YES animate:YES];
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    [self performSelector:@selector(collapseDelayed) withObject:nil afterDelay:0.35];
}

- (void)collapseDelayed {
    if (!_isDragging) {
        [self setExpanded:NO animate:YES];
    }
}

// MARK: - Drag and Drop

- (void)setDropPocketHighlighted:(BOOL)highlighted {
    if (highlighted) {
        _dropPocket.layer.borderColor = [[NSColor colorWithRed:0.20 green:0.72 blue:1.0 alpha:0.95] CGColor];
        _dropPocket.layer.borderWidth = 1.5;
        _dropPocket.layer.backgroundColor = [[NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.16] CGColor];
        _dropPocket.layer.shadowColor = [[NSColor colorWithRed:0.20 green:0.72 blue:1.0 alpha:1.0] CGColor];
        _dropPocket.layer.shadowOpacity = 0.55f;
        _dropPocket.layer.shadowRadius = 8.0;
        _dropPocket.layer.shadowOffset = CGSizeZero;
        _dropLabel.textColor = [NSColor colorWithRed:0.55 green:0.86 blue:1.0 alpha:1.0];
        if (@available(macOS 10.14, *)) {
            _dropSymbolView.contentTintColor = [NSColor colorWithRed:0.45 green:0.82 blue:1.0 alpha:1.0];
        }
    } else {
        _dropPocket.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.12] CGColor];
        _dropPocket.layer.borderWidth = 1.0;
        _dropPocket.layer.backgroundColor = [[NSColor colorWithWhite:0.0 alpha:0.28] CGColor];
        _dropPocket.layer.shadowOpacity = 0.0f;
        _dropLabel.textColor = [NSColor colorWithWhite:0.76 alpha:1.0];
        if (@available(macOS 10.14, *)) {
            _dropSymbolView.contentTintColor = [NSColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:0.9];
        }
    }
}

- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    (void)sender;
    _isDragging = YES;
    [self setDropPocketHighlighted:YES];
    _dropLabel.stringValue = @"Release to stream file";
    [self setExpanded:YES animate:YES];
    return NSDragOperationCopy;
}

- (void)draggingExited:(id<NSDraggingInfo>)sender {
    (void)sender;
    _isDragging = NO;
    [self setDropPocketHighlighted:NO];
    _dropLabel.stringValue = @"Drop file to stream to peer";
    [self performSelector:@selector(collapseDelayed) withObject:nil afterDelay:0.3];
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    _isDragging = NO;
    [self setDropPocketHighlighted:NO];
    NSPasteboard *pboard = [sender draggingPasteboard];
    if ([[pboard types] containsObject:NSPasteboardTypeFileURL]) {
        NSURL *url = [NSURL URLFromPasteboard:pboard];
        if (url) {
            [self sendFileAtPath:url.path];
            return YES;
        }
    }
    return NO;
}

- (void)sendFileAtPath:(NSString *)path {
    NSString *target = self.activePeerTarget;
    if (target.length == 0) {
        _dropLabel.textColor = [NSColor systemOrangeColor];
        _dropLabel.stringValue = @"No paired peer available";
        return;
    }

    _dropLabel.textColor = [NSColor colorWithRed:0.55 green:0.86 blue:1.0 alpha:1.0];
    _dropLabel.stringValue = [NSString stringWithFormat:@"Sending %@…", path.lastPathComponent];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSString *binaryPath = ResolveConnectBinaryPath();
        if (!binaryPath) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.dropLabel.textColor = [NSColor systemRedColor];
                self.dropLabel.stringValue = @"'connect' binary not found";
            });
            return;
        }

        NSTask *task = [[NSTask alloc] init];
        task.executableURL = [NSURL fileURLWithPath:binaryPath];
        task.arguments = @[@"send", path, target];

        NSError *launchErr = nil;
        if ([task launchAndReturnError:&launchErr]) {
            [task waitUntilExit];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (task.terminationStatus == 0) {
                    self.dropLabel.textColor = [NSColor colorWithRed:0.35 green:0.90 blue:0.55 alpha:1.0];
                    self.dropLabel.stringValue = @"Sent successfully";
                } else {
                    self.dropLabel.textColor = [NSColor systemRedColor];
                    self.dropLabel.stringValue = @"Send failed (peer unreachable)";
                }
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    self.dropLabel.textColor = [NSColor colorWithWhite:0.76 alpha:1.0];
                    self.dropLabel.stringValue = @"Drop file to stream to peer";
                    [self setExpanded:NO animate:YES];
                });
            });
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.dropLabel.textColor = [NSColor systemRedColor];
                self.dropLabel.stringValue = @"Failed to launch connect binary";
            });
        }
    });
}

@end

// MARK: - App Delegate

@interface IslandAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) IslandPanel *panel;
@end

@implementation IslandAppDelegate

- (void)applicationDidFinishLaunching:(NSNotification *)aNotification {
    (void)aNotification;
    NSScreen *screen = [NSScreen mainScreen];

    CGFloat topSafe = 0.0;
    if (@available(macOS 12.0, *)) {
        topSafe = screen.safeAreaInsets.top;
    }
    if (topSafe == 0.0) {
        topSafe = 24.0;
    }

    CGFloat x = screen.frame.origin.x + (screen.frame.size.width - COLLAPSED_WIDTH) / 2.0;
    CGFloat y = screen.frame.origin.y + screen.frame.size.height - topSafe - COLLAPSED_HEIGHT - 4.0;

    NSRect initialRect = NSMakeRect(x, y, COLLAPSED_WIDTH, COLLAPSED_HEIGHT);

    _panel = [[IslandPanel alloc] initWithContentRect:initialRect
                                            styleMask:(NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel)
                                              backing:NSBackingStoreBuffered
                                                defer:NO];

    _panel.becomesKeyOnlyIfNeeded = YES;
    _panel.level = NSStatusWindowLevel;
    _panel.collectionBehavior = (NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary);
    _panel.opaque = NO;
    _panel.backgroundColor = [NSColor clearColor];
    _panel.hasShadow = YES;

    DynamicIslandView *view = [[DynamicIslandView alloc] initWithFrame:NSMakeRect(0, 0, COLLAPSED_WIDTH, COLLAPSED_HEIGHT)];
    _panel.contentView = view;
    [_panel orderFrontRegardless];

    NSLog(@"Connect Dynamic Island active (pure AppKit + QuartzCore)");
}

@end

int main(int argc, const char * argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        IslandAppDelegate *delegate = [[IslandAppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
