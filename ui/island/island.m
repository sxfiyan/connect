#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <ifaddrs.h>
#import <arpa/inet.h>

static const CGFloat COLLAPSED_WIDTH = 270.0;
static const CGFloat COLLAPSED_HEIGHT = 34.0;
static const CGFloat EXPANDED_WIDTH = 450.0;
static const CGFloat EXPANDED_HEIGHT = 330.0;

// Get local or Tailscale IP
static NSString *GetDeviceIPAddress() {
    NSString *address = @"127.0.0.1";
    NSString *lanAddress = nil;
    struct ifaddrs *interfaces = NULL;
    struct ifaddrs *temp_addr = NULL;

    if (getifaddrs(&interfaces) == 0) {
        temp_addr = interfaces;
        while (temp_addr != NULL) {
            if (temp_addr->ifa_addr->sa_family == AF_INET) {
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
static NSString *GetPairingCode() {
    NSString *home = NSHomeDirectory();
    NSString *derPath = [home stringByAppendingPathComponent:@"Library/Application Support/connect/identity.der"];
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

@interface DynamicIslandView : NSView <NSDraggingDestination, NSTextFieldDelegate>
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, assign) BOOL isDragging;
@property (nonatomic, strong) NSTrackingArea *trackingArea;

// Collapsed Subviews
@property (nonatomic, strong) NSView *collapsedContainer;
@property (nonatomic, strong) NSView *statusDot;
@property (nonatomic, strong) NSTextField *collapsedTitle;
@property (nonatomic, strong) NSTextField *collapsedCodePill;

// Expanded Subviews
@property (nonatomic, strong) NSView *expandedContainer;
@property (nonatomic, strong) NSTextField *ipLabel;
@property (nonatomic, strong) NSButton *ipCopyButton;
@property (nonatomic, strong) NSTextField *codeDisplay;

// Interactive Pairing
@property (nonatomic, strong) NSTextField *pairInput;
@property (nonatomic, strong) NSButton *pairButton;
@property (nonatomic, strong) NSTextField *pairStatusLabel;

// File Transfer
@property (nonatomic, strong) NSBox *dropZone;
@property (nonatomic, strong) NSTextField *dropLabel;
@property (nonatomic, strong) NSButton *browseFileButton;

// Clipboard Controls
@property (nonatomic, strong) NSTextField *clipboardPreview;
@property (nonatomic, strong) NSButton *clipCopyButton;
@property (nonatomic, strong) NSButton *toggleSyncButton;
@property (nonatomic, assign) BOOL isSyncPaused;
@end

@implementation DynamicIslandView

- (instancetype)initWithFrame:(NSRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.wantsLayer = YES;
        self.layer.backgroundColor = [[NSColor colorWithRed:0.04 green:0.04 blue:0.04 alpha:0.98] CGColor];
        self.layer.cornerRadius = 17.0;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = 0.5;
        self.layer.borderColor = [[NSColor colorWithWhite:1.0 alpha:0.22] CGColor];
        self.layer.masksToBounds = YES;

        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
        [self buildUI];
    }
    return self;
}

- (void)buildUI {
    NSString *ip = GetDeviceIPAddress();
    NSString *code = GetPairingCode();

    // ── COLLAPSED CONTAINER (Hangs neatly below physical notch) ──
    _collapsedContainer = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, COLLAPSED_WIDTH, COLLAPSED_HEIGHT)];
    [self addSubview:_collapsedContainer];

    _statusDot = [[NSView alloc] initWithFrame:NSMakeRect(14, 13, 8, 8)];
    _statusDot.wantsLayer = YES;
    _statusDot.layer.cornerRadius = 4.0;
    _statusDot.layer.backgroundColor = [[NSColor colorWithRed:0.19 green:0.82 blue:0.35 alpha:1.0] CGColor];
    [_collapsedContainer addSubview:_statusDot];

    _collapsedTitle = [NSTextField labelWithString:[NSString stringWithFormat:@"%@:53717", ip]];
    _collapsedTitle.font = [NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightBold];
    _collapsedTitle.textColor = [NSColor whiteColor];
    _collapsedTitle.frame = NSMakeRect(28, 7, 150, 20);
    [_collapsedContainer addSubview:_collapsedTitle];

    _collapsedCodePill = [NSTextField labelWithString:[NSString stringWithFormat:@"PIN %@", code]];
    _collapsedCodePill.font = [NSFont monospacedDigitSystemFontOfSize:10 weight:NSFontWeightHeavy];
    _collapsedCodePill.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _collapsedCodePill.alignment = NSTextAlignmentRight;
    _collapsedCodePill.frame = NSMakeRect(COLLAPSED_WIDTH - 82, 7, 72, 20);
    [_collapsedContainer addSubview:_collapsedCodePill];

    // ── EXPANDED CONTAINER (All features accessible) ──────────────
    _expandedContainer = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, EXPANDED_WIDTH, EXPANDED_HEIGHT)];
    _expandedContainer.alphaValue = 0.0;
    [self addSubview:_expandedContainer];

    // 1. Top Bar: Header & IP
    NSTextField *header = [NSTextField labelWithString:@"🔗 CONNECT MESH • LOCAL NODE"];
    header.font = [NSFont systemFontOfSize:10 weight:NSFontWeightBold];
    header.textColor = [NSColor colorWithWhite:0.55 alpha:1.0];
    header.frame = NSMakeRect(16, EXPANDED_HEIGHT - 22, 240, 14);
    [_expandedContainer addSubview:header];

    _ipLabel = [NSTextField labelWithString:[NSString stringWithFormat:@"IP: %@:53717", ip]];
    _ipLabel.font = [NSFont monospacedDigitSystemFontOfSize:13 weight:NSFontWeightBold];
    _ipLabel.textColor = [NSColor whiteColor];
    _ipLabel.frame = NSMakeRect(16, EXPANDED_HEIGHT - 44, 280, 18);
    [_expandedContainer addSubview:_ipLabel];

    _ipCopyButton = [NSButton buttonWithTitle:@"Copy IP" target:self action:@selector(copyIpClicked)];
    _ipCopyButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    _ipCopyButton.bezelStyle = NSBezelStyleInline;
    _ipCopyButton.frame = NSMakeRect(EXPANDED_WIDTH - 76, EXPANDED_HEIGHT - 42, 60, 20);
    [_expandedContainer addSubview:_ipCopyButton];

    // 2. Big Apple-Style 6-Digit PIN Box
    NSBox *codeCard = [[NSBox alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 100, EXPANDED_WIDTH - 28, 50)];
    codeCard.boxType = NSBoxCustom;
    codeCard.fillColor = [NSColor colorWithWhite:1.0 alpha:0.07];
    codeCard.borderColor = [NSColor colorWithWhite:1.0 alpha:0.12];
    codeCard.borderWidth = 0.5;
    codeCard.cornerRadius = 10.0;
    [_expandedContainer addSubview:codeCard];

    NSString *fCode = [NSString stringWithFormat:@"%@ %@ %@   •   %@ %@ %@",
                       [code substringWithRange:NSMakeRange(0, 1)],
                       [code substringWithRange:NSMakeRange(1, 1)],
                       [code substringWithRange:NSMakeRange(2, 1)],
                       [code substringWithRange:NSMakeRange(3, 1)],
                       [code substringWithRange:NSMakeRange(4, 1)],
                       [code substringWithRange:NSMakeRange(5, 1)]];

    _codeDisplay = [NSTextField labelWithString:fCode];
    _codeDisplay.font = [NSFont monospacedDigitSystemFontOfSize:18 weight:NSFontWeightBlack];
    _codeDisplay.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _codeDisplay.alignment = NSTextAlignmentCenter;
    _codeDisplay.frame = NSMakeRect(14, EXPANDED_HEIGHT - 82, EXPANDED_WIDTH - 28, 24);
    [_expandedContainer addSubview:_codeDisplay];

    NSTextField *pinSub = [NSTextField labelWithString:@"PAIRING PIN • Type this on remote device to verify"];
    pinSub.font = [NSFont systemFontOfSize:9 weight:NSFontWeightMedium];
    pinSub.textColor = [NSColor colorWithWhite:0.5 alpha:1.0];
    pinSub.alignment = NSTextAlignmentCenter;
    pinSub.frame = NSMakeRect(14, EXPANDED_HEIGHT - 97, EXPANDED_WIDTH - 28, 14);
    [_expandedContainer addSubview:pinSub];

    // 3. Interactive Remote Device Pairing Section
    NSTextField *pairHeader = [NSTextField labelWithString:@"PAIR A REMOTE MACHINE (KALI):"];
    pairHeader.font = [NSFont systemFontOfSize:10 weight:NSFontWeightBold];
    pairHeader.textColor = [NSColor colorWithWhite:0.55 alpha:1.0];
    pairHeader.frame = NSMakeRect(16, EXPANDED_HEIGHT - 120, 220, 14);
    [_expandedContainer addSubview:pairHeader];

    _pairInput = [[NSTextField alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 146, EXPANDED_WIDTH - 96, 22)];
    _pairInput.placeholderString = @"e.g. 100.64.0.2 or 192.168.1.50";
    _pairInput.font = [NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightRegular];
    _pairInput.textColor = [NSColor whiteColor];
    _pairInput.backgroundColor = [NSColor colorWithWhite:1.0 alpha:0.1];
    _pairInput.bordered = YES;
    _pairInput.focusRingType = NSFocusRingTypeNone;
    [_expandedContainer addSubview:_pairInput];

    _pairButton = [NSButton buttonWithTitle:@"Pair" target:self action:@selector(pairClicked)];
    _pairButton.font = [NSFont systemFontOfSize:11 weight:NSFontWeightBold];
    _pairButton.bezelStyle = NSBezelStyleInline;
    _pairButton.frame = NSMakeRect(EXPANDED_WIDTH - 76, EXPANDED_HEIGHT - 146, 60, 22);
    [_expandedContainer addSubview:_pairButton];

    _pairStatusLabel = [NSTextField labelWithString:@""];
    _pairStatusLabel.font = [NSFont systemFontOfSize:9 weight:NSFontWeightMedium];
    _pairStatusLabel.textColor = [NSColor systemGreenColor];
    _pairStatusLabel.frame = NSMakeRect(16, EXPANDED_HEIGHT - 162, EXPANDED_WIDTH - 32, 14);
    [_expandedContainer addSubview:_pairStatusLabel];

    // 4. File Drop & Browse Section
    _dropZone = [[NSBox alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 222, EXPANDED_WIDTH - 28, 52)];
    _dropZone.boxType = NSBoxCustom;
    _dropZone.fillColor = [NSColor colorWithWhite:0.0 alpha:0.35];
    _dropZone.borderColor = [NSColor colorWithWhite:1.0 alpha:0.18];
    _dropZone.borderWidth = 1.0;
    _dropZone.cornerRadius = 10.0;
    [_expandedContainer addSubview:_dropZone];

    _dropLabel = [NSTextField labelWithString:@"📂 Drop file here to stream to Kali"];
    _dropLabel.font = [NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
    _dropLabel.textColor = [NSColor colorWithWhite:0.75 alpha:1.0];
    _dropLabel.frame = NSMakeRect(24, EXPANDED_HEIGHT - 204, 260, 18);
    [_expandedContainer addSubview:_dropLabel];

    _browseFileButton = [NSButton buttonWithTitle:@"Choose File..." target:self action:@selector(browseFileClicked)];
    _browseFileButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    _browseFileButton.bezelStyle = NSBezelStyleInline;
    _browseFileButton.frame = NSMakeRect(EXPANDED_WIDTH - 110, EXPANDED_HEIGHT - 205, 88, 22);
    [_expandedContainer addSubview:_browseFileButton];

    // 5. Clipboard Controls & Sync Pause
    NSBox *clipCard = [[NSBox alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 280, EXPANDED_WIDTH - 28, 48)];
    clipCard.boxType = NSBoxCustom;
    clipCard.fillColor = [NSColor colorWithWhite:1.0 alpha:0.06];
    clipCard.borderColor = [NSColor colorWithWhite:1.0 alpha:0.1];
    clipCard.borderWidth = 0.5;
    clipCard.cornerRadius = 10.0;
    [_expandedContainer addSubview:clipCard];

    _clipboardPreview = [NSTextField labelWithString:@"📋 Ready to sync..."];
    _clipboardPreview.font = [NSFont systemFontOfSize:11 weight:NSFontWeightRegular];
    _clipboardPreview.textColor = [NSColor colorWithWhite:0.85 alpha:1.0];
    _clipboardPreview.frame = NSMakeRect(24, EXPANDED_HEIGHT - 262, EXPANDED_WIDTH - 150, 16);
    [_clipboardPreview.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_expandedContainer addSubview:_clipboardPreview];

    _clipCopyButton = [NSButton buttonWithTitle:@"Copy" target:self action:@selector(copyClipClicked)];
    _clipCopyButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightMedium];
    _clipCopyButton.bezelStyle = NSBezelStyleInline;
    _clipCopyButton.frame = NSMakeRect(EXPANDED_WIDTH - 110, EXPANDED_HEIGHT - 264, 46, 20);
    [_expandedContainer addSubview:_clipCopyButton];

    _toggleSyncButton = [NSButton buttonWithTitle:@"Pause" target:self action:@selector(toggleSyncClicked)];
    _toggleSyncButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightMedium];
    _toggleSyncButton.bezelStyle = NSBezelStyleInline;
    _toggleSyncButton.frame = NSMakeRect(EXPANDED_WIDTH - 58, EXPANDED_HEIGHT - 264, 46, 20);
    [_expandedContainer addSubview:_toggleSyncButton];

    // 6. Footer Navigation
    NSButton *downloadsBtn = [NSButton buttonWithTitle:@"📂 Open Downloads" target:self action:@selector(openDownloadsClicked)];
    downloadsBtn.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    downloadsBtn.bezelStyle = NSBezelStyleInline;
    downloadsBtn.frame = NSMakeRect(14, 10, 120, 20);
    [_expandedContainer addSubview:downloadsBtn];

    NSButton *refreshBtn = [NSButton buttonWithTitle:@"🔄 Refresh Node" target:self action:@selector(refreshNodeClicked)];
    refreshBtn.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    refreshBtn.bezelStyle = NSBezelStyleInline;
    refreshBtn.frame = NSMakeRect(EXPANDED_WIDTH - 124, 10, 110, 20);
    [_expandedContainer addSubview:refreshBtn];
}

// Actions
- (void)copyIpClicked {
    NSString *ip = GetDeviceIPAddress();
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    [pb setString:ip forType:NSPasteboardTypeString];

    _ipCopyButton.title = @"Copied! ✨";
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        self.ipCopyButton.title = @"Copy IP";
    });
}

- (void)pairClicked {
    NSString *target = [_pairInput.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (target.length == 0) {
        _pairStatusLabel.textColor = [NSColor systemOrangeColor];
        _pairStatusLabel.stringValue = @"Enter an IP address first.";
        return;
    }

    _pairStatusLabel.textColor = [NSColor systemCyanColor];
    _pairStatusLabel.stringValue = [NSString stringWithFormat:@"Pairing with %@...", target];

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSTask *task = [[NSTask alloc] init];
        task.launchPath = @"./target/release/connect";
        task.arguments = @[@"pair", target];

        @try {
            [task launch];
            [task waitUntilExit];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (task.terminationStatus == 0) {
                    self.pairStatusLabel.textColor = [NSColor systemGreenColor];
                    self.pairStatusLabel.stringValue = [NSString stringWithFormat:@"✅ Paired successfully with %@!", target];
                } else {
                    self.pairStatusLabel.textColor = [NSColor systemRedColor];
                    self.pairStatusLabel.stringValue = [NSString stringWithFormat:@"❌ Pairing failed. Ensure %@ is running connect.", target];
                }
            });
        } @catch(NSException *e) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.pairStatusLabel.textColor = [NSColor systemRedColor];
                self.pairStatusLabel.stringValue = @"❌ Failed to execute connect binary";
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
    if (text) {
        _clipboardPreview.stringValue = [NSString stringWithFormat:@"Copied: %@", text];
        _clipCopyButton.title = @"Copied! ✨";
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            self.clipCopyButton.title = @"Copy";
        });
    }
}

- (void)toggleSyncClicked {
    _isSyncPaused = !_isSyncPaused;
    _toggleSyncButton.title = _isSyncPaused ? @"Resume" : @"Pause";
    _clipboardPreview.stringValue = _isSyncPaused ? @"📋 Clipboard Sync PAUSED" : @"📋 Clipboard Sync ACTIVE";
}

- (void)openDownloadsClicked {
    NSString *path = [@"~/Downloads/Connect" stringByExpandingTildeInPath];
    [[NSFileManager defaultManager] createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:path]];
}

- (void)refreshNodeClicked {
    NSString *ip = GetDeviceIPAddress();
    NSString *code = GetPairingCode();
    _collapsedTitle.stringValue = [NSString stringWithFormat:@"%@:53717", ip];
    _ipLabel.stringValue = [NSString stringWithFormat:@"IP: %@:53717", ip];
    _collapsedCodePill.stringValue = [NSString stringWithFormat:@"PIN %@", code];
}

- (void)refreshClipboardPreview {
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    NSString *text = [pb stringForType:NSPasteboardTypeString];
    if (text && text.length > 0) {
        _clipboardPreview.stringValue = [NSString stringWithFormat:@"📋 %@", text];
    }
}

// ── Hover & Notch Geometry ────────────────────────────────────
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
        topSafe = 24.0; // Standard menu bar height on non-notched screens
    }

    CGFloat x = screen.frame.origin.x + (screen.frame.size.width - width) / 2.0;
    CGFloat y = screen.frame.origin.y + screen.frame.size.height - topSafe - height - 4.0;
    NSRect targetFrame = NSMakeRect(x, y, width, height);

    if (animate) {
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *context) {
            context.duration = 0.25;
            context.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut];
            [self.window.animator setFrame:targetFrame display:YES];
            self.layer.cornerRadius = expanded ? 22.0 : 17.0;
            self.expandedContainer.animator.alphaValue = expanded ? 1.0 : 0.0;
            self.collapsedContainer.animator.alphaValue = expanded ? 0.0 : 1.0;
        }];
    } else {
        [self.window setFrame:targetFrame display:YES];
        self.layer.cornerRadius = expanded ? 22.0 : 17.0;
        self.expandedContainer.alphaValue = expanded ? 1.0 : 0.0;
        self.collapsedContainer.alphaValue = expanded ? 0.0 : 1.0;
    }
}

- (void)mouseEntered:(NSEvent *)event {
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(collapseDelayed) object:nil];
    [self setExpanded:YES animate:YES];
}

- (void)mouseExited:(NSEvent *)event {
    [self performSelector:@selector(collapseDelayed) withObject:nil afterDelay:0.35];
}

- (void)collapseDelayed {
    if (!_isDragging) {
        [self setExpanded:NO animate:YES];
    }
}

// Drag and drop
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    _isDragging = YES;
    _dropZone.borderColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _dropLabel.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _dropLabel.stringValue = @"🚀 Release to stream file!";
    [self setExpanded:YES animate:YES];
    return NSDragOperationCopy;
}

- (void)draggingExited:(id<NSDraggingInfo>)sender {
    _isDragging = NO;
    _dropZone.borderColor = [NSColor colorWithWhite:1.0 alpha:0.18];
    _dropLabel.textColor = [NSColor colorWithWhite:0.75 alpha:1.0];
    _dropLabel.stringValue = @"📂 Drop file here to stream to Kali";
    [self performSelector:@selector(collapseDelayed) withObject:nil afterDelay:0.3];
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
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
    _dropLabel.stringValue = [NSString stringWithFormat:@"Sending %@...", path.lastPathComponent];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSTask *task = [[NSTask alloc] init];
        task.launchPath = @"./target/release/connect";
        task.arguments = @[@"send", path, @"100.64.0.2"];
        @try {
            [task launch];
            [task waitUntilExit];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.dropLabel.stringValue = @"✅ Sent successfully!";
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    self.dropLabel.stringValue = @"📂 Drop file here to stream to Kali";
                    [self setExpanded:NO animate:YES];
                });
            });
        } @catch(NSException *e) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.dropLabel.stringValue = @"❌ Destination unreachable";
            });
        }
    });
}

@end

// MARK: - App Delegate

@interface IslandAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) NSPanel *panel;
@end

@implementation IslandAppDelegate

- (void)applicationDidFinishLaunching:(NSNotification *)aNotification {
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

    _panel = [[NSPanel alloc] initWithContentRect:initialRect
                                        styleMask:(NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel)
                                          backing:NSBackingStoreBuffered
                                            defer:NO];

    _panel.level = NSStatusWindowLevel;
    _panel.collectionBehavior = (NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary);
    _panel.opaque = NO;
    _panel.backgroundColor = [NSColor clearColor];
    _panel.hasShadow = YES;

    DynamicIslandView *view = [[DynamicIslandView alloc] initWithFrame:initialRect];
    _panel.contentView = view;
    [_panel orderFrontRegardless];

    NSLog(@"🏝️ Notch-Aware Full-Featured Dynamic Island active!");
}

@end

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        IslandAppDelegate *delegate = [[IslandAppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
