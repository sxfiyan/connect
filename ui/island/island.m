#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <ifaddrs.h>
#import <arpa/inet.h>
#import <mach-o/dyld.h>

static const CGFloat COLLAPSED_WIDTH = 270.0;
static const CGFloat COLLAPSED_HEIGHT = 34.0;
static const CGFloat EXPANDED_WIDTH = 450.0;
static const CGFloat EXPANDED_HEIGHT = 408.0;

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

@interface DynamicIslandView : NSView <NSDraggingDestination, NSTextFieldDelegate>
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, assign) BOOL isDragging;
@property (nonatomic, strong) NSTrackingArea *trackingArea;
@property (nonatomic, strong) NSTimer *pollTimer;

// Live state tracking
@property (nonatomic, copy) NSString *activePeerTarget;
@property (nonatomic, copy) NSString *latestHandoffURL;
@property (nonatomic, assign) long long latestHandoffTimestamp;
@property (nonatomic, assign) long long resumedHandoffTimestamp;

// Collapsed Subviews
@property (nonatomic, strong) NSView *collapsedContainer;
@property (nonatomic, strong) NSView *statusDot;
@property (nonatomic, strong) NSTextField *collapsedTitle;
@property (nonatomic, strong) NSTextField *collapsedCodePill;

// Expanded Subviews
@property (nonatomic, strong) NSView *expandedContainer;
@property (nonatomic, strong) NSTextField *headerLabel;
@property (nonatomic, strong) NSTextField *ipLabel;
@property (nonatomic, strong) NSButton *ipCopyButton;
@property (nonatomic, strong) NSTextField *peerStatusLabel;
@property (nonatomic, strong) NSTextField *meshStatusLabel;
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

// Handoff Card
@property (nonatomic, strong) NSBox *handoffCard;
@property (nonatomic, strong) NSTextField *handoffTitleLabel;
@property (nonatomic, strong) NSTextField *handoffUrlLabel;
@property (nonatomic, strong) NSButton *resumeHandoffButton;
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
    _collapsedTitle.frame = NSMakeRect(28, 7, 152, 20);
    [_collapsedTitle.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_collapsedContainer addSubview:_collapsedTitle];

    _collapsedCodePill = [NSTextField labelWithString:[NSString stringWithFormat:@"PIN %@", code]];
    _collapsedCodePill.font = [NSFont monospacedDigitSystemFontOfSize:10 weight:NSFontWeightHeavy];
    _collapsedCodePill.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _collapsedCodePill.alignment = NSTextAlignmentRight;
    _collapsedCodePill.frame = NSMakeRect(COLLAPSED_WIDTH - 86, 7, 76, 20);
    [_collapsedContainer addSubview:_collapsedCodePill];

    // ── EXPANDED CONTAINER (All features accessible) ──────────────
    _expandedContainer = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, EXPANDED_WIDTH, EXPANDED_HEIGHT)];
    _expandedContainer.alphaValue = 0.0;
    [self addSubview:_expandedContainer];

    // 1. Top Bar: Header, IP & Live Peer/Mesh Status
    _headerLabel = [NSTextField labelWithString:@"🔗 CONNECT MESH • CHECKING DAEMON..."];
    _headerLabel.font = [NSFont systemFontOfSize:10 weight:NSFontWeightBold];
    _headerLabel.textColor = [NSColor colorWithWhite:0.55 alpha:1.0];
    _headerLabel.frame = NSMakeRect(16, EXPANDED_HEIGHT - 22, 340, 14);
    [_expandedContainer addSubview:_headerLabel];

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

    _peerStatusLabel = [NSTextField labelWithString:@"Peers: 0 connected"];
    _peerStatusLabel.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    _peerStatusLabel.textColor = [NSColor colorWithWhite:0.78 alpha:1.0];
    _peerStatusLabel.frame = NSMakeRect(16, EXPANDED_HEIGHT - 66, 275, 16);
    [_peerStatusLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_expandedContainer addSubview:_peerStatusLabel];

    _meshStatusLabel = [NSTextField labelWithString:@"~/Mesh: 0 files"];
    _meshStatusLabel.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    _meshStatusLabel.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _meshStatusLabel.alignment = NSTextAlignmentRight;
    _meshStatusLabel.frame = NSMakeRect(EXPANDED_WIDTH - 154, EXPANDED_HEIGHT - 66, 138, 16);
    [_expandedContainer addSubview:_meshStatusLabel];

    // 2. Big Apple-Style 6-Digit PIN Box
    NSBox *codeCard = [[NSBox alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 124, EXPANDED_WIDTH - 28, 50)];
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
    _codeDisplay.frame = NSMakeRect(14, EXPANDED_HEIGHT - 106, EXPANDED_WIDTH - 28, 24);
    [_expandedContainer addSubview:_codeDisplay];

    NSTextField *pinSub = [NSTextField labelWithString:@"PAIRING PIN • Type this on remote device to verify"];
    pinSub.font = [NSFont systemFontOfSize:9 weight:NSFontWeightMedium];
    pinSub.textColor = [NSColor colorWithWhite:0.5 alpha:1.0];
    pinSub.alignment = NSTextAlignmentCenter;
    pinSub.frame = NSMakeRect(14, EXPANDED_HEIGHT - 121, EXPANDED_WIDTH - 28, 14);
    [_expandedContainer addSubview:pinSub];

    // 3. Interactive Remote Device Pairing Section
    NSTextField *pairHeader = [NSTextField labelWithString:@"PAIR A REMOTE MACHINE:"];
    pairHeader.font = [NSFont systemFontOfSize:10 weight:NSFontWeightBold];
    pairHeader.textColor = [NSColor colorWithWhite:0.55 alpha:1.0];
    pairHeader.frame = NSMakeRect(16, EXPANDED_HEIGHT - 144, 220, 14);
    [_expandedContainer addSubview:pairHeader];

    _pairInput = [[NSTextField alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 170, EXPANDED_WIDTH - 96, 22)];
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
    _pairButton.frame = NSMakeRect(EXPANDED_WIDTH - 76, EXPANDED_HEIGHT - 170, 60, 22);
    [_expandedContainer addSubview:_pairButton];

    _pairStatusLabel = [NSTextField labelWithString:@""];
    _pairStatusLabel.font = [NSFont systemFontOfSize:9 weight:NSFontWeightMedium];
    _pairStatusLabel.textColor = [NSColor systemGreenColor];
    _pairStatusLabel.frame = NSMakeRect(16, EXPANDED_HEIGHT - 186, EXPANDED_WIDTH - 32, 14);
    [_expandedContainer addSubview:_pairStatusLabel];

    // 4. File Drop & Browse Section
    _dropZone = [[NSBox alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 246, EXPANDED_WIDTH - 28, 52)];
    _dropZone.boxType = NSBoxCustom;
    _dropZone.fillColor = [NSColor colorWithWhite:0.0 alpha:0.35];
    _dropZone.borderColor = [NSColor colorWithWhite:1.0 alpha:0.18];
    _dropZone.borderWidth = 1.0;
    _dropZone.cornerRadius = 10.0;
    [_expandedContainer addSubview:_dropZone];

    _dropLabel = [NSTextField labelWithString:@"📂 Drop file here to stream to peer"];
    _dropLabel.font = [NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
    _dropLabel.textColor = [NSColor colorWithWhite:0.75 alpha:1.0];
    _dropLabel.frame = NSMakeRect(24, EXPANDED_HEIGHT - 228, 290, 18);
    [_dropLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_expandedContainer addSubview:_dropLabel];

    _browseFileButton = [NSButton buttonWithTitle:@"Choose File..." target:self action:@selector(browseFileClicked)];
    _browseFileButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    _browseFileButton.bezelStyle = NSBezelStyleInline;
    _browseFileButton.frame = NSMakeRect(EXPANDED_WIDTH - 110, EXPANDED_HEIGHT - 229, 88, 22);
    [_expandedContainer addSubview:_browseFileButton];

    // 5. Clipboard Controls & Sync Pause
    NSBox *clipCard = [[NSBox alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 302, EXPANDED_WIDTH - 28, 48)];
    clipCard.boxType = NSBoxCustom;
    clipCard.fillColor = [NSColor colorWithWhite:1.0 alpha:0.06];
    clipCard.borderColor = [NSColor colorWithWhite:1.0 alpha:0.1];
    clipCard.borderWidth = 0.5;
    clipCard.cornerRadius = 10.0;
    [_expandedContainer addSubview:clipCard];

    _clipboardPreview = [NSTextField labelWithString:@"📋 Ready to sync..."];
    _clipboardPreview.font = [NSFont systemFontOfSize:11 weight:NSFontWeightRegular];
    _clipboardPreview.textColor = [NSColor colorWithWhite:0.85 alpha:1.0];
    _clipboardPreview.frame = NSMakeRect(24, EXPANDED_HEIGHT - 284, EXPANDED_WIDTH - 150, 16);
    [_clipboardPreview.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_expandedContainer addSubview:_clipboardPreview];

    _clipCopyButton = [NSButton buttonWithTitle:@"Copy" target:self action:@selector(copyClipClicked)];
    _clipCopyButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightMedium];
    _clipCopyButton.bezelStyle = NSBezelStyleInline;
    _clipCopyButton.frame = NSMakeRect(EXPANDED_WIDTH - 110, EXPANDED_HEIGHT - 286, 46, 20);
    [_expandedContainer addSubview:_clipCopyButton];

    _toggleSyncButton = [NSButton buttonWithTitle:@"Pause" target:self action:@selector(toggleSyncClicked)];
    _toggleSyncButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightMedium];
    _toggleSyncButton.bezelStyle = NSBezelStyleInline;
    _toggleSyncButton.frame = NSMakeRect(EXPANDED_WIDTH - 58, EXPANDED_HEIGHT - 286, 46, 20);
    [_expandedContainer addSubview:_toggleSyncButton];

    // 6. Handoff ("ReZume") Card with 1-click Resume Handoff
    _handoffCard = [[NSBox alloc] initWithFrame:NSMakeRect(14, EXPANDED_HEIGHT - 362, EXPANDED_WIDTH - 28, 52)];
    _handoffCard.boxType = NSBoxCustom;
    _handoffCard.fillColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.10];
    _handoffCard.borderColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.28];
    _handoffCard.borderWidth = 0.5;
    _handoffCard.cornerRadius = 10.0;
    [_expandedContainer addSubview:_handoffCard];

    _handoffTitleLabel = [NSTextField labelWithString:@"⚡ Handoff: Waiting for remote URL..."];
    _handoffTitleLabel.font = [NSFont systemFontOfSize:11 weight:NSFontWeightSemibold];
    _handoffTitleLabel.textColor = [NSColor whiteColor];
    _handoffTitleLabel.frame = NSMakeRect(24, EXPANDED_HEIGHT - 334, EXPANDED_WIDTH - 164, 16);
    [_handoffTitleLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_expandedContainer addSubview:_handoffTitleLabel];

    _handoffUrlLabel = [NSTextField labelWithString:@"No active handoff context"];
    _handoffUrlLabel.font = [NSFont systemFontOfSize:9 weight:NSFontWeightRegular];
    _handoffUrlLabel.textColor = [NSColor colorWithWhite:0.65 alpha:1.0];
    _handoffUrlLabel.frame = NSMakeRect(24, EXPANDED_HEIGHT - 352, EXPANDED_WIDTH - 164, 14);
    [_handoffUrlLabel.cell setLineBreakMode:NSLineBreakByTruncatingTail];
    [_expandedContainer addSubview:_handoffUrlLabel];

    _resumeHandoffButton = [NSButton buttonWithTitle:@"Resume Handoff" target:self action:@selector(resumeHandoffClicked)];
    _resumeHandoffButton.font = [NSFont systemFontOfSize:10 weight:NSFontWeightBold];
    _resumeHandoffButton.bezelStyle = NSBezelStyleInline;
    _resumeHandoffButton.enabled = NO;
    _resumeHandoffButton.frame = NSMakeRect(EXPANDED_WIDTH - 134, EXPANDED_HEIGHT - 348, 112, 24);
    [_expandedContainer addSubview:_resumeHandoffButton];

    // 7. Footer Navigation
    NSButton *downloadsBtn = [NSButton buttonWithTitle:@"📂 Downloads" target:self action:@selector(openDownloadsClicked)];
    downloadsBtn.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    downloadsBtn.bezelStyle = NSBezelStyleInline;
    downloadsBtn.frame = NSMakeRect(14, 12, 108, 20);
    [_expandedContainer addSubview:downloadsBtn];

    NSButton *meshBtn = [NSButton buttonWithTitle:@"🗂️ Open ~/Mesh" target:self action:@selector(openMeshClicked)];
    meshBtn.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    meshBtn.bezelStyle = NSBezelStyleInline;
    meshBtn.frame = NSMakeRect(130, 12, 112, 20);
    [_expandedContainer addSubview:meshBtn];

    NSButton *refreshBtn = [NSButton buttonWithTitle:@"🔄 Refresh Node" target:self action:@selector(refreshNodeClicked)];
    refreshBtn.font = [NSFont systemFontOfSize:10 weight:NSFontWeightSemibold];
    refreshBtn.bezelStyle = NSBezelStyleInline;
    refreshBtn.frame = NSMakeRect(EXPANDED_WIDTH - 124, 12, 110, 20);
    [_expandedContainer addSubview:refreshBtn];
}

// ── Live Daemon State Polling ─────────────────────────────────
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

    // Update Header & IP
    if (daemonActive) {
        self.headerLabel.stringValue = @"🔗 CONNECT MESH • DAEMON ACTIVE";
        self.headerLabel.textColor = [NSColor colorWithRed:0.19 green:0.82 blue:0.35 alpha:0.95];
    } else {
        self.headerLabel.stringValue = @"🔗 CONNECT MESH • DAEMON OFFLINE";
        self.headerLabel.textColor = [NSColor systemOrangeColor];
    }
    self.ipLabel.stringValue = [NSString stringWithFormat:@"IP: %@:53717", localIP];

    // Update Peer & Route Status
    if (connectedPeers.count > 0) {
        NSString *routeBadge = primaryPeerRoute.length > 0 ? primaryPeerRoute : @"LAN";
        NSString *peerDesc = primaryPeerName.length > 0 ? primaryPeerName : @"Peer";
        if (connectedPeers.count == 1) {
            self.peerStatusLabel.stringValue = [NSString stringWithFormat:@"● %@ (%@)", peerDesc, routeBadge];
        } else {
            self.peerStatusLabel.stringValue = [NSString stringWithFormat:@"● %lu peers (%@ • %@)",
                                                (unsigned long)connectedPeers.count, peerDesc, routeBadge];
        }
        self.peerStatusLabel.textColor = [routeBadge isEqualToString:@"Tailscale"]
            ? [NSColor colorWithRed:0.45 green:0.75 blue:1.0 alpha:1.0]
            : [NSColor colorWithRed:0.19 green:0.82 blue:0.35 alpha:1.0];
    } else if (pairedCount > 0) {
        self.peerStatusLabel.stringValue = [NSString stringWithFormat:@"○ %lu paired (idle)", (unsigned long)pairedCount];
        self.peerStatusLabel.textColor = [NSColor colorWithWhite:0.70 alpha:1.0];
    } else {
        self.peerStatusLabel.stringValue = @"○ No paired peers";
        self.peerStatusLabel.textColor = [NSColor colorWithWhite:0.55 alpha:1.0];
    }

    // Update ~/Mesh Status
    self.meshStatusLabel.stringValue = (meshCount == 1)
        ? @"~/Mesh: 1 file"
        : [NSString stringWithFormat:@"~/Mesh: %lu files", (unsigned long)meshCount];

    // Update Handoff Card
    if (handoffURL.length > 0) {
        NSString *appPart = handoffApp.length > 0 ? handoffApp : @"Remote";
        NSString *titlePart = handoffTitle.length > 0 ? handoffTitle : @"Shared Tab";
        self.handoffTitleLabel.stringValue = [NSString stringWithFormat:@"⚡ %@: %@", appPart, titlePart];
        self.handoffUrlLabel.stringValue = handoffURL;
        self.resumeHandoffButton.enabled = YES;
        self.handoffCard.borderColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:0.55];
    } else {
        self.handoffTitleLabel.stringValue = @"⚡ Handoff: Waiting for remote URL...";
        self.handoffUrlLabel.stringValue = @"No active handoff context";
        self.resumeHandoffButton.enabled = NO;
        self.handoffCard.borderColor = [NSColor colorWithWhite:1.0 alpha:0.12];
    }

    // Update Collapsed Pill
    if (hasUnresumedHandoff) {
        self.statusDot.layer.backgroundColor = [[NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0] CGColor];
        self.collapsedCodePill.stringValue = @"⚡ Handoff";
        self.collapsedCodePill.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    } else {
        if (daemonActive && connectedPeers.count > 0) {
            self.statusDot.layer.backgroundColor = [[NSColor colorWithRed:0.19 green:0.82 blue:0.35 alpha:1.0] CGColor];
        } else if (daemonActive) {
            self.statusDot.layer.backgroundColor = [[NSColor systemYellowColor] CGColor];
        } else {
            self.statusDot.layer.backgroundColor = [[NSColor systemOrangeColor] CGColor];
        }
        self.collapsedCodePill.stringValue = [NSString stringWithFormat:@"PIN %@", pinCode];
        self.collapsedCodePill.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    }

    if (connectedPeers.count > 0) {
        NSString *shortRoute = [primaryPeerRoute isEqualToString:@"Tailscale"] ? @"TS" : @"LAN";
        NSString *name = primaryPeerName.length > 0 ? primaryPeerName : @"Peer";
        self.collapsedTitle.stringValue = [NSString stringWithFormat:@"%@ • %@", name, shortRoute];
    } else {
        self.collapsedTitle.stringValue = [NSString stringWithFormat:@"%@:53717", localIP];
    }
}

// ── Actions ───────────────────────────────────────────────────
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
        NSString *binaryPath = ResolveConnectBinaryPath();
        if (!binaryPath) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.pairStatusLabel.textColor = [NSColor systemRedColor];
                self.pairStatusLabel.stringValue = @"❌ 'connect' binary not found";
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
                    self.pairStatusLabel.textColor = [NSColor systemGreenColor];
                    self.pairStatusLabel.stringValue = [NSString stringWithFormat:@"✅ Paired successfully with %@!", target];
                    [self pollDaemonState];
                } else {
                    self.pairStatusLabel.textColor = [NSColor systemRedColor];
                    self.pairStatusLabel.stringValue = [NSString stringWithFormat:@"❌ Pairing failed. Ensure %@ is running connect.", target];
                }
            });
        } else {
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

- (void)resumeHandoffClicked {
    if (self.latestHandoffURL.length == 0) {
        return;
    }
    NSURL *url = [NSURL URLWithString:self.latestHandoffURL];
    if (url) {
        [[NSWorkspace sharedWorkspace] openURL:url];
        self.resumedHandoffTimestamp = self.latestHandoffTimestamp;
        self.resumeHandoffButton.title = @"Opened! ✨";
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            self.resumeHandoffButton.title = @"Resume Handoff";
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

// Drag and drop
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    (void)sender;
    _isDragging = YES;
    _dropZone.borderColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _dropLabel.textColor = [NSColor colorWithRed:0.16 green:0.59 blue:1.0 alpha:1.0];
    _dropLabel.stringValue = @"🚀 Release to stream file!";
    [self setExpanded:YES animate:YES];
    return NSDragOperationCopy;
}

- (void)draggingExited:(id<NSDraggingInfo>)sender {
    (void)sender;
    _isDragging = NO;
    _dropZone.borderColor = [NSColor colorWithWhite:1.0 alpha:0.18];
    _dropLabel.textColor = [NSColor colorWithWhite:0.75 alpha:1.0];
    _dropLabel.stringValue = @"📂 Drop file here to stream to peer";
    [self performSelector:@selector(collapseDelayed) withObject:nil afterDelay:0.3];
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    _isDragging = NO;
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
        _dropLabel.stringValue = @"❌ No paired peer available";
        return;
    }

    _dropLabel.stringValue = [NSString stringWithFormat:@"Sending %@ to %@...", path.lastPathComponent, target];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSString *binaryPath = ResolveConnectBinaryPath();
        if (!binaryPath) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.dropLabel.stringValue = @"❌ 'connect' binary not found";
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
                    self.dropLabel.stringValue = @"✅ Sent successfully!";
                } else {
                    self.dropLabel.stringValue = @"❌ Send failed (peer unreachable)";
                }
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    self.dropLabel.stringValue = @"📂 Drop file here to stream to peer";
                    [self setExpanded:NO animate:YES];
                });
            });
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.dropLabel.stringValue = @"❌ Failed to launch connect binary";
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
