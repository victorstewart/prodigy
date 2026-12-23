// The Mac window: a Metal layer, its input, and the forms Mothership needs.

#import <AppKit/AppKit.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <stdatomic.h>

int prodigy_mac_start(void);
int prodigy_mac_frame(void *drawable, uint32_t w, uint32_t h, float scale, uint64_t now, uint64_t target);
void prodigy_mac_resized(uint32_t w, uint32_t h, float scale, float top);
void prodigy_mac_mouse(int phase, float x, float y, uint64_t now);
void prodigy_mac_scroll(float x, float y, float dx, float dy);
void prodigy_mac_key(int code, const char *text);
void prodigy_mac_front(int front);
void prodigy_opened_link(const char *text);
void prodigy_window_wake(void);

typedef void (*Answered)(void *owner, const char *answers);

static uint64_t nanoseconds(CFTimeInterval seconds) { return (uint64_t)(seconds * 1e9); }

@interface ProdigyView : NSView
@end

@implementation ProdigyView {
  CADisplayLink *_link;
  BOOL _held;
}

- (instancetype)initWithFrame:(NSRect)frame {
  if ((self = [super initWithFrame:frame])) {
    self.wantsLayer = YES;
    self.layerContentsRedrawPolicy = NSViewLayerContentsRedrawNever;
  }
  return self;
}

- (CALayer *)makeBackingLayer {
  CAMetalLayer *layer = [CAMetalLayer layer];
  layer.device = MTLCreateSystemDefaultDevice();
  layer.pixelFormat = MTLPixelFormatBGRA8Unorm_sRGB;
  layer.colorspace = (__bridge CGColorSpaceRef)CFBridgingRelease(CGColorSpaceCreateWithName(kCGColorSpaceSRGB));
  layer.framebufferOnly = YES;
  return layer;
}

- (BOOL)isFlipped { return YES; }
- (BOOL)acceptsFirstResponder { return YES; }
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
- (BOOL)mouseDownCanMoveWindow { return NO; }

- (void)viewDidMoveToWindow {
  [super viewDidMoveToWindow];
  if (self.window == nil || _link != nil) return;
  _link = [self displayLinkWithTarget:self selector:@selector(tick:)];
  [_link addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
  [self fit];
}

- (void)fit {
  CAMetalLayer *layer = (CAMetalLayer *)self.layer;
  CGFloat scale = self.window.backingScaleFactor ?: 2;
  CGSize size = CGSizeMake(round(self.bounds.size.width * scale), round(self.bounds.size.height * scale));
  if (size.width < 1 || size.height < 1) return;
  layer.contentsScale = scale;
  layer.drawableSize = size;
  prodigy_mac_resized((uint32_t)size.width, (uint32_t)size.height, (float)scale, 28);
  [self wake];
}

- (void)setFrameSize:(NSSize)size {
  [super setFrameSize:size];
  [self fit];
  // Keeps the picture whole while the window's edge is dragged.
  if (self.inLiveResize) [self drawAt:CACurrentMediaTime() target:CACurrentMediaTime()];
}

- (void)viewDidChangeBackingProperties {
  [super viewDidChangeBackingProperties];
  [self fit];
}

- (void)viewDidChangeEffectiveAppearance {
  [super viewDidChangeEffectiveAppearance];
  [self wake];
}

- (void)wake { _link.paused = NO; }

- (void)tick:(CADisplayLink *)link { [self drawAt:link.timestamp target:link.targetTimestamp]; }

- (void)drawAt:(CFTimeInterval)now target:(CFTimeInterval)target {
  CAMetalLayer *layer = (CAMetalLayer *)self.layer;
  @autoreleasepool {
    // Pauses first: a wake that arrives while this draws starts it again.
    _link.paused = YES;
    if (!(self.window.occlusionState & NSWindowOcclusionStateVisible)) return;
    id<CAMetalDrawable> drawable = [layer nextDrawable];
    if (drawable == nil) {
      _link.paused = NO;
      return;
    }
    CGSize size = CGSizeMake(drawable.texture.width, drawable.texture.height);
    int again = prodigy_mac_frame((__bridge void *)drawable, (uint32_t)size.width, (uint32_t)size.height,
                                  (float)layer.contentsScale, nanoseconds(now), nanoseconds(target));
    if (again == 1) _link.paused = NO;
  }
}

- (NSPoint)place:(NSEvent *)event { return [self convertPoint:event.locationInWindow fromView:nil]; }

- (void)mouse:(int)phase event:(NSEvent *)event {
  NSPoint at = [self place:event];
  prodigy_mac_mouse(phase, (float)at.x, (float)at.y, nanoseconds(event.timestamp));
}

- (void)mouseDown:(NSEvent *)event {
  // The strip beside the window's buttons moves the window, as a title bar does.
  if ([self place:event].y < 28) {
    if (event.clickCount == 2) [self.window performZoom:nil]; else [self.window performWindowDragWithEvent:event];
    return;
  }
  _held = YES;
  [self mouse:0 event:event];
}
- (void)mouseDragged:(NSEvent *)event {
  if (_held) [self mouse:1 event:event];
}
- (void)mouseUp:(NSEvent *)event {
  if (_held) [self mouse:2 event:event];
  _held = NO;
}

- (void)scrollWheel:(NSEvent *)event {
  NSPoint at = [self place:event];
  CGFloat step = event.hasPreciseScrollingDeltas ? 1 : 12;
  prodigy_mac_scroll((float)at.x, (float)at.y, (float)(event.scrollingDeltaX * step), (float)(event.scrollingDeltaY * step));
}

- (void)keyDown:(NSEvent *)event {
  if (event.modifierFlags & (NSEventModifierFlagCommand | NSEventModifierFlagControl)) {
    [super keyDown:event];
    return;
  }
  prodigy_mac_key(event.keyCode == 53 ? 1 : event.keyCode == 51 ? 2 : 0, event.characters.UTF8String ?: "");
}
@end

// One field of a form, and how to read it.
@interface ProdigyField : NSObject
@property(nonatomic) NSView *row;
@property(nonatomic) NSTextField *line;
@property(nonatomic) NSTextView *area;
@property(nonatomic) NSPopUpButton *choice;
@end

@implementation ProdigyField
- (NSString *)value {
  if (self.area != nil) return self.area.string;
  if (self.choice != nil) return self.choice.selectedItem.representedObject ?: @"";
  return self.line.stringValue;
}

- (void)pick:(id)sender {
  NSOpenPanel *panel = [NSOpenPanel openPanel];
  if ([panel runModal] == NSModalResponseOK) self.line.stringValue = panel.URL.path ?: @"";
}
@end

static const CGFloat kFormWidth = 460;

static ProdigyField *makeField(NSDictionary *field) {
  ProdigyField *made = [ProdigyField new];
  NSString *kind = field[@"kind"], *value = field[@"value"];
  NSString *label = [field[@"label"] stringByAppendingString:[field[@"optional"] boolValue] ? @" (optional)" : @""];
  NSTextField *name = [NSTextField wrappingLabelWithString:label];
  name.font = [NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
  name.preferredMaxLayoutWidth = kFormWidth;
  NSStackView *row = [NSStackView stackViewWithViews:@[ name ]];
  row.orientation = NSUserInterfaceLayoutOrientationVertical;
  row.alignment = NSLayoutAttributeLeading;
  row.spacing = 4;
  if ([kind isEqualToString:@"choice"]) {
    made.choice = [NSPopUpButton new];
    if ([field[@"optional"] boolValue]) {
      [made.choice addItemWithTitle:@"None"];
      made.choice.lastItem.representedObject = @"";
    }
    for (NSString *choice in field[@"choices"]) {
      [made.choice addItemWithTitle:choice];
      made.choice.lastItem.representedObject = choice;
      if ([choice isEqualToString:value]) [made.choice selectItem:made.choice.lastItem];
    }
    made.choice.accessibilityLabel = label;
    [row addArrangedSubview:made.choice];
  } else if ([kind isEqualToString:@"long"]) {
    NSScrollView *scroll = [NSTextView scrollableTextView];
    made.area = scroll.documentView;
    made.area.string = value;
    made.area.richText = NO;
    made.area.font = [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular];
    made.area.automaticQuoteSubstitutionEnabled = NO;
    made.area.automaticDashSubstitutionEnabled = NO;
    made.area.automaticTextReplacementEnabled = NO;
    made.area.accessibilityLabel = label;
    scroll.borderType = NSBezelBorder;
    [scroll.widthAnchor constraintEqualToConstant:kFormWidth].active = YES;
    [scroll.heightAnchor constraintEqualToConstant:130].active = YES;
    [row addArrangedSubview:scroll];
  } else {
    made.line = [NSTextField textFieldWithString:value];
    made.line.accessibilityLabel = label;
    if ([kind isEqualToString:@"file"]) {
      NSButton *pick = [NSButton buttonWithTitle:@"Choose…" target:made action:@selector(pick:)];
      NSStackView *pair = [NSStackView stackViewWithViews:@[ made.line, pick ]];
      [made.line setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
      [pair.widthAnchor constraintEqualToConstant:kFormWidth].active = YES;
      [row addArrangedSubview:pair];
    } else {
      [made.line.widthAnchor constraintEqualToConstant:kFormWidth].active = YES;
      [row addArrangedSubview:made.line];
    }
  }
  made.row = row;
  return made;
}

static NSWindow *mainWindow(void);

static void answer(NSArray *values, void *owner, Answered done) {
  if (values == nil) {
    done(owner, NULL);
  } else {
    NSData *data = [NSJSONSerialization dataWithJSONObject:values options:0 error:NULL];
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    done(owner, text.UTF8String);
  }
  prodigy_window_wake();
}

static void showForm(NSDictionary *form, void *owner, Answered done) {
  NSArray *fields = form[@"fields"];
  // One file and nothing else needs only the open panel.
  if (fields.count == 1 && [fields[0][@"kind"] isEqualToString:@"file"]) {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.message = form[@"title"];
    panel.prompt = form[@"verb"];
    [panel beginSheetModalForWindow:mainWindow() completionHandler:^(NSModalResponse response) {
      answer(response == NSModalResponseOK ? @[ panel.URL.path ?: @"" ] : nil, owner, done);
    }];
    return;
  }
  NSAlert *alert = [NSAlert new];
  alert.messageText = form[@"title"];
  alert.informativeText = form[@"text"];
  if ([form[@"grave"] boolValue]) alert.alertStyle = NSAlertStyleCritical;
  [alert addButtonWithTitle:form[@"verb"]];
  [alert addButtonWithTitle:@"Cancel"];
  NSMutableArray<ProdigyField *> *made = [NSMutableArray new];
  NSStackView *stack = [NSStackView new];
  stack.orientation = NSUserInterfaceLayoutOrientationVertical;
  stack.alignment = NSLayoutAttributeLeading;
  stack.spacing = 12;
  for (NSDictionary *field in fields) {
    ProdigyField *one = makeField(field);
    [made addObject:one];
    [stack addArrangedSubview:one.row];
  }
  NSSize size = stack.fittingSize;
  stack.frame = NSMakeRect(0, 0, kFormWidth, size.height);
  if (size.height > 460) {
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, kFormWidth + 18, 460)];
    scroll.hasVerticalScroller = YES;
    scroll.drawsBackground = NO;
    scroll.documentView = stack;
    [stack scrollPoint:NSMakePoint(0, size.height)];
    alert.accessoryView = scroll;
  } else {
    alert.accessoryView = stack;
  }
  [alert layout];
  for (ProdigyField *one in made) {
    NSView *first = one.line ?: (NSView *)one.area;
    if (first != nil && one.value.length == 0) {
      alert.window.initialFirstResponder = first;
      break;
    }
  }
  [alert beginSheetModalForWindow:mainWindow() completionHandler:^(NSModalResponse response) {
    NSMutableArray *values = nil;
    if (response == NSAlertFirstButtonReturn) {
      values = [NSMutableArray new];
      for (ProdigyField *one in made) [values addObject:[one.value copy]];
    }
    // The next sheet can open only once this one has gone.
    dispatch_async(dispatch_get_main_queue(), ^{ answer(values, owner, done); });
  }];
}

void prodigy_ask(const char *text, void *owner, Answered done) {
  NSData *data = [NSData dataWithBytes:text length:strlen(text)];
  NSDictionary *form = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
  // Never inside the event that asked: the app is still handling it.
  dispatch_async(dispatch_get_main_queue(), ^{ showForm(form, owner, done); });
}

static void tookLink(void *owner, const char *answers) {
  (void)owner;
  if (answers == NULL) return;
  NSArray *values = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:answers length:strlen(answers)] options:0 error:NULL];
  prodigy_opened_link([values.firstObject UTF8String]);
}

void prodigy_window_ask_link(void) {
  prodigy_ask("{\"title\":\"Join a cluster\",\"text\":\"Paste the enrollment link that an admin made for this Mac.\","
              "\"verb\":\"Join\",\"grave\":false,\"fields\":[{\"label\":\"Link\",\"kind\":\"line\",\"value\":\"\",\"optional\":false}]}",
              NULL, tookLink);
}

void prodigy_copy(const char *text) {
  [NSPasteboard.generalPasteboard clearContents];
  [NSPasteboard.generalPasteboard setString:@(text) forType:NSPasteboardTypeString];
}

@interface ProdigyDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate>
@property(nonatomic) NSWindow *window;
@property(nonatomic) ProdigyView *view;
@end

@implementation ProdigyDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)note {
  if (prodigy_mac_start() != 0) {
    NSAlert *alert = [NSAlert new];
    alert.messageText = @"Prodigy needs a Mac with Metal.";
    [alert runModal];
    [NSApp terminate:nil];
    return;
  }
  NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable |
                            NSWindowStyleMaskResizable | NSWindowStyleMaskFullSizeContentView;
  self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 1280, 840) styleMask:style backing:NSBackingStoreBuffered defer:NO];
  self.window.title = @"Prodigy";
  self.window.titleVisibility = NSWindowTitleHidden;
  self.window.titlebarAppearsTransparent = YES;
  self.window.releasedWhenClosed = NO;
  self.window.contentMinSize = NSMakeSize(860, 560);
  self.window.delegate = self;
  self.view = [[ProdigyView alloc] initWithFrame:NSMakeRect(0, 0, 1280, 840)];
  self.window.contentView = self.view;
  [self.window center];
  self.window.frameAutosaveName = @"Prodigy";
  [self.window makeFirstResponder:self.view];
  [self.window makeKeyAndOrderFront:nil];
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)app hasVisibleWindows:(BOOL)visible {
  if (!visible) [self.window makeKeyAndOrderFront:nil];
  return YES;
}

- (void)application:(NSApplication *)app openURLs:(NSArray<NSURL *> *)urls {
  for (NSURL *url in urls) prodigy_opened_link(url.absoluteString.UTF8String);
  [self.window makeKeyAndOrderFront:nil];
  prodigy_window_wake();
}

- (void)windowDidChangeOcclusionState:(NSNotification *)note {
  BOOL visible = (self.window.occlusionState & NSWindowOcclusionStateVisible) != 0;
  prodigy_mac_front(visible);
  [self.view wake];
}
@end

static ProdigyDelegate *delegate;
static NSWindow *mainWindow(void) { return delegate.window; }

void prodigy_window_wake(void) {
  static atomic_bool waiting;
  if (atomic_exchange(&waiting, true)) return;
  dispatch_async(dispatch_get_main_queue(), ^{
    atomic_store(&waiting, false);
    [delegate.view wake];
  });
}

static NSMenu *menu(NSMenu *bar, NSString *title) {
  NSMenuItem *item = [bar addItemWithTitle:title action:NULL keyEquivalent:@""];
  item.submenu = [[NSMenu alloc] initWithTitle:title];
  return item.submenu;
}

static void makeMenus(void) {
  NSMenu *bar = [NSMenu new];
  NSMenu *app = menu(bar, @"Prodigy");
  [app addItemWithTitle:@"About Prodigy" action:@selector(orderFrontStandardAboutPanel:) keyEquivalent:@""];
  [app addItem:NSMenuItem.separatorItem];
  [app addItemWithTitle:@"Hide Prodigy" action:@selector(hide:) keyEquivalent:@"h"];
  [app addItemWithTitle:@"Quit Prodigy" action:@selector(terminate:) keyEquivalent:@"q"];
  NSMenu *edit = menu(bar, @"Edit");
  [edit addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
  [edit addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"Z"];
  [edit addItem:NSMenuItem.separatorItem];
  [edit addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
  [edit addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
  [edit addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
  [edit addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
  NSMenu *window = menu(bar, @"Window");
  [window addItemWithTitle:@"Close" action:@selector(performClose:) keyEquivalent:@"w"];
  [window addItemWithTitle:@"Minimize" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
  [window addItemWithTitle:@"Zoom" action:@selector(performZoom:) keyEquivalent:@""];
  NSApp.mainMenu = bar;
  NSApp.windowsMenu = window;
}

int prodigy_window_run(void) {
  @autoreleasepool {
    [NSApplication sharedApplication];
    NSApp.activationPolicy = NSApplicationActivationPolicyRegular;
    delegate = [ProdigyDelegate new];
    NSApp.delegate = delegate;
    makeMenus();
    [NSApp run];
  }
  return 0;
}
