// Shows an application's panel in a web view over the app's own window. The
// page reads everything through prodigy_panel_read, so it needs no network and
// is given none.

#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#import <WebKit/WebKit.h>
#if TARGET_OS_IPHONE
#import <UIKit/UIKit.h>
#else
#import <AppKit/AppKit.h>
#endif

// Answers later with prodigy_panel_answer, from any thread.
void prodigy_panel_read(const char *url, void *task);
const char *prodigy_panel_mime(const char *url);
// NULL once the page is there, or why it is not.
void prodigy_panel_state(const char *failure);

static NSString *const kPolicy = @"default-src 'self' blob: data:; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob:; "
                                  "style-src 'self' 'unsafe-inline'; frame-src 'none'; form-action 'none'";

@interface ProdigyPanel : NSObject <WKURLSchemeHandler, WKNavigationDelegate>
@property(nonatomic) WKWebView *view;
@property(nonatomic) NSString *url;
@property(nonatomic) uint64_t load;
@property(nonatomic) BOOL ready;
@property(nonatomic) BOOL shown;
@property(nonatomic) NSMutableSet<id<WKURLSchemeTask>> *tasks;
@end

@implementation ProdigyPanel
- (void)webView:(WKWebView *)view startURLSchemeTask:(id<WKURLSchemeTask>)task {
  if (![task.request.HTTPMethod isEqualToString:@"GET"]) {
    [task didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorUnsupportedURL userInfo:nil]];
    return;
  }
  [self.tasks addObject:task];
  prodigy_panel_read(task.request.URL.absoluteString.UTF8String, (void *)CFBridgingRetain(task));
}

- (void)webView:(WKWebView *)view stopURLSchemeTask:(id<WKURLSchemeTask>)task { [self.tasks removeObject:task]; }

- (void)answer:(id<WKURLSchemeTask>)task status:(int)status data:(NSData *)data failure:(NSString *)failure {
  if (![self.tasks containsObject:task]) return;
  [self.tasks removeObject:task];
  if (data == nil) {
    [task didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorCannotLoadFromNetwork
                                           userInfo:@{NSLocalizedDescriptionKey : failure ?: @"The panel could not be read"}]];
    return;
  }
  NSURL *url = task.request.URL;
  NSDictionary *fields = @{
    @"Content-Type" : @(prodigy_panel_mime(url.absoluteString.UTF8String)),
    @"Content-Length" : [NSString stringWithFormat:@"%lu", (unsigned long)data.length],
    @"Content-Security-Policy" : kPolicy,
    @"Cache-Control" : @"no-store",
  };
  [task didReceiveResponse:[[NSHTTPURLResponse alloc] initWithURL:url statusCode:status HTTPVersion:@"HTTP/1.1" headerFields:fields]];
  [task didReceiveData:data];
  [task didFinish];
}

- (void)webView:(WKWebView *)view decidePolicyForNavigationAction:(WKNavigationAction *)action
                                                  decisionHandler:(void (^)(WKNavigationActionPolicy))decide {
  NSURL *to = action.request.URL, *home = [NSURL URLWithString:self.url];
  BOOL inside = [to.scheme isEqualToString:@"panel"] && [to.host isEqualToString:home.host];
  decide(inside ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}

- (void)webView:(WKWebView *)view decidePolicyForNavigationResponse:(WKNavigationResponse *)response
                                                    decisionHandler:(void (^)(WKNavigationResponsePolicy))decide {
  NSInteger status = [response.response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response.response).statusCode : 200;
  if (status != 200) [self failed:[NSString stringWithFormat:@"The application answered with error %ld.", (long)status]];
  decide(status == 200 ? WKNavigationResponsePolicyAllow : WKNavigationResponsePolicyCancel);
}

- (void)failed:(NSString *)why {
  self.ready = NO;
  [self fit];
  prodigy_panel_state(why.UTF8String);
}

- (void)webView:(WKWebView *)view didFinishNavigation:(WKNavigation *)navigation {
  self.ready = YES;
  [self fit];
  prodigy_panel_state(NULL);
}

- (void)webView:(WKWebView *)view didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
  // Cancelled: a refused response, which was reported, or a newer load.
  if (error.code == NSURLErrorCancelled || [error.domain isEqualToString:@"WebKitErrorDomain"]) return;
  [self failed:error.localizedDescription];
}

- (void)webView:(WKWebView *)view didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error { [self failed:error.localizedDescription]; }

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)view { [self failed:@"The panel stopped."]; }

- (void)fit { self.view.hidden = !(self.ready && self.shown); }
@end

static ProdigyPanel *panel;

void prodigy_panel_answer(void *held, int status, const uint8_t *bytes, size_t length, const char *failure) {
  id<WKURLSchemeTask> task = CFBridgingRelease(held);
  NSData *data = failure == NULL ? [NSData dataWithBytes:bytes length:length] : nil;
  NSString *why = failure == NULL ? nil : @(failure);
  dispatch_async(dispatch_get_main_queue(), ^{ [panel answer:task status:status data:data failure:why]; });
}

#if TARGET_OS_IPHONE
static UIView *window(void) {
  for (UIScene *scene in UIApplication.sharedApplication.connectedScenes)
    if ([scene isKindOfClass:UIWindowScene.class] && ((UIWindowScene *)scene).keyWindow != nil)
      return ((UIWindowScene *)scene).keyWindow.rootViewController.view;
  return nil;
}
#else
static NSView *window(void) {
  // Its content view is flipped, as the app's coordinates are.
  for (NSWindow *one in NSApp.windows)
    if (one.contentView.isFlipped && one.sheetParent == nil) return one.contentView;
  return nil;
}
#endif

void prodigy_panel_hide(void) {
  [panel.view stopLoading];
  [panel.view removeFromSuperview];
#if !TARGET_OS_IPHONE
  [window().window makeFirstResponder:window()];
#endif
  panel = nil;
}

// Coordinates are points from the window's top left. The page loads again
// when load changes.
void prodigy_panel_show(const char *text, uint64_t load, float x, float y, float w, float h, int shown, int dark) {
  NSString *url = @(text);
  if (panel != nil && ![panel.url isEqualToString:url]) prodigy_panel_hide();
  if (panel == nil) {
    if (window() == nil) return;
    ProdigyPanel *made = [ProdigyPanel new];
    made.tasks = [NSMutableSet new];
    made.load = load - 1;
    made.url = url;
    WKWebViewConfiguration *configuration = [WKWebViewConfiguration new];
    configuration.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
    configuration.suppressesIncrementalRendering = YES;
    [configuration setURLSchemeHandler:made forURLScheme:@"panel"];
    made.view = [[WKWebView alloc] initWithFrame:CGRectMake(x, y, w, h) configuration:configuration];
    made.view.navigationDelegate = made;
    made.view.hidden = YES;
#if TARGET_OS_IPHONE
    made.view.opaque = NO;
    made.view.backgroundColor = UIColor.clearColor;
    made.view.scrollView.scrollEnabled = NO;
    made.view.scrollView.bounces = NO;
    made.view.scrollView.contentInsetAdjustmentBehavior = UIScrollViewContentInsetAdjustmentNever;
#endif
    [window() addSubview:made.view];
    panel = made;
  }
  panel.view.frame = CGRectMake(x, y, w, h);
#if TARGET_OS_IPHONE
  panel.view.overrideUserInterfaceStyle = dark ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight;
#else
  panel.view.appearance = [NSAppearance appearanceNamed:dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
#endif
  panel.shown = shown != 0;
  if (panel.load != load) {
    panel.load = load;
    panel.ready = NO;
    [panel.view loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:url]]];
  }
  [panel fit];
}
