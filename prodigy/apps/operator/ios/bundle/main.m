// Starts the app, opens enrollment links, and scans enrollment codes.

#import <AVFoundation/AVFoundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

int prodigy_operator_main(int argc, char **argv);
void prodigy_opened_link(const char *text);
void oxide_host_request_redraw(void);

static void openedLink(NSString *link) {
  prodigy_opened_link(link.UTF8String);
  oxide_host_request_redraw();
}

static void openContexts(NSSet<UIOpenURLContext *> *contexts) {
  for (UIOpenURLContext *context in contexts) openedLink(context.URL.absoluteString);
}

// Oxide's scene delegate does not handle links, so the app adds that to it.
static void takeLinks(void) {
  Class delegate = NSClassFromString(@"OxideProductSceneDelegate");
  if (delegate == Nil) return;
  IMP opened = imp_implementationWithBlock(^(id self, UIScene *scene, NSSet<UIOpenURLContext *> *contexts) {
    (void)self;
    (void)scene;
    openContexts(contexts);
  });
  class_addMethod(delegate, @selector(scene:openURLContexts:), opened, "v@:@@");
  Method connect = class_getInstanceMethod(delegate, @selector(scene:willConnectToSession:options:));
  if (connect == NULL) return;
  typedef void (*Connect)(id, SEL, UIScene *, UISceneSession *, UISceneConnectionOptions *);
  Connect original = (Connect)method_getImplementation(connect);
  method_setImplementation(
      connect, imp_implementationWithBlock(^(id self, UIScene *scene, UISceneSession *session, UISceneConnectionOptions *options) {
        original(self, @selector(scene:willConnectToSession:options:), scene, session, options);
        openContexts(options.URLContexts);
        if (![scene isKindOfClass:UIWindowScene.class]) return;
        [(UIWindowScene *)scene registerForTraitChanges:@[ UITraitUserInterfaceStyle.class ]
                                            withHandler:^(__kindof id<UITraitEnvironment> changed, UITraitCollection *before) {
                                              (void)changed;
                                              (void)before;
                                              oxide_host_request_redraw();
                                            }];
      }));
}

@interface ProdigyScanner : UIViewController <AVCaptureMetadataOutputObjectsDelegate>
@end

@implementation ProdigyScanner {
  AVCaptureSession *_session;
  AVCaptureVideoPreviewLayer *_preview;
}

- (void)viewDidLoad {
  [super viewDidLoad];
  self.view.backgroundColor = UIColor.blackColor;
  _session = [AVCaptureSession new];
  AVCaptureDevice *camera = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
  AVCaptureDeviceInput *input = camera == nil ? nil : [AVCaptureDeviceInput deviceInputWithDevice:camera error:NULL];
  AVCaptureMetadataOutput *output = [AVCaptureMetadataOutput new];
  UILabel *words = [UILabel new];
  if (input != nil && [_session canAddInput:input] && [_session canAddOutput:output]) {
    [_session addInput:input];
    [_session addOutput:output];
    [output setMetadataObjectsDelegate:self queue:dispatch_get_main_queue()];
    output.metadataObjectTypes = @[ AVMetadataObjectTypeQRCode ];
    _preview = [AVCaptureVideoPreviewLayer layerWithSession:_session];
    _preview.videoGravity = AVLayerVideoGravityResizeAspectFill;
    [self.view.layer addSublayer:_preview];
    words.text = @"Point at the code on the Mac";
  } else {
    words.text = @"Prodigy can’t use the camera. Allow it in Settings, or scan the code with the Camera app.";
  }
  words.textColor = UIColor.whiteColor;
  words.numberOfLines = 0;
  words.textAlignment = NSTextAlignmentCenter;
  words.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
  UIButton *cancel = [UIButton buttonWithType:UIButtonTypeSystem];
  [cancel setTitle:@"Cancel" forState:UIControlStateNormal];
  [cancel setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
  cancel.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
  [cancel addTarget:self action:@selector(cancel) forControlEvents:UIControlEventTouchUpInside];
  for (UIView *view in @[ words, cancel ]) {
    view.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:view];
  }
  UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
  [NSLayoutConstraint activateConstraints:@[
    [words.topAnchor constraintEqualToAnchor:safe.topAnchor constant:28],
    [words.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:28],
    [words.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-28],
    [cancel.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-16],
    [cancel.centerXAnchor constraintEqualToAnchor:safe.centerXAnchor],
    [cancel.heightAnchor constraintEqualToConstant:50],
    [cancel.widthAnchor constraintGreaterThanOrEqualToConstant:120],
  ]];
}

- (void)viewDidLayoutSubviews {
  [super viewDidLayoutSubviews];
  _preview.frame = self.view.bounds;
}

- (void)viewWillAppear:(BOOL)animated {
  [super viewWillAppear:animated];
  AVCaptureSession *session = _session;
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ [session startRunning]; });
}

- (void)viewDidDisappear:(BOOL)animated {
  [super viewDidDisappear:animated];
  AVCaptureSession *session = _session;
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ [session stopRunning]; });
}

- (void)cancel {
  [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)captureOutput:(AVCaptureOutput *)output
    didOutputMetadataObjects:(NSArray<__kindof AVMetadataObject *> *)objects
              fromConnection:(AVCaptureConnection *)connection {
  (void)output;
  (void)connection;
  for (AVMetadataObject *object in objects) {
    if (![object isKindOfClass:AVMetadataMachineReadableCodeObject.class]) continue;
    NSString *text = ((AVMetadataMachineReadableCodeObject *)object).stringValue;
    if (![text hasPrefix:@"prodigy-enroll:"] || self.isBeingDismissed) continue;
    openedLink(text);
    [self dismissViewControllerAnimated:YES completion:nil];
    return;
  }
}

@end

void prodigy_scan(void) {
  for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
    if (![scene isKindOfClass:UIWindowScene.class]) continue;
    UIViewController *root = ((UIWindowScene *)scene).keyWindow.rootViewController;
    if (root == nil || root.presentedViewController != nil) continue;
    ProdigyScanner *scanner = [ProdigyScanner new];
    scanner.modalPresentationStyle = UIModalPresentationFullScreen;
    [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo
                             completionHandler:^(BOOL granted) {
                               (void)granted;
                               dispatch_async(dispatch_get_main_queue(), ^{
                                 [root presentViewController:scanner animated:YES completion:nil];
                               });
                             }];
    return;
  }
}

int main(int argc, char **argv) {
  takeLinks();
  return prodigy_operator_main(argc, argv);
}
