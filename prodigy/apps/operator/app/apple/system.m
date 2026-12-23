// What the operator app needs from Apple's systems, on iPhone, iPad and Mac.
// Device keys are X25519, which the Secure Enclave cannot hold, so an Enclave
// key that needs its owner's face, finger or passcode locks each one.

#import <CoreText/CoreText.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <TargetConditionals.h>
#import <UserNotifications/UserNotifications.h>
#if TARGET_OS_IPHONE
#import <UIKit/UIKit.h>
#else
#import <AppKit/AppKit.h>
#endif

static NSString *const kService = @"io.prodigy.operator";

static char *copyText(NSString *text) { return strdup(text.UTF8String ?: ""); }

static uint8_t *copyData(NSData *data, size_t *length) {
  *length = data.length;
  if (data.length == 0) return NULL;
  uint8_t *out = malloc(data.length);
  if (out != NULL) memcpy(out, data.bytes, data.length);
  return out;
}

static NSString *errorText(CFErrorRef error) {
  NSError *owned = CFBridgingRelease(error);
  return owned.localizedDescription ?: @"unknown error";
}

static NSString *statusText(OSStatus status) {
  NSString *text = CFBridgingRelease(SecCopyErrorMessageString(status, NULL));
  return text ?: [NSString stringWithFormat:@"error %d", (int)status];
}

static NSMutableDictionary *itemQuery(NSString *name, BOOL guarded) {
  NSMutableDictionary *query = [@{
    (id)kSecClass : (id)kSecClassGenericPassword,
    (id)kSecAttrService : kService,
    (id)kSecAttrAccount : name,
  } mutableCopy];
  if (guarded) query[(id)kSecUseDataProtectionKeychain] = @YES;
  return query;
}

static NSData *lockTag(NSString *name) {
  return [[kService stringByAppendingFormat:@".lock.%@", name] dataUsingEncoding:NSUTF8StringEncoding];
}

static OSStatus putItem(NSString *name, NSData *data, BOOL guarded) {
  NSMutableDictionary *query = itemQuery(name, guarded);
  SecItemDelete((CFDictionaryRef)query);
  query[(id)kSecValueData] = data;
  if (guarded) query[(id)kSecAttrAccessible] = (id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
  return SecItemAdd((CFDictionaryRef)query, NULL);
}

static NSData *getItem(NSString *name, BOOL guarded, OSStatus *status) {
  NSMutableDictionary *query = itemQuery(name, guarded);
  query[(id)kSecReturnData] = @YES;
  CFTypeRef found = NULL;
  *status = SecItemCopyMatching((CFDictionaryRef)query, &found);
  return CFBridgingRelease(found);
}

// The key that locks `name`, made in the Secure Enclave.
static SecKeyRef makeLock(NSString *name, CFErrorRef *error) {
  SecAccessControlRef access = SecAccessControlCreateWithFlags(
      NULL, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence, error);
  if (access == NULL) return NULL;
  NSDictionary *attributes = @{
    (id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom,
    (id)kSecAttrKeySizeInBits : @256,
    (id)kSecAttrTokenID : (id)kSecAttrTokenIDSecureEnclave,
    (id)kSecUseDataProtectionKeychain : @YES,
    (id)kSecPrivateKeyAttrs : @{
      (id)kSecAttrIsPermanent : @YES,
      (id)kSecAttrApplicationTag : lockTag(name),
      (id)kSecAttrAccessControl : (__bridge id)access,
    },
  };
  SecKeyRef key = SecKeyCreateRandomKey((CFDictionaryRef)attributes, error);
  CFRelease(access);
  return key;
}

static NSMutableDictionary *lockQuery(NSString *name) {
  return [@{
    (id)kSecClass : (id)kSecClassKey,
    (id)kSecAttrApplicationTag : lockTag(name),
    (id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom,
    (id)kSecUseDataProtectionKeychain : @YES,
  } mutableCopy];
}

#define kWrap kSecKeyAlgorithmECIESEncryptionCofactorX963SHA256AESGCM

// Whether this build may keep a key without the Enclave: the simulator has no
// Enclave, and a Mac app without a signing team cannot reach it. The Mac
// already holds the cluster's own keys.
static BOOL mayKeepPlain(void) {
#if TARGET_OS_SIMULATOR || TARGET_OS_OSX
  return YES;
#else
  return NO;
#endif
}

// Returns NULL, or why the key could not be kept.
char *prodigy_key_store(const char *nameText, const uint8_t *bytes, size_t length) {
  @autoreleasepool {
    NSString *name = @(nameText);
    NSData *data = [NSData dataWithBytes:bytes length:length];
    CFErrorRef error = NULL;
    SecKeyRef lock = makeLock(name, &error);
    if (lock != NULL) {
      SecKeyRef open = SecKeyCopyPublicKey(lock);
      NSData *wrapped = CFBridgingRelease(SecKeyCreateEncryptedData(open, kWrap, (CFDataRef)data, &error));
      CFRelease(open);
      CFRelease(lock);
      if (wrapped == nil) return copyText(errorText(error));
      OSStatus status = putItem(name, wrapped, YES);
      return status == errSecSuccess ? NULL : copyText(statusText(status));
    }
    NSString *why = errorText(error);
    if (!mayKeepPlain()) return copyText(why);
    OSStatus status = putItem([name stringByAppendingString:@".plain"], data, TARGET_OS_IPHONE);
    return status == errSecSuccess ? NULL : copyText(statusText(status));
  }
}

// Returns the key, or NULL and why not. Waits while the owner unlocks it.
uint8_t *prodigy_key_load(const char *nameText, size_t *length, char **failure) {
  @autoreleasepool {
    NSString *name = @(nameText);
    *length = 0;
    *failure = NULL;
    OSStatus status = errSecSuccess;
    NSData *wrapped = getItem(name, YES, &status);
    if (wrapped == nil && mayKeepPlain()) {
      NSData *plain = getItem([name stringByAppendingString:@".plain"], TARGET_OS_IPHONE, &status);
      if (plain != nil) return copyData(plain, length);
    }
    if (wrapped == nil) {
      *failure = copyText(status == errSecItemNotFound ? @"This device’s key is missing. Join the cluster again."
                                                       : statusText(status));
      return NULL;
    }
    LAContext *context = [LAContext new];
    context.localizedReason = @"Unlock this device’s key to connect";
    context.touchIDAuthenticationAllowableReuseDuration = 30;
    NSMutableDictionary *query = lockQuery(name);
    query[(id)kSecReturnRef] = @YES;
    query[(id)kSecUseAuthenticationContext] = context;
    CFTypeRef lock = NULL;
    status = SecItemCopyMatching((CFDictionaryRef)query, &lock);
    if (status != errSecSuccess) {
      *failure = copyText(statusText(status));
      return NULL;
    }
    CFErrorRef error = NULL;
    NSData *data = CFBridgingRelease(SecKeyCreateDecryptedData((SecKeyRef)lock, kWrap, (CFDataRef)wrapped, &error));
    CFRelease(lock);
    if (data == nil) {
      (void)errorText(error);
      *failure = copyText(@"This device’s key is still locked.");
      return NULL;
    }
    return copyData(data, length);
  }
}

void prodigy_key_delete(const char *nameText) {
  @autoreleasepool {
    NSString *name = @(nameText);
    SecItemDelete((CFDictionaryRef)itemQuery(name, YES));
    SecItemDelete((CFDictionaryRef)lockQuery(name));
    if (mayKeepPlain()) {
      SecItemDelete((CFDictionaryRef)itemQuery([name stringByAppendingString:@".plain"], TARGET_OS_IPHONE));
    }
  }
}

char *prodigy_setting_load(const char *name) {
  @autoreleasepool {
    NSString *text = [NSUserDefaults.standardUserDefaults stringForKey:@(name)];
    return text == nil ? NULL : copyText(text);
  }
}

void prodigy_setting_save(const char *name, const char *text) {
  @autoreleasepool {
    [NSUserDefaults.standardUserDefaults setObject:@(text) forKey:@(name)];
  }
}

char *prodigy_device_name(void) {
  @autoreleasepool {
#if TARGET_OS_IPHONE
    __block NSString *name = nil;
    void (^read)(void) = ^{ name = UIDevice.currentDevice.name; };
    if (NSThread.isMainThread) read(); else dispatch_sync(dispatch_get_main_queue(), read);
    return copyText(name);
#else
    return copyText(NSHost.currentHost.localizedName ?: @"Mac");
#endif
  }
}

// 0 iPhone, 1 iPad, 2 Mac. Main thread only.
int prodigy_device_kind(void) {
#if TARGET_OS_IPHONE
  return UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPad ? 1 : 0;
#else
  return 2;
#endif
}

// Main thread only.
int prodigy_dark(void) {
#if TARGET_OS_IPHONE
  for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
    if (![scene isKindOfClass:UIWindowScene.class]) continue;
    UIUserInterfaceStyle style = ((UIWindowScene *)scene).traitCollection.userInterfaceStyle;
    return style != UIUserInterfaceStyleLight;
  }
  return 1;
#else
  NSAppearanceName match = [NSApp.effectiveAppearance
      bestMatchFromAppearancesWithNames:@[ NSAppearanceNameAqua, NSAppearanceNameDarkAqua ]];
  return [match isEqualToString:NSAppearanceNameDarkAqua];
#endif
}

uint8_t *prodigy_font(int fixed, size_t *length) {
  @autoreleasepool {
    *length = 0;
    CTFontRef font =
        CTFontCreateUIFontForLanguage(fixed ? kCTFontUIFontUserFixedPitch : kCTFontUIFontSystem, 17, NULL);
    if (fixed) {
      if (font != NULL) CFRelease(font);
#if TARGET_OS_IPHONE
      font = (CTFontRef)CFBridgingRetain([UIFont monospacedSystemFontOfSize:17 weight:UIFontWeightRegular]);
#else
      font = (CTFontRef)CFBridgingRetain([NSFont monospacedSystemFontOfSize:17 weight:NSFontWeightRegular]);
#endif
    }
    if (font == NULL) return NULL;
    NSURL *url = CFBridgingRelease(CTFontCopyAttribute(font, kCTFontURLAttribute));
    CFRelease(font);
#if !TARGET_OS_IPHONE
    // The Mac does not say where its own fixed-width font is.
    if (fixed && url == nil) url = [NSURL fileURLWithPath:@"/System/Library/Fonts/SFNSMono.ttf"];
#endif
    NSData *data = url == nil ? nil : [NSData dataWithContentsOfURL:url];
    return copyData(data, length);
  }
}

void prodigy_notifications_allow(void) {
  if (NSBundle.mainBundle.bundleIdentifier == nil) return;
  UNAuthorizationOptions options = UNAuthorizationOptionAlert | UNAuthorizationOptionSound;
  [UNUserNotificationCenter.currentNotificationCenter
      requestAuthorizationWithOptions:options
                    completionHandler:^(BOOL granted, NSError *error) {
                      (void)granted;
                      (void)error;
                    }];
}

void prodigy_notify(const char *name, const char *title, const char *text) {
  @autoreleasepool {
    if (NSBundle.mainBundle.bundleIdentifier == nil) return;
    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
    content.title = @(title);
    content.body = @(text);
    content.sound = UNNotificationSound.defaultSound;
    UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:@(name) content:content trigger:nil];
    [UNUserNotificationCenter.currentNotificationCenter addNotificationRequest:request withCompletionHandler:nil];
  }
}

int prodigy_asks_face(void) {
  LAContext *context = [LAContext new];
  (void)[context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:NULL];
  return context.biometryType == LABiometryTypeFaceID;
}

// Calls `done(owner, NULL)` once the device's owner has confirmed. Otherwise
// it says why, with no words if they only changed their mind.
void prodigy_confirm(const char *reason, void *owner, void (*done)(void *owner, const char *failure)) {
  @autoreleasepool {
    LAContext *context = [LAContext new];
    NSError *error = nil;
    if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&error]) {
#if TARGET_OS_SIMULATOR
      done(owner, NULL);
#else
      done(owner, error.localizedDescription.UTF8String ?: "This device cannot confirm its owner.");
#endif
      return;
    }
    [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication
            localizedReason:@(reason)
                      reply:^(BOOL yes, NSError *failure) {
                        BOOL cancelled = failure.code == LAErrorUserCancel || failure.code == LAErrorSystemCancel ||
                                         failure.code == LAErrorAppCancel;
                        done(owner, yes ? NULL : cancelled ? "" : failure.localizedDescription.UTF8String ?: "");
                      }];
  }
}
