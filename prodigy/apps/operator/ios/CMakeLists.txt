# The iPhone and iPad bundle around the Rust static library. Use build.sh.
cmake_minimum_required(VERSION 3.28)
project(ProdigyOperator LANGUAGES C OBJC)

set(PRODIGY_APP_LIBRARY "" CACHE FILEPATH "libprodigy_operator_ios.a")
set(PRODIGY_IOS_BUNDLE_ID "io.prodigy.operator" CACHE STRING "Bundle ID")
set(PRODIGY_IOS_TEAM "" CACHE STRING "Development team for device builds")

set(sources bundle/main.m bundle/Assets.xcassets)
set_source_files_properties(bundle/Assets.xcassets PROPERTIES MACOSX_PACKAGE_LOCATION Resources)
add_executable(Prodigy MACOSX_BUNDLE ${sources})
target_compile_options(Prodigy PRIVATE $<$<COMPILE_LANGUAGE:OBJC>:-fobjc-arc -fno-objc-exceptions -Wall -Wextra>)
target_link_libraries(Prodigy PRIVATE "${PRODIGY_APP_LIBRARY}" c++ iconv
  "-framework AVFoundation" "-framework Contacts" "-framework CoreBluetooth" "-framework CoreGraphics"
  "-framework CoreHaptics" "-framework CoreLocation" "-framework CoreMedia" "-framework CoreMotion"
  "-framework CoreText" "-framework CoreVideo" "-framework Foundation" "-framework LocalAuthentication"
  "-framework Metal" "-framework Photos" "-framework QuartzCore" "-framework Security" "-framework StoreKit"
  "-framework UIKit" "-framework UserNotifications" "-framework WebKit")
set_target_properties(Prodigy PROPERTIES
  MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/bundle/Info.plist"
  XCODE_ATTRIBUTE_ASSETCATALOG_COMPILER_APPICON_NAME AppIcon
  XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS "${CMAKE_CURRENT_SOURCE_DIR}/bundle/App.entitlements"
  XCODE_ATTRIBUTE_CODE_SIGN_IDENTITY[sdk=iphonesimulator*] "-"
  XCODE_ATTRIBUTE_CODE_SIGN_IDENTITY[sdk=iphoneos*] "Apple Development"
  XCODE_ATTRIBUTE_CODE_SIGN_STYLE Automatic
  XCODE_ATTRIBUTE_DEVELOPMENT_TEAM "${PRODIGY_IOS_TEAM}"
  XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "${PRODIGY_IOS_BUNDLE_ID}"
  XCODE_ATTRIBUTE_TARGETED_DEVICE_FAMILY "1,2"
)
