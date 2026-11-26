// Declarations only, so the compiler can read FBSimulatorControl's Swift interface, which names
// these four CoreSimulator classes. Apple ships CoreSimulator without headers; the real classes are
// loaded at run time by FBSimulatorControlFrameworkLoader. dragon-axd never calls them itself.
#import <Foundation/Foundation.h>
@interface SimDevice : NSObject
@end
@interface SimDeviceSet : NSObject
@end
@interface SimDeviceType : NSObject
@end
@interface SimRuntime : NSObject
@end
