#pragma once
#import "wire.h"
#import <ServiceManagement/ServiceManagement.h>

// Add a prior daemon only after validating its final, notarized release.
// No version with this protocol has shipped yet. Never read pins from a
// mutable file, launchd, an update response, or the daemon being replaced.
static inline NSArray<NSString *> *previousHelpers(void) {
    return @[];
}

static inline NSString *maintenancePolicy(NSString *team, NSString *current,
                                           NSArray<NSString *> *previous) {
    if (!teamOK(team) || !current || !previous || previous.count > 16) return nil;
    NSCharacterSet *invalid = [NSCharacterSet characterSetWithCharactersInString:
        @"0123456789abcdef"].invertedSet;
    NSMutableArray *pins = [NSMutableArray array];
    for (NSString *hash in [@[current] arrayByAddingObjectsFromArray:previous]) {
        if (![hash isKindOfClass:NSString.class] || hash.length != 40 ||
            [hash rangeOfCharacterFromSet:invalid].location != NSNotFound) return nil;
        NSString *clause = [NSString stringWithFormat:@"cdhash H\"%@\"", hash];
        if (![pins containsObject:clause]) [pins addObject:clause];
    }
    return [NSString stringWithFormat:@"%@ and (%@)", identity(team, @JC_SERVICE),
            [pins componentsJoinedByString:@" or "]];
}

// AuthorizationFailure means a missing right. Only a specific cancellation
// (possibly nested under that failure) maps to the user-cancelled ABI value.
static int failure(NSError *error) {
    int result = Failed;
    for (unsigned depth = 0; depth < 8 && [error isKindOfClass:NSError.class]; ++depth) {
        if (([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSUserCancelledError) ||
            ([error.domain isEqual:NSOSStatusErrorDomain] && error.code == errAuthorizationCanceled))
            return Cancelled;
        BOOL sm = [error.domain isEqual:@"CFErrorDomainLaunchd"] ||
                  [error.domain isEqual:@"SMAppServiceErrorDomain"];
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 150000 && !defined(JC_TEST_OLD_SDK)
        if (@available(macOS 15.0, *)) sm |= [error.domain isEqual:SMAppServiceErrorDomain];
#endif
        if (sm && error.code == kSMErrorInvalidSignature) return Untrusted;
        if (sm && error.code == kSMErrorLaunchDeniedByUser) result = Approval;
        error = error.userInfo[NSUnderlyingErrorKey];
    }
    return result;
}

// System Settings also reports RequiresApproval after consent is revoked.
// That registration is ineligible to run; only explicit removal is allowed.
// Re-read the status immediately before unregistering. A change to Enabled
// requires a fresh lock on the matching daemon, never just a successful probe.
API_AVAILABLE(macos(13.0))
static int removalGate(int action, SMAppServiceStatus initial, SMAppServiceStatus current,
                       BOOL invalidated, xpc_object_t receipt, uint64_t time) {
    if ((action != 3 && action != 4) || initial != current) return Broken;
    if (current == SMAppServiceStatusRequiresApproval)
        return action == 4 && !receipt ? Ready : Approval;
    if (current != SMAppServiceStatusEnabled || invalidated) return Broken;
    return maintenanceResult(receipt, time);
}

// An unconfirmed asynchronous removal must never trigger a delayed register.
API_AVAILABLE(macos(13.0))
static int removalResult(BOOL timeout, NSError *error, SMAppServiceStatus observed) {
    if (timeout) return Failed;
    if (error) return failure(error);
    return observed == SMAppServiceStatusNotRegistered ? Missing : Failed;
}
