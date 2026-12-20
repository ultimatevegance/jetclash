#pragma once
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <xpc/xpc.h>
#include <mach-o/dyld.h>
#include <net/if.h>
#include <unistd.h>

#define JC_APP "app.justus.JetClash"
#define JC_SERVICE JC_APP ".tun"
#define JC_MAINTENANCE JC_SERVICE ".maintenance"
#define JC_PLIST JC_SERVICE ".plist"
#define JC_LOCAL JC_SERVICE ".local"
#define JC_LOCAL_PLIST "/Library/LaunchDaemons/" JC_LOCAL ".plist"
// 2..5 belonged to the retired device handoff protocol. Never reuse them.
enum { Probe = 1, Maintain = 6, OpenChannel = 7 };
enum { Missing, Approval, Ready, Broken, Unsupported, Untrusted, Location, Busy, Cancelled, Failed };
#define JC_MAINTENANCE_NS (20ull * NSEC_PER_SEC)

// Connections we create must be activated before the last release, including
// on setup failure. Do not accept peers or exchange messages on this path.
// A connection *received* by a listener may simply be cancelled instead.
static inline void discardCreated(xpc_connection_t connection) {
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_CONNECTION)
            xpc_connection_cancel((xpc_connection_t)event);
    });
    xpc_connection_cancel(connection);
    xpc_connection_activate(connection);
}

static inline BOOL validRequest(xpc_object_t msg, int64_t op) {
    return msg && xpc_get_type(msg) == XPC_TYPE_DICTIONARY &&
        (op == Probe || op == Maintain || op == OpenChannel) &&
        xpc_dictionary_get_int64(msg, "op") == op && xpc_dictionary_get_count(msg) == 1;
}

// The separately authenticated upgrade connection has no data-plane methods.
static inline BOOL allowedRequest(xpc_object_t msg, int64_t op, BOOL maintenanceOnly) {
    return (op == Maintain) == maintenanceOnly && validRequest(msg, op);
}

static BOOL teamOK(NSString *s) {
    if (![s isKindOfClass:NSString.class] || s.length != 10) return NO;
    for (NSUInteger i = 0; i < 10; ++i) {
        unichar c = [s characterAtIndex:i];
        if (!(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9')) return NO;
    }
    return YES;
}

// An XPC reply can authorize only a private channel or maintenance. The Rust
// service issues separate, session-bound receipts for network operations.
static inline BOOL validReply(xpc_object_t reply, int64_t op) {
    if (!reply || xpc_get_type(reply) != XPC_TYPE_DICTIONARY ||
        xpc_dictionary_get_int64(reply, "op") != op) return NO;
    xpc_object_t result = xpc_dictionary_get_value(reply, "ok");
    if (!result || xpc_get_type(result) != XPC_TYPE_BOOL) return NO;
    BOOL ok = xpc_bool_get_value(result);
    size_t count = xpc_dictionary_get_count(reply);
    int64_t status = xpc_dictionary_get_int64(reply, "status");
    switch (op) {
        case Probe: return ok && count == 3 && (status == Ready || status == Busy);
        case Maintain:
            return ok ? count == 4 && status == Ready && xpc_dictionary_get_uint64(reply, "until") :
                        count == 3 && status == Busy;
        case OpenChannel: {
            xpc_object_t fd = xpc_dictionary_get_value(reply, "fd");
            return ok && count == 3 && fd && xpc_get_type(fd) == XPC_TYPE_FD;
        }
        default: return NO;
    }
}

// All participants are on this Mac and use the same sleep-inclusive clock.
static inline int maintenanceResult(xpc_object_t reply, uint64_t time) {
    if (!validReply(reply, Maintain)) return Broken;
    if (xpc_dictionary_get_int64(reply, "status") == Busy) return Busy;
    uint64_t until = xpc_dictionary_get_uint64(reply, "until");
    return until > time && until - time > 10ull * NSEC_PER_SEC &&
        until - time <= JC_MAINTENANCE_NS ? Ready : Broken;
}

static BOOL runtimeProtected(NSDictionary *info) {
    unsigned flags = [info[(__bridge id)kSecCodeInfoFlags] unsignedIntValue];
    if (!(flags & kSecCodeSignatureRuntime)) return NO;
    NSDictionary *e = info[(__bridge id)kSecCodeInfoEntitlementsDict];
    for (NSString *key in @[@"com.apple.security.get-task-allow",
                            @"com.apple.security.cs.allow-jit",
                            @"com.apple.security.cs.disable-library-validation",
                            @"com.apple.security.cs.allow-dyld-environment-variables",
                            @"com.apple.security.cs.allow-unsigned-executable-memory",
                            @"com.apple.security.cs.disable-executable-page-protection"])
        if ([e[key] boolValue]) return NO;
    return YES;
}

static BOOL hardened(NSDictionary *info) {
    return runtimeProtected(info) &&
        !([info[(__bridge id)kSecCodeInfoFlags] unsignedIntValue] & kSecCodeSignatureAdhoc);
}

static NSString *identity(NSString *team, NSString *identifier) {
    return [NSString stringWithFormat:
        @"anchor apple generic and identifier \"%@\" and "
         "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
         "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and "
         "certificate leaf[subject.OU] = \"%@\"", identifier, team];
}

static NSDictionary *signing(SecStaticCodeRef code) {
    CFDictionaryRef info = NULL;
    if (SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info)) return nil;
    return CFBridgingRelease(info);
}

static BOOL validates(SecStaticCodeRef code, NSString *requirement, BOOL nested) {
    SecRequirementRef req = NULL;
    NSString *policy = [requirement stringByAppendingString:@" and notarized"];
    if (SecRequirementCreateWithString((__bridge CFStringRef)policy, 0, &req)) return NO;
    SecCSFlags flags = kSecCSNoNetworkAccess | kSecCSStrictValidate | kSecCSCheckAllArchitectures |
        (nested ? kSecCSCheckNestedCode : 0);
    OSStatus err = SecStaticCodeCheckValidity(code, flags, req);
    CFRelease(req);
    return !err;
}

static BOOL correctJob(NSDictionary *job, NSString *team) {
    if (!teamOK(team)) return NO;
    NSDictionary *expected = @{
        @"Label":@JC_SERVICE, @"BundleProgram":@"Contents/MacOS/jetclash-service",
        @"MachServices":@{@JC_SERVICE:@YES, @JC_MAINTENANCE:@YES},
        @"SpawnConstraint":@{@"team-identifier":team, @"signing-identifier":@JC_SERVICE}
    };
    return [expected isEqual:job];
}

static NSString *codeHash(NSData *hash) {
    if (![hash isKindOfClass:NSData.class] || hash.length != 20) return nil;
    NSMutableString *hex = [NSMutableString string];
    const unsigned char *bytes = hash.bytes;
    for (NSUInteger i = 0; i < hash.length; ++i) [hex appendFormat:@"%02x", bytes[i]];
    return [hex copy];
}

static NSString *pin(NSString *requirement, NSString *hash) {
    return hash ? [requirement stringByAppendingFormat:@" and cdhash H\"%@\"", hash] : nil;
}

// The local distribution has no certificate identity shared across builds.
// Its peer requirement is always one exact CodeDirectory, pinned by either
// the administrator's installation record or the desktop's helper digest.
static inline NSString *localPeer(BOOL helper, const uint8_t *bytes) {
    if (!bytes) return nil;
    NSString *identifier = helper ? @JC_SERVICE : @JC_APP;
    return pin([NSString stringWithFormat:@"identifier \"%@\"", identifier],
               codeHash([NSData dataWithBytes:bytes length:20]));
}

// Validate the installed sibling offline. Keep the original bundle location
// and Team ID for the lifetime of the daemon, even across a Finder replacement.
static NSString *installedHash(NSString *path, NSString *requirement, BOOL nested) {
    char resolved[PATH_MAX];
    if (!realpath(path.fileSystemRepresentation, resolved) || ![path isEqual:@(resolved)]) return nil;
    NSURL *url = [NSURL fileURLWithPath:path];
    SecStaticCodeRef code = NULL;
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, 0, &code)) return nil;
    NSDictionary *info = signing(code);
    NSString *hash = hardened(info) && validates(code, requirement, nested) ?
        codeHash(info[(__bridge id)kSecCodeInfoUnique]) : nil;
    CFRelease(code);
    return hash;
}

typedef struct {
    __strong NSString *team, *root, *peer, *hash;
    uid_t owner;
} Package;

// Pin the validated sibling's actual CodeDirectory as well as its signing identity.
// Only a new registration can use a replacement daemon for network operations.
static inline int trust(BOOL daemon, Package *package) {
    char exe[PATH_MAX], real[PATH_MAX];
    uint32_t size = sizeof(exe);
    if (_NSGetExecutablePath(exe, &size) || !realpath(exe, real)) return Untrusted;
    NSString *path = @(real);
    NSString *root = path.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent;
    if (![root.pathExtension isEqual:@"app"]) return Untrusted;
    NSString *helper = [root stringByAppendingPathComponent:@"Contents/MacOS/jetclash-service"];
    if (daemon && ![path isEqual:helper]) return Untrusted;
    SecCodeRef running = NULL;
    SecStaticCodeRef selfCode = NULL;
    if (SecCodeCopySelf(0, &running)) return Untrusted;
    OSStatus err = SecCodeCopyStaticCode(running, 0, &selfCode);
    CFRelease(running);
    if (err) return Untrusted;
    NSDictionary *info = signing(selfCode);
    NSString *team = info[(__bridge id)kSecCodeInfoTeamIdentifier];
    BOOL ok = teamOK(team) && hardened(info) &&
        validates(selfCode, identity(team, daemon ? @JC_SERVICE : @JC_APP), !daemon);
    CFRelease(selfCode);
    if (!ok) return Untrusted;
    if (![root.stringByDeletingLastPathComponent isEqual:@"/Applications"]) return Location;
    NSString *other = identity(team, daemon ? @JC_APP : @JC_SERVICE);
    NSString *hash = installedHash(daemon ? root : helper, other, daemon);
    if (!hash) return Untrusted;
    NSString *plist = [root stringByAppendingPathComponent:@"Contents/Library/LaunchDaemons/" JC_PLIST];
    NSDictionary *job = [NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:plist] error:NULL];
    if (!correctJob(job, team)) return Broken;
    package->team = team;
    package->root = root;
    package->hash = hash;
    package->peer = pin(other, hash);
    return Ready;
}
