// In-process fixtures only. Never register a job or touch system networking.
#import "wire.h"
#import "management.h"
#import "channel.h"
#include <assert.h>

extern int jc_service_channel(void *);
extern void jc_service_release(void *);
extern int jc_tun_manage(int);

static void messages(void) {
    assert(jc_service_channel(NULL) < 0);
    jc_service_release(NULL);
    assert(jc_tun_manage(0) == Failed && jc_tun_manage(5) == Failed);
    for (int op = -1; op <= 8; ++op) {
        xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_int64(msg, "op", op);
        assert(allowedRequest(msg, op, YES) == (op == Maintain));
        assert(allowedRequest(msg, op, NO) == (op == Probe || op == OpenChannel));
        xpc_dictionary_set_string(msg, "path", "/unexpected");
        assert(!allowedRequest(msg, op, YES) && !allowedRequest(msg, op, NO));
    }
}

static void signatures(void) {
    assert(teamOK(@"ABC1234567") && !teamOK(@"") && !teamOK(nil));
    assert(!teamOK(@"ABC123456\"") && !teamOK(@"abcdefghij"));
    id flags = (__bridge id)kSecCodeInfoFlags;
    id ent = (__bridge id)kSecCodeInfoEntitlementsDict;
    assert(!hardened(@{}));
    assert(!hardened(@{flags:@(kSecCodeSignatureAdhoc | kSecCodeSignatureRuntime)}));
    assert(!hardened(@{flags:@(kSecCodeSignatureRuntime),
                      ent:@{@"com.apple.security.get-task-allow":@YES}}));
    assert(!hardened(@{flags:@(kSecCodeSignatureRuntime),
                      ent:@{@"com.apple.security.cs.allow-jit":@YES}}));
    assert(hardened(@{flags:@(kSecCodeSignatureRuntime)}));
    NSData *data = [NSData dataWithContentsOfFile:@JC_PLIST];
    assert(data);
    NSMutableDictionary *job = [NSPropertyListSerialization propertyListWithData:data
        options:NSPropertyListMutableContainers format:NULL error:NULL];
    assert(!correctJob(job, @"ABC1234567"));
    job[@"SpawnConstraint"][@"team-identifier"] = @"ABC1234567";
    assert(correctJob(job, @"ABC1234567") && !correctJob(job, @"XYZ1234567"));
    [job[@"MachServices"] removeObjectForKey:@JC_MAINTENANCE];
    assert(!correctJob(job, @"ABC1234567"));
    job[@"MachServices"][@JC_MAINTENANCE] = @YES;
    job[@"ProgramArguments"] = @[@"forbidden"];
    assert(!correctJob(job, @"ABC1234567"));
    NSString *req = identity(@"ABC1234567", @JC_SERVICE);
    assert([req containsString:@"anchor apple generic"] &&
           [req containsString:@"1.2.840.113635.100.6.1.13"] &&
           [req containsString:@"1.2.840.113635.100.6.2.6"] &&
           [req containsString:@"identifier \"" JC_SERVICE "\""]);
    for (NSString *suffix in @[@" and notarized",
             @" and cdhash H\"0123456789abcdef0123456789abcdef01234567\""]) {
        SecRequirementRef compiled = NULL;
        assert(!SecRequirementCreateWithString(
            (__bridge CFStringRef)[req stringByAppendingString:suffix], 0, &compiled));
        CFRelease(compiled);
    }
}

static void upgrades(void) {
    NSString *team = @"ABC1234567";
    NSString *current = @"0123456789abcdef0123456789abcdef01234567";
    NSString *prior = @"89abcdef0123456789abcdef0123456789abcdef";
    NSString *normal = pin(identity(team, @JC_SERVICE), current);
    NSString *upgrade = maintenancePolicy(team, current, @[prior]);
    assert(![normal containsString:prior] && [normal containsString:current]);
    NSString *suffix = [NSString stringWithFormat:
        @" and (cdhash H\"%@\" or cdhash H\"%@\")", current, prior];
    assert([upgrade hasPrefix:identity(team, @JC_SERVICE)] && [upgrade hasSuffix:suffix]);
    assert(!pin(normal, nil) && !codeHash([NSData data]));
    uint8_t bytes[20] = {0x12, 0x34, 0xab, 0xcd};
    assert([codeHash([NSData dataWithBytes:bytes length:20])
        isEqual:@"1234abcd00000000000000000000000000000000"]);
    assert(!maintenancePolicy(@"ADHOC", current, @[prior]));
    assert(!maintenancePolicy(team, nil, @[prior]));
    assert(!maintenancePolicy(team, current, @[@""]));
    assert(!maintenancePolicy(team, current, @[[prior stringByReplacingOccurrencesOfString:@"a"
                                                                             withString:@"\""]]));
    assert(!maintenancePolicy(team, current, @[prior.uppercaseString]));
    assert(!installedHash(@"/not-a-jetclash-app", identity(team, @JC_APP), YES));
    for (NSString *req in @[normal, upgrade, maintenancePolicy(team, current, previousHelpers())]) {
        SecRequirementRef compiled = NULL;
        assert(!SecRequirementCreateWithString((__bridge CFStringRef)req, 0, &compiled));
        CFRelease(compiled);
    }
}

static void maintenance(void) {
    Maintenance lock = {};
    NSObject *first = [NSObject new], *other = [NSObject new];
    assert(!reserve(&lock, 1, first, YES));
    assert(reserve(&lock, 2, first, NO));
    assert(reserved(&lock, 3, nil) && !reserve(&lock, 4, other, NO));
    assert(reserved(&lock, 5, other) && !reserved(&lock, 6, first));
    assert(reserve(&lock, 7, other, NO));
    assert(!reserved(&lock, 7 + JC_MAINTENANCE_NS, nil));
    assert(maintenanceResult(nil, 0) == Broken);
    xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_int64(m, "op", Maintain);
    assert(validRequest(m, Maintain));
    xpc_dictionary_set_int64(m, "status", Busy);
    assert(maintenanceResult(m, 0) == Broken);
    xpc_dictionary_set_bool(m, "ok", false);
    assert(maintenanceResult(m, 0) == Busy);
    xpc_dictionary_set_int64(m, "status", Ready);
    xpc_dictionary_set_bool(m, "ok", true);
    assert(maintenanceResult(m, 0) == Broken);
    xpc_dictionary_set_uint64(m, "until", JC_MAINTENANCE_NS);
    assert(maintenanceResult(m, 1) == Ready);
    assert(maintenanceResult(m, 11ull * NSEC_PER_SEC) == Broken);
    assert(maintenanceResult(m, JC_MAINTENANCE_NS) == Broken);
    assert(!validRequest(m, Maintain));
    xpc_dictionary_set_string(m, "unexpected", "field");
    assert(maintenanceResult(m, 1) == Broken);
    xpc_dictionary_set_value(m, "unexpected", NULL);
    NSError *cancel = [NSError errorWithDomain:NSOSStatusErrorDomain
        code:errAuthorizationCanceled userInfo:nil];
    NSError *denied = [NSError errorWithDomain:@"SMAppServiceErrorDomain"
        code:kSMErrorAuthorizationFailure userInfo:nil];
    assert(failure(denied) == Failed && failure(cancel) == Cancelled);
    assert(failure([NSError errorWithDomain:denied.domain code:denied.code
        userInfo:@{NSUnderlyingErrorKey:cancel}]) == Cancelled);
    if (@available(macOS 13.0, *)) {
        SMAppServiceStatus enabled = SMAppServiceStatusEnabled;
        SMAppServiceStatus pending = SMAppServiceStatusRequiresApproval;
        assert(removalGate(4, pending, pending, NO, nil, 1) == Ready);
        assert(removalGate(3, pending, pending, NO, nil, 1) == Approval);
        assert(removalGate(4, pending, enabled, NO, nil, 1) == Broken);
        assert(removalGate(4, enabled, pending, NO, m, 1) == Broken);
        assert(removalGate(4, enabled, enabled, NO, nil, 1) == Broken);
        assert(removalGate(4, enabled, enabled, YES, m, 1) == Broken);
        assert(removalGate(4, enabled, enabled, NO, m, JC_MAINTENANCE_NS) == Broken);
        assert(removalGate(4, enabled, enabled, NO, m, 1) == Ready);
        assert(removalGate(3, enabled, enabled, NO, m, 1) == Ready);
        assert(removalGate(1, enabled, enabled, NO, m, 1) == Broken);
        xpc_dictionary_set_int64(m, "status", Busy);
        assert(removalGate(3, enabled, enabled, NO, m, 1) == Broken);
        xpc_dictionary_set_value(m, "until", NULL);
        xpc_dictionary_set_bool(m, "ok", false);
        assert(removalGate(3, enabled, enabled, NO, m, 1) == Busy);
        assert(removalResult(NO, cancel, SMAppServiceStatusEnabled) == Cancelled);
        assert(removalResult(NO, nil, SMAppServiceStatusEnabled) == Failed);
        assert(removalResult(YES, nil, SMAppServiceStatusEnabled) == Failed);
        assert(removalResult(YES, nil, SMAppServiceStatusNotRegistered) == Failed);
        assert(removalResult(YES, nil, SMAppServiceStatusRequiresApproval) == Failed);
        assert(removalResult(NO, nil, SMAppServiceStatusNotRegistered) == Missing);
    }
}

int main(void) {
    @autoreleasepool {
        messages();
        signatures();
        maintenance();
        upgrades();
        puts("PASS: XPC schema, signing, upgrade pins, maintenance, expiry and errors");
    }
}
