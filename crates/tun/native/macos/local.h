#pragma once
#import "wire.h"
#include <libproc.h>
#include <sys/acl.h>

static inline BOOL localRuntime(NSDictionary *info) {
    return runtimeProtected(info) &&
        ([info[(__bridge id)kSecCodeInfoFlags] unsignedIntValue] & kSecCodeSignatureAdhoc) &&
        !info[(__bridge id)kSecCodeInfoTeamIdentifier] &&
        ![info[(__bridge id)kSecCodeInfoEntitlementsDict] count];
}

// Validate the complete bundle including its nested code, or the standalone
// helper. For a running client, also bind the administrator's decision to its
// live process, original UID and approved code hash. No bundle identifier is
// by itself an authorization.
static inline BOOL localCode(NSString *path, BOOL helper, pid_t pid, uid_t uid, uint8_t out[20]) {
    char resolved[PATH_MAX];
    if (!out || !path || !realpath(path.fileSystemRepresentation, resolved) ||
        ![path isEqual:@(resolved)]) return NO;
    SecStaticCodeRef code = NULL;
    NSURL *url = [NSURL fileURLWithPath:path];
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, 0, &code)) return NO;
    NSDictionary *info = signing(code);
    NSData *hash = info[(__bridge id)kSecCodeInfoUnique];
    BOOL valid = localRuntime(info) && codeHash(hash) != nil;
    SecRequirementRef req = NULL;
    if (valid) {
        NSString *policy = localPeer(helper, hash.bytes);
        SecCSFlags flags = kSecCSNoNetworkAccess | kSecCSStrictValidate |
            kSecCSCheckAllArchitectures | (helper ? 0 : kSecCSCheckNestedCode);
        valid = !SecRequirementCreateWithString((__bridge CFStringRef)policy, 0, &req) &&
                !SecStaticCodeCheckValidity(code, flags, req);
    }
    CFRelease(code);
    if (valid && pid) {
        char image[PROC_PIDPATHINFO_MAXSIZE] = {};
        struct proc_bsdinfo bsd = {};
        NSString *expected = helper ? path : [path stringByAppendingPathComponent:@"Contents/MacOS/jetclash"];
        valid = pid > 1 && proc_pidpath(pid, image, sizeof(image)) > 0 && [expected isEqual:@(image)] &&
            proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) == sizeof(bsd) &&
            bsd.pbi_uid == uid && bsd.pbi_ruid == uid;
        SecCodeRef live = NULL;
        NSDictionary *attrs = @{(__bridge id)kSecGuestAttributePid:@(pid)};
        if (valid && !SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs, 0, &live)) {
            valid = !SecCodeCheckValidity(live, kSecCSNoNetworkAccess, req);
            CFRelease(live);
        } else {
            valid = NO;
        }
    }
    if (req) CFRelease(req);
    if (valid) memcpy(out, hash.bytes, 20);
    return valid;
}

static inline BOOL noExtraAccess(int fd) {
    // On APFS an absent extended ACL is reported as ENOENT. Fail closed on
    // an unreadable ACL, or on any entry (including inherited entries).
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (!acl) return errno == ENOENT;
    acl_entry_t entry = NULL;
    int result = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
    BOOL empty = result == -1 && errno == EINVAL;
    acl_free(acl);
    return empty;
}
