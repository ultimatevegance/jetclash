#import "wire.h"
#import "management.h"
#import "local.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>

@interface JCTunnel : NSObject
@property(nonatomic, strong) xpc_connection_t connection;
@property(atomic) BOOL invalidated;
@property(atomic, strong) dispatch_semaphore_t pending;
@end
@implementation JCTunnel
- (void)dealloc { if (_connection) xpc_connection_cancel(_connection); }
@end

static dispatch_time_t deadline(int seconds) {
    return dispatch_time(DISPATCH_TIME_NOW, seconds * (int64_t)NSEC_PER_SEC);
}

API_AVAILABLE(macos(13.0))
static JCTunnel *connectPeer(xpc_connection_t c, NSString *peer) {
    if (!c) return nil;
    if (!peer || xpc_connection_set_peer_code_signing_requirement(c, peer.UTF8String)) {
        discardCreated(c);
        return nil;
    }
    JCTunnel *session = [JCTunnel new];
    session.connection = c;
    __weak JCTunnel *weakSession = session;
    xpc_connection_set_event_handler(c, ^(xpc_object_t event) {
        // Only replies are expected. Never reconnect an interrupted lease.
        JCTunnel *lost = weakSession;
        if (!lost) return;
        lost.invalidated = YES;
        dispatch_semaphore_t pending = lost.pending;
        if (pending) dispatch_semaphore_signal(pending);
        if (event != XPC_ERROR_CONNECTION_INVALID) xpc_connection_cancel(lost.connection);
    });
    xpc_connection_activate(c);
    return session;
}

API_AVAILABLE(macos(13.0))
static JCTunnel *connectDaemon(NSString *peer, BOOL maintenanceOnly) {
    return connectPeer(xpc_connection_create_mach_service(
        maintenanceOnly ? JC_MAINTENANCE : JC_SERVICE, NULL,
        XPC_CONNECTION_MACH_SERVICE_PRIVILEGED), peer);
}

static xpc_object_t request(JCTunnel *s, int op) {
    if (!s || s.invalidated) return nil;
    xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_int64(msg, "op", op);
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    s.pending = sem;
    if (s.invalidated) { s.pending = nil; return nil; }
    __block xpc_object_t reply = nil;
    xpc_connection_send_message_with_reply(s.connection, msg,
        dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(xpc_object_t r) {
            if (xpc_get_type(r) == XPC_TYPE_DICTIONARY) reply = r;
            dispatch_semaphore_signal(sem);
        });
    long timeout = dispatch_semaphore_wait(sem, deadline(op == OpenChannel ? 2 : 5));
    s.pending = nil;
    if (timeout || s.invalidated || !validReply(reply, op)) {
        s.invalidated = YES;
        xpc_connection_cancel(s.connection);
        return nil;
    }
    return reply;
}

API_AVAILABLE(macos(13.0))
static int probe(NSString *peer) {
    JCTunnel *s = connectDaemon(peer, NO);
    xpc_object_t r = request(s, Probe);
    return r ? (int)xpc_dictionary_get_int64(r, "status") : Broken;
}

API_AVAILABLE(macos(13.0))
static int state(SMAppService *service, NSString *peer) {
    switch (service.status) {
        case SMAppServiceStatusNotRegistered: return Missing;
        case SMAppServiceStatusRequiresApproval: return Approval;
        case SMAppServiceStatusEnabled: return probe(peer);
        default: return Broken;
    }
}

API_AVAILABLE(macos(13.0))
static int manage(int action, uint64_t limit, NSString **trustedPeer) {
    Package package = {};
    int result = trust(NO, &package);
    if (result != Ready) return result;
    NSString *peer = package.peer;
    SMAppService *service = [SMAppService daemonServiceWithPlistName:@JC_PLIST];
    if (!service) return Broken;
    if (trustedPeer) {
        if (service.status != SMAppServiceStatusEnabled) return Broken;
        *trustedPeer = peer;
        return Ready;
    }
    if (action == 0) return state(service, peer);
    if (clock_gettime_nsec_np(CLOCK_MONOTONIC) >= limit) return Failed;
    if (action == 2) {
        [SMAppService openSystemSettingsLoginItems];
        return state(service, peer);
    }
    if (action == 3 || action == 4) {
        SMAppServiceStatus current = service.status;
        if (current != SMAppServiceStatusNotRegistered) {
            if (clock_gettime_nsec_np(CLOCK_MONOTONIC) >= limit) return Failed;
            JCTunnel *guard = nil;
            xpc_object_t receipt = nil;
            if (current == SMAppServiceStatusEnabled) {
                NSString *policy = maintenancePolicy(package.team, package.hash, previousHelpers());
                if (!policy) return Untrusted;
                guard = connectDaemon(policy, YES);
                receipt = request(guard, Maintain);
            }
            dispatch_semaphore_t done = dispatch_semaphore_create(0);
            __block NSError *error = nil;
            SMAppServiceStatus observed = service.status;
            uint64_t time = clock_gettime_nsec_np(CLOCK_MONOTONIC);
            if (time >= limit || limit - time <= 8ull * NSEC_PER_SEC) return Failed;
            int status = removalGate(action, current, observed, guard.invalidated, receipt, time);
            if (status != Ready) return status;
            [service unregisterWithCompletionHandler:^(NSError *e) {
                // Keep the connection alive through completion, even if the
                // caller times out. The daemon bounds a missing completion.
                if (guard) xpc_connection_cancel(guard.connection);
                error = e;
                dispatch_semaphore_signal(done);
            }];
            BOOL timeout = dispatch_semaphore_wait(done, deadline(8)) != 0;
            int removal = removalResult(timeout, timeout ? nil : error, service.status);
            if (timeout || removal != Missing) return removal;
        }
        if (action == 4) return Missing;
    } else if (service.status != SMAppServiceStatusNotRegistered) {
        return state(service, peer);
    }
    if (service.status != SMAppServiceStatusNotRegistered) return state(service, peer);
    if (clock_gettime_nsec_np(CLOCK_MONOTONIC) >= limit) return Failed;
    NSError *error = nil;
    if (![service registerAndReturnError:&error]) {
        int code = failure(error);
        if (code == Cancelled || code == Untrusted) return code;
        return service.status == SMAppServiceStatusRequiresApproval ? Approval : code;
    }
    return state(service, peer);
}

// SM status, static signature validation and register() are synchronous system
// calls. Bound the caller's wait too. Never enqueue a late repair after timeout.
static int boundedManagement(int action, NSString **outPeer) {
    if (@available(macOS 13.0, *)) {
        static dispatch_queue_t queue;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            queue = dispatch_queue_create(JC_SERVICE ".management", DISPATCH_QUEUE_SERIAL);
        });
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        int seconds = action ? 25 : 12;
        dispatch_time_t timeout = deadline(seconds);
        uint64_t limit = clock_gettime_nsec_np(CLOCK_MONOTONIC) + seconds * NSEC_PER_SEC;
        __block int result = Failed;
        __block NSString *peer = nil;
        BOOL preparing = outPeer != NULL;
        dispatch_async(queue, ^{
            @autoreleasepool {
                NSString *checked = nil;
                if (clock_gettime_nsec_np(CLOCK_MONOTONIC) < limit)
                    result = manage(action, limit, preparing ? &checked : NULL);
                peer = checked;
                dispatch_semaphore_signal(done);
            }
        });
        if (dispatch_semaphore_wait(done, timeout)) return Failed;
        if (outPeer) *outPeer = peer;
        return result;
    }
    return Unsupported;
}

int jc_tun_status(void) {
    @autoreleasepool { return boundedManagement(0, NULL); }
}

int jc_tun_manage(int action) {
    @autoreleasepool {
        if (action < 1 || action > 4) return Failed;
        return boundedManagement(action, NULL);
    }
}

void *jc_service_peer(void) {
    @autoreleasepool {
        NSString *peer = nil;
        if (boundedManagement(0, &peer) != Ready) return NULL;
        return (__bridge_retained void *)peer;
    }
}

void jc_service_release(void *handle) {
    @autoreleasepool { if (handle) (void)CFBridgingRelease(handle); }
}

// Only a connected socket pair may become the session transport. A device
// or regular file from an obsolete or malformed peer must never be used.
static int openChannel(JCTunnel *s) {
    xpc_object_t reply = request(s, OpenChannel);
    if (!reply) return -1;
    int fd = xpc_dictionary_dup_fd(reply, "fd");
    if (fd < 0) return -1;
    struct sockaddr_un addr = {};
    socklen_t len = sizeof(addr);
    int type = 0, one = 1;
    socklen_t size = sizeof(type);
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_STREAM ||
        getpeername(fd, (struct sockaddr *)&addr, &len) || addr.sun_family != AF_UNIX ||
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) {
        close(fd);
        return -1;
    }
    return fd;
}

int jc_service_channel(void *handle) {
    @autoreleasepool {
        if (!handle) return -1;
        if (@available(macOS 13.0, *)) {
            return openChannel(connectDaemon((__bridge NSString *)handle, NO));
        }
        return -1;
    }
}

int jc_service_approved(void) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            dispatch_semaphore_t done = dispatch_semaphore_create(0);
            __block BOOL approved = NO;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                @autoreleasepool {
                    SMAppService *s = [SMAppService daemonServiceWithPlistName:@JC_PLIST];
                    approved = s && s.status == SMAppServiceStatusEnabled;
                    dispatch_semaphore_signal(done);
                }
            });
            return !dispatch_semaphore_wait(done, deadline(1)) && approved;
        }
        return 0;
    }
}

int jc_local_check(const char *path, int helper, pid_t pid, uid_t uid, uint8_t out[20]) {
    @autoreleasepool {
        return path && localCode(@(path), helper != 0, pid, uid, out);
    }
}

int jc_no_extra_access(int fd) {
    return fd >= 0 && noExtraAccess(fd);
}

// Legacy launchd jobs have their own system consent state. A successful XPC
// probe alone must not keep a lease alive after background access is revoked.
int jc_local_status(int settings) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            dispatch_semaphore_t done = dispatch_semaphore_create(0);
            __block int result = Failed;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                @autoreleasepool {
                    if (settings) [SMAppService openSystemSettingsLoginItems];
                    NSURL *url = [NSURL fileURLWithPath:@JC_LOCAL_PLIST];
                    switch ([SMAppService statusForLegacyURL:url]) {
                        case SMAppServiceStatusEnabled: result = Ready; break;
                        case SMAppServiceStatusRequiresApproval: result = Approval; break;
                        case SMAppServiceStatusNotRegistered: result = Missing; break;
                        default: result = Broken;
                    }
                    dispatch_semaphore_signal(done);
                }
            });
            return dispatch_semaphore_wait(done, deadline(settings ? 5 : 1)) ? Failed : result;
        }
        return Unsupported;
    }
}

int jc_local_connect(const uint8_t helper[20], int channel) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            JCTunnel *s = connectPeer(xpc_connection_create_mach_service(
                JC_LOCAL, NULL, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED), localPeer(YES, helper));
            if (channel) return openChannel(s);
            xpc_object_t r = request(s, Probe);
            return r ? (int)xpc_dictionary_get_int64(r, "status") : Broken;
        }
        return channel ? -1 : Unsupported;
    }
}
