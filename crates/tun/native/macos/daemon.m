// launchd supplies both listeners. Ordinary peers never receive a device or
// a controller handle. Only the service end of a fresh socketpair is handed
// to the Rust worker. Maintenance has no access to that path.
#import "channel.h"
#import <SystemConfiguration/SystemConfiguration.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/stat.h>

typedef int (*AcceptChannel)(int, uid_t, pid_t);
typedef int (*Occupied)(void);
typedef void (*Shutdown)(void);
static Maintenance lock;
static BOOL stopping;

int jc_service_console(uid_t uid) {
    @autoreleasepool {
        uid_t active = 0;
        NSString *name = CFBridgingRelease(SCDynamicStoreCopyConsoleUser(NULL, &active, NULL));
        return uid > 0 && active == uid && name.length && ![name isEqual:@"loginwindow"];
    }
}

static BOOL pairForPeer(xpc_object_t reply, uid_t uid, pid_t pid, AcceptChannel accept) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return NO;
    int one = 1;
    if (fcntl(pair[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(pair[1], F_SETFD, FD_CLOEXEC) < 0 ||
        setsockopt(pair[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) {
        close(pair[0]); close(pair[1]);
        return NO;
    }
    // The callback consumes pair[0] even if the worker pool is full.
    BOOL ok = accept(pair[0], uid, pid);
    if (ok) {
        xpc_dictionary_set_fd(reply, "fd", pair[1]);
        xpc_dictionary_set_bool(reply, "ok", true);
        xpc_dictionary_set_int64(reply, "op", OpenChannel);
    }
    close(pair[1]);
    return ok;
}

API_AVAILABLE(macos(13.0))
static xpc_connection_t serve(BOOL maintenance, Package package, dispatch_queue_t serial,
                              AcceptChannel accept, Occupied occupied) {
    NSString *initial = maintenance ? identity(package.team, @JC_APP) : package.peer;
    dispatch_queue_t auth = dispatch_queue_create(JC_SERVICE ".auth", DISPATCH_QUEUE_SERIAL);
    const char *name = package.owner ? JC_LOCAL : (maintenance ? JC_MAINTENANCE : JC_SERVICE);
    xpc_connection_t listener = xpc_connection_create_mach_service(
        name, auth, XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!listener) return nil;
    if (xpc_connection_set_peer_code_signing_requirement(listener, initial.UTF8String)) {
        discardCreated(listener);
        return nil;
    }
    xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
        @autoreleasepool {
            if (xpc_get_type(event) != XPC_TYPE_CONNECTION) return;
            NSString *required = maintenance ?
                pin(initial, installedHash(package.root, initial, YES)) : initial;
            acceptPinned((xpc_connection_t)event, serial, required,
                         ^(xpc_connection_t peer, xpc_object_t msg) {
                uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY) {
                    reserved(&lock, now, peer);
                    return;
                }
                int64_t op = xpc_dictionary_get_int64(msg, "op");
                uid_t uid = xpc_connection_get_euid(peer);
                pid_t pid = xpc_connection_get_pid(peer);
                xpc_object_t reply = xpc_dictionary_create_reply(msg);
                if (stopping || !reply || !allowedRequest(msg, op, maintenance) ||
                    pid <= 1 || (package.owner && uid != package.owner) || !jc_service_console(uid)) {
                    xpc_connection_cancel(peer);
                    return;
                }
                if (answerControl(&lock, peer, op, occupied(), now, reply)) return;
                if (op == OpenChannel && !maintenance && pairForPeer(reply, uid, pid, accept))
                    xpc_connection_send_message(peer, reply);
                else
                    xpc_connection_cancel(peer);
            });
        }
    });
    xpc_connection_activate(listener);
    return listener;
}

int jc_service_run(AcceptChannel accept, Occupied occupied, Shutdown shutdown, Occupied boot,
                   uid_t owner, const uint8_t *desktop) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            Package package = {};
            if (getuid() || geteuid() || getppid() != 1) return 1;
            if (owner) {
                // Rust has already checked this root-owned installation,
                // executable and grant. Never learn a new client from /Applications.
                package.owner = owner;
                package.peer = localPeer(NO, desktop);
                if (!package.peer) return 1;
            } else if (desktop || trust(YES, &package) != Ready) {
                return 1;
            }
            umask(0077);
            if (signal(SIGCHLD, SIG_DFL) == SIG_ERR) return 1;
            if (!boot()) return 1;
            dispatch_queue_t serial = dispatch_queue_create(JC_SERVICE ".requests", DISPATCH_QUEUE_SERIAL);
            signal(SIGTERM, SIG_IGN);
            dispatch_source_t term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, serial);
            dispatch_source_set_event_handler(term, ^{
                stopping = YES;
                shutdown();
            });
            dispatch_activate(term);
            xpc_connection_t normal = serve(NO, package, serial, accept, occupied);
            xpc_connection_t maintenance = owner ? nil : serve(YES, package, serial, accept, occupied);
            if (!normal || (!owner && !maintenance)) return 1;
            // dispatch_main never returns; keep the sources alive permanently.
            (void)CFBridgingRetain(term);
            (void)CFBridgingRetain(normal);
            if (maintenance) (void)CFBridgingRetain(maintenance);
            dispatch_main();
        }
        return 1;
    }
}
