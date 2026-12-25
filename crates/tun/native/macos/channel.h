#pragma once
#import "wire.h"

typedef void (^Receive)(xpc_connection_t, xpc_object_t);

// The listener requirement is the initial filter. Each accepted connection
// also needs its own pin before the first message reaches the serial queue.
API_AVAILABLE(macos(13.0))
static inline void acceptPinned(xpc_connection_t peer, dispatch_queue_t queue,
                                NSString *required, Receive receive) {
    xpc_connection_set_target_queue(peer, queue);
    if (!required || xpc_connection_set_peer_code_signing_requirement(peer, required.UTF8String)) {
        xpc_connection_cancel(peer);
        return;
    }
    xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
        @autoreleasepool { receive(peer, msg); }
    });
    xpc_connection_activate(peer);
}

// Accessed only on the daemon's serial queue. The XPC connection itself is
// the lock owner; a PID, UID or new connection cannot stand in for it.
typedef struct {
    __strong id peer;
    uint64_t until;
} Maintenance;

static BOOL reserved(Maintenance *m, uint64_t time, id disconnected) {
    if (time >= m->until || (disconnected && m->peer == disconnected)) {
        m->peer = nil;
        m->until = 0;
    }
    return m->peer != nil;
}

static BOOL reserve(Maintenance *m, uint64_t time, id peer, BOOL occupied) {
    if (!peer || occupied || reserved(m, time, nil)) return NO;
    m->peer = peer;
    m->until = time + JC_MAINTENANCE_NS;
    return YES;
}

// Call only after authenticating the operation and the console session.
// Existing sessions may open concurrent API connections. A maintenance
// lock excludes new connections; only an idle service grants that lock.
static inline BOOL answerControl(Maintenance *m, xpc_connection_t peer, int64_t op,
                                 BOOL occupied, uint64_t time, xpc_object_t reply) {
    BOOL busy = reserved(m, time, nil) || occupied;
    BOOL ok = NO;
    if (op == Probe) {
        xpc_dictionary_set_int64(reply, "status", busy ? Busy : Ready);
        ok = YES;
    } else if (op == Maintain) {
        ok = reserve(m, time, peer, occupied);
        xpc_dictionary_set_int64(reply, "status", ok ? Ready : Busy);
        if (ok) xpc_dictionary_set_uint64(reply, "until", m->until);
    } else if (op != OpenChannel || !reserved(m, time, nil)) {
        return NO;
    }
    xpc_dictionary_set_int64(reply, "op", op);
    xpc_dictionary_set_bool(reply, "ok", ok);
    xpc_connection_send_message(peer, reply);
    return YES;
}
