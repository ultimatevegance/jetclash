// Private, anonymous endpoints in this unprivileged test process. Exercise
// the real client transport without a Mach service, SM registration or TUN.
#import "client.m"
#import "channel.h"
#include <assert.h>

static NSString *testPin(void) {
    SecCodeRef running = NULL;
    SecStaticCodeRef code = NULL;
    assert(!SecCodeCopySelf(0, &running));
    assert(!SecCodeCopyStaticCode(running, 0, &code));
    NSDictionary *info = signing(code);
    CFRelease(code);
    CFRelease(running);
    NSString *hash = codeHash(info[(__bridge id)kSecCodeInfoUnique]);
    assert(hash && !hardened(info) && localRuntime(info));
    NSData *cdhash = info[(__bridge id)kSecCodeInfoUnique];
    return localPeer(NO, cdhash.bytes);
}

static xpc_connection_t endpoint(NSString *initial, NSString *required,
                                 dispatch_queue_t queue, Receive receive) {
    dispatch_queue_t checks = dispatch_queue_create("test.validation", DISPATCH_QUEUE_SERIAL);
    xpc_connection_t listener = xpc_connection_create(NULL, checks);
    assert(listener && !xpc_connection_set_peer_code_signing_requirement(listener, initial.UTF8String));
    xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
        @autoreleasepool {
            if (xpc_get_type(event) != XPC_TYPE_CONNECTION) return;
            acceptPinned((xpc_connection_t)event, queue, required, receive);
        }
    });
    xpc_connection_activate(listener);
    return listener;
}

static xpc_connection_t serve(NSString *initial, NSString *required, Receive respond) {
    dispatch_queue_t queue = dispatch_queue_create("test.service", DISPATCH_QUEUE_SERIAL);
    return endpoint(initial, required, queue, ^(xpc_connection_t peer, xpc_object_t msg) {
        if (xpc_get_type(msg) == XPC_TYPE_DICTIONARY) respond(peer, msg);
    });
}

static JCTunnel *openTest(xpc_connection_t listener, NSString *policy) {
    xpc_endpoint_t endpoint = xpc_endpoint_create(listener);
    assert(endpoint);
    JCTunnel *client = connectPeer(xpc_connection_create_from_endpoint(endpoint), policy);
    assert(client);
    return client;
}

static xpc_object_t success(xpc_object_t msg, int op) {
    assert(validRequest(msg, op));
    xpc_object_t reply = xpc_dictionary_create_reply(msg);
    assert(reply);
    xpc_dictionary_set_int64(reply, "op", op);
    xpc_dictionary_set_bool(reply, "ok", true);
    return reply;
}

static void roundTrip(NSString *policy) {
    __block int other = -1;
    xpc_connection_t service = serve(policy, policy, ^(xpc_connection_t peer, xpc_object_t msg) {
        int op = (int)xpc_dictionary_get_int64(msg, "op");
        xpc_object_t reply = success(msg, op);
        switch (op) {
            case Probe: xpc_dictionary_set_int64(reply, "status", Ready); break;
            case OpenChannel: {
                int fds[2];
                assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
                xpc_dictionary_set_fd(reply, "fd", fds[0]);
                assert(write(fds[1], "OK", 2) == 2);
                close(fds[0]);
                other = fds[1];
                break;
            }
            default: assert(0);
        }
        xpc_connection_send_message(peer, reply);
    });
    JCTunnel *s = openTest(service, policy);
    assert(request(s, Probe));
    int fd = openChannel(s);
    assert(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    char data[2];
    assert(read(fd, data, 2) == 2 && !memcmp(data, "OK", 2));
    close(other);
    assert(!read(fd, data, 2));
    close(fd);
    xpc_connection_cancel(service);
}

static void noReceipt(NSString *policy, NSString *clientPin, Receive respond) {
    xpc_connection_t service = serve(policy, policy, respond);
    JCTunnel *s = openTest(service, clientPin);
    assert(openChannel(s) == -1);
    xpc_connection_cancel(service);
}

static void wrongClient(NSString *policy, NSString *initial, NSString *required) {
    xpc_connection_t service = serve(initial, required, ^(xpc_connection_t peer, xpc_object_t msg) {
        (void)peer; (void)msg;
        assert(0 && "untrusted request reached the service");
    });
    JCTunnel *s = openTest(service, policy);
    assert(!request(s, OpenChannel) && s.invalidated);
    xpc_connection_cancel(service);
}

static void setupFailure(NSString *policy) {
    discardCreated(xpc_connection_create(NULL, NULL));
    xpc_connection_t service = serve(policy, policy, ^(xpc_connection_t peer, xpc_object_t msg) {
        (void)peer; (void)msg;
        assert(0 && "failed setup sent a message");
    });
    xpc_endpoint_t ep = xpc_endpoint_create(service);
    assert(!connectPeer(xpc_connection_create_from_endpoint(ep), nil));
    assert(!connectPeer(xpc_connection_create_from_endpoint(ep), @"(invalid"));
    xpc_connection_cancel(service);
}

static void maintenanceChannel(NSString *policy) {
    dispatch_queue_t serial = dispatch_queue_create("test.lease", DISPATCH_QUEUE_SERIAL);
    dispatch_semaphore_t unlocked = dispatch_semaphore_create(0);
    __block Maintenance lock = {};
    __block BOOL occupied = YES;
    uint64_t (^time)(void) = ^{ return clock_gettime_nsec_np(CLOCK_MONOTONIC); };
    xpc_connection_t (^make)(BOOL) = ^(BOOL only) {
        return endpoint(policy, policy, serial, ^(xpc_connection_t peer, xpc_object_t msg) {
            if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY) {
                BOOL owner = lock.peer == peer;
                if (!reserved(&lock, time(), peer) && owner)
                    dispatch_semaphore_signal(unlocked);
                return;
            }
            int64_t op = xpc_dictionary_get_int64(msg, "op");
            if (!allowedRequest(msg, op, only)) {
                xpc_connection_cancel(peer);
                return;
            }
            xpc_object_t reply = xpc_dictionary_create_reply(msg);
            assert(reply && answerControl(&lock, peer, op, occupied, time(), reply));
        });
    };
    xpc_connection_t normal = make(NO), maintenance = make(YES);
    JCTunnel *a = openTest(maintenance, policy), *b = openTest(maintenance, policy);
    JCTunnel *observer = openTest(normal, policy);
    assert(maintenanceResult(request(a, Maintain), time()) == Busy);
    dispatch_sync(serial, ^{ occupied = NO; });
    assert(xpc_dictionary_get_int64(request(observer, Probe), "status") == Ready);
    xpc_object_t receipt = request(a, Maintain);
    assert(removalGate(3, SMAppServiceStatusEnabled, SMAppServiceStatusEnabled,
                       a.invalidated, receipt, time()) == Ready);
    assert(maintenanceResult(request(b, Maintain), time()) == Busy);
    assert(xpc_dictionary_get_int64(request(observer, Probe), "status") == Busy);
    assert(!request(openTest(normal, policy), OpenChannel));
    assert(!request(openTest(normal, policy), Maintain));
    for (int op = Probe; op <= OpenChannel; ++op)
        if (op != Maintain) assert(!request(openTest(maintenance, policy), op));
    assert(maintenanceResult(request(b, Maintain), time()) == Busy);
    xpc_connection_cancel(a.connection);
    assert(!dispatch_semaphore_wait(unlocked, deadline(3)));
    receipt = request(b, Maintain);
    assert(removalGate(4, SMAppServiceStatusEnabled, SMAppServiceStatusEnabled,
                       b.invalidated, receipt, time()) == Ready);
    xpc_connection_cancel(b.connection);
    assert(!dispatch_semaphore_wait(unlocked, deadline(3)));
    assert(xpc_dictionary_get_int64(request(observer, Probe), "status") == Ready);
    xpc_connection_cancel(observer.connection);
    xpc_connection_cancel(maintenance);
    xpc_connection_cancel(normal);
}

int main(void) {
    @autoreleasepool {
        NSString *policy = testPin();
        NSString *other = @"cdhash H\"0000000000000000000000000000000000000000\"";
        roundTrip(policy);
        setupFailure(policy);
        wrongClient(policy, other, policy);
        wrongClient(policy, policy, other);
        wrongClient(policy, policy, nil);
        wrongClient(policy, policy, [policy stringByReplacingOccurrencesOfString:@JC_APP
                                                                      withString:@JC_SERVICE]);
        maintenanceChannel(policy);
        noReceipt(policy, other, ^(xpc_connection_t peer, xpc_object_t msg) {
            xpc_connection_send_message(peer, success(msg, OpenChannel));
        });
        noReceipt(policy, policy, ^(xpc_connection_t peer, xpc_object_t msg) {
            xpc_object_t reply = success(msg, OpenChannel);
            xpc_dictionary_set_int64(reply, "op", Probe);
            xpc_connection_send_message(peer, reply);
        });
        noReceipt(policy, policy, ^(xpc_connection_t peer, xpc_object_t msg) {
            xpc_object_t reply = success(msg, OpenChannel);
            xpc_dictionary_set_int64(reply, "ok", 1);
            xpc_connection_send_message(peer, reply);
        });
        noReceipt(policy, policy, ^(xpc_connection_t peer, xpc_object_t msg) {
            xpc_object_t reply = success(msg, OpenChannel);
            xpc_dictionary_set_int64(reply, "status", Ready);
            xpc_connection_send_message(peer, reply);
        });
        noReceipt(policy, policy, ^(xpc_connection_t peer, xpc_object_t msg) {
            int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            assert(fd >= 0);
            xpc_object_t reply = success(msg, OpenChannel);
            xpc_dictionary_set_fd(reply, "fd", fd);
            close(fd);
            xpc_connection_send_message(peer, reply);
        });
        noReceipt(policy, policy, ^(xpc_connection_t peer, xpc_object_t msg) {
            assert(validRequest(msg, OpenChannel));
            xpc_connection_cancel(peer);
        });
        puts("PASS: anonymous XPC, mutual CDHash, maintenance exclusion, private stream, invalid descriptors, disconnect");
    }
}
