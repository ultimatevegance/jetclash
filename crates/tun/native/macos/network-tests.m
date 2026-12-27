// Synthetic Darwin snapshots. No socket or network configuration is created.
#import "network.m"
#include <assert.h>

static void interfaces(void) {
    struct sockaddr_in ip = { .sin_len = sizeof(ip), .sin_family = AF_INET };
    struct sockaddr_in mask = ip;
    assert(inet_pton(AF_INET, "198.18.0.1", &ip.sin_addr) == 1);
    assert(inet_pton(AF_INET, "255.255.255.252", &mask.sin_addr) == 1);
    struct sockaddr_in6 ip6 = { .sin6_len = sizeof(ip6), .sin6_family = AF_INET6 };
    struct sockaddr_in6 mask6 = ip6;
    assert(inet_pton(AF_INET6, "fdfe:dcba:9876::1", &ip6.sin6_addr) == 1);
    memset(&mask6.sin6_addr, 0xff, 16);
    mask6.sin6_addr.s6_addr[15] = 0xfc;
    char name[] = "utun2048";
    struct ifaddrs six = {
        .ifa_name = name, .ifa_flags = IFF_UP,
        .ifa_addr = (struct sockaddr *)&ip6, .ifa_netmask = (struct sockaddr *)&mask6
    };
    struct ifaddrs four = {
        .ifa_name = name, .ifa_flags = IFF_UP,
        .ifa_addr = (struct sockaddr *)&ip, .ifa_netmask = (struct sockaddr *)&mask
    };
    assert(addresses(NULL, name, NO, YES));
    assert(!addresses(NULL, name, YES, NO));
    assert(!addresses(&four, name, NO, NO));
    assert(!addresses(&four, "utun2049", NO, NO));
    assert(addresses(&four, name, YES, NO));
    assert(!addresses(&four, name, YES, YES));
    four.ifa_next = &six;
    assert(addresses(&four, name, YES, YES));
    assert(!addresses(&four, name, YES, NO));
    assert(!addresses(&four, "utun2049", NO, YES));
    six.ifa_flags = 0;
    assert(!addresses(&four, name, YES, YES));
    six.ifa_flags = IFF_UP;
    mask6.sin6_addr.s6_addr[15] = 0xfd;
    assert(!addresses(&four, name, YES, YES));
    mask6.sin6_addr.s6_addr[15] = 0xfc;
    struct ifaddrs extra = four;
    extra.ifa_next = NULL;
    six.ifa_next = &extra;
    assert(!addresses(&four, name, YES, YES));
    struct sockaddr_in6 other = ip6;
    extra.ifa_addr = (struct sockaddr *)&other;
    assert(inet_pton(AF_INET6, "fe80::1", &other.sin6_addr) == 1);
    assert(addresses(&four, name, YES, YES));
    assert(inet_pton(AF_INET6, "2001:db8::1", &other.sin6_addr) == 1);
    assert(!addresses(&four, name, YES, YES));
    extra.ifa_name = "other";
    assert(addresses(&four, name, YES, YES));
    assert(inet_pton(AF_INET6, "fdfe:dcba:9876::345", &other.sin6_addr) == 1);
    assert(!addresses(&four, name, YES, YES));
}

static void dns(void) {
    NSString *valid = @"State:/Network/Service/sing-tun-0123456789abcdef0123456789abcdef/DNS";
    NSString *other = @"State:/Network/Service/other/DNS";
    NSDictionary *ordinary = @{@"ServerAddresses": @[@"192.0.2.53", @"fe80::1%en0"]};
    assert(dnsState(@{other:ordinary}, NO, NO));
    assert(!dnsState(nil, NO, NO));
    assert(!dnsState(@{other:ordinary}, YES, NO));
    assert(!dnsState(@{other:@{@"ServerAddresses":@[@1]}}, NO, NO));
    for (NSString *ip in @[@"198.18.0.2", @"::ffff:c612:2", @"fdfe:dcba:9876::2",
                           @"FDFE:DCBA:9876:0:0::2%utun2000"]) {
        assert(!dnsState(@{other:@{@"ServerAddresses":@[ip]}}, NO, NO));
    }
    for (int ipv6 = 0; ipv6 <= 1; ipv6++) {
        NSArray *servers = ipv6 ? @[@"198.18.0.2", @"fdfe:dcba:9876::2"] : @[@"198.18.0.2"];
        NSMutableDictionary *entry = [@{@"ServerAddresses":servers,
            @"SupplementalMatchDomains":@[@""], @"SupplementalMatchOrders":@[@1]} mutableCopy];
        NSDictionary *snapshot = @{other:ordinary, valid:entry};
        assert(dnsState(snapshot, YES, ipv6));
        assert(!dnsState(snapshot, NO, ipv6));
        assert(!dnsState(snapshot, YES, !ipv6));
        assert(!dnsState(@{other:entry}, YES, ipv6));
        assert(!dnsState(@{valid:entry, other:entry}, YES, ipv6));
        assert(!dnsState(@{@"State:/Network/Service/sing-tun-short/DNS":entry}, YES, ipv6));
        entry[@"ServerPort"] = @1234;
        assert(!dnsState(snapshot, YES, ipv6));
        [entry removeObjectForKey:@"ServerPort"];
        entry[@"SupplementalMatchOrders"] = @[@2];
        assert(!dnsState(snapshot, YES, ipv6));
        entry[@"SupplementalMatchOrders"] = @[@1];
        entry[@"SupplementalMatchDomains"] = @[@"private.invalid"];
        assert(!dnsState(snapshot, YES, ipv6));
    }
}

static int samples, reads, failure, remaining;
static int sampleDump(void *dst, size_t *size) {
    if (!dst) {
        ++samples;
        *size = samples == 1 ? 64 : 32768;
        return 0;
    }
    ++reads;
    if (remaining-- > 0) {
        memset(dst, 0xff, *size);
        errno = failure;
        return -1;
    }
    assert(*size >= 32768);
    assert(*(uint8_t *)dst == 0);
    *size = 3;
    memcpy(dst, "new", *size);
    return 0;
}

static void routeSnapshots(void) {
    for (NSNumber *code in @[@(ENOMEM), @(EINTR), @(EPERM)]) {
        failure = code.intValue;
        for (int failures = 1; failures <= 2; ++failures) {
            samples = reads = 0;
            remaining = failures;
            NSData *snapshot = routeTable(sampleDump);
            if (failure != EPERM && failures == 1) {
                assert(snapshot.length == 3 && !memcmp(snapshot.bytes, "new", 3));
            } else {
                assert(!snapshot);
            }
            assert(samples == (failure == EPERM ? 1 : 2) && reads == samples);
        }
    }
}

static void routes(void) {
    struct {
        struct rt_msghdr h;
        struct sockaddr_in dst, gw, mask;
    } r = {};
    r.h.rtm_msglen = sizeof(r);
    r.h.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
    r.h.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC;
    r.h.rtm_index = 31;
    r.dst.sin_len = r.gw.sin_len = r.mask.sin_len = sizeof(r.dst);
    r.dst.sin_family = r.gw.sin_family = AF_INET;
    assert(inet_pton(AF_INET, "128.0.0.0", &r.dst.sin_addr) == 1);
    assert(inet_pton(AF_INET, "198.18.0.1", &r.gw.sin_addr) == 1);
    assert(inet_pton(AF_INET, "128.0.0.0", &r.mask.sin_addr) == 1);
    JCRoute row = {};
    size_t count = 0;
    assert(route(&r.h, 31, &row, 1, &count));
    assert(count == 1 && row.size == 4 && row.ip[0] == 128 && row.prefix == 1);
    assert(!route(&r.h, 31, &row, 1, &count));
    count = 0;
    assert(!route(&r.h, 0, &row, 1, &count));
    assert(!route(&r.h, 32, &row, 1, &count));
    r.h.rtm_flags |= RTF_REJECT;
    assert(!route(&r.h, 31, &row, 1, &count));
    r.h.rtm_flags &= ~RTF_REJECT;
    r.h.rtm_flags |= RTF_WASCLONED;
    assert(route(&r.h, 31, &row, 1, &count) && count == 0);
    assert(!route(&r.h, 0, &row, 1, &count));
    r.h.rtm_flags &= ~RTF_WASCLONED;
    assert(inet_pton(AF_INET, "128.1.0.0", &r.mask.sin_addr) == 1);
    assert(!route(&r.h, 31, &row, 1, &count));
    assert(inet_pton(AF_INET, "192.0.2.1", &r.gw.sin_addr) == 1);
    assert(route(&r.h, 0, &row, 1, &count) && count == 0);
    assert(!route(&r.h, 31, &row, 1, &count));
    for (size_t len = sizeof(r.h); len < sizeof(r); ++len) {
        r.h.rtm_msglen = len;
        assert(!route(&r.h, 31, &row, 1, &count));
    }
    struct {
        struct rt_msghdr h;
        struct sockaddr_in6 dst, gw, mask;
    } six = {};
    six.h = r.h;
    six.h.rtm_msglen = sizeof(six);
    six.dst.sin6_len = six.gw.sin6_len = six.mask.sin6_len = sizeof(six.dst);
    six.dst.sin6_family = six.gw.sin6_family = AF_INET6;
    assert(inet_pton(AF_INET6, "2001:db8::", &six.dst.sin6_addr) == 1);
    assert(inet_pton(AF_INET6, "fdfe:dcba:9876::1", &six.gw.sin6_addr) == 1);
    assert(inet_pton(AF_INET6, "ffff:ffff::", &six.mask.sin6_addr) == 1);
    assert(!route(&six.h, 0, &row, 1, &count));
    assert(route(&six.h, 31, &row, 1, &count));
    assert(count == 1 && row.size == 16 && row.prefix == 32 &&
           !memcmp(row.ip, &six.dst.sin6_addr, 16));
}

// Optional local diagnostic. Report only pass/fail, never addresses, interface
// lists, routes, service names or the contents of a resolver configuration.
static void observe(void) {
    const char *name = "utun2048";
    struct ifaddrs *head = NULL;
    assert(getifaddrs(&head) == 0);
    JCRoute row = {};
    printf("clear: name=%d addresses=%d DNS=%d routes=%d\n",
           namedInterface(name, 0), addresses(head, name, NO, YES),
           dnsState(resolvers(), NO, YES), jc_routes(0, &row, 1) == 0);
    freeifaddrs(head);
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        interfaces();
        dns();
        routeSnapshots();
        routes();
        puts("PASS: synthetic interface, DNS, IPv4/IPv6 route and cleanup checks");
        if (argc == 2 && !strcmp(argv[1], "--observe")) observe();
    }
}
