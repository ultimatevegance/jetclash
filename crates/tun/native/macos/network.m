// Read-only Darwin observations. The native core owns all network mutations.
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/route.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <unistd.h>

static const uint8_t v4[] = {198, 18, 0, 1};
static const uint8_t v6[] = {0xfd, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

static int prefixLength(const uint8_t *bytes, size_t count) {
    int result = 0;
    BOOL end = NO;
    for (size_t i = 0; i < count; i++) {
        for (unsigned bit = 128; bit; bit >>= 1) {
            if (bytes[i] & bit) {
                if (end) return -1;
                result++;
            } else end = YES;
        }
    }
    return result;
}

static BOOL addresses(const struct ifaddrs *head, const char *name, BOOL active, BOOL ipv6) {
    BOOL found4 = NO, found6 = NO;
    for (const struct ifaddrs *a = head; a; a = a->ifa_next) {
        if (!a->ifa_name) return NO;
        BOOL ours = !strcmp(name, a->ifa_name);
        if (ours && (!active || !(a->ifa_flags & IFF_UP))) return NO;
        if (!a->ifa_addr) continue;
        BOOL six = a->ifa_addr->sa_family == AF_INET6;
        if (!six && a->ifa_addr->sa_family != AF_INET) continue;
        size_t offset = six ? offsetof(struct sockaddr_in6, sin6_addr) : offsetof(struct sockaddr_in, sin_addr);
        size_t length = six ? 16 : 4;
        if (a->ifa_addr->sa_len < offset + length) return NO;
        const uint8_t *ip = (const uint8_t *)a->ifa_addr + offset;
        const uint8_t *target = six ? v6 : v4;
        if (memcmp(ip, target, six ? 8 : 2)) {
            // Darwin may add an IPv6 link-local address on a utun. No
            // additional globally routable address belongs on our adapter.
            if (ours && !(six && ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80)) return NO;
            continue;
        }
        if (!ours || !active || (six ? (!ipv6 || found6) : found4) ||
            memcmp(ip, target, length) || !a->ifa_netmask ||
            a->ifa_netmask->sa_len < offset + length ||
            prefixLength((const uint8_t *)a->ifa_netmask + offset, length) != (six ? 126 : 30))
            return NO;
        if (six) found6 = YES; else found4 = YES;
    }
    return found4 == active && found6 == (active && ipv6);
}

static BOOL resolverKey(NSString *key) {
    NSString *prefix = @"State:/Network/Service/sing-tun-";
    if (![key isKindOfClass:NSString.class] || ![key hasPrefix:prefix] ||
        ![key hasSuffix:@"/DNS"] || key.length != prefix.length + 32 + 4) return NO;
    NSCharacterSet *other = [NSCharacterSet characterSetWithCharactersInString:
                             @"0123456789abcdef"].invertedSet;
    return [key rangeOfCharacterFromSet:other options:0
                                  range:NSMakeRange(prefix.length, 32)].location == NSNotFound;
}

// Match equivalent IPv6 spellings, scopes and IPv4-mapped addresses for
// conflict detection. Only the canonical, unscoped list can attest activation.
static BOOL reservedDNS(NSString *value) {
    NSString *ip = [value componentsSeparatedByString:@"%"].firstObject;
    const char *text = ip.UTF8String;
    if (!text) return YES;
    if (!strcmp(text, "198.18.0.2")) return YES;
    struct in6_addr addr;
    if (inet_pton(AF_INET6, text, &addr) != 1) return NO;
    static const uint8_t dns4[] = {198, 18, 0, 2};
    return (!memcmp(addr.s6_addr, v6, 15) && addr.s6_addr[15] == 2) ||
        (IN6_IS_ADDR_V4MAPPED(&addr) && !memcmp(addr.s6_addr + 12, dns4, 4));
}

static BOOL dnsState(NSDictionary *store, BOOL active, BOOL ipv6) {
    if (!store) return NO;
    NSArray *expected = ipv6 ? @[@"198.18.0.2", @"fdfe:dcba:9876::2"] : @[@"198.18.0.2"];
    BOOL found = NO;
    for (NSString *key in store) {
        NSDictionary *entry = store[key];
        if (![entry isKindOfClass:NSDictionary.class]) return NO;
        NSArray *servers = entry[@"ServerAddresses"];
        if (servers && ![servers isKindOfClass:NSArray.class]) return NO;
        BOOL reserved = NO;
        for (NSString *server in servers) {
            if (![server isKindOfClass:NSString.class]) return NO;
            reserved |= reservedDNS(server);
        }
        if (!reserved) continue;
        if (!active || found || !resolverKey(key) || entry.count != 3 ||
            ![servers isEqual:expected] || ![entry[@"SupplementalMatchDomains"] isEqual:@[@""]] ||
            ![entry[@"SupplementalMatchOrders"] isEqual:@[@1]]) return NO;
        found = YES;
    }
    return active == found;
}

static NSDictionary *resolvers(void) {
    NSArray *patterns = @[@"^State:/Network/Service/[^/]+/DNS$"];
    return CFBridgingRelease(SCDynamicStoreCopyMultiple(NULL, NULL, (__bridge CFArrayRef)patterns));
}

static BOOL namedInterface(const char *name, unsigned index) {
    if (!name || !name[0]) return NO;
    errno = 0;
    unsigned actual = if_nametoindex(name);
    // A failed interface lookup due to a system error isn't proof of absence.
    return actual == index && (index || errno == ENXIO || errno == ENODEV);
}

int jc_interface(const char *name, unsigned index, int mtu, int ipv6, int dns) {
    @autoreleasepool {
        if (!namedInterface(name, index)) return 0;
        if (index) {
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) return 0;
            struct ifreq req = {};
            strlcpy(req.ifr_name, name, sizeof(req.ifr_name));
            int ok = !ioctl(fd, SIOCGIFMTU, &req) && req.ifr_mtu == mtu;
            close(fd);
            if (!ok) return 0;
        }
        struct ifaddrs *head = NULL;
        if (getifaddrs(&head)) return 0;
        BOOL ok = addresses(head, name, index != 0, ipv6);
        freeifaddrs(head);
        return ok && dnsState(resolvers(), index && dns, ipv6) && namedInterface(name, index);
    }
}

// A gateway in the TUN range proves neither a live interface nor actual
// ownership. Report only usable routes attached to the exact interface.
typedef struct {
    uint8_t ip[16], size, prefix;
} JCRoute;

static BOOL route(const struct rt_msghdr *h, unsigned index, JCRoute *rows,
                  size_t capacity, size_t *count) {
    const uint8_t *p = (const uint8_t *)(h + 1), *end = (const uint8_t *)h + h->rtm_msglen;
    const struct sockaddr *a[RTAX_MAX] = {};
    for (int i = 0; i < RTAX_MAX; ++i) {
        if (!(h->rtm_addrs & (1 << i))) continue;
        if (end - p < 2) return NO;
        size_t len = *p ? (*p + 3u) & ~3u : 4;
        if (len > (size_t)(end - p)) return NO;
        a[i] = (const struct sockaddr *)p;
        p += len;
    }
    const struct sockaddr *dst = a[RTAX_DST], *gw = a[RTAX_GATEWAY], *mask = a[RTAX_NETMASK];
    if (!dst || !gw || !(h->rtm_flags & RTF_GATEWAY)) return YES;
    BOOL six = dst->sa_family == AF_INET6;
    if ((!six && dst->sa_family != AF_INET) || gw->sa_family != dst->sa_family) return YES;
    size_t off = six ? offsetof(struct sockaddr_in6, sin6_addr) : offsetof(struct sockaddr_in, sin_addr);
    size_t n = six ? 16 : 4;
    if (dst->sa_len < off + n || gw->sa_len < off + n) return NO;
    if (memcmp((const uint8_t *)gw + off, six ? v6 : v4, n))
        return !index || h->rtm_index != index;
    if (!index || h->rtm_index != index ||
        (h->rtm_flags & (RTF_UP | RTF_REJECT | RTF_BLACKHOLE)) != RTF_UP) return NO;
    // Cloned host entries are not part of the installation contract.
    if (h->rtm_flags & (RTF_WASCLONED | RTF_IFSCOPE)) return YES;
    if (!(h->rtm_flags & RTF_STATIC) || *count >= capacity) return NO;
    uint8_t bits[16] = {};
    if (h->rtm_flags & RTF_HOST) memset(bits, 255, n);
    else if (mask && mask->sa_len > off)
        memcpy(bits, (const uint8_t *)mask + off, MIN(n, mask->sa_len - off));
    int prefix = prefixLength(bits, n);
    if (prefix < 0) return NO;
    JCRoute *row = rows + (*count)++;
    row->size = n;
    row->prefix = prefix;
    memcpy(row->ip, (const uint8_t *)dst + off, n);
    return YES;
}

static int routeDump(void *dst, size_t *size) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0};
    return sysctl(mib, 6, dst, size, NULL, 0);
}

static NSData *routeTable(int (*fetch)(void *, size_t *)) {
    // A growing table can invalidate the size between sysctl calls. Never
    // parse a partial dump; start over once with a fresh size and buffer.
    const size_t limit = 32 * 1024 * 1024;
    for (int attempt = 0; attempt < 2; ++attempt) {
        size_t size = 0;
        if (fetch(NULL, &size)) {
            if (errno == EINTR) continue;
            return nil;
        }
        if (!size || size > limit) return nil;
        size = MIN(size + 16384, limit);
        NSMutableData *buf = [NSMutableData dataWithLength:size];
        if (!buf) return nil;
        if (fetch(buf.mutableBytes, &size)) {
            if (errno == ENOMEM || errno == EINTR) continue;
            return nil;
        }
        if (!size || size > buf.length) return nil;
        buf.length = size;
        return buf;
    }
    return nil;
}

int jc_routes(unsigned index, JCRoute *rows, size_t capacity) {
    @autoreleasepool {
        NSData *buf = routeTable(routeDump);
        if (!buf) return -1;
        size_t size = buf.length, count = 0;
        const uint8_t *p = buf.bytes;
        while (size) {
            const struct rt_msghdr *h = (const struct rt_msghdr *)p;
            if (size < sizeof(*h) || h->rtm_msglen < sizeof(*h) || h->rtm_msglen > size ||
                h->rtm_version != RTM_VERSION || !route(h, index, rows, capacity, &count)) return -1;
            size -= h->rtm_msglen;
            p += h->rtm_msglen;
        }
        return (int)count;
    }
}
