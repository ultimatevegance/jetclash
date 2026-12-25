#include <arpa/inet.h>
#include <libproc.h>
#include <net/if_utun.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>

// XNU exposes the connected kernel control unit through libproc. utunN
// corresponds to control unit N+1; a matching YAML device name alone does
// not establish that the expected child still has the native socket.
static int owns_unit(int pid, int fd, uint32_t unit) {
    struct socket_fdinfo info = {0};
    if (pid <= 1 || fd < 0 || !unit ||
        proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != (int)sizeof(info))
        return 0;
    const struct socket_info *s = &info.psi;
    if (s->soi_family != AF_SYSTEM || s->soi_protocol != SYSPROTO_CONTROL ||
        s->soi_kind != SOCKINFO_KERN_CTL || s->soi_type != SOCK_DGRAM)
        return 0;
    const struct kern_ctl_info *ctl = &s->soi_proto.pri_kern_ctl;
    return ctl->kcsi_unit == unit &&
        !strncmp(ctl->kcsi_name, UTUN_CONTROL_NAME, sizeof(ctl->kcsi_name));
}

int jetclash_owns_utun(int pid, uint32_t unit) {
    if (pid <= 1 || !unit) return 0;
    int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (size <= 0 || size > 4 * 1024 * 1024) return 0;
    size += 64 * (int)sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = malloc(size);
    if (!fds) return 0;
    int used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, size);
    int count = used > 0 && used <= size ? used / (int)sizeof(*fds) : 0;
    int matched = 0;
    for (int i = 0; i < count && !matched; ++i)
        if (fds[i].proc_fdtype == PROX_FDTYPE_SOCKET)
            matched = owns_unit(pid, fds[i].proc_fd, unit);
    free(fds);
    return matched;
}

// Shared with hosted/listeners.rs. Addresses are raw network bytes and port
// is in host order. TCP = 1, UDP = 2. A wildcard must still bind all-zero IP.
struct endpoint {
    uint8_t ip[16];
    uint16_t port;
    uint8_t len;
    uint8_t required;
};
_Static_assert(sizeof(struct endpoint) == 20, "Rust endpoint layout");

// Check only descriptors held by the supervised engine, once per snapshot.
// Access can be denied; another process's listener cannot provide evidence.
int jetclash_owns_listeners(int pid, struct endpoint *rows, size_t n) {
    if (pid <= 1 || !rows || n == 0 || n > 68)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        if ((rows[i].len != 0 && rows[i].len != 4 && rows[i].len != 16) ||
            !rows[i].required || rows[i].required > 3 || !rows[i].port ||
            (i && rows[i - 1].port >= rows[i].port))
            return 0;
    }
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bytes <= 0 || bytes > 4 * 1024 * 1024)
        return 0;
    // Leave headroom for descriptors opened between the two calls.
    int capacity = bytes + 64 * (int)sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = malloc(capacity);
    if (!fds)
        return 0;
    bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, capacity);
    size_t missing = n;
    int count = bytes > 0 && bytes <= capacity ? bytes / (int)sizeof(*fds) : 0;
    for (int i = 0; i < count && missing; ++i) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET)
            continue;
        struct socket_fdinfo info = {0};
        if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO,
                           &info, sizeof(info)) != (int)sizeof(info))
            continue;
        const struct socket_info *s = &info.psi;
        if (s->soi_family != AF_INET && s->soi_family != AF_INET6)
            continue;
        const struct in_sockinfo *in;
        if (s->soi_type == SOCK_STREAM && s->soi_kind == SOCKINFO_TCP && s->soi_protocol == IPPROTO_TCP &&
            s->soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) {
            in = &s->soi_proto.pri_tcp.tcpsi_ini;
        } else if (s->soi_type == SOCK_DGRAM && s->soi_kind == SOCKINFO_IN && s->soi_protocol == IPPROTO_UDP) {
            in = &s->soi_proto.pri_in;
        } else {
            continue;
        }
        if (in->insi_fport != 0 || !in->insi_lport)
            continue;
        const uint16_t port = ntohs(in->insi_lport);
        const size_t size = s->soi_family == AF_INET ? 4 : 16;
        const void *local = size == 4
            ? (const void *)&in->insi_laddr.ina_46.i46a_addr4
            : (const void *)&in->insi_laddr.ina_6;
        const uint8_t protocol = s->soi_protocol == IPPROTO_TCP ? 1 : 2;
        for (size_t j = 0; j < n && rows[j].port <= port; ++j) {
            struct endpoint *row = rows + j;
            if (row->port == port && (row->required & protocol) &&
                (!row->len || row->len == size) && !memcmp(local, row->ip, size)) {
                row->required &= ~protocol;
                if (!row->required) --missing;
                break;
            }
        }
    }
    free(fds);
    return !missing;
}
