#include <arpa/inet.h>
#include <libproc.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Check only descriptors held by the supervised engine. Access can be denied;
// an incomplete observation must never substitute another process's listener.
int jetclash_owns_dns(int pid, const uint8_t *ip, size_t size, uint16_t port) {
    if (pid <= 0 || (size != 4 && size != 16) || port == 0)
        return 0;
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bytes <= 0 || bytes > 4 * 1024 * 1024)
        return 0;
    // Leave headroom for descriptors opened between the two calls.
    int capacity = bytes + 64 * (int)sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = malloc(capacity);
    if (!fds)
        return 0;
    bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, capacity);
    int tcp = 0, udp = 0;
    int count = bytes > 0 && bytes <= capacity ? bytes / (int)sizeof(*fds) : 0;
    for (int i = 0; i < count && !(tcp && udp); ++i) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET)
            continue;
        struct socket_fdinfo info = {0};
        if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO,
                           &info, sizeof(info)) != (int)sizeof(info))
            continue;
        const struct socket_info *s = &info.psi;
        if (s->soi_family != (size == 4 ? AF_INET : AF_INET6))
            continue;
        const struct in_sockinfo *in;
        if (s->soi_kind == SOCKINFO_TCP && s->soi_protocol == IPPROTO_TCP &&
            s->soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) {
            in = &s->soi_proto.pri_tcp.tcpsi_ini;
        } else if (s->soi_kind == SOCKINFO_IN && s->soi_protocol == IPPROTO_UDP) {
            in = &s->soi_proto.pri_in;
        } else {
            continue;
        }
        if (in->insi_fport != 0 || in->insi_lport != htons(port))
            continue;
        const void *local = size == 4
            ? (const void *)&in->insi_laddr.ina_46.i46a_addr4
            : (const void *)&in->insi_laddr.ina_6;
        if (memcmp(local, ip, size) != 0)
            continue;
        if (s->soi_protocol == IPPROTO_TCP)
            tcp = 1;
        else
            udp = 1;
    }
    free(fds);
    return tcp && udp;
}
