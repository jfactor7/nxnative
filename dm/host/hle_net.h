// Offline BSD descriptors: local UDP and EventFd share the service's small fd namespace. In network mode (net_socket.h) every call below goes to the host's sockets
// for the descriptors that transport owns.
#pragma once
#include <stddef.h>
#include <stdint.h>
int dm_sk_socket(int family, int type, int protocol);
int dm_sk_bind(int fd, const void *addr, unsigned size);
int dm_sk_connect(int fd, const void *addr, unsigned size);
int dm_sk_close(int fd);
int dm_sk_shutdown(int fd, int how);
int dm_sk_name(int fd, void *addr, unsigned *size, int peer);
int dm_sk_getopt(int fd, int level, int option, void *value, unsigned *size);
int dm_sk_setopt(int fd, int level, int option, const void *value, unsigned size);
int dm_sk_fcntl(int fd, int command, int value);
long dm_sk_recvfrom(int fd, void *data, unsigned long size, int flags, void *addr, unsigned *addr_size);
long dm_sk_sendto(int fd, const void *data, unsigned long size, int flags, const void *addr, unsigned addr_size);
long dm_sk_read(int fd, void *data, unsigned long size);
long dm_sk_write(int fd, const void *data, unsigned long size);
int dm_sk_poll(void *fds, uint64_t count, int milliseconds);
int dm_sk_select(int nfds, uint64_t *read, uint64_t *write, uint64_t *except, const int64_t *timeout);
int dm_sk_listen(int fd, int backlog);   // offline: -1, ENETDOWN
int dm_sk_accept(int fd, void *addr, unsigned *size);   // offline: -1, ENETDOWN
int dm_sk_errno(void);
void dm_sk_set_errno(int error);   // the transport in hle_net_backend.c reports through the same per-thread value
// nifm: offline these fail at once and open nothing; network mode reports the host interface
void dm_nifm_submit_wait(void);
uint32_t dm_nifm_config(uint32_t *ip, uint32_t *mask, uint32_t *gateway, uint32_t *dns0, uint32_t *dns1);
uint32_t dm_nifm_primary(uint32_t *ip);

// A link: one IPv4 subnet besides loopback that this process has an address in (local wireless, hle_ldn.c). The service's own sockets bind to that address and
// send in the subnet as on Horizon; what leaves this process goes to the link's send. Addresses and ports are in host byte order.
typedef struct dm_net_link {
    uint32_t addr, mask;   // this node's address and the subnet mask
    // One datagram for a peer, or for the subnet broadcast (or 255.255.255.255), to every peer. Called with no lock of the service held. 0, or a BSD errno.
    int (*send)(void *ctx, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const void *data, size_t size);
    void *ctx;
} dm_net_link;
int dm_net_link_up(const dm_net_link *link);   // 0; -1 while another link is up. The service copies the structure
void dm_net_link_down(void);                   // later sends into the subnet fail with ENETDOWN; sockets bound to its address stay open, as on Horizon
// A datagram from a peer of the link, for this node's address or a broadcast: queued at the matching sockets as a local one would be, dropped when none
// matches or a queue is full (UDP). 0 when queued at one socket at least.
int dm_net_deliver(uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const void *data, size_t size);

// DM_NET: which networks the player turned on. off (the default, and anything unrecognised) keeps every network service offline; local adds local wireless (nn::ldn);
// lan and online are later phases and include local. Read once.
enum { DM_NET_OFF, DM_NET_LOCAL, DM_NET_LAN, DM_NET_ONLINE };
int dm_net_mode(void);
// DM_LDN_MODE=mitm: local wireless speaks ldn_mitm's protocol (hle_ldn.c) on the Mac's own network, with the game's sockets on it (DM_NETWORK=lan); it turns local
// wireless on without DM_NET. Read once.
int dm_ldn_mitm(void);
