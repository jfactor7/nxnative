// The BSD service's link (hle_net.h): what stays in the process, what goes to the link, what is unreachable, and datagrams that arrive from peers.
#include "../hle_net.c"
__thread _Atomic int dm_host_work;
#include <assert.h>
#include <stdio.h>
#include <time.h>

void dm_guest_sleep_ns(int64_t ns) { struct timespec ts = {ns / 1000000000, ns % 1000000000}; nanosleep(&ts, NULL); }
void dm_guest_cond_wait_ns(pthread_cond_t *c, pthread_mutex_t *m, int64_t ns) { struct timespec ts = {ns / 1000000000, ns % 1000000000}; pthread_cond_timedwait_relative_np(c, m, &ts); }
uint64_t guest_ns(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec; }
int dm_detclock_enabled(void) { return 0; }

#define SELF 0xa9fe0102u    // 169.254.1.2, this node
#define PEER 0xa9fe0103u    // 169.254.1.3
#define BCAST 0xa9fe01ffu   // 169.254.1.255
#define OTHER 0x0a000001u   // 10.0.0.1, outside the link

static void address(uint8_t out[16], uint32_t ip, unsigned port) {
    uint8_t b[16] = {16, 2, (uint8_t)(port >> 8), (uint8_t)port, (uint8_t)(ip >> 24), (uint8_t)(ip >> 16), (uint8_t)(ip >> 8), (uint8_t)ip}; memcpy(out, b, sizeof b);
}
static int udp(uint32_t ip, unsigned port) {
    uint8_t a[16]; int s = h_nsk_Socket(2, 2, 0), on = 1; assert(s >= 0); address(a, ip, port);
    assert(h_nsk_SetSockOpt(s, 0xffff, 4, &on, sizeof on) == 0);   // SO_REUSEADDR: an address and any on one port, as games bind them
    return h_nsk_Bind(s, a, 16) == 0 ? s : (h_sk_Close(s), -1);
}
static int sendto_ip(int s, const char *text, uint32_t ip, unsigned port) { uint8_t a[16]; address(a, ip, port); return (int)dm_sk_sendto(s, text, strlen(text), 0, a, 16); }
static long take(int s, char *buf, uint32_t *ip, unsigned *port) {
    uint8_t a[16]; unsigned n = sizeof a; memset(buf, 0, 64);
    long r = h_sk_RecvFrom(s, buf, 63, SK_MSG_DONTWAIT, a, &n);
    if (r >= 0) { *ip = (uint32_t)a[4] << 24 | (uint32_t)a[5] << 16 | (uint32_t)a[6] << 8 | a[7]; *port = (unsigned)a[2] << 8 | a[3]; }
    return r;
}

// What the link was asked to send; an echo mode answers from inside the send, as a link whose receive side runs at once would.
static struct { int calls, echo, error; uint32_t src, dst; uint16_t sport, dport; char data[64]; } sent;
static int link_send(void *ctx, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const void *data, size_t n) {
    assert(ctx == &sent && n < sizeof sent.data);
    sent.calls++; sent.src = src; sent.sport = sport; sent.dst = dst; sent.dport = dport; memset(sent.data, 0, sizeof sent.data); memcpy(sent.data, data, n);
    if (sent.echo) assert(dm_net_deliver(dst == BCAST ? PEER : dst, dport, src, sport, data, n) == 0);
    return sent.error;
}

int main(void) {
    char buf[64]; uint32_t ip; unsigned port;
    dm_net_link link = {SELF, 0xffffff00u, link_send, &sent};

    // No link: as before, only loopback is reachable.
    int any = udp(0, 4000); assert(any >= 0);
    assert(udp(SELF, 4001) == -1 && h_sk_GetLastError() == SK_ENETDOWN);
    assert(sendto_ip(any, "x", PEER, 5000) == -1 && h_sk_GetLastError() == SK_ENETDOWN);
    assert(sendto_ip(any, "x", 0xffffffffu, 5000) == -1 && h_sk_GetLastError() == SK_ENETDOWN);
    assert(dm_net_deliver(PEER, 5000, SELF, 4000, "x", 1) == -1);

    assert(dm_net_link_up(&link) == 0 && dm_net_link_up(&link) == -1);
    // The link's address can be bound; another address in its subnet, or outside it, cannot.
    int own = udp(SELF, 4000), loop = udp(0x7f000001, 4000), other = udp(SELF, 4002);
    assert(own >= 0 && loop >= 0 && other >= 0);
    assert(udp(PEER, 4003) == -1 && udp(OTHER, 4003) == -1 && h_sk_GetLastError() == SK_ENETDOWN);

    // Unicast to a peer leaves through the link from the link's address, and nothing is queued here.
    assert(sendto_ip(any, "hello", PEER, 5000) == 5 && sent.calls == 1);
    assert(sent.src == SELF && sent.sport == 4000 && sent.dst == PEER && sent.dport == 5000 && !strcmp(sent.data, "hello"));
    assert(take(any, buf, &ip, &port) == -1 && take(own, buf, &ip, &port) == -1);
    assert(sendto_ip(any, "x", OTHER, 5000) == -1 && h_sk_GetLastError() == SK_ENETDOWN && sent.calls == 1);
    // A unicast to this node's own address stays here and goes to the most specific socket.
    assert(sendto_ip(other, "me", SELF, 4000) == 2 && sent.calls == 1);
    assert(take(own, buf, &ip, &port) == 2 && !strcmp(buf, "me") && ip == SELF && port == 4002);
    assert(take(any, buf, &ip, &port) == -1);

    // A broadcast needs SO_BROADCAST (EACCES without), leaves through the link and comes back to every socket on its port bound to any or to the link's address.
    assert(sendto_ip(other, "all", BCAST, 4000) == -1 && h_sk_GetLastError() == 13 && sent.calls == 1);
    int on = 1; assert(h_nsk_SetSockOpt(other, 0xffff, 0x20, &on, sizeof on) == 0);
    assert(sendto_ip(other, "all", BCAST, 4000) == 3 && sent.calls == 2 && sent.dst == BCAST && sent.src == SELF);
    assert(take(any, buf, &ip, &port) == 3 && !strcmp(buf, "all") && ip == SELF && port == 4002);
    assert(take(own, buf, &ip, &port) == 3 && !strcmp(buf, "all"));
    assert(take(loop, buf, &ip, &port) == -1);
    assert(sendto_ip(other, "lim", 0xffffffffu, 4000) == 3 && sent.calls == 3 && sent.dst == 0xffffffffu);
    assert(take(any, buf, &ip, &port) == 3 && take(own, buf, &ip, &port) == 3);

    // From a peer: to this node's address, the most specific socket; a broadcast, every match; another address, dropped.
    assert(dm_net_deliver(PEER, 5000, SELF, 4000, "in", 2) == 0);
    assert(take(own, buf, &ip, &port) == 2 && !strcmp(buf, "in") && ip == PEER && port == 5000 && take(any, buf, &ip, &port) == -1);
    assert(dm_net_deliver(PEER, 5000, BCAST, 4000, "bc", 2) == 0);
    assert(take(own, buf, &ip, &port) == 2 && take(any, buf, &ip, &port) == 2 && take(loop, buf, &ip, &port) == -1);
    assert(dm_net_deliver(PEER, 5000, OTHER, 4000, "x", 1) == -1 && dm_net_deliver(PEER, 5000, SELF, 4999, "x", 1) == -1);
    // A connected socket takes only its peer's datagrams.
    int conn = udp(SELF, 4100); uint8_t a[16]; address(a, PEER, 5000); assert(conn >= 0 && h_nsk_Connect(conn, a, 16) == 0);
    assert(dm_net_deliver(0xa9fe0104u, 5000, SELF, 4100, "no", 2) == -1);
    assert(dm_net_deliver(PEER, 5000, SELF, 4100, "ok", 2) == 0 && take(conn, buf, &ip, &port) == 2 && !strcmp(buf, "ok"));
    assert(h_sk_Send(conn, "c", 1, 0) == 1 && sent.dst == PEER && sent.dport == 5000 && sent.sport == 4100);
    // A connect outside loopback and the link is unreachable.
    address(a, OTHER, 5000); assert(h_nsk_Connect(conn, a, 16) == -1 && h_sk_GetLastError() == SK_ENETDOWN);

    // The link's own error comes back to the sender; a link that delivers from inside its send does not deadlock.
    sent.error = 113; assert(sendto_ip(any, "x", PEER, 5000) == -1 && h_sk_GetLastError() == 113); sent.error = 0;
    sent.echo = 1; assert(sendto_ip(own, "echo", PEER, 5000) == 4 && take(own, buf, &ip, &port) == 4 && !strcmp(buf, "echo") && ip == PEER); sent.echo = 0;

    // Loopback works as before with the link up.
    int l2 = udp(0x7f000001, 4200); assert(sendto_ip(any, "lo", 0x7f000001, 4200) == 2 && take(l2, buf, &ip, &port) == 2 && ip == 0x7f000001);

    // Down: the subnet is unreachable again and nothing more is delivered; bound sockets stay open.
    int calls = sent.calls; dm_net_link_down();
    assert(sendto_ip(own, "x", PEER, 5000) == -1 && h_sk_GetLastError() == SK_ENETDOWN && sent.calls == calls);
    assert(dm_net_deliver(PEER, 5000, SELF, 4000, "x", 1) == -1);
    assert(h_sk_Close(own) == 0 && h_sk_Close(conn) == 0);
    puts("ok t_net_route");
    return 0;
}
