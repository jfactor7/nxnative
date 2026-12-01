// nn::ldn, local wireless, between copies of a game that run on this Mac or on Macs of one network (DM_NET=local, hle_net.h). Off by default: Initialize fails as before.
// A Switch hosts an ad hoc Wi-Fi network (the access point) that the others (stations) join, and the game's own sockets then talk over it with 169.254.x.y addresses.
// Here every copy keeps that model and carries it in UDP between processes:
//   discovery  a station's Scan sends a probe to a multicast group on the loopback interface (other copies on this Mac) and on the default one (other Macs), and to
//              any host in DM_LDN_PEERS; every access point answers with its NetworkInfo, from its control socket
//   control    Connect, its answer, the access point's NetworkInfo when it changes and once a second, pings, leaving, rejecting and destroying, between control sockets
//   data       the game's datagrams in the subnet, which hle_net.c hands to this node's link: a station sends them to the access point, which delivers its own and forwards
//              the others (a star, as the access point is on Horizon)
// The node is the whole state machine (none, initialized, access point, network created, station, connected), so t_ldn runs an access point and stations in one process.
#include "hle.h"
#include "hle_net.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

// ---------- nn::ldn's structures ----------
typedef struct { uint64_t lcid; uint16_t r1, scene; uint32_t r2; } ldn_intent;
typedef struct { ldn_intent intent; uint8_t session[16]; } ldn_network_id;
typedef struct { uint8_t len; char name[33]; } ldn_ssid;
typedef struct { uint8_t bssid[6]; ldn_ssid ssid; uint16_t channel; uint8_t link_level, type; uint32_t r; } ldn_common;
typedef struct { uint32_t ip; uint8_t mac[6]; uint8_t id, connected; char user[33]; uint8_t r1; uint16_t version; uint8_t r2[16]; } ldn_node_info;
typedef struct {
    uint8_t sec_param[16]; uint16_t sec_mode; uint8_t accept, r1; uint16_t r2; uint8_t node_max, node_count; ldn_node_info nodes[8];
    uint16_t r3, adv_size; uint8_t adv[384]; uint8_t r4[140]; uint64_t auth_id;
} ldn_ldn_info;
typedef struct { ldn_network_id id; ldn_common common; ldn_ldn_info ldn; } ldn_info;   // NetworkInfo
typedef struct { ldn_intent intent; uint16_t channel; uint8_t node_max, r1; uint16_t version; uint8_t r2[10]; } ldn_config;
typedef struct { uint16_t mode, size; uint8_t pass[64]; } ldn_security;
typedef struct { uint8_t data[16]; uint8_t session[16]; } ldn_sec_param;
typedef struct { char user[33]; uint8_t r[15]; } ldn_user;
typedef struct { ldn_network_id id; uint32_t type; uint8_t bssid[6]; ldn_ssid ssid; uint8_t r[16]; uint32_t flag; } ldn_filter;
typedef struct { uint32_t ip; uint8_t mac[6]; uint16_t r; } ldn_address;
_Static_assert(sizeof(ldn_info) == 0x480 && offsetof(ldn_info, ldn) == 0x50, "NetworkInfo");
_Static_assert(sizeof(ldn_common) == 0x30 && offsetof(ldn_common, channel) == 0x28, "CommonNetworkInfo");
_Static_assert(sizeof(ldn_node_info) == 0x40 && offsetof(ldn_node_info, version) == 0x2e, "NodeInfo");
_Static_assert(sizeof(ldn_ldn_info) == 0x430 && offsetof(ldn_ldn_info, nodes) == 0x18 && offsetof(ldn_ldn_info, adv_size) == 0x21a && offsetof(ldn_ldn_info, auth_id) == 0x428, "LdnNetworkInfo");
_Static_assert(sizeof(ldn_config) == 0x20 && sizeof(ldn_security) == 0x44 && sizeof(ldn_sec_param) == 0x20 && sizeof(ldn_user) == 0x30, "configs");
_Static_assert(sizeof(ldn_filter) == 0x60 && offsetof(ldn_filter, ssid) == 0x2a && offsetof(ldn_filter, flag) == 0x5c && sizeof(ldn_address) == 0xc, "ScanFilter");

enum { ST_NONE, ST_INIT, ST_AP, ST_AP_CREATED, ST_STATION, ST_STATION_CONNECTED, ST_ERROR };
enum { WHY_NONE, WHY_USER, WHY_SYSTEM, WHY_DESTROYED_USER, WHY_DESTROYED_SYSTEM, WHY_REJECTED, WHY_SIGNAL_LOST };
enum { FILTER_LCID = 1, FILTER_SESSION = 2, FILTER_TYPE = 4, FILTER_BSSID = 8, FILTER_SSID = 0x10, FILTER_SCENE = 0x20 };
enum { POLICY_ALL, POLICY_REJECT_ALL, POLICY_BLACK, POLICY_WHITE };
#define LDN_RES(d) ((uint32_t)(d) << 9 | 203u)
#define LDN_INVALID_STATE LDN_RES(32)
#define LDN_NODE_NOT_FOUND LDN_RES(48)
#define LDN_CONNECT_FAILURE LDN_RES(64)
#define LDN_CONNECT_NOT_FOUND LDN_RES(65)
#define LDN_CONNECT_TIMEOUT LDN_RES(66)
#define LDN_CONNECT_REJECTED LDN_RES(67)
#define LDN_INVALID_ARGUMENT LDN_RES(96)
#define LDN_VERSION_LOW LDN_RES(113)
#define LDN_VERSION_HIGH LDN_RES(114)
#define LDN_TOO_MANY LDN_RES(144)
#define LDN_DEVICE_NOT_AVAILABLE LDN_RES(16)

// ---------- the wire ----------
#define LDN_MAGIC 0x4e4c4d44u   // "DMLN"
#define LDN_WIRE 1
#define LDN_GROUP 0xefff4d4du   // 239.255.77.77, administratively scoped
#define LDN_PORT 41921
enum { M_SCAN = 1, M_SCAN_REPLY, M_CONNECT, M_CONNECT_REPLY, M_INFO, M_PING, M_LEAVE, M_DESTROY, M_DATA };
typedef struct { uint32_t magic; uint8_t wire, type; uint16_t r; uint8_t session[16]; } ldn_hdr;   // session: the network's, zero in a probe
typedef struct { ldn_security sec; ldn_user user; uint32_t version; uint8_t mac[6]; uint16_t r; } ldn_m_connect;
typedef struct { uint32_t result; uint8_t node, r[3]; ldn_info info; } ldn_m_reply;
typedef struct { uint32_t src, dst; uint16_t sport, dport; } ldn_m_data;
#define LDN_DGRAM_MAX 65536

typedef struct ldn_node ldn_node;
struct ldn_node {
    pthread_mutex_t m; pthread_cond_t c;
    int state, reason;
    ldn_info info;                 // the network: the access point's own, or as it last sent it to this station
    int self;                      // this node's index in info.ldn.nodes
    uint8_t mac[6];
    ldn_security sec;              // access point: what a station must present
    uint8_t adv[384]; uint16_t adv_size; uint8_t accept;
    uint8_t updates[8];            // NodeLatestUpdate: 1 connected, 2 disconnected since the game last asked
    // transport
    int ctl, disc; _Atomic int running; uint16_t port; pthread_t th;
    struct sockaddr_in peers[8]; int npeers;
    struct sockaddr_in to[8]; uint64_t seen[8];   // access point: each station's control socket and when it was last heard; station: to[0] is the access point
    uint64_t tick, timeout_ms;
    struct { ldn_info info; struct sockaddr_in from; } found[16]; int nfound, scanning;
    int connecting; uint32_t connect_result; ldn_info connect_info; int connect_node; struct sockaddr_in connect_from;
    // what to do once the lock is released: tell the game, and bring the link to this address (0 = down)
    int notify; uint32_t link_want, link_have; pthread_mutex_t link_m;
    void (*changed)(ldn_node *);
    int (*link_up)(ldn_node *, uint32_t ip, uint32_t mask);
    void (*link_down)(ldn_node *);
    void (*deliver)(ldn_node *, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const void *data, size_t size);
    void *user;
};

static uint64_t ldn_now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
static const char *ldn_state_name(int s) {
    static const char *n[] = {"none", "initialized", "access point", "network created", "station", "connected", "error"};
    return s >= 0 && s <= ST_ERROR ? n[s] : "?";
}
static uint32_t ldn_mask(const ldn_node *n) { (void)n; return 0xffffff00u; }
static uint32_t ldn_bcast(const ldn_node *n) { return n->info.ldn.nodes[0].ip | ~ldn_mask(n); }
static int ldn_is_bcast(const ldn_node *n, uint32_t dst) { return dst == 0xffffffffu || dst == ldn_bcast(n); }

static void ldn_set_state(ldn_node *n, int s) {
    if (n->state != s) LOG("ldn: %s → %s", ldn_state_name(n->state), ldn_state_name(s));
    n->state = s; n->notify = 1;
}
// Releases the lock, then does what the locked part asked for: links are brought up and down in order under their own lock, and the game's event is signalled
static void ldn_unlock(ldn_node *n) {
    int notify = n->notify; uint32_t want = n->link_want, mask = ldn_mask(n); n->notify = 0;
    pthread_mutex_unlock(&n->m);
    pthread_mutex_lock(&n->link_m);
    if (want != n->link_have) {
        if (n->link_have && n->link_down) n->link_down(n);
        n->link_have = 0;
        if (want && n->link_up && n->link_up(n, want, mask) == 0) n->link_have = want;
        else if (want && n->link_up) LOG("[RED] ldn: the link for %u.%u.%u.%u could not come up", want >> 24, want >> 16 & 255, want >> 8 & 255, want & 255);
    }
    pthread_mutex_unlock(&n->link_m);
    if (notify && n->changed) n->changed(n);
}

static void ldn_send(ldn_node *n, const struct sockaddr_in *to, int type, const uint8_t session[16], const void *body, size_t size) {
    uint8_t buf[sizeof(ldn_hdr) + sizeof(ldn_m_reply)]; ldn_hdr h = {LDN_MAGIC, LDN_WIRE, (uint8_t)type, 0, {0}};
    if (session) memcpy(h.session, session, 16);
    if (size > sizeof buf - sizeof h) return;
    memcpy(buf, &h, sizeof h); if (size) memcpy(buf + sizeof h, body, size);
    if (n->ctl >= 0) sendto(n->ctl, buf, sizeof h + size, 0, (const struct sockaddr *)to, sizeof *to);
}
static int ldn_same_addr(const struct sockaddr_in *a, const struct sockaddr_in *b) { return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port; }

// ---------- access point: the node table ----------
static void ldn_ap_publish(ldn_node *n) {   // the table or the advertised data changed: count, tell the stations, tell the game
    int count = 0; for (int i = 0; i < 8; i++) count += n->info.ldn.nodes[i].connected != 0;
    n->info.ldn.node_count = (uint8_t)count;
    n->info.ldn.adv_size = n->adv_size; memset(n->info.ldn.adv, 0, sizeof n->info.ldn.adv); memcpy(n->info.ldn.adv, n->adv, n->adv_size);
    n->info.ldn.accept = n->accept;
    for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected) ldn_send(n, &n->to[i], M_INFO, n->info.id.session, &n->info, sizeof n->info);
    n->notify = 1;
}
static void ldn_ap_drop(ldn_node *n, int i, int tell, int why) {   // a station leaves, is rejected or goes silent
    if (!n->info.ldn.nodes[i].connected) return;
    LOG("ldn: node %d (%.33s) left the network (reason %d)", i, n->info.ldn.nodes[i].user, why);
    if (tell) { uint32_t w = (uint32_t)why; ldn_send(n, &n->to[i], M_DESTROY, n->info.id.session, &w, sizeof w); }
    memset(&n->info.ldn.nodes[i], 0, sizeof n->info.ldn.nodes[i]); n->info.ldn.nodes[i].id = (uint8_t)i;
    n->updates[i] |= 2; ldn_ap_publish(n);
}
static void ldn_ap_teardown(ldn_node *n, int why) {   // DestroyNetwork, CloseAccessPoint, Finalize
    for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected) { uint32_t w = (uint32_t)why; ldn_send(n, &n->to[i], M_DESTROY, n->info.id.session, &w, sizeof w); }
    memset(&n->info, 0, sizeof n->info); memset(n->updates, 0, sizeof n->updates); n->link_want = 0;
}
static void ldn_ap_connect(ldn_node *n, const ldn_hdr *h, const ldn_m_connect *c, const struct sockaddr_in *from) {
    ldn_m_reply r; memset(&r, 0, sizeof r);
    int slot = -1;
    for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected && ldn_same_addr(&n->to[i], from)) slot = i;   // a retry of an accepted request
    if (slot < 0) {
        int version = n->info.ldn.nodes[0].version, used = n->info.ldn.node_count;
        if (n->state != ST_AP_CREATED || memcmp(h->session, n->info.id.session, 16)) r.result = LDN_CONNECT_NOT_FOUND;
        else if (c->sec.size != n->sec.size || memcmp(c->sec.pass, n->sec.pass, n->sec.size > 64 ? 64 : n->sec.size)) r.result = LDN_CONNECT_REJECTED;
        else if (n->accept == POLICY_REJECT_ALL) r.result = LDN_CONNECT_REJECTED;
        else if ((int)c->version < version) r.result = LDN_VERSION_LOW;
        else if ((int)c->version > version) r.result = LDN_VERSION_HIGH;
        else if (used >= n->info.ldn.node_max) r.result = LDN_TOO_MANY;
        else {
            for (int i = 1; i < 8 && slot < 0; i++) if (!n->info.ldn.nodes[i].connected) slot = i;
            if (slot < 0) r.result = LDN_TOO_MANY;
        }
        if (slot > 0) {
            ldn_node_info *e = &n->info.ldn.nodes[slot]; memset(e, 0, sizeof *e);
            e->ip = (n->info.ldn.nodes[0].ip & ldn_mask(n)) | (uint32_t)(slot + 1); memcpy(e->mac, c->mac, 6); e->id = (uint8_t)slot; e->connected = 1;
            memcpy(e->user, c->user.user, sizeof e->user); e->user[32] = 0; e->version = (uint16_t)c->version;
            n->to[slot] = *from; n->seen[slot] = ldn_now_ms(); n->updates[slot] |= 1;
            LOG("ldn: node %d (%.33s) joined the network", slot, e->user);
            ldn_ap_publish(n);
        } else LOG("ldn: a station was turned away (result 0x%x)", r.result);
    }
    r.node = (uint8_t)(slot > 0 ? slot : 0); r.info = n->info;
    ldn_send(n, from, M_CONNECT_REPLY, h->session, &r, sizeof r);
}

// ---------- station ----------
static void ldn_station_lost(ldn_node *n, int why) {   // the access point destroyed the network, rejected this node, or went silent
    if (n->state != ST_STATION_CONNECTED) return;
    LOG("ldn: left the network (reason %d)", why);
    n->reason = why; memset(&n->info, 0, sizeof n->info); memset(n->updates, 0, sizeof n->updates); n->link_want = 0;
    ldn_set_state(n, ST_STATION);
}
static void ldn_station_info(ldn_node *n, const ldn_info *info) {
    for (int i = 0; i < 8; i++) {
        int was = n->info.ldn.nodes[i].connected != 0, is = info->ldn.nodes[i].connected != 0;
        if (was != is) n->updates[i] |= is ? 1 : 2;
    }
    if (memcmp(&n->info, info, sizeof *info)) { n->info = *info; n->notify = 1; }
}

// ---------- data: the game's datagrams in the subnet ----------
static void ldn_forward(ldn_node *n, const struct sockaddr_in *to, const ldn_m_data *d, const void *data, size_t size) {
    size_t total = sizeof(ldn_hdr) + sizeof *d + size;
    uint8_t *buf = malloc(total); if (!buf) return;
    ldn_hdr h = {LDN_MAGIC, LDN_WIRE, M_DATA, 0, {0}}; memcpy(h.session, n->info.id.session, 16);
    memcpy(buf, &h, sizeof h); memcpy(buf + sizeof h, d, sizeof *d); memcpy(buf + sizeof h + sizeof *d, data, size);
    sendto(n->ctl, buf, total, 0, (const struct sockaddr *)to, sizeof *to);
    free(buf);
}
// Which stations an access point sends a datagram to (all but `except` for a broadcast), under the lock
static int ldn_targets(ldn_node *n, uint32_t dst, int except, struct sockaddr_in out[8]) {
    int k = 0, bc = ldn_is_bcast(n, dst);
    for (int i = 1; i < 8; i++) if (i != except && n->info.ldn.nodes[i].connected && (bc || n->info.ldn.nodes[i].ip == dst)) out[k++] = n->to[i];
    return k;
}
// The link's send (hle_net.h): from this node's sockets to a peer or the subnet
static int ldn_link_send(void *ctx, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const void *data, size_t size) {
    ldn_node *n = ctx; struct sockaddr_in to[8]; int k = 0;
    if (size > LDN_DGRAM_MAX - 64) return 40;   // EMSGSIZE
    pthread_mutex_lock(&n->m);
    if (n->state == ST_AP_CREATED) k = ldn_targets(n, dst, 0, to);
    else if (n->state == ST_STATION_CONNECTED) { to[0] = n->to[0]; k = 1; }
    else { pthread_mutex_unlock(&n->m); return 100; }   // ENETDOWN (nn::socket::Errno, Linux numbering)
    ldn_m_data d = {src, dst, sport, dport};
    for (int i = 0; i < k; i++) ldn_forward(n, &to[i], &d, data, size);
    pthread_mutex_unlock(&n->m);
    return 0;
}
static void ldn_data(ldn_node *n, const ldn_m_data *d, const void *data, size_t size, const struct sockaddr_in *from) {
    struct sockaddr_in to[8]; int k = 0, mine = 0;
    pthread_mutex_lock(&n->m);
    uint32_t self = n->info.ldn.nodes[n->self].ip;
    if (n->state == ST_AP_CREATED) {
        int sender = 0; for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected && ldn_same_addr(&n->to[i], from)) sender = i;
        if (sender) { n->seen[sender] = ldn_now_ms(); k = ldn_targets(n, d->dst, sender, to); mine = d->dst == self || ldn_is_bcast(n, d->dst); }
        for (int i = 0; i < k; i++) ldn_forward(n, &to[i], d, data, size);
    } else if (n->state == ST_STATION_CONNECTED && ldn_same_addr(&n->to[0], from)) {
        n->seen[0] = ldn_now_ms(); mine = d->dst == self || ldn_is_bcast(n, d->dst);
    }
    pthread_mutex_unlock(&n->m);
    if (mine && n->deliver) n->deliver(n, d->src, d->sport, d->dst, d->dport, data, size);
}

// ---------- the receive thread ----------
static void ldn_message(ldn_node *n, const uint8_t *buf, size_t len, const struct sockaddr_in *from, int on_disc) {
    if (len < sizeof(ldn_hdr)) return;
    ldn_hdr h; memcpy(&h, buf, sizeof h);
    if (h.magic != LDN_MAGIC || h.wire != LDN_WIRE) return;
    const uint8_t *body = buf + sizeof h; size_t size = len - sizeof h;
    if (h.type == M_DATA) {
        ldn_m_data d; if (size < sizeof d) return;
        memcpy(&d, body, sizeof d);
        pthread_mutex_lock(&n->m); int ok = !memcmp(h.session, n->info.id.session, 16); pthread_mutex_unlock(&n->m);
        if (ok) ldn_data(n, &d, body + sizeof d, size - sizeof d, from);
        return;
    }
    pthread_mutex_lock(&n->m);
    int ours = n->state >= ST_AP && !memcmp(h.session, n->info.id.session, 16);
    switch (h.type) {
    case M_SCAN:
        if (on_disc && n->state == ST_AP_CREATED) ldn_send(n, from, M_SCAN_REPLY, n->info.id.session, &n->info, sizeof n->info);
        break;
    case M_SCAN_REPLY:
        if (n->scanning && size == sizeof(ldn_info)) {
            ldn_info info; memcpy(&info, body, sizeof info); int i = 0;
            while (i < n->nfound && memcmp(n->found[i].info.id.session, info.id.session, 16)) i++;
            if (i < 16) { n->found[i].info = info; n->found[i].from = *from; if (i == n->nfound) n->nfound++; }
        }
        break;
    case M_CONNECT:
        if (size == sizeof(ldn_m_connect) && n->state == ST_AP_CREATED) { ldn_m_connect c; memcpy(&c, body, sizeof c); ldn_ap_connect(n, &h, &c, from); }
        break;
    case M_CONNECT_REPLY:
        if (n->connecting && size == sizeof(ldn_m_reply) && !memcmp(h.session, n->connect_info.id.session, 16)) {
            ldn_m_reply r; memcpy(&r, body, sizeof r);
            n->connect_result = r.result; n->connect_node = r.node; n->connect_info = r.info; n->connect_from = *from; n->connecting = 2;
            pthread_cond_broadcast(&n->c);
        }
        break;
    case M_INFO:
        if (ours && n->state == ST_STATION_CONNECTED && ldn_same_addr(&n->to[0], from) && size == sizeof(ldn_info)) {
            ldn_info info; memcpy(&info, body, sizeof info); n->seen[0] = ldn_now_ms(); ldn_station_info(n, &info);
        }
        break;
    case M_PING:
        if (ours && n->state == ST_AP_CREATED) for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected && ldn_same_addr(&n->to[i], from)) n->seen[i] = ldn_now_ms();
        break;
    case M_LEAVE:
        if (ours && n->state == ST_AP_CREATED) for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected && ldn_same_addr(&n->to[i], from)) ldn_ap_drop(n, i, 0, WHY_USER);
        break;
    case M_DESTROY:
        if (ours && n->state == ST_STATION_CONNECTED && ldn_same_addr(&n->to[0], from) && size >= 4) {
            uint32_t why; memcpy(&why, body, 4); ldn_station_lost(n, why == WHY_REJECTED ? WHY_REJECTED : WHY_DESTROYED_USER);
        }
        break;
    }
    ldn_unlock(n);
}
static void ldn_timers(ldn_node *n) {   // once a second: the access point's table and keepalive, the station's ping; silence for timeout_ms drops the other side
    pthread_mutex_lock(&n->m);
    uint64_t now = ldn_now_ms();
    if (now >= n->tick) {
        n->tick = now + 1000;
        if (n->state == ST_AP_CREATED) {
            for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected && now - n->seen[i] > n->timeout_ms) ldn_ap_drop(n, i, 1, WHY_SIGNAL_LOST);
            for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected) ldn_send(n, &n->to[i], M_INFO, n->info.id.session, &n->info, sizeof n->info);
        } else if (n->state == ST_STATION_CONNECTED) {
            if (now - n->seen[0] > n->timeout_ms) ldn_station_lost(n, WHY_SIGNAL_LOST);
            else ldn_send(n, &n->to[0], M_PING, n->info.id.session, NULL, 0);
        }
    }
    ldn_unlock(n);
}
static void *ldn_thread(void *arg) {
    ldn_node *n = arg; uint8_t *buf = malloc(LDN_DGRAM_MAX);
    pthread_setname_np("dm ldn");
    while (buf && atomic_load_explicit(&n->running, memory_order_acquire)) {
        struct pollfd p[2] = {{n->ctl, POLLIN, 0}, {n->disc, POLLIN, 0}};
        int r = poll(p, 2, 100);
        for (int i = 0; r > 0 && i < 2; i++) {
            if (!(p[i].revents & POLLIN)) continue;
            struct sockaddr_in from; socklen_t fl = sizeof from;
            ssize_t len = recvfrom(p[i].fd, buf, LDN_DGRAM_MAX, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
            if (len > 0) ldn_message(n, buf, (size_t)len, &from, i == 1);
        }
        ldn_timers(n);
    }
    free(buf); return NULL;
}

// ---------- transport ----------
static void ldn_parse_peers(ldn_node *n, const char *list) {   // DM_LDN_PEERS: host[:port], comma-separated, numeric IPv4
    n->npeers = 0;
    for (const char *p = list; p && *p && n->npeers < 8; ) {
        char item[64]; size_t len = strcspn(p, ","); if (len >= sizeof item) len = sizeof item - 1;
        memcpy(item, p, len); item[len] = 0; p += len + (p[len] == ',');
        char *colon = strchr(item, ':'); unsigned port = LDN_PORT; if (colon) { *colon = 0; port = (unsigned)atoi(colon + 1); }
        struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
        if (inet_pton(AF_INET, item, &a.sin_addr) == 1 && port && port < 65536) n->peers[n->npeers++] = a;
        else if (*item) LOG("[RED] ldn: DM_LDN_PEERS entry \"%s\" is not an IPv4 address[:port]; skipped", item);
    }
}
static int ldn_start(ldn_node *n) {
    if (n->running) return 0;
    int on = 1; unsigned char loop = 1, ttl = 1;
    n->ctl = socket(AF_INET, SOCK_DGRAM, 0); n->disc = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = {.sin_len = sizeof any, .sin_family = AF_INET};
    if (n->ctl < 0 || n->disc < 0 || bind(n->ctl, (struct sockaddr *)&any, sizeof any)) goto fail;
    setsockopt(n->ctl, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    setsockopt(n->ctl, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    setsockopt(n->disc, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on); setsockopt(n->disc, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on);
    any.sin_port = htons(n->port);
    if (bind(n->disc, (struct sockaddr *)&any, sizeof any)) goto fail;
    struct ip_mreq g = {{htonl(LDN_GROUP)}, {htonl(INADDR_LOOPBACK)}};
    if (setsockopt(n->disc, IPPROTO_IP, IP_ADD_MEMBERSHIP, &g, sizeof g)) goto fail;     // copies on this Mac
    g.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(n->disc, IPPROTO_IP, IP_ADD_MEMBERSHIP, &g, sizeof g)) LOG("ldn: no multicast on the default interface (%s); other Macs need DM_LDN_PEERS", strerror(errno));
    n->running = 1;
    if (pthread_create(&n->th, NULL, ldn_thread, n)) { n->running = 0; goto fail; }
    LOG("ldn: discovery on port %u, %d peer%s listed", n->port, n->npeers, n->npeers == 1 ? "" : "s");
    return 0;
fail:
    LOG("[RED] ldn: cannot open the local wireless sockets (%s)", strerror(errno));
    if (n->ctl >= 0) close(n->ctl);
    if (n->disc >= 0) close(n->disc);
    n->ctl = n->disc = -1; return -1;
}
static void ldn_stop(ldn_node *n) {
    if (!n->running) return;
    atomic_store_explicit(&n->running, 0, memory_order_release);
    pthread_join(n->th, NULL);
    close(n->ctl); close(n->disc); n->ctl = n->disc = -1;
}
static void ldn_node_init(ldn_node *n, uint16_t port) {
    memset(n, 0, sizeof *n);
    pthread_mutex_init(&n->m, NULL); pthread_mutex_init(&n->link_m, NULL); pthread_cond_init(&n->c, NULL);
    n->ctl = n->disc = -1; n->port = port; n->timeout_ms = 5000;
    arc4random_buf(n->mac, 6); n->mac[0] = (uint8_t)((n->mac[0] & 0xfe) | 2);   // locally administered, unicast
}

// ---------- the calls ----------
static Result ldn_initialize(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_NONE) { ldn_unlock(n); return LDN_INVALID_STATE; }
    if (ldn_start(n)) { ldn_unlock(n); return LDN_DEVICE_NOT_AVAILABLE; }
    n->reason = WHY_NONE; ldn_set_state(n, ST_INIT);
    ldn_unlock(n); return RES_OK;
}
static void ldn_leave_locked(ldn_node *n, int why) {   // whatever this node runs, it stops: back to initialized
    if (n->state == ST_AP_CREATED || n->state == ST_AP) ldn_ap_teardown(n, why == WHY_SYSTEM ? WHY_DESTROYED_SYSTEM : WHY_DESTROYED_USER);
    if (n->state == ST_STATION_CONNECTED) { ldn_send(n, &n->to[0], M_LEAVE, n->info.id.session, NULL, 0); memset(&n->info, 0, sizeof n->info); n->link_want = 0; }
    if (n->state > ST_INIT) ldn_set_state(n, ST_INIT);
}
static Result ldn_finalize(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    ldn_leave_locked(n, WHY_USER);
    if (n->state != ST_NONE) ldn_set_state(n, ST_NONE);
    ldn_unlock(n);
    ldn_stop(n);
    return RES_OK;
}
static Result ldn_open_ap(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_INIT) { ldn_unlock(n); return LDN_INVALID_STATE; }
    n->adv_size = 0; n->accept = POLICY_ALL; ldn_set_state(n, ST_AP);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_close_ap(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_AP && n->state != ST_AP_CREATED) { ldn_unlock(n); return LDN_INVALID_STATE; }
    ldn_leave_locked(n, WHY_USER);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_create(ldn_node *n, const ldn_config *cfg, const ldn_security *sec, const ldn_sec_param *sp, const ldn_user *user) {
    if (!cfg || !sec || !user || cfg->node_max < 1 || cfg->node_max > 8 || sec->size > 64 || (cfg->version & 0x8000)) return LDN_INVALID_ARGUMENT;
    pthread_mutex_lock(&n->m);
    if (n->state != ST_AP) { ldn_unlock(n); return LDN_INVALID_STATE; }
    ldn_info *i = &n->info; memset(i, 0, sizeof *i);
    i->id.intent = cfg->intent;
    if (sp) { memcpy(i->id.session, sp->session, 16); memcpy(i->ldn.sec_param, sp->data, 16); }
    else { arc4random_buf(i->id.session, 16); arc4random_buf(i->ldn.sec_param, 16); }
    memcpy(i->common.bssid, n->mac, 6);
    static const char hex[] = "0123456789abcdef";
    for (int k = 0; k < 32; k++) i->common.ssid.name[k] = hex[i->id.session[k / 2] >> (k & 1 ? 0 : 4) & 15];
    i->common.ssid.len = 32; i->common.channel = cfg->channel ? cfg->channel : 6; i->common.link_level = 3; i->common.type = 2;
    i->ldn.sec_mode = sec->mode; i->ldn.node_max = cfg->node_max;
    uint32_t subnet = 0xa9fe0000u | (uint32_t)(1 + i->id.session[15] % 254) << 8;   // 169.254.x.0/24
    ldn_node_info *me = &i->ldn.nodes[0];
    me->ip = subnet | 1; memcpy(me->mac, n->mac, 6); me->id = 0; me->connected = 1;
    memcpy(me->user, user->user, sizeof me->user); me->user[32] = 0; me->version = cfg->version;
    for (int k = 1; k < 8; k++) i->ldn.nodes[k].id = (uint8_t)k;
    n->sec = *sec; n->self = 0; memset(n->updates, 0, sizeof n->updates); n->updates[0] = 1; n->reason = WHY_NONE;
    ldn_ap_publish(n);
    n->link_want = me->ip; ldn_set_state(n, ST_AP_CREATED);
    LOG("ldn: network %016llx scene %u created by %.33s at 169.254.%u.1, up to %u nodes", (unsigned long long)cfg->intent.lcid, cfg->intent.scene, me->user, subnet >> 8 & 255, cfg->node_max);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_destroy(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_AP_CREATED) { ldn_unlock(n); return LDN_INVALID_STATE; }
    ldn_ap_teardown(n, WHY_DESTROYED_USER); n->reason = WHY_DESTROYED_USER; ldn_set_state(n, ST_AP);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_set_adv(ldn_node *n, const void *data, size_t size) {
    if (size > 384 || (size && !data)) return LDN_INVALID_ARGUMENT;
    pthread_mutex_lock(&n->m);
    if (n->state != ST_AP && n->state != ST_AP_CREATED) { ldn_unlock(n); return LDN_INVALID_STATE; }
    memcpy(n->adv, data, size); n->adv_size = (uint16_t)size;
    if (n->state == ST_AP_CREATED) ldn_ap_publish(n);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_set_policy(ldn_node *n, int policy) {
    if (policy < POLICY_ALL || policy > POLICY_WHITE) return LDN_INVALID_ARGUMENT;
    pthread_mutex_lock(&n->m);
    if (n->state != ST_AP && n->state != ST_AP_CREATED) { ldn_unlock(n); return LDN_INVALID_STATE; }
    n->accept = (uint8_t)policy; if (n->state == ST_AP_CREATED) ldn_ap_publish(n);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_reject(ldn_node *n, uint32_t ip) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_AP_CREATED) { ldn_unlock(n); return LDN_INVALID_STATE; }
    int k = 0; for (int i = 1; i < 8; i++) if (n->info.ldn.nodes[i].connected && n->info.ldn.nodes[i].ip == ip) k = i;
    if (k) ldn_ap_drop(n, k, 1, WHY_REJECTED);
    ldn_unlock(n); return k ? RES_OK : LDN_NODE_NOT_FOUND;
}
static Result ldn_open_station(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_INIT) { ldn_unlock(n); return LDN_INVALID_STATE; }
    ldn_set_state(n, ST_STATION);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_close_station(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_STATION && n->state != ST_STATION_CONNECTED) { ldn_unlock(n); return LDN_INVALID_STATE; }
    if (n->state == ST_STATION_CONNECTED) n->reason = WHY_USER;
    ldn_leave_locked(n, WHY_USER);
    ldn_unlock(n); return RES_OK;
}
static Result ldn_disconnect(ldn_node *n) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_STATION_CONNECTED) { ldn_unlock(n); return LDN_INVALID_STATE; }
    ldn_send(n, &n->to[0], M_LEAVE, n->info.id.session, NULL, 0);
    memset(&n->info, 0, sizeof n->info); n->link_want = 0; n->reason = WHY_USER; ldn_set_state(n, ST_STATION);
    ldn_unlock(n); return RES_OK;
}
static int ldn_match(const ldn_info *i, const ldn_filter *f) {
    uint32_t fl = f->flag;
    if ((fl & FILTER_LCID) && i->id.intent.lcid != f->id.intent.lcid) return 0;
    if ((fl & FILTER_SCENE) && i->id.intent.scene != f->id.intent.scene) return 0;
    if ((fl & FILTER_SESSION) && memcmp(i->id.session, f->id.session, 16)) return 0;
    if ((fl & FILTER_TYPE) && f->type != 3 && i->common.type != f->type) return 0;
    if ((fl & FILTER_BSSID) && memcmp(i->common.bssid, f->bssid, 6)) return 0;
    if ((fl & FILTER_SSID) && (i->common.ssid.len != f->ssid.len || memcmp(i->common.ssid.name, f->ssid.name, f->ssid.len > 32 ? 32 : f->ssid.len))) return 0;
    return 1;
}
// Probes, then collects the answers for wait_ms. Called unlocked; returns with the lock held and n->found filled
static void ldn_probe_locked(ldn_node *n, int wait_ms) {
    n->nfound = 0; n->scanning = 1;
    pthread_mutex_unlock(&n->m);
    uint8_t probe[sizeof(ldn_hdr)]; ldn_hdr h = {LDN_MAGIC, LDN_WIRE, M_SCAN, 0, {0}}; memcpy(probe, &h, sizeof h);
    struct sockaddr_in g = {.sin_len = sizeof g, .sin_family = AF_INET, .sin_port = htons(n->port), .sin_addr = {htonl(LDN_GROUP)}};
    struct in_addr ifs[2] = {{htonl(INADDR_LOOPBACK)}, {htonl(INADDR_ANY)}};
    for (int k = 0; k < 2; k++) { setsockopt(n->ctl, IPPROTO_IP, IP_MULTICAST_IF, &ifs[k], sizeof ifs[k]); sendto(n->ctl, probe, sizeof probe, 0, (struct sockaddr *)&g, sizeof g); }
    for (int k = 0; k < n->npeers; k++) sendto(n->ctl, probe, sizeof probe, 0, (struct sockaddr *)&n->peers[k], sizeof n->peers[k]);
    struct timespec t = {wait_ms / 1000, (long)(wait_ms % 1000) * 1000000}; nanosleep(&t, NULL);
    pthread_mutex_lock(&n->m);
    n->scanning = 0;
}
static Result ldn_scan(ldn_node *n, ldn_info *out, int *count, int max, const ldn_filter *f) {
    if (!out || !count || max < 0 || !f) return LDN_INVALID_ARGUMENT;
    *count = 0;
    pthread_mutex_lock(&n->m);
    if (n->state != ST_INIT && n->state != ST_AP && n->state != ST_AP_CREATED && n->state != ST_STATION) { ldn_unlock(n); return LDN_INVALID_STATE; }
    ldn_probe_locked(n, 300);
    int k = 0;
    for (int i = 0; i < n->nfound && k < max; i++)
        if (ldn_match(&n->found[i].info, f) && memcmp(n->found[i].info.id.session, n->info.id.session, 16)) out[k++] = n->found[i].info;
    *count = k;
    ldn_unlock(n); return RES_OK;
}
// Joins the network whose session the scan found (or, for ConnectPrivate, probes for it first)
static Result ldn_join(ldn_node *n, const ldn_info *want, const ldn_security *sec, const ldn_user *user, int version) {
    pthread_mutex_lock(&n->m);
    if (n->state != ST_STATION) { ldn_unlock(n); return LDN_INVALID_STATE; }
    int k = -1;
    for (int i = 0; i < n->nfound; i++) if (!memcmp(n->found[i].info.id.session, want->id.session, 16)) k = i;
    if (k < 0) {
        ldn_probe_locked(n, 300);
        for (int i = 0; i < n->nfound; i++) if (!memcmp(n->found[i].info.id.session, want->id.session, 16)) k = i;
    }
    if (k < 0 || n->state != ST_STATION) { ldn_unlock(n); return LDN_CONNECT_NOT_FOUND; }
    struct sockaddr_in ap = n->found[k].from;
    ldn_m_connect c; memset(&c, 0, sizeof c); c.sec = *sec; c.user = *user; c.version = (uint32_t)version; memcpy(c.mac, n->mac, 6);
    n->connect_info = n->found[k].info; n->connecting = 1;
    uint64_t end = ldn_now_ms() + 4000;
    while (n->connecting == 1 && ldn_now_ms() < end) {
        ldn_send(n, &ap, M_CONNECT, n->connect_info.id.session, &c, sizeof c);
        struct timespec t = {0, 500 * 1000000}; pthread_cond_timedwait_relative_np(&n->c, &n->m, &t);
    }
    Result r = n->connecting == 2 ? n->connect_result : LDN_CONNECT_TIMEOUT;
    n->connecting = 0;
    if (r == RES_OK && n->state == ST_STATION) {
        n->self = n->connect_node; n->to[0] = n->connect_from; n->seen[0] = ldn_now_ms(); n->reason = WHY_NONE;
        memset(&n->info, 0, sizeof n->info); memset(n->updates, 0, sizeof n->updates); ldn_station_info(n, &n->connect_info);
        n->link_want = n->info.ldn.nodes[n->self].ip; ldn_set_state(n, ST_STATION_CONNECTED);
        LOG("ldn: joined %.33s's network as node %d", n->info.ldn.nodes[0].user, n->self);
    } else if (r == RES_OK) r = LDN_INVALID_STATE;
    else LOG("ldn: could not join the network (result 0x%x)", r);
    ldn_unlock(n); return r;
}
static Result ldn_connect(ldn_node *n, const ldn_info *info, const ldn_security *sec, const ldn_user *user, int version) {
    if (!info || !sec || !user || sec->size > 64 || version < 0 || version > 0x7fff) return LDN_INVALID_ARGUMENT;
    return ldn_join(n, info, sec, user, version);
}
static Result ldn_connect_private(ldn_node *n, const ldn_config *cfg, const ldn_security *sec, const ldn_sec_param *sp, const ldn_user *user, int version) {
    if (!cfg || !sec || !sp || !user || sec->size > 64 || version < 0 || version > 0x7fff) return LDN_INVALID_ARGUMENT;
    ldn_info want; memset(&want, 0, sizeof want); want.id.intent = cfg->intent; memcpy(want.id.session, sp->session, 16);
    return ldn_join(n, &want, sec, user, version);
}
static Result ldn_get_info(ldn_node *n, ldn_info *out, uint8_t *updates, int count) {
    if (!out) return LDN_INVALID_ARGUMENT;
    pthread_mutex_lock(&n->m);
    Result r = n->state == ST_AP_CREATED || n->state == ST_STATION_CONNECTED ? RES_OK : LDN_INVALID_STATE;
    if (r == RES_OK) *out = n->info;
    if (r == RES_OK && updates) for (int i = 0; i < count; i++) { memset(updates + i * 8, 0, 8); if (i < 8) { updates[i * 8] = n->updates[i]; n->updates[i] = 0; } }
    ldn_unlock(n); return r;
}
static Result ldn_get_ip(ldn_node *n, uint32_t *ip, uint32_t *mask) {
    pthread_mutex_lock(&n->m);
    Result r = n->state == ST_AP_CREATED || n->state == ST_STATION_CONNECTED ? RES_OK : LDN_INVALID_STATE;
    if (ip) *ip = r ? 0 : n->info.ldn.nodes[n->self].ip;
    if (mask) *mask = r ? 0 : ldn_mask(n);
    ldn_unlock(n); return r;
}
static int ldn_get_state(ldn_node *n) { pthread_mutex_lock(&n->m); int s = n->state; ldn_unlock(n); return s; }

#ifndef DM_LDN_TEST
// ---------- the game's side: one node per process ----------
static ldn_node g_ldn;
static void *_Atomic g_ldn_ev;
static pthread_once_t g_ldn_once = PTHREAD_ONCE_INIT;
static void ldn_hle_changed(ldn_node *n) { (void)n; void *ev = atomic_load(&g_ldn_ev); if (ev) hle_signal_system_event(ev); }
static int ldn_hle_link_up(ldn_node *n, uint32_t ip, uint32_t mask) { dm_net_link l = {ip, mask, ldn_link_send, n}; return dm_net_link_up(&l); }
static void ldn_hle_link_down(ldn_node *n) { (void)n; dm_net_link_down(); }
static void ldn_hle_deliver(ldn_node *n, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const void *data, size_t size) {
    (void)n; dm_net_deliver(src, sport, dst, dport, data, size);
}
// DM_NET_TRACE=1: every call of the game's into local wireless and its result (temporary, while bringing up Animal Crossing)
static int g_ldn_trace = -1;
__attribute__((weak)) void dm_probe_arm(const char *why);   // probe.c; absent from the unit tests
static Result ldn_trace(const char *name, Result r) {
    { static const char *arm; if (!arm) arm = getenv("DM_PROBE_ARM") ?: "";   // DM_PROBE_ARM=ldn: wide probes start when the game opens local wireless
      if (dm_probe_arm && !strcmp(arm, "ldn") && (!strcmp(name, "ldn_open_ap") || !strcmp(name, "ldn_open_station") || !strcmp(name, "ldn_scan"))) dm_probe_arm(name); } if (g_ldn_trace < 0) g_ldn_trace = getenv("DM_NET_TRACE") && atoi(getenv("DM_NET_TRACE")); if (g_ldn_trace) LOG("ldn trace: %s → %#x", name, r); return r; }
#define LDN_T(name, e) ldn_trace(name, (e))
static void ldn_hle_setup(void) {
    const char *p = getenv("DM_LDN_PORT"); int port = p ? atoi(p) : LDN_PORT;
    ldn_node_init(&g_ldn, (uint16_t)(port > 0 && port < 65536 ? port : LDN_PORT));
    ldn_parse_peers(&g_ldn, getenv("DM_LDN_PEERS"));
    g_ldn.changed = ldn_hle_changed; g_ldn.link_up = ldn_hle_link_up; g_ldn.link_down = ldn_hle_link_down; g_ldn.deliver = ldn_hle_deliver;
}
static ldn_node *ldn_g(void) { pthread_once(&g_ldn_once, ldn_hle_setup); return &g_ldn; }

HLE_FORCE("_ZN2nn3ldn10InitializeEv", "local wireless: starts this node (DM_NET=local or more); fails as a Switch with wireless off when DM_NET is off", Result, h_ldn_Init, void) {
    if (dm_net_mode() == DM_NET_OFF) return RES_FAIL;
    return LDN_T("ldn_initialize", ldn_initialize(ldn_g()));
}
HLE_FORCE("_ZN2nn3ldn8FinalizeEv", "local wireless: leaves any network and stops the node", void, h_ldn_Fini, void) { ldn_finalize(ldn_g()); }
HLE_FORCE("_ZN2nn3ldn8GetStateEv", "local wireless state", int, h_ldn_State, void) { return LDN_T("ldn_get_state", ldn_get_state(ldn_g())); }
HLE_FORCE("_ZN2nn3ldn22AttachStateChangeEventEPNS_2os15SystemEventTypeE", "local wireless state event: signalled on every state or network change (auto-clear)", void, h_ldn_Attach, void *ev) {
    hle_bind_system_event(ev, 1); atomic_store(&g_ldn_ev, ev);
}
HLE_FORCE("_ZN2nn3ldn11OpenStationEv", "local wireless: become a station", Result, h_ldn_OpenSta, void) { return LDN_T("ldn_open_station", ldn_open_station(ldn_g())); }
HLE_FORCE("_ZN2nn3ldn12CloseStationEv", "local wireless: stop being a station", Result, h_ldn_CloseSta, void) { return LDN_T("ldn_close_station", ldn_close_station(ldn_g())); }
HLE_FORCE("_ZN2nn3ldn15OpenAccessPointEv", "local wireless: become an access point", Result, h_ldn_OpenAp, void) { return LDN_T("ldn_open_ap", ldn_open_ap(ldn_g())); }
HLE_FORCE("_ZN2nn3ldn16CloseAccessPointEv", "local wireless: stop being an access point", Result, h_ldn_CloseAp, void) { return LDN_T("ldn_close_ap", ldn_close_ap(ldn_g())); }
HLE_FORCE("_ZN2nn3ldn10DisconnectEv", "local wireless: leave the network", Result, h_ldn_Disc, void) { return LDN_T("ldn_disconnect", ldn_disconnect(ldn_g())); }
HLE_FORCE("_ZN2nn3ldn14DestroyNetworkEv", "local wireless: end the network this access point runs", Result, h_ldn_Destroy, void) { return LDN_T("ldn_destroy", ldn_destroy(ldn_g())); }
HLE_FORCE("_ZN2nn3ldn4ScanEPNS0_11NetworkInfoEPiiRKNS0_10ScanFilterEi", "local wireless scan: other copies on this Mac, the network and DM_LDN_PEERS", Result, h_ldn_Scan,
          void *out, int *n, int max, const void *f, int ch) { (void)ch; return LDN_T("ldn_scan", ldn_scan(ldn_g(), out, n, max, f)); }
HLE_FORCE("_ZN2nn3ldn11ScanPrivateEPNS0_11NetworkInfoEPiiRKNS0_10ScanFilterEi", "local wireless scan (private): as Scan", Result, h_ldn_ScanP,
          void *out, int *n, int max, const void *f, int ch) { (void)ch; return LDN_T("ldn_scan", ldn_scan(ldn_g(), out, n, max, f)); }
HLE_FORCE("_ZN2nn3ldn13CreateNetworkERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_10UserConfigE", "local wireless: create a network", Result, h_ldn_Create,
          const void *cfg, const void *sec, const void *user) { return LDN_T("ldn_create", ldn_create(ldn_g(), cfg, sec, NULL, user)); }
HLE_FORCE("_ZN2nn3ldn20CreateNetworkPrivateERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_17SecurityParameterERKNS0_10UserConfigEiPKNS0_12AddressEntryE",
          "local wireless: create a network with the session the game chose (the address list is not used: addresses come from the node's slot)", Result, h_ldn_CreateP,
          const void *cfg, const void *sec, const void *sp, const void *user, int n, const void *addrs) { (void)n; (void)addrs; return LDN_T("ldn_create", ldn_create(ldn_g(), cfg, sec, sp, user)); }
HLE_FORCE("_ZN2nn3ldn7ConnectERKNS0_11NetworkInfoERKNS0_14SecurityConfigERKNS0_10UserConfigEiNS0_13ConnectOptionE", "local wireless: join a network a scan found", Result, h_ldn_Connect,
          const void *info, const void *sec, const void *user, int version, int option) { (void)option; return LDN_T("ldn_connect", ldn_connect(ldn_g(), info, sec, user, version)); }
HLE_FORCE("_ZN2nn3ldn7ConnectERKNS0_11NetworkInfoERKNS0_14SecurityConfigERKNS0_10UserConfigEi", "local wireless: join a network a scan found (older form)", Result, h_ldn_Connect0,
          const void *info, const void *sec, const void *user, int version) { return LDN_T("ldn_connect", ldn_connect(ldn_g(), info, sec, user, version)); }
HLE_FORCE("_ZN2nn3ldn14ConnectPrivateERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_17SecurityParameterERKNS0_10UserConfigEiNS0_13ConnectOptionE",
          "local wireless: join the network with this session", Result, h_ldn_ConnectP,
          const void *cfg, const void *sec, const void *sp, const void *user, int version, int option) { (void)option; return LDN_T("ldn_connect_private", ldn_connect_private(ldn_g(), cfg, sec, sp, user, version)); }
HLE_FORCE("_ZN2nn3ldn14ConnectPrivateERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_17SecurityParameterERKNS0_10UserConfigEi",
          "local wireless: join the network with this session (older form)", Result, h_ldn_ConnectP0,
          const void *cfg, const void *sec, const void *sp, const void *user, int version) { return LDN_T("ldn_connect_private", ldn_connect_private(ldn_g(), cfg, sec, sp, user, version)); }
HLE_FORCE("_ZN2nn3ldn14GetNetworkInfoEPNS0_11NetworkInfoE", "local wireless: the network this node is in", Result, h_ldn_NetInfo, void *o) { return LDN_T("ldn_get_info", ldn_get_info(ldn_g(), o, NULL, 0)); }
HLE_FORCE("_ZN2nn3ldn14GetNetworkInfoEPNS0_11NetworkInfoEPNS0_16NodeLatestUpdateEi", "local wireless: the network, and which nodes joined or left since the last ask", Result, h_ldn_NetInfoU,
          void *o, void *u, int n) { return LDN_T("ldn_get_info", ldn_get_info(ldn_g(), o, u, u ? n : 0)); }
HLE_FORCE("_ZN2nn3ldn14GetIpv4AddressEPNS0_11Ipv4AddressEPNS0_10SubnetMaskE", "local wireless: this node's address in the network", Result, h_ldn_Ip, uint32_t *a, uint32_t *m) {
    return LDN_T("ldn_get_ip", ldn_get_ip(ldn_g(), a, m));
}
HLE_FORCE("_ZN2nn3ldn20GetSecurityParameterEPNS0_17SecurityParameterE", "local wireless: the network's security parameter and session", Result, h_ldn_SecPrm, void *o) {
    ldn_info i; Result r = ldn_get_info(ldn_g(), &i, NULL, 0);
    if (!r) { ldn_sec_param sp; memcpy(sp.data, i.ldn.sec_param, 16); memcpy(sp.session, i.id.session, 16); memcpy(o, &sp, sizeof sp); }
    return LDN_T("GetSecurityParameter", r);
}
HLE_FORCE("_ZN2nn3ldn16GetNetworkConfigEPNS0_13NetworkConfigE", "local wireless: the network's configuration", Result, h_ldn_NetCfg, void *o) {
    ldn_info i; Result r = ldn_get_info(ldn_g(), &i, NULL, 0);
    if (!r) { ldn_config c; memset(&c, 0, sizeof c); c.intent = i.id.intent; c.channel = i.common.channel; c.node_max = i.ldn.node_max; c.version = i.ldn.nodes[0].version; memcpy(o, &c, sizeof c); }
    return LDN_T("GetNetworkConfig", r);
}
HLE_FORCE("_ZN2nn3ldn16SetAdvertiseDataEPKvm", "local wireless: the data a scan shows with this access point's network", Result, h_ldn_Adv, const void *d, uint64_t n) { return LDN_T("ldn_set_adv", ldn_set_adv(ldn_g(), d, n)); }
HLE_FORCE("_ZN2nn3ldn19GetDisconnectReasonEv", "local wireless: why this node last left a network", int, h_ldn_DiscReason, void) {
    ldn_node *n = ldn_g(); pthread_mutex_lock(&n->m); int r = n->reason; pthread_mutex_unlock(&n->m); return r;
}
HLE_FORCE("_ZN2nn3ldn22SetStationAcceptPolicyENS0_12AcceptPolicyE", "local wireless: whether stations may join (accept all or reject all; the filter lists are not kept)", Result, h_ldn_Policy, int p) {
    return LDN_T("ldn_set_policy", ldn_set_policy(ldn_g(), p & 255));
}
HLE_FORCE("_ZN2nn3ldn20AddAcceptFilterEntryENS0_10MacAddressE", "local wireless: accept filter entry (not kept: every station is accepted unless all are rejected)", Result, h_ldn_Filter, uint64_t mac) { (void)mac; return RES_OK; }
HLE_FORCE("_ZN2nn3ldn20AddAcceptFilterEntryERKNS0_8NodeInfoE", "local wireless: accept filter entry (not kept)", Result, h_ldn_FilterN, const void *node) { (void)node; return RES_OK; }
HLE_FORCE("_ZN2nn3ldn17ClearAcceptFilterEv", "local wireless: accept filter (not kept)", Result, h_ldn_FilterClear, void) { return RES_OK; }
HLE_FORCE("_ZN2nn3ldn6RejectENS0_11Ipv4AddressE", "local wireless: send a station away", Result, h_ldn_Reject, uint32_t a) { return LDN_T("ldn_reject", ldn_reject(ldn_g(), a)); }
HLE_FORCE("_ZN2nn3ldn32SetWirelessControllerRestrictionENS0_29WirelessControllerRestrictionE", "local wireless: controller restriction (no radio to share)", Result, h_ldn_CtlRestrict, int r) {
    (void)r; return RES_OK;
}
#endif
