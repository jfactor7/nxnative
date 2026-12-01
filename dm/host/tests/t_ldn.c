// Local wireless (hle_ldn.c): an access point and stations in one process, over the real loopback transport. Scan, join, the node table on both sides, data between
// virtual addresses and to the subnet, accept rules (passphrase, version, full, reject all), reject, leave, destroy and a silent access point.
#define DM_LDN_TEST
#include "../hle_ldn.c"
#include <assert.h>
#include <stdio.h>

#define PORT 41999
typedef struct { int changed, ups, downs, got; uint32_t ip, src, dst; uint16_t sport, dport; char data[64]; } seen_t;
static seen_t seen[3];
static int idx(ldn_node *n) { return (int)(intptr_t)n->user; }
static void on_changed(ldn_node *n) { __atomic_add_fetch(&seen[idx(n)].changed, 1, __ATOMIC_SEQ_CST); }
static int on_up(ldn_node *n, uint32_t ip, uint32_t mask) { assert(mask == 0xffffff00u); seen[idx(n)].ups++; seen[idx(n)].ip = ip; return 0; }
static void on_down(ldn_node *n) { seen[idx(n)].downs++; seen[idx(n)].ip = 0; }
static void on_deliver(ldn_node *n, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const void *data, size_t size) {
    seen_t *s = &seen[idx(n)]; assert(size < sizeof s->data);
    memset(s->data, 0, sizeof s->data); memcpy(s->data, data, size); s->src = src; s->sport = sport; s->dst = dst; s->dport = dport;
    __atomic_add_fetch(&s->got, 1, __ATOMIC_SEQ_CST);
}
static void node(ldn_node *n, int i) {
    ldn_node_init(n, PORT); n->user = (void *)(intptr_t)i; n->timeout_ms = 800;
    n->changed = on_changed; n->link_up = on_up; n->link_down = on_down; n->deliver = on_deliver;
    assert(ldn_initialize(n) == RES_OK && ldn_get_state(n) == ST_INIT);
}
static void wait_for(int *v, int want) { for (int i = 0; i < 300 && __atomic_load_n(v, __ATOMIC_SEQ_CST) < want; i++) usleep(10000); assert(__atomic_load_n(v, __ATOMIC_SEQ_CST) >= want); }
static void wait_state(ldn_node *n, int s) { for (int i = 0; i < 400 && ldn_get_state(n) != s; i++) usleep(10000); assert(ldn_get_state(n) == s); }
static ldn_security pass(const char *p) { ldn_security s; memset(&s, 0, sizeof s); s.mode = 1; s.size = (uint16_t)strlen(p); memcpy(s.pass, p, s.size); return s; }
static ldn_user user(const char *u) { ldn_user x; memset(&x, 0, sizeof x); strncpy(x.user, u, 32); return x; }
static int scan(ldn_node *n, ldn_info out[4], uint64_t lcid) {
    ldn_filter f; memset(&f, 0, sizeof f); f.flag = FILTER_LCID; f.id.intent.lcid = lcid; int count = -1;
    assert(ldn_scan(n, out, &count, 4, &f) == RES_OK); return count;
}
static int connected(const ldn_info *i) { int k = 0; for (int j = 0; j < 8; j++) k += i->ldn.nodes[j].connected != 0; return k; }

int main(void) {
    ldn_node ap, st, other; ldn_info found[4], info;
    node(&ap, 0); node(&st, 1); node(&other, 2);
    const uint64_t LCID = 0x01006f8002326000ull;

    // Not yet a network: nothing to scan, no address, the wrong states refuse.
    assert(ldn_open_station(&st) == RES_OK && scan(&st, found, LCID) == 0);
    assert(ldn_get_ip(&st, NULL, NULL) == LDN_INVALID_STATE && ldn_get_info(&st, &info, NULL, 0) == LDN_INVALID_STATE);
    assert(ldn_open_ap(&ap) == RES_OK && ldn_open_ap(&ap) == LDN_INVALID_STATE && ldn_set_adv(&ap, "island", 6) == RES_OK);
    ldn_config cfg; memset(&cfg, 0, sizeof cfg); cfg.intent.lcid = LCID; cfg.intent.scene = 7; cfg.node_max = 2; cfg.version = 3;
    ldn_security sec = pass("dodo"); ldn_user host = user("Seven");
    int before = __atomic_load_n(&seen[0].changed, __ATOMIC_SEQ_CST);
    assert(ldn_create(&ap, &cfg, &sec, NULL, &host) == RES_OK && ldn_get_state(&ap) == ST_AP_CREATED);
    assert(__atomic_load_n(&seen[0].changed, __ATOMIC_SEQ_CST) > before && seen[0].ups == 1 && (seen[0].ip & 0xffff00ffu) == 0xa9fe0001u);
    uint32_t ap_ip, mask; assert(ldn_get_ip(&ap, &ap_ip, &mask) == RES_OK && ap_ip == seen[0].ip && mask == 0xffffff00u);

    // The scan finds it with its advertised data; another title's filter does not; the access point does not see its own network.
    assert(scan(&st, found, LCID) == 1 && scan(&st, found + 1, LCID + 1) == 0);
    assert(found[0].ldn.node_count == 1 && found[0].ldn.adv_size == 6 && !memcmp(found[0].ldn.adv, "island", 6) && found[0].id.intent.scene == 7);
    assert(!strcmp(found[0].ldn.nodes[0].user, "Seven") && found[0].common.ssid.len == 32 && found[0].ldn.node_max == 2);
    assert(scan(&ap, found + 1, LCID) == 0);

    // Wrong passphrase and a different version are turned away; the right one joins.
    ldn_security bad = pass("nook"); ldn_user guest = user("egg");
    assert(ldn_connect(&st, &found[0], &bad, &guest, 3) == LDN_CONNECT_REJECTED && ldn_get_state(&st) == ST_STATION);
    assert(ldn_connect(&st, &found[0], &sec, &guest, 2) == LDN_VERSION_LOW && ldn_connect(&st, &found[0], &sec, &guest, 4) == LDN_VERSION_HIGH);
    before = __atomic_load_n(&seen[0].changed, __ATOMIC_SEQ_CST);
    assert(ldn_connect(&st, &found[0], &sec, &guest, 3) == RES_OK && ldn_get_state(&st) == ST_STATION_CONNECTED);
    uint32_t st_ip; assert(ldn_get_ip(&st, &st_ip, NULL) == RES_OK && st_ip == ap_ip + 1 && seen[1].ip == st_ip && seen[1].ups == 1);
    // Both sides see two nodes; the access point's game was told, and the latest update says node 1 joined.
    wait_for(&seen[0].changed, before + 1);
    uint8_t up[16]; assert(ldn_get_info(&ap, &info, up, 2) == RES_OK && connected(&info) == 2 && up[8] == 1 && !strcmp(info.ldn.nodes[1].user, "egg"));
    assert(ldn_get_info(&ap, &info, up, 2) == RES_OK && up[8] == 0);
    assert(ldn_get_info(&st, &info, NULL, 0) == RES_OK && connected(&info) == 2 && info.ldn.nodes[1].ip == st_ip);

    // Data: station to the access point, the access point to the subnet, a station's broadcast reaches the access point.
    assert(ldn_link_send(&st, st_ip, 49152, ap_ip, 49153, "hi ap", 5) == 0);
    wait_for(&seen[0].got, 1); assert(!strcmp(seen[0].data, "hi ap") && seen[0].src == st_ip && seen[0].sport == 49152 && seen[0].dport == 49153);
    assert(ldn_link_send(&ap, ap_ip, 49153, ap_ip | 0xff, 49152, "all", 3) == 0);
    wait_for(&seen[1].got, 1); assert(!strcmp(seen[1].data, "all") && seen[1].src == ap_ip && seen[1].dst == (ap_ip | 0xff));
    assert(ldn_link_send(&st, st_ip, 49152, 0xffffffffu, 49152, "bc", 2) == 0);
    wait_for(&seen[0].got, 2); assert(!strcmp(seen[0].data, "bc"));
    assert(ldn_link_send(&other, 1, 1, ap_ip, 1, "x", 1) == 100);   // a node in no network: ENETDOWN

    // The network is full (two nodes): a third copy is turned away.
    assert(ldn_open_station(&other) == RES_OK && scan(&other, found + 1, LCID) == 1 && found[1].ldn.node_count == 2);
    ldn_user third = user("third");
    assert(ldn_connect(&other, &found[1], &sec, &third, 3) == LDN_TOO_MANY && ldn_get_state(&other) == ST_STATION);

    // Reject: the station is sent away, learns why, and its link goes down.
    assert(ldn_reject(&ap, st_ip) == RES_OK && ldn_reject(&ap, st_ip) == LDN_NODE_NOT_FOUND);
    wait_state(&st, ST_STATION); assert(st.reason == WHY_REJECTED && seen[1].downs == 1 && seen[1].ip == 0);
    assert(ldn_get_info(&ap, &info, up, 2) == RES_OK && connected(&info) == 1 && up[8] == 2);

    // Rejoin, then leave: the access point's table shrinks.
    assert(ldn_connect(&st, &found[0], &sec, &guest, 3) == RES_OK);
    assert(ldn_disconnect(&st) == RES_OK && st.reason == WHY_USER && ldn_get_state(&st) == ST_STATION);
    for (int i = 0; i < 200; i++) { ldn_get_info(&ap, &info, NULL, 0); if (connected(&info) == 1) break; usleep(10000); }
    assert(connected(&info) == 1);

    // Reject all: nobody joins. Accept again, join, then the access point ends the network.
    assert(ldn_set_policy(&ap, POLICY_REJECT_ALL) == RES_OK && ldn_connect(&st, &found[0], &sec, &guest, 3) == LDN_CONNECT_REJECTED);
    assert(ldn_set_policy(&ap, POLICY_ALL) == RES_OK && ldn_connect(&st, &found[0], &sec, &guest, 3) == RES_OK);
    assert(ldn_destroy(&ap) == RES_OK && ldn_get_state(&ap) == ST_AP && seen[0].ip == 0);
    wait_state(&st, ST_STATION); assert(st.reason == WHY_DESTROYED_USER);
    assert(scan(&st, found, LCID) == 0);

    // A silent access point: the station gives up after its timeout.
    assert(ldn_create(&ap, &cfg, &sec, NULL, &host) == RES_OK && scan(&st, found, LCID) == 1);
    assert(ldn_connect(&st, &found[0], &sec, &guest, 3) == RES_OK);
    ldn_stop(&ap);   // the process stops answering, as a copy that quits or loses the network
    wait_state(&st, ST_STATION); assert(st.reason == WHY_SIGNAL_LOST);

    // ConnectPrivate finds the network by its session.
    assert(ldn_start(&ap) == 0);
    pthread_mutex_lock(&ap.m); ldn_leave_locked(&ap, WHY_USER); ldn_unlock(&ap);
    assert(ldn_open_ap(&ap) == RES_OK);
    ldn_sec_param sp; memset(&sp, 0x5a, sizeof sp);
    assert(ldn_create(&ap, &cfg, &sec, &sp, &host) == RES_OK);
    assert(ldn_connect_private(&st, &cfg, &sec, &sp, &guest, 3) == RES_OK && ldn_get_state(&st) == ST_STATION_CONNECTED);

    // Finalize leaves and stops; the access point sees the station go.
    assert(ldn_finalize(&st) == RES_OK && ldn_get_state(&st) == ST_NONE);
    for (int i = 0; i < 200; i++) { ldn_get_info(&ap, &info, NULL, 0); if (connected(&info) == 1) break; usleep(10000); }
    assert(connected(&info) == 1);
    assert(ldn_finalize(&ap) == RES_OK && ldn_finalize(&other) == RES_OK);
    puts("ok t_ldn");
    return 0;
}
