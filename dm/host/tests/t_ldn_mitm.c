// Local wireless in ldn_mitm mode (hle_ldn.c, DM_LDN_MODE=mitm): the packet coding, then an access point and stations in one process over real UDP and TCP on
// loopback, and a station written here from the protocol alone (compressed packets, as Ryujinx sends them) to check the wire, not just this file against itself.
// Scan, join, both tables, the advertised data, a full network, reject, leave, destroy, finalize.
#define DM_LDN_TEST
#include "../hle_ldn.c"
#include <assert.h>
#include <stdio.h>

#define PORT 41998
#define LO 0x7f000001u
typedef struct { int changed; } seen_t;
static seen_t seen[3];
static int idx(ldn_node *n) { return (int)(intptr_t)n->user; }
static void on_changed(ldn_node *n) { __atomic_add_fetch(&seen[idx(n)].changed, 1, __ATOMIC_SEQ_CST); }
// The access point is 127.0.0.1; a station's address only names it in the tables (its sockets are on 127.0.0.1 too), so its scans go to the listed peer
static void node(ldn_node *n, int i, uint32_t ip) {
    ldn_node_init(n, PORT); n->user = (void *)(intptr_t)i; n->changed = on_changed;
    n->mitm = 1; n->lan_ip = ip; n->lan_mask = 0xffffff00u;
    if (i) ldn_parse_peers(n, "127.0.0.1");
    assert(n->npeers == (i ? 1 : 0) && (!i || ntohs(n->peers[0].sin_port) == PORT));
    assert(ldn_initialize(n) == RES_OK && ldn_get_state(n) == ST_INIT);
    uint8_t mac[6] = {2, 0, (uint8_t)(ip >> 24), (uint8_t)(ip >> 16), (uint8_t)(ip >> 8), (uint8_t)ip}; assert(!memcmp(n->mac, mac, 6));
}
static void wait_state(ldn_node *n, int s) { for (int i = 0; i < 400 && ldn_get_state(n) != s; i++) usleep(10000); assert(ldn_get_state(n) == s); }
static ldn_user user(const char *u) { ldn_user x; memset(&x, 0, sizeof x); strncpy(x.user, u, 32); return x; }
static ldn_security open_sec(void) { ldn_security s; memset(&s, 0, sizeof s); s.mode = 1; return s; }
static int scan(ldn_node *n, ldn_info out[4], uint64_t lcid) {
    ldn_filter f; memset(&f, 0, sizeof f); f.flag = FILTER_LCID; f.id.intent.lcid = lcid; int count = -1;
    assert(ldn_scan(n, out, &count, 4, &f) == RES_OK); return count;
}
static int connected(const ldn_info *i) { int k = 0; for (int j = 0; j < 8; j++) k += i->ldn.nodes[j].connected != 0; return k; }
static int ap_count(ldn_node *ap, int want) {
    ldn_info info; for (int i = 0; i < 300; i++) { assert(ldn_get_info(ap, &info, NULL, 0) == RES_OK); if (connected(&info) == want) break; usleep(10000); }
    return connected(&info);
}

// ---------- a station from the protocol alone ----------
static size_t raw_packet(uint8_t *out, int type, const void *body, size_t size) {   // always compressed, as Ryujinx sends every packet with a body
    lm_hdr h = {LM_MAGIC, (uint8_t)type, 0, 0, 0, {0}};
    size_t o = sizeof h; const uint8_t *in = body;
    for (size_t i = 0; i < size; ) {
        uint8_t b = in[i++]; out[o++] = b;
        if (b) continue;
        unsigned run = 0; while (i < size && !in[i] && run < 255) { run++; i++; }
        out[o++] = (uint8_t)run;
    }
    if (size) { h.compressed = 1; h.expanded = (uint16_t)size; }
    h.length = (uint16_t)(o - sizeof h); memcpy(out, &h, sizeof h); return o;
}
static int raw_read(int fd, uint8_t *body, size_t cap) {   // one packet from a stream, expanded; its type
    lm_hdr h; size_t got = 0; uint8_t buf[LM_BUF];
    while (got < sizeof h) { ssize_t r = recv(fd, (uint8_t *)&h + got, sizeof h - got, 0); assert(r > 0); got += (size_t)r; }
    assert(h.magic == LM_MAGIC && h.length <= sizeof buf);
    for (got = 0; got < h.length; ) { ssize_t r = recv(fd, buf + got, h.length - got, 0); assert(r > 0); got += (size_t)r; }
    if (!h.compressed) { assert(h.length <= cap); memcpy(body, buf, h.length); return h.type; }
    assert(lm_expand(buf, h.length, body, cap) == h.expanded); return h.type;
}

int main(void) {
    // Coding: zero runs round-trip, a run longer than 255 splits, a truncated body and one too large are refused.
    ldn_info big; memset(&big, 0, sizeof big); big.common.channel = 6; memcpy(big.ldn.adv, "\x01\x00\x00\x02", 4); big.ldn.auth_id = 0x1234;
    uint8_t c[LM_BUF], back[LM_BUF];
    size_t cs = lm_compress((uint8_t *)&big, sizeof big, c, sizeof c); assert(cs > 0 && cs < 64);
    assert(lm_expand(c, cs, back, sizeof back) == (long)sizeof big && !memcmp(back, &big, sizeof big));
    uint8_t zeros[300] = {0}; cs = lm_compress(zeros, sizeof zeros, c, sizeof c);
    assert(cs == 4 && c[0] == 0 && c[1] == 255 && c[2] == 0 && c[3] == 43);
    assert(lm_expand(c, 3, back, sizeof back) == -1 && lm_expand(c, cs, back, 100) == -1);
    size_t fl = lm_frame(c, LM_SYNC, &big, sizeof big); lm_hdr h; memcpy(&h, c, sizeof h);
    assert(h.magic == LM_MAGIC && h.type == LM_SYNC && h.compressed == 1 && h.expanded == sizeof big && fl == sizeof h + h.length);
    assert(lm_frame(c, LM_SCAN, NULL, 0) == sizeof h);

    ldn_node ap, st, other; ldn_info found[4], info;
    node(&ap, 0, LO); node(&st, 1, LO + 1); node(&other, 2, LO + 2);
    const uint64_t LCID = 0x0100152000022000ull;

    // The access point creates its network on its own address and answers scans with it.
    assert(ldn_open_station(&st) == RES_OK && scan(&st, found, LCID) == 0);
    assert(ldn_open_ap(&ap) == RES_OK && ldn_set_adv(&ap, "kart", 4) == RES_OK);
    ldn_config cfg; memset(&cfg, 0, sizeof cfg); cfg.intent.lcid = LCID; cfg.intent.scene = 1; cfg.node_max = 3; cfg.version = 5;
    ldn_security sec = open_sec(); ldn_user host = user("Host");
    assert(ldn_create(&ap, &cfg, &sec, NULL, &host) == RES_OK && ldn_get_state(&ap) == ST_AP_CREATED);
    uint32_t ip, mask; assert(ldn_get_ip(&ap, &ip, &mask) == RES_OK && ip == LO && mask == 0xffffff00u);
    assert(scan(&st, found, LCID) == 1 && scan(&st, found + 1, LCID + 1) == 0);
    assert(found[0].ldn.nodes[0].ip == LO && !strcmp(found[0].ldn.nodes[0].user, "Host") && found[0].ldn.adv_size == 4 && !memcmp(found[0].ldn.adv, "kart", 4));
    assert(!memcmp(found[0].common.bssid, ap.mac, 6) && found[0].ldn.node_count == 1);

    // A station joins: its own address and MAC in both tables, its address and the Mac's mask from GetIpv4Address.
    ldn_user guest = user("Guest");
    int before = __atomic_load_n(&seen[0].changed, __ATOMIC_SEQ_CST);
    assert(ldn_connect(&st, &found[0], &sec, &guest, 5) == RES_OK && ldn_get_state(&st) == ST_STATION_CONNECTED && st.self == 1);
    assert(ldn_get_ip(&st, &ip, &mask) == RES_OK && ip == LO + 1 && mask == 0xffffff00u);
    assert(ap_count(&ap, 2) == 2 && __atomic_load_n(&seen[0].changed, __ATOMIC_SEQ_CST) > before);
    uint8_t up[16]; assert(ldn_get_info(&ap, &info, up, 2) == RES_OK && up[8] == 1 && info.ldn.nodes[1].ip == LO + 1 && !memcmp(info.ldn.nodes[1].mac, st.mac, 6));
    assert(!strcmp(info.ldn.nodes[1].user, "Guest") && info.ldn.nodes[1].id == 1 && info.ldn.node_count == 2);
    assert(ldn_get_info(&st, &info, NULL, 0) == RES_OK && connected(&info) == 2 && info.ldn.nodes[0].ip == LO);

    // A station from the protocol alone: a compressed Scan gets the network, a compressed Connect a seat, and SyncNetwork lists it; then both see three nodes.
    int u = socket(AF_INET, SOCK_DGRAM, 0); struct timeval tv = {2, 0}; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in to = {.sin_len = sizeof to, .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr = {htonl(LO)}};
    uint8_t pkt[LM_BUF], body[LM_BUF]; size_t pl = raw_packet(pkt, LM_SCAN, NULL, 0);
    assert(sendto(u, pkt, pl, 0, (struct sockaddr *)&to, sizeof to) == (ssize_t)pl);
    ssize_t r = recv(u, pkt, sizeof pkt, 0); memcpy(&h, pkt, sizeof h);
    assert(r >= (ssize_t)sizeof h && h.magic == LM_MAGIC && h.type == LM_SCAN_RESP);
    if (h.compressed) assert(lm_expand(pkt + sizeof h, h.length, body, sizeof body) == (long)sizeof(ldn_info));
    else memcpy(body, pkt + sizeof h, sizeof(ldn_info));
    ldn_info seen_info; memcpy(&seen_info, body, sizeof seen_info); assert(seen_info.ldn.nodes[0].ip == LO && seen_info.ldn.node_count == 2);
    close(u);
    int t = socket(AF_INET, SOCK_STREAM, 0); setsockopt(t, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    assert(connect(t, (struct sockaddr *)&to, sizeof to) == 0);
    ldn_node_info me; memset(&me, 0, sizeof me); me.ip = LO + 9; lm_mac(me.mac, me.ip); me.connected = 1; strcpy(me.user, "Ryu"); me.version = 5;
    pl = raw_packet(pkt, LM_CONNECT, &me, sizeof me); assert(send(t, pkt, pl, 0) == (ssize_t)pl);
    assert(raw_read(t, body, sizeof body) == LM_SYNC); memcpy(&seen_info, body, sizeof seen_info);
    assert(connected(&seen_info) == 3 && seen_info.ldn.nodes[2].ip == LO + 9 && seen_info.ldn.nodes[2].id == 2 && !strcmp(seen_info.ldn.nodes[2].user, "Ryu"));
    for (int i = 0; i < 300 && (ldn_get_info(&st, &info, NULL, 0), connected(&info) != 3); i++) usleep(10000);
    assert(connected(&info) == 3);

    // Full (three of three): the next station is turned away.
    ldn_user third = user("Third");
    assert(ldn_open_station(&other) == RES_OK && scan(&other, found + 1, LCID) == 1 && found[1].ldn.node_count == 3);
    assert(ldn_connect(&other, &found[1], &sec, &third, 5) == LDN_CONNECT_FAILURE && ldn_get_state(&other) == ST_STATION);

    // The raw station leaves by closing: the access point and the station see two nodes again.
    close(t);
    assert(ap_count(&ap, 2) == 2);
    for (int i = 0; i < 300 && (ldn_get_info(&st, &info, NULL, 0), connected(&info) != 2); i++) usleep(10000);
    assert(connected(&info) == 2);

    // Reject: the station's connection closes and it is back to a station.
    assert(ldn_reject(&ap, LO + 1) == RES_OK); wait_state(&st, ST_STATION);
    assert(ap_count(&ap, 1) == 1);

    // Rejoin and leave.
    assert(ldn_connect(&st, &found[0], &sec, &guest, 5) == RES_OK && ap_count(&ap, 2) == 2);
    assert(ldn_disconnect(&st) == RES_OK && ldn_get_state(&st) == ST_STATION && ap_count(&ap, 1) == 1);

    // The access point ends the network: the station is back to a station, and a scan finds nothing.
    assert(ldn_connect(&st, &found[0], &sec, &guest, 5) == RES_OK && ap_count(&ap, 2) == 2);
    assert(ldn_destroy(&ap) == RES_OK && ldn_get_state(&ap) == ST_AP);
    wait_state(&st, ST_STATION); assert(st.reason == WHY_DESTROYED_USER && scan(&st, found, LCID) == 0);

    // Again, then finalize the station: the access point sees it go.
    assert(ldn_create(&ap, &cfg, &sec, NULL, &host) == RES_OK && scan(&st, found, LCID) == 1);
    assert(ldn_connect(&st, &found[0], &sec, &guest, 5) == RES_OK && ap_count(&ap, 2) == 2);
    assert(ldn_finalize(&st) == RES_OK && ldn_get_state(&st) == ST_NONE && ap_count(&ap, 1) == 1);
    assert(ldn_finalize(&ap) == RES_OK && ldn_finalize(&other) == RES_OK);
    puts("ok t_ldn_mitm");
    return 0;
}
