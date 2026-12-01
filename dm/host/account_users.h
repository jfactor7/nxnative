// Local account identities and their durable registration, shared by account and fs.
// User 1 keeps the original host UID and save path; additional slots keep PR #2846's UIDs.
#pragma once
#include <stdint.h>
#include <string.h>
#define DM_USERS 8
#include <stdlib.h>
// The default UIDs, the same on every install. DM_UID (32 hex digits, the high word first, as Horizon prints a Uid) replaces user 1's UID; the other users
// count up from it as from the default. Players who meet in local or online play must present different UIDs, so each of them sets their own.
#define DM_UID0 UINT64_C(0x78626c0000000001)
#define DM_UID1 UINT64_C(0x53574e4154495645)
// base[0] is user 1's low word, base[1] the high word. A malformed DM_UID keeps the default (hle_account.c logs it once).
static inline int dm_uid_parse(const char *s, uint64_t base[2]) {
    if (!s || strlen(s) != 32) return -1;
    uint64_t w[2] = {0, 0};
    for (int i = 0; i < 32; i++) {
        int c = s[i], d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (d < 0) return -1;
        w[i / 16] = w[i / 16] << 4 | (uint64_t)d;
    }
    // A Uid of zero is Horizon's invalid user, and user N's low word must not wrap.
    if ((!w[0] && !w[1]) || w[1] > UINT64_MAX - DM_USERS) return -1;
    base[0] = w[1]; base[1] = w[0]; return 0;
}
static inline void dm_uid_base(uint64_t base[2]) {
    if (dm_uid_parse(getenv("DM_UID"), base)) { base[0] = DM_UID0; base[1] = DM_UID1; }
}
static inline int dm_uid_user(const void *uid) {
    if (!uid) return -1;
    uint64_t v[2], b[2]; memcpy(v, uid, sizeof v); dm_uid_base(b);
    return v[1] == b[1] && v[0] >= b[0] && v[0] < b[0] + DM_USERS ? (int)(v[0] - b[0]) : -1;
}
// A bit per registered user, or 0 on an unreadable/corrupt registry. Never includes session state.
unsigned dm_account_users(void);
// Register an unused slot durably before exposing it to a game. 0 on success, -1 on failure.
int dm_account_create_user(int user);
// Registered UID -> slot, -1 for an unknown UID. NULL is not a guest account.
int dm_account_user(const void *uid);
