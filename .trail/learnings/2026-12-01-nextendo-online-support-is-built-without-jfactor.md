---
title: Nextendo online support is built without asking Nextendo first; their client key is never taken
author: Jfactor
date: 2026-12-01
branch: test/networking
cost: { minutes: 1, tokens: 1158 }
id: l-d7d77c8d
scope: repo
status: active
src: agent
touches:
  - dm/host/hle_net.c
---

## Decided
- Nextendo Network support (DNS limited to Nextendo's names, ssl on Network.framework, account sign-in and ID token, friends/presence) is built here without first asking Nextendo for permission: the online protocols are the games' own (NEX, Pia), and the host only supplies Horizon's services. The project owner said so when an earlier plan put "ask Nextendo" first.
- Order: build and test the client side, then try it against Nextendo with a real Nextendo account (verified e-mail and linked Discord, their rule).

## Watch out
- Since Ryujinx-Nextendo v1.8.7, Nextendo's official builds sign API requests with a key built into the binary, and the server blocks other builds. Whether that check also covers the games' own NEX login is unknown (mush8, a native MK8D port, has a working Nextendo mode).
- If the servers turn this client away, stop and ask Nextendo to register it. Never extract their key from their builds or pose as their client: that gets around their access control.
- mush8 (GPL-3.0) and the Nextendo fork (PolyForm Shield) can be read to understand the flow, never copied: this repository is MIT.

In the code: plan in docs/plans/networking.md, phase 9; the host's offline ssl/nifm/socket stubs are in dm/host/hle_net.c.
