---
title: "An imported Animal Crossing island save goes straight into the save folder, not a separate device-save folder"
author: Jfactor
date: 2026-12-01
branch: test/networking
cost: { minutes: 6, tokens: 78278 }
id: l-dee4c9d1
scope: repo
status: active
src: agent
touches:
  - dm/host/hle_fs.c
---

## Decided
To load an island from an emulator (yuzu or Ryujinx), copy its device save files (main.dat, mainHeader.dat, landname.dat, Villager0..7) straight into DM_SAVE. A game that has no account save, like Animal Crossing, keeps its device save in DM_SAVE itself. Only games that mount both an account save and a device save get the separate "<DM_SAVE>_device" folder.

## Tried and ruled out
Copying the island into "<DM_SAVE>_device": the game never reads it, finds an empty save, and starts a new move-in. This looks like an account or UID problem, but it isn't one.

## Watch out
yuzu keeps this save under nand/user/save/0000000000000000/<all-zero UID>/01006F8002326000. Ryujinx portable folders may only have empty save slots for the game (the ones with no user).

In the code: h_fs_MountDeviceSave in dm/host/hle_fs.c (the dm_game_imports("_ZN2nn2fs13MountSaveData") check).
