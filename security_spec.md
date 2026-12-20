# Blooket 2D Security Specification (Phase 0)

## 1. Data Invariants
1. **Strict Ownership of Private Profiles (`/users/{userId}`)**: Only an email-verified authenticated Google user whose `request.auth.uid == userId` may `get`, `create`, `update`, or `delete` their own profile (including renaming `username`). Listing `/users` is strictly denied (`allow list: if false`).
2. **Master Gate for Private Question Sets (`/users/{userId}/sets/{setId}`)**: A custom question set cannot be created or modified unless the parent `/users/{userId}` document exists and belongs to `request.auth.uid`. Listing `/users/{userId}/sets` enforces `resource.data.ownerId == request.auth.uid`.
3. **Community Public Question Sets (`/publicSets/{setId}`)**: Any email-verified Google user can publish a valid question set (`ownerId == request.auth.uid`, `isPublic == true`) so all other verified players can `get` and `list` it (`resource.data.isPublic == true`) to Host or play Solo. Only the creator (`existing().ownerId == request.auth.uid`) can update or delete their published set.
4. **Live Multiplayer Rooms (`/rooms/{gameId}`)**: Any email-verified Google user can host a room (`gameId` 6-digit regex `^[0-9]{6}$`, `ownerId == request.auth.uid`, `hostId == request.auth.uid`, `status == 'lobby'`). Verified users can read public rooms (`existing().isPublic == true`) and list public lobby rooms (`resource.data.isPublic == true && resource.data.status == 'lobby'`). Updates use strict Action-Based allowlists (`affectedKeys().hasOnly(...)`) split by Host vs Joining Player vs Active Participant, and enforce Terminal State Locking (`existing().status != 'finished'`).
5. **PII-Free Public Leaderboard (`/players/{playerId}`)**: Public leaderboard entries contain zero PII (no `email`, `phone`, or `address`), require `isPublic == true` for list queries, and can only be written by `request.auth.uid == playerId`.
6. **Immutable Ownership & Timestamps**: `ownerId`, `hostId`, and `createdAt` are immutable after document creation. `createdAt == request.time` on create; `updatedAt == request.time` on create and update.
7. **Bounded Schemas & Zero Ghost Fields**: Every entity validates exact key allowlists (`hasAll` + `hasOnly` on create; `affectedKeys().hasOnly(...)` on update), string `.size()` limits matching `firebase-blueprint.json`, ID regex `^[a-zA-Z0-9_\-]+$`, and bounded arrays/maps (`recentUnlocks <= 8`, `questions <= 100`, `players <= 60`, `feed <= 30`).

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Profile/Room Read**: Reading `/users/alice` or `/rooms/123456` with `auth == null` -> `PERMISSION_DENIED`.
2. **Cross-User Profile Read**: Authenticated `bob` reading `/users/alice` -> `PERMISSION_DENIED`.
3. **Unverified Email Write**: Creating `/users/alice`, `/publicSets/set1`, or `/rooms/123456` with `email_verified: false` -> `PERMISSION_DENIED`.
4. **Identity Spoofing on Create**: `bob` creating `/publicSets/set1` or `/rooms/123456` with `ownerId: "alice"` -> `PERMISSION_DENIED`.
5. **Shadow / Ghost Field Injection**: Updating `/users/alice`, `/publicSets/set1`, or `/rooms/123456` with extra field `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Username Overflow (> 20 chars)**: Renaming `username` on `/users/alice` or `/players/alice` to 25 chars -> `PERMISSION_DENIED`.
7. **Immutable `createdAt` / `ownerId` Tampering**: Updating `/publicSets/set1` or `/rooms/123456` and altering `createdAt` or `ownerId` -> `PERMISSION_DENIED`.
8. **Client-Forged Timestamp**: Creating `/publicSets/set1` or `/rooms/123456` with client timestamp instead of `request.time` -> `PERMISSION_DENIED`.
9. **Path ID Poisoning**: Creating `/publicSets/bad$id..hack` or `/rooms/abc` (non-6-digit room ID) -> `PERMISSION_DENIED`.
10. **Non-Owner Public Set Tampering**: `bob` attempting to update or delete `/publicSets/alice_set` -> `PERMISSION_DENIED`.
11. **Terminal State Violation on Finished Room**: Updating `/rooms/123456` after `status == 'finished'` -> `PERMISSION_DENIED`.
12. **Non-Host Room Start / Non-Participant Score Spoofing**: Non-host player attempting to change `status` from `'lobby'` to `'playing'`, or non-joined user mutating scores -> `PERMISSION_DENIED`.
