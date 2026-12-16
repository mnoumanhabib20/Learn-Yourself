# Security Specification & Payload-First TDD

## 1. Data Invariants

1. **Strict Tenant Isolation**: Every document lives under `/users/{userId}` or `/users/{userId}/{collection}/{docId}`. Only the authenticated user whose `request.auth.uid == userId` may read, list, create, update, or delete data in that subtree.
2. **Ownership Integrity**: Every workspace row document must carry `user_id == request.auth.uid` and `id == docId`, and neither `user_id`, `id`, nor `createdAt` may ever be mutated on update.
3. **Path & Size Hardening**: All path IDs (`userId`, `docId`) must match `^[a-zA-Z0-9_\-]+$` with length `1..128`. Every string and list field enforces explicit upper bounds.
4. **Temporal Integrity**: All `createdAt` (on create) and `updatedAt` (on create and update) timestamps must equal `request.time` (server timestamps).
5. **Strict Key Allowlists**: Every `create` checks `keys().hasAll(...) && keys().hasOnly(...)`, and every `update` uses action-scoped `affectedKeys().hasOnly(...)` combined with the entity validator.
6. **PII Isolation**: User email is stored only on `/users/{userId}`, readable solely by the owner (`isOwner(userId)`).

## 2. The "Dirty Dozen" Adversarial Payloads

1. **Cross-Tenant Read**: User B (`uidB`) attempts `get(/users/uidA/deadlines/d1)` -> `PERMISSION_DENIED`.
2. **Cross-Tenant List**: User B attempts `list(/users/uidA/subjects)` -> `PERMISSION_DENIED`.
3. **Unauthenticated Write**: Anonymous request (`auth == null`) attempts `create(/users/uidA/subjects/s1)` -> `PERMISSION_DENIED`.
4. **UID Spoofing on Create**: User A attempts `create(/users/uidA/subjects/s1)` with `user_id: "uidB"` -> `PERMISSION_DENIED`.
5. **Ghost / Shadow Field Injection**: User A attempts `create(/users/uidA/profiles/uidA)` with extra field `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Immutable Owner Reassignment**: User A attempts `update(/users/uidA/deadlines/d1)` changing `user_id` -> `PERMISSION_DENIED`.
7. **Forged Timestamp on Create**: User A attempts `create(/users/uidA/subjects/s1)` with client-supplied `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
8. **Immutable `createdAt` Tampering**: User A attempts `update(/users/uidA/deadlines/d1)` modifying `createdAt` -> `PERMISSION_DENIED`.
9. **Resource Exhaustion / Oversized String**: User A attempts `create(/users/uidA/deadlines/d1)` with 100 KB `title` -> `PERMISSION_DENIED`.
10. **Path ID Poisoning**: User A attempts `create(/users/uidA/subjects/invalid$id!with*badchars)` -> `PERMISSION_DENIED`.
11. **Unbounded Array Injection**: User A attempts `create(/users/uidA/mind_maps/m1)` with `nodes` containing 500 elements -> `PERMISSION_DENIED`.
12. **Type Poisoning on Update**: User A attempts `update(/users/uidA/deadlines/d1)` setting `status: 12345` or invalid enum `status: "hacked"` -> `PERMISSION_DENIED`.
