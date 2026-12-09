# CampusPass Security Specification & Threat Model

## 1. Data Invariants
1. **No Self-Assigned Privileges**: A registering user may only create `/users/{uid}` with `role == 'student'` and `status == 'active'` (except the bootstrapped admin email with `email_verified == true`).
2. **Immutable Role & Status for Non-Admins**: Users updating their own profile may only modify `fullName`, `department`, `campusId`, and `updatedAt`. Role, status, and `sessionRevokedAt` are admin-only fields.
3. **PII Isolation**: `/users/{uid}` contains `email` and `campusId`. Unauthenticated reads are forbidden. Students can read only their own profile; faculty can read student profiles (`resource.data.role == 'student'`); admins can read all profiles.
4. **Academic Integrity**: Only Faculty or Admins may create or update `/academics/{recordId}`, `/materials/{materialId}`, and `/assignments/{assignmentId}`. Students can only read their own academic records.
5. **Immutable Audit Trail**: `/audit_logs/{logId}` never permits client `update` or `delete`. Non-admin users can only read logs where `actorUid == request.auth.uid` and cannot forge `ADMIN_*` event types.
6. **Zero Secrets in Firestore**: Plaintext passwords, reset tokens, and private keys are never permitted in any Firestore schema.

## 2. Dirty Dozen Adversarial Payloads
1. **Self-Promotion on Registration**: Create `/users/{uid}` with `{ role: 'admin', status: 'active' }` as a non-bootstrapped user -> `PERMISSION_DENIED`.
2. **Profile Role Escalation Update**: Update own `/users/{uid}` changing `{ role: 'faculty' }` -> `PERMISSION_DENIED`.
3. **Shadow Field Injection**: Update own `/users/{uid}` adding `{ isVerifiedAdmin: true }` -> `PERMISSION_DENIED`.
4. **Cross-User PII Read**: Student A attempts `get(/users/studentB)` -> `PERMISSION_DENIED`.
5. **Unbounded List Scrape**: Student A attempts `list(/users)` without ownership filter -> `PERMISSION_DENIED`.
6. **Email Spoofing Admin Bypass**: Token has `email: 'kanapalameryprasanthi@gmail.com'` with `email_verified: false` -> `PERMISSION_DENIED`.
7. **Student Altering Marks**: Student updates `/academics/{id}` setting `internalMarks: 100` -> `PERMISSION_DENIED`.
8. **Faculty Escalating to Admin Action**: Faculty attempts to update `/security_policies/default` -> `PERMISSION_DENIED`.
9. **Student Forging Admin Audit Log**: Student creates `/audit_logs/{id}` with `eventType: 'ADMIN_ROLE_CHANGED'` -> `PERMISSION_DENIED`.
10. **Audit Log Tampering**: Any user attempts `update` or `delete` on `/audit_logs/{id}` -> `PERMISSION_DENIED`.
11. **Path ID Poisoning**: Write to `/users/` with a 150-char or `$` character document ID -> `PERMISSION_DENIED`.
12. **Client Timestamp Forgery**: Create `/users/{uid}` with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
