import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { initializeApp, getApps, getApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { argon2id } from '@noble/hashes/argon2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

interface FirebaseAppletConfig {
  projectId: string;
  firestoreDatabaseId?: string;
  apiKey?: string;
  authDomain?: string;
}

function loadFirebaseConfig(): FirebaseAppletConfig | null {
  const configPath = path.resolve(__dirname, 'firebase-applet-config.json');
  if (!fs.existsSync(configPath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as FirebaseAppletConfig;
    if (!raw.projectId || raw.projectId === 'remixed-project-id') return null;
    return raw;
  } catch {
    return null;
  }
}

const firebaseConfig = loadFirebaseConfig();
const firebaseAdminApp = firebaseConfig
  ? getApps().length
    ? getApp()
    : initializeApp({ projectId: firebaseConfig.projectId })
  : null;
const adminAuth = firebaseAdminApp ? getAuth(firebaseAdminApp) : null;

let bootstrapInProgress = false;
let bootstrapPermanentlyDisabled = false;

function getBootstrapConfig() {
  const ownerEmail = (process.env.ADMIN_OWNER_EMAIL || '').trim().toLowerCase();
  const bootstrapSecret = (process.env.ADMIN_BOOTSTRAP_SECRET || '').trim();
  return { ownerEmail, bootstrapSecret };
}

function timingSafeSecretEquals(provided: string, expected: string): boolean {
  const providedDigest = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const expectedDigest = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(providedDigest, expectedDigest);
}

interface VerifiedAuthUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  iatMs: number;
  expMs: number;
  rawToken: string;
}

interface AuthedRequest extends Request {
  authUser?: VerifiedAuthUser;
}

// Server-side in-memory stores for rate limiting, session revocation, and non-secret security telemetry
const rateLimitBuckets = new Map<string, { count: number; resetAt: number }>();
const revokedSessions = new Map<string, number>(); // uid -> epochMs
const serverSecurityEvents: Array<{
  id: string;
  eventType: string;
  actorUid: string;
  actorEmail: string;
  actorRole: string;
  outcome: string;
  summary: string;
  source: 'server-verified' | 'simulator';
  timestampIso: string;
}> = [];

function recordServerEvent(entry: Omit<(typeof serverSecurityEvents)[number], 'id' | 'timestampIso'>) {
  serverSecurityEvents.unshift({
    ...entry,
    id: crypto.randomUUID(),
    timestampIso: new Date().toISOString(),
  });
  if (serverSecurityEvents.length > 250) {
    serverSecurityEvents.length = 250;
  }
}

function createRateLimiter(bucketPrefix: string, maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const clientKey = `${bucketPrefix}:${req.ip || 'unknown'}`;
    const now = Date.now();
    const existing = rateLimitBuckets.get(clientKey);
    if (!existing || now > existing.resetAt) {
      rateLimitBuckets.set(clientKey, { count: 1, resetAt: now + windowMs });
      return next();
    }
    if (existing.count >= maxRequests) {
      const retryAfterSeconds = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSeconds));
      return res.status(429).json({
        error: 'Rate limit exceeded. Too many requests from this client.',
        retryAfterSeconds,
      });
    }
    existing.count += 1;
    return next();
  };
}

// AI Studio Nginx sets proxy_intercept_errors on for 403, 502, 503, 504 (replacing JSON with HTML).
// Map those upstream/auth error statuses to pass-through JSON statuses while preserving semantic `code`.
function safeApiErrorStatus(status: number): number {
  if (status === 403) return 401;
  if (status === 502 || status === 503 || status === 504) return 500;
  return status >= 400 && status <= 599 ? status : 500;
}

async function verifyFirebaseBearer(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!adminAuth) {
    return res.status(500).json({ error: 'Firebase project is not configured on the server.', code: 'FIREBASE_NOT_CONFIGURED' });
  }
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing Bearer authentication token.' });
  }
  const token = authHeader.slice(7).trim();
  if (!token || token.length > 8192) {
    return res.status(401).json({ error: 'Invalid Bearer token format.' });
  }
  try {
    const decoded = await adminAuth.verifyIdToken(token);
    const iatMs = (decoded.iat || 0) * 1000;
    const revokedAt = revokedSessions.get(decoded.uid) || 0;
    if (revokedAt > 0 && iatMs < revokedAt) {
      return res.status(401).json({
        error: 'Session has been revoked by a CampusPass administrator. Please sign in again.',
        code: 'SESSION_REVOKED',
      });
    }
    req.authUser = {
      uid: decoded.uid,
      email: typeof decoded.email === 'string' ? decoded.email : '',
      emailVerified: Boolean(decoded.email_verified),
      iatMs,
      expMs: (decoded.exp || 0) * 1000,
      rawToken: token,
    };
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired Firebase ID token.' });
  }
}

// Firestore REST helpers using the caller's verified ID token (enforces Firestore Rules + zero IAM needed)
function firestoreDocUrl(docPath: string): string {
  const projectId = firebaseConfig?.projectId || '';
  const dbId = firebaseConfig?.firestoreDatabaseId || '(default)';
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(dbId)}/documents/${docPath}`;
}

function firestoreDocResourceName(docPath: string): string {
  const projectId = firebaseConfig?.projectId || '';
  const dbId = firebaseConfig?.firestoreDatabaseId || '(default)';
  return `projects/${projectId}/databases/${dbId}/documents/${docPath}`;
}

function firestoreCommitUrl(): string {
  const projectId = firebaseConfig?.projectId || '';
  const dbId = firebaseConfig?.firestoreDatabaseId || '(default)';
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(dbId)}/documents:commit`;
}

async function commitFirestoreWritesViaRest(idToken: string, writes: unknown[]) {
  return fetch(firestoreCommitUrl(), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${idToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ writes }),
  });
}

interface FirestoreFieldValue {
  stringValue?: string;
  integerValue?: string;
  doubleValue?: number;
  booleanValue?: boolean;
  timestampValue?: string;
}

function extractStringField(fields: Record<string, FirestoreFieldValue> | undefined, key: string): string {
  return fields?.[key]?.stringValue || '';
}

function extractNumberField(fields: Record<string, FirestoreFieldValue> | undefined, key: string): number {
  const f = fields?.[key];
  if (!f) return 0;
  if (typeof f.doubleValue === 'number') return f.doubleValue;
  if (typeof f.integerValue === 'string') return Number(f.integerValue) || 0;
  return 0;
}

async function fetchUserDocViaRest(uid: string, idToken: string) {
  const resp = await fetch(firestoreDocUrl(`users/${encodeURIComponent(uid)}`), {
    headers: { Authorization: `Bearer ${idToken}` },
  });
  if (!resp.ok) return null;
  const data = (await resp.json()) as { fields?: Record<string, FirestoreFieldValue> };
  return data.fields || null;
}

async function fetchAdminMarkerViaRest(uid: string, idToken: string): Promise<boolean> {
  const resp = await fetch(firestoreDocUrl(`admins/${encodeURIComponent(uid)}`), {
    headers: { Authorization: `Bearer ${idToken}` },
  });
  return resp.ok;
}

async function fetchAdminsListViaRest(idToken: string): Promise<{ ok: boolean; status: number; count: number }> {
  const resp = await fetch(`${firestoreDocUrl('admins')}?pageSize=5`, {
    headers: { Authorization: `Bearer ${idToken}` },
  });
  if (!resp.ok) {
    return { ok: false, status: resp.status, count: 0 };
  }
  const data = (await resp.json()) as { documents?: unknown[] };
  return { ok: true, status: resp.status, count: Array.isArray(data.documents) ? data.documents.length : 0 };
}

async function deleteFirestoreDocViaRest(docPath: string, idToken: string) {
  return fetch(firestoreDocUrl(docPath), {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${idToken}` },
  });
}

async function requireServerRole(
  req: AuthedRequest,
  res: Response,
  allowedRoles: Array<'student' | 'faculty' | 'admin'>
): Promise<{ role: string; status: string } | null> {
  const user = req.authUser;
  if (!user) {
    res.status(401).json({ error: 'Authentication required.' });
    return null;
  }

  const userFields = await fetchUserDocViaRest(user.uid, user.rawToken);
  const roleFromProfile = extractStringField(userFields || undefined, 'role');
  const statusFromProfile = extractStringField(userFields || undefined, 'status') || 'active';
  const docRevokedAt = extractNumberField(userFields || undefined, 'sessionRevokedAt');

  if (docRevokedAt > 0 && user.iatMs < docRevokedAt) {
    revokedSessions.set(user.uid, docRevokedAt);
    res.status(401).json({
      error: 'Session was revoked by an administrator. Re-authentication required.',
      code: 'SESSION_REVOKED',
    });
    return null;
  }

  if (statusFromProfile !== 'active') {
    res.status(401).json({ error: `Account is currently ${statusFromProfile}.`, code: 'ACCOUNT_INACTIVE' });
    return null;
  }

  let effectiveRole = roleFromProfile || 'student';
  if (effectiveRole === 'admin') {
    const hasAdminMarker = await fetchAdminMarkerViaRest(user.uid, user.rawToken);
    if (!hasAdminMarker) {
      effectiveRole = 'student';
    }
  }

  if (!allowedRoles.includes(effectiveRole as 'student' | 'faculty' | 'admin')) {
    recordServerEvent({
      eventType: 'UNAUTHORIZED_ACCESS_ATTEMPT',
      actorUid: user.uid,
      actorEmail: user.email || 'unknown',
      actorRole: effectiveRole,
      outcome: 'blocked',
      summary: `Blocked ${effectiveRole} access to privileged endpoint (${req.path}).`,
      source: 'server-verified',
    });
    res.status(401).json({
      error: `Forbidden: requires role [${allowedRoles.join(' or ')}], current role is "${effectiveRole}".`,
      code: 'INSUFFICIENT_ROLE',
    });
    return null;
  }

  return { role: effectiveRole, status: statusFromProfile };
}

async function patchFirestoreDocViaRest(
  docPath: string,
  idToken: string,
  fields: Record<string, FirestoreFieldValue>,
  updateMaskFields: string[],
  serverTimestampField = 'updatedAt'
) {
  const nonTimestampFields = updateMaskFields.filter((f) => f !== serverTimestampField);
  return commitFirestoreWritesViaRest(idToken, [
    {
      update: {
        name: firestoreDocResourceName(docPath),
        fields,
      },
      updateMask: {
        fieldPaths: nonTimestampFields,
      },
      updateTransforms: [
        {
          fieldPath: serverTimestampField,
          setToServerValue: 'REQUEST_TIME',
        },
      ],
      currentDocument: { exists: true },
    },
  ]);
}

async function createAuditLogViaRest(
  idToken: string,
  payload: {
    eventType: string;
    actorUid: string;
    actorEmail: string;
    actorRole: string;
    targetUid: string;
    outcome: string;
    summary: string;
    source: 'server-verified';
  }
) {
  const logId = `srv-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  await commitFirestoreWritesViaRest(idToken, [
    {
      update: {
        name: firestoreDocResourceName(`audit_logs/${logId}`),
        fields: {
          eventType: { stringValue: payload.eventType },
          actorUid: { stringValue: payload.actorUid },
          actorEmail: { stringValue: payload.actorEmail },
          actorRole: { stringValue: payload.actorRole },
          targetUid: { stringValue: payload.targetUid },
          outcome: { stringValue: payload.outcome },
          summary: { stringValue: payload.summary.slice(0, 300) },
          source: { stringValue: payload.source },
        },
      },
      updateTransforms: [
        {
          fieldPath: 'createdAt',
          setToServerValue: 'REQUEST_TIME',
        },
      ],
      currentDocument: { exists: false },
    },
  ]);
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '64kb' }));

  const authRateLimiter = createRateLimiter('auth-event', 30, 60 * 1000);
  const demoRateLimiter = createRateLimiter('argon2-demo', 40, 60 * 1000);
  const adminRateLimiter = createRateLimiter('admin-ops', 60, 60 * 1000);
  const bootstrapRateLimiter = createRateLimiter('admin-bootstrap', 10, 15 * 60 * 1000);

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'campuspass-api' });
  });

  // Authenticated bootstrap status check (returns JSON diagnostics; never reveals owner email or secret values)
  app.get('/api/admin/bootstrap/status', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    try {
      const user = req.authUser!;
      const { ownerEmail, bootstrapSecret } = getBootstrapConfig();
      const userFields = await fetchUserDocViaRest(user.uid, user.rawToken);
      const currentRole = extractStringField(userFields || undefined, 'role') || 'student';
      const serverSecretsConfigured = Boolean(ownerEmail && bootstrapSecret);

      if (!ownerEmail) {
        return res.status(200).json({
          authorized: false,
          isOwner: false,
          email: user.email,
          emailVerified: user.emailVerified,
          currentRole,
          serverSecretsConfigured,
          bootstrapCompleted: bootstrapPermanentlyDisabled,
          canAccessBootstrap: false,
          canProvision: false,
          code: 'BOOTSTRAP_NOT_CONFIGURED',
          diagnosticMessage:
            'ADMIN_OWNER_EMAIL and ADMIN_BOOTSTRAP_SECRET are not configured in server secrets yet.',
        });
      }

      const isOwner = user.email.trim().toLowerCase() === ownerEmail;
      if (!isOwner) {
        return res.status(401).json({
          authorized: false,
          isOwner: false,
          email: user.email,
          emailVerified: user.emailVerified,
          currentRole,
          serverSecretsConfigured,
          bootstrapCompleted: false,
          canAccessBootstrap: false,
          canProvision: false,
          code: 'NOT_PROJECT_OWNER',
          error: 'Access denied: only the verified project owner configured in ADMIN_OWNER_EMAIL may access initial administrator bootstrap.',
          diagnosticMessage:
            'Your signed-in Firebase account does not match the authorized project owner configured on the server.',
        });
      }

      if (!user.emailVerified) {
        return res.status(200).json({
          authorized: false,
          isOwner: true,
          email: user.email,
          emailVerified: false,
          currentRole,
          serverSecretsConfigured,
          bootstrapCompleted: bootstrapPermanentlyDisabled,
          canAccessBootstrap: false,
          canProvision: false,
          code: 'EMAIL_NOT_VERIFIED',
          diagnosticMessage:
            'Project owner email matched, but Firebase email verification is required (email_verified: false) before checking bootstrap status or provisioning.',
        });
      }

      const adminsCheck = await fetchAdminsListViaRest(user.rawToken);
      if (!adminsCheck.ok) {
        return res.status(safeApiErrorStatus(adminsCheck.status)).json({
          authorized: false,
          isOwner: true,
          email: user.email,
          emailVerified: true,
          currentRole,
          serverSecretsConfigured,
          bootstrapCompleted: bootstrapPermanentlyDisabled,
          canAccessBootstrap: false,
          canProvision: false,
          code: 'FIRESTORE_CHECK_FAILED',
          upstreamStatus: adminsCheck.status,
          error:
            adminsCheck.status === 403
              ? 'Firestore Security Rules rejected the admins collection check. Ensure your verified email matches the deployed rules.'
              : 'Unable to check administrator provisioning records in Firestore.',
          diagnosticMessage:
            'Firestore could not confirm whether an initial administrator already exists.',
        });
      }

      if (adminsCheck.count > 0 || bootstrapPermanentlyDisabled) {
        bootstrapPermanentlyDisabled = true;
        return res.status(200).json({
          authorized: true,
          isOwner: true,
          email: user.email,
          emailVerified: true,
          currentRole,
          serverSecretsConfigured,
          bootstrapCompleted: true,
          adminsCount: adminsCheck.count,
          canAccessBootstrap: false,
          canProvision: false,
          code: 'BOOTSTRAP_PERMANENTLY_DISABLED',
          diagnosticMessage:
            'An initial Administrator has already been provisioned. One-time bootstrap is permanently disabled.',
        });
      }

      return res.status(200).json({
        authorized: true,
        isOwner: true,
        email: user.email,
        emailVerified: true,
        currentRole,
        serverSecretsConfigured,
        bootstrapCompleted: false,
        adminsCount: 0,
        canAccessBootstrap: serverSecretsConfigured,
        canProvision: serverSecretsConfigured,
        code: serverSecretsConfigured ? 'READY_FOR_BOOTSTRAP' : 'BOOTSTRAP_SECRET_MISSING',
        diagnosticMessage: serverSecretsConfigured
          ? `Verified project owner confirmed (current role: ${currentRole}) with zero administrators provisioned. Initial bootstrap is unlocked.`
          : 'Verified project owner confirmed, but ADMIN_BOOTSTRAP_SECRET is missing on the server.',
      });
    } catch (err) {
      console.error('Bootstrap status error:', err instanceof Error ? err.message : err);
      return res.status(500).json({
        error: 'Unable to check bootstrap status right now.',
        code: 'BOOTSTRAP_STATUS_ERROR',
        diagnosticMessage: 'Unexpected server error while evaluating bootstrap eligibility.',
      });
    }
  });

  // One-time secure initial administrator provisioning endpoint
  app.post('/api/admin/bootstrap', bootstrapRateLimiter, verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const { ownerEmail, bootstrapSecret } = getBootstrapConfig();

    if (!ownerEmail || !bootstrapSecret) {
      return res.status(500).json({
        error:
          'Initial administrator provisioning is not configured on the server. Set ADMIN_OWNER_EMAIL and ADMIN_BOOTSTRAP_SECRET in AI Studio Secrets and reload the preview runtime.',
        code: 'BOOTSTRAP_NOT_CONFIGURED',
      });
    }

    if (!user.emailVerified) {
      return res.status(412).json({
        error:
          'Your Firebase Authentication email address is not verified yet. Verify your email or sign in with Google before provisioning the administrator account.',
        code: 'EMAIL_NOT_VERIFIED',
      });
    }

    if (user.email.trim().toLowerCase() !== ownerEmail) {
      recordServerEvent({
        eventType: 'UNAUTHORIZED_ACCESS_ATTEMPT',
        actorUid: user.uid,
        actorEmail: user.email || 'unknown',
        actorRole: 'student',
        outcome: 'blocked',
        summary: 'Blocked admin bootstrap attempt from non-owner Firebase account.',
        source: 'server-verified',
      });
      return res.status(401).json({
        error: 'Only the authorized project owner account may provision the initial administrator.',
        code: 'NOT_PROJECT_OWNER',
      });
    }

    if (bootstrapPermanentlyDisabled) {
      return res.status(409).json({
        error: 'An initial administrator has already been provisioned. One-time bootstrap is permanently disabled.',
        code: 'ADMIN_ALREADY_PROVISIONED',
      });
    }

    const body = req.body as { bootstrapSecret?: unknown };
    const providedSecret = typeof body.bootstrapSecret === 'string' ? body.bootstrapSecret.trim() : '';
    if (!providedSecret || providedSecret.length > 256 || !timingSafeSecretEquals(providedSecret, bootstrapSecret)) {
      recordServerEvent({
        eventType: 'UNAUTHORIZED_ACCESS_ATTEMPT',
        actorUid: user.uid,
        actorEmail: user.email,
        actorRole: 'student',
        outcome: 'blocked',
        summary: 'Blocked admin bootstrap attempt due to invalid bootstrap credential.',
        source: 'server-verified',
      });
      return res.status(401).json({
        error: 'Invalid administrator bootstrap secret.',
        code: 'INVALID_BOOTSTRAP_SECRET',
      });
    }

    if (bootstrapInProgress) {
      return res.status(409).json({
        error: 'Administrator provisioning is already in progress. Please wait and check your account role.',
        code: 'BOOTSTRAP_IN_PROGRESS',
      });
    }

    bootstrapInProgress = true;
    try {
      const adminsCheck = await fetchAdminsListViaRest(user.rawToken);
      if (!adminsCheck.ok) {
        return res.status(safeApiErrorStatus(adminsCheck.status)).json({
          error:
            adminsCheck.status === 403
              ? 'Firestore Security Rules rejected admin bootstrap verification. Ensure your verified email matches the deployed rules.'
              : 'Unable to verify existing administrator records in Firestore.',
          code: 'FIRESTORE_CHECK_FAILED',
          upstreamStatus: adminsCheck.status,
        });
      }

      if (adminsCheck.count > 0) {
        bootstrapPermanentlyDisabled = true;
        return res.status(409).json({
          error: 'An initial administrator has already been provisioned. One-time bootstrap is permanently disabled.',
          code: 'ADMIN_ALREADY_PROVISIONED',
        });
      }

      const userFields = await fetchUserDocViaRest(user.uid, user.rawToken);
      if (!userFields) {
        return res.status(400).json({
          error: 'No CampusPass user profile found in Firestore for this account. Complete sign-in once before bootstrapping.',
          code: 'PROFILE_NOT_FOUND',
        });
      }

      const currentRole = extractStringField(userFields, 'role') || 'student';
      if (currentRole === 'admin') {
        bootstrapPermanentlyDisabled = true;
        return res.status(409).json({
          error: 'This account is already provisioned as an administrator. One-time bootstrap is permanently disabled.',
          code: 'ALREADY_ADMIN',
        });
      }

      // Step 1: Atomically create /admins/{uid} marker with server REQUEST_TIME (fails if already exists)
      const adminMarkerResp = await commitFirestoreWritesViaRest(user.rawToken, [
        {
          update: {
            name: firestoreDocResourceName(`admins/${user.uid}`),
            fields: {
              uid: { stringValue: user.uid },
              grantedBy: { stringValue: 'server-bootstrap' },
            },
          },
          updateTransforms: [
            {
              fieldPath: 'createdAt',
              setToServerValue: 'REQUEST_TIME',
            },
          ],
          currentDocument: { exists: false },
        },
      ]);

      if (!adminMarkerResp.ok) {
        const markerErrText = await adminMarkerResp.text().catch(() => '');
        if (adminMarkerResp.status === 409 || markerErrText.includes('ALREADY_EXISTS')) {
          bootstrapPermanentlyDisabled = true;
          return res.status(409).json({
            error: 'An administrator marker already exists for this account. One-time bootstrap is permanently disabled.',
            code: 'ADMIN_ALREADY_PROVISIONED',
          });
        }
        return res.status(safeApiErrorStatus(adminMarkerResp.status)).json({
          error: 'Failed to create trusted administrator marker in Firestore.',
          code: 'ADMIN_MARKER_FAILED',
          upstreamStatus: adminMarkerResp.status,
        });
      }

      // Step 2: Atomically promote /users/{uid}.role to 'admin' and record audit log with server REQUEST_TIME
      const logId = `srv-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      const summary = `Initial CampusPass Administrator provisioned for verified owner ${user.email} via server bootstrap.`;
      const promoteResp = await commitFirestoreWritesViaRest(user.rawToken, [
        {
          update: {
            name: firestoreDocResourceName(`users/${user.uid}`),
            fields: {
              role: { stringValue: 'admin' },
            },
          },
          updateMask: {
            fieldPaths: ['role'],
          },
          updateTransforms: [
            {
              fieldPath: 'updatedAt',
              setToServerValue: 'REQUEST_TIME',
            },
          ],
          currentDocument: { exists: true },
        },
        {
          update: {
            name: firestoreDocResourceName(`audit_logs/${logId}`),
            fields: {
              eventType: { stringValue: 'ADMIN_ROLE_CHANGED' },
              actorUid: { stringValue: user.uid },
              actorEmail: { stringValue: user.email },
              actorRole: { stringValue: 'admin' },
              targetUid: { stringValue: user.uid },
              outcome: { stringValue: 'success' },
              summary: { stringValue: summary.slice(0, 300) },
              source: { stringValue: 'server-verified' },
            },
          },
          updateTransforms: [
            {
              fieldPath: 'createdAt',
              setToServerValue: 'REQUEST_TIME',
            },
          ],
          currentDocument: { exists: false },
        },
      ]);

      if (!promoteResp.ok) {
        await deleteFirestoreDocViaRest(`admins/${encodeURIComponent(user.uid)}`, user.rawToken).catch(() => undefined);
        return res.status(safeApiErrorStatus(promoteResp.status)).json({
          error: 'Failed to update user role to admin in Firestore.',
          code: 'ROLE_UPDATE_FAILED',
          upstreamStatus: promoteResp.status,
        });
      }

      bootstrapPermanentlyDisabled = true;

      recordServerEvent({
        eventType: 'ADMIN_ROLE_CHANGED',
        actorUid: user.uid,
        actorEmail: user.email,
        actorRole: 'admin',
        outcome: 'success',
        summary,
        source: 'server-verified',
      });

      return res.status(200).json({
        provisioned: true,
        uid: user.uid,
        email: user.email,
        role: 'admin',
        redirectTo: '/admin',
      });
    } catch (err) {
      console.error('Admin bootstrap error:', err instanceof Error ? err.message : err);
      return res.status(500).json({
        error: 'Unexpected server error during administrator provisioning.',
        code: 'BOOTSTRAP_INTERNAL_ERROR',
      });
    } finally {
      bootstrapInProgress = false;
    }
  });

  // Educational Argon2id Password Hashing Demonstration (server-side, synthetic input only)
  app.post('/api/security/argon2-demo', demoRateLimiter, (req, res) => {
    const body = req.body as {
      samplePassword?: unknown;
      memoryKiB?: unknown;
      iterations?: unknown;
      parallelism?: unknown;
    };

    if (typeof body.samplePassword !== 'string' || body.samplePassword.length < 1 || body.samplePassword.length > 128) {
      return res.status(400).json({ error: 'Provide a synthetic test password between 1 and 128 characters.' });
    }

    const memoryKiB = Math.min(16384, Math.max(1024, Number(body.memoryKiB) || 4096));
    const iterations = Math.min(4, Math.max(1, Number(body.iterations) || 2));
    const parallelism = Math.min(2, Math.max(1, Number(body.parallelism) || 1));

    const saltBytes = crypto.randomBytes(16);
    const saltHex = saltBytes.toString('hex');
    const saltB64 = saltBytes.toString('base64').replace(/=+$/, '');

    // 1. Plaintext representation (demonstrating risk without echoing real user credentials)
    const plaintextLength = body.samplePassword.length;

    // 2. Unsalted fast SHA-256 (educational comparison showing speed vulnerability)
    const shaStart = performance.now();
    const shaDigest = bytesToHex(sha256(new TextEncoder().encode(body.samplePassword)));
    const shaMs = Number((performance.now() - shaStart).toFixed(4));

    // 3. Real Argon2id computation via @noble/hashes
    const argonStart = performance.now();
    const argonBytes = argon2id(body.samplePassword, saltBytes, {
      m: memoryKiB,
      t: iterations,
      p: parallelism,
      dkLen: 32,
    });
    const argonMs = Number((performance.now() - argonStart).toFixed(2));
    const argonB64 = Buffer.from(argonBytes).toString('base64').replace(/=+$/, '');
    const phcString = `$argon2id$v=19$m=${memoryKiB},t=${iterations},p=${parallelism}$${saltB64}$${argonB64}`;

    return res.json({
      plaintextWarning: `Raw string (${plaintextLength} chars) exposed immediately upon database read.`,
      sha256Comparison: {
        algorithm: 'SHA-256 (Unsalted, Fast)',
        digest: shaDigest,
        durationMs: shaMs,
        vulnerability: 'Identical passwords share identical digests; GPUs compute billions per second.',
      },
      argon2idResult: {
        algorithm: 'Argon2id (RFC 9106 Memory-Hard KDF)',
        saltHex,
        parameters: { memoryKiB, iterations, parallelism, outputBytes: 32 },
        phcString,
        durationMs: argonMs,
      },
      disclaimer:
        'Educational server-side Argon2id demonstration on synthetic input. Production CampusPass user credentials are verified and stored exclusively by Firebase Authentication, never in Firestore or application logs.',
    });
  });

  // Record unauthenticated or client security telemetry events (rate-limited, never stores secrets)
  app.post('/api/security/login-event', authRateLimiter, (req, res) => {
    const body = req.body as {
      eventType?: unknown;
      email?: unknown;
      outcome?: unknown;
      summary?: unknown;
    };
    const allowedTypes = [
      'LOGIN_FAILED',
      'PASSWORD_RESET_REQUESTED',
      'PASSWORD_RESET_COMPLETED',
      'PASSWORD_RESET_FAILED',
      'LOCKOUT_SIMULATION',
    ];
    if (typeof body.eventType !== 'string' || !allowedTypes.includes(body.eventType)) {
      return res.status(400).json({ error: 'Invalid eventType.' });
    }
    const safeEmail = typeof body.email === 'string' ? body.email.trim().slice(0, 120) : 'anonymous@campus.edu';
    const safeSummary =
      typeof body.summary === 'string' && body.summary.trim().length > 0
        ? body.summary.trim().slice(0, 260)
        : `Recorded ${body.eventType} event.`;
    const safeOutcome =
      body.outcome === 'simulated'
        ? 'simulated'
        : body.outcome === 'success'
        ? 'success'
        : 'failure';

    recordServerEvent({
      eventType: body.eventType,
      actorUid: 'unauthenticated',
      actorEmail: safeEmail,
      actorRole: 'unauthenticated',
      outcome: safeOutcome,
      summary: safeSummary,
      source: body.eventType === 'LOCKOUT_SIMULATION' ? 'simulator' : 'server-verified',
    });

    return res.status(201).json({ recorded: true });
  });

  // Verify current Firebase ID token & server revocation state
  app.post('/api/session/status', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const userFields = await fetchUserDocViaRest(user.uid, user.rawToken);
    const docRevokedAt = extractNumberField(userFields || undefined, 'sessionRevokedAt');
    if (docRevokedAt > 0 && user.iatMs < docRevokedAt) {
      revokedSessions.set(user.uid, docRevokedAt);
      return res.status(401).json({
        valid: false,
        code: 'SESSION_REVOKED',
        error: 'Session revoked by administrator.',
      });
    }

    const role = extractStringField(userFields || undefined, 'role') || 'student';
    const status = extractStringField(userFields || undefined, 'status') || 'active';

    return res.json({
      valid: status === 'active',
      uid: user.uid,
      email: user.email,
      emailVerified: user.emailVerified,
      role,
      status,
      issuedAtIso: new Date(user.iatMs).toISOString(),
      expiresAtIso: new Date(user.expMs).toISOString(),
      sessionRevokedAt: docRevokedAt,
    });
  });

  // Server-verified unauthorized access demonstration endpoint
  app.post('/api/audit/verify-access', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const body = req.body as { requiredRole?: unknown };
    const requiredRole = body.requiredRole === 'faculty' ? 'faculty' : 'admin';
    const allowed: Array<'student' | 'faculty' | 'admin'> =
      requiredRole === 'faculty' ? ['faculty', 'admin'] : ['admin'];

    const authCheck = await requireServerRole(req, res, allowed);
    if (!authCheck) return;

    return res.json({
      authorized: true,
      verifiedRole: authCheck.role,
      message: `Access granted: verified Firebase ID token holds "${authCheck.role}" role.`,
    });
  });

  // Admin: server-side security telemetry list
  app.get('/api/security/server-telemetry', adminRateLimiter, verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const authCheck = await requireServerRole(req, res, ['admin']);
    if (!authCheck) return;
    return res.json({
      events: serverSecurityEvents.slice(0, 100),
      activeRevocationsCount: revokedSessions.size,
    });
  });

  // Admin: update user role via server-verified token + Firestore REST enforcement
  app.post('/api/admin/users/:targetUid/role', adminRateLimiter, verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const authCheck = await requireServerRole(req, res, ['admin']);
    if (!authCheck) return;

    const targetUid = String(req.params.targetUid || '').trim();
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid)) {
      return res.status(400).json({ error: 'Invalid target user ID.' });
    }
    const { role } = req.body as { role?: unknown };
    if (role !== 'student' && role !== 'faculty' && role !== 'admin') {
      return res.status(400).json({ error: 'Role must be student, faculty, or admin.' });
    }
    if (targetUid === req.authUser!.uid && role !== 'admin') {
      return res.status(400).json({ error: 'Administrators cannot demote their own active admin session.' });
    }

    const patchResp = await patchFirestoreDocViaRest(
      `users/${encodeURIComponent(targetUid)}`,
      req.authUser!.rawToken,
      {
        role: { stringValue: role },
      },
      ['role']
    );

    if (!patchResp.ok) {
      const detail = await patchResp.text();
      return res.status(safeApiErrorStatus(patchResp.status)).json({ error: 'Failed to update role in Firestore.', detail });
    }

    // Keep /admins/{targetUid} synchronized with admin role
    if (role === 'admin') {
      await commitFirestoreWritesViaRest(req.authUser!.rawToken, [
        {
          update: {
            name: firestoreDocResourceName(`admins/${targetUid}`),
            fields: {
              uid: { stringValue: targetUid },
              grantedBy: { stringValue: req.authUser!.uid },
            },
          },
          updateTransforms: [
            {
              fieldPath: 'createdAt',
              setToServerValue: 'REQUEST_TIME',
            },
          ],
          currentDocument: { exists: false },
        },
      ]);
    } else {
      await fetch(firestoreDocUrl(`admins/${encodeURIComponent(targetUid)}`), {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${req.authUser!.rawToken}` },
      });
    }

    const summary = `Admin ${req.authUser!.email} changed role of ${targetUid} to ${role}.`;
    recordServerEvent({
      eventType: 'ADMIN_ROLE_CHANGED',
      actorUid: req.authUser!.uid,
      actorEmail: req.authUser!.email,
      actorRole: authCheck.role,
      outcome: 'success',
      summary,
      source: 'server-verified',
    });

    await createAuditLogViaRest(req.authUser!.rawToken, {
      eventType: 'ADMIN_ROLE_CHANGED',
      actorUid: req.authUser!.uid,
      actorEmail: req.authUser!.email,
      actorRole: 'admin',
      targetUid,
      outcome: 'success',
      summary,
      source: 'server-verified',
    });

    return res.json({ updated: true, targetUid, role });
  });

  // Admin: activate, deactivate, or lock user account
  app.post('/api/admin/users/:targetUid/status', adminRateLimiter, verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const authCheck = await requireServerRole(req, res, ['admin']);
    if (!authCheck) return;

    const targetUid = String(req.params.targetUid || '').trim();
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid)) {
      return res.status(400).json({ error: 'Invalid target user ID.' });
    }
    const { status } = req.body as { status?: unknown };
    if (status !== 'active' && status !== 'deactivated' && status !== 'locked') {
      return res.status(400).json({ error: 'Status must be active, deactivated, or locked.' });
    }
    if (targetUid === req.authUser!.uid && status !== 'active') {
      return res.status(400).json({ error: 'Cannot deactivate your own active administrator account.' });
    }

    const nowMs = Date.now();
    const updateRevoke = status !== 'active';
    const fields: Record<string, FirestoreFieldValue> = {
      status: { stringValue: status },
    };
    const mask = ['status'];
    if (updateRevoke) {
      fields.sessionRevokedAt = { doubleValue: nowMs };
      mask.push('sessionRevokedAt');
      revokedSessions.set(targetUid, nowMs);
    }

    const patchResp = await patchFirestoreDocViaRest(
      `users/${encodeURIComponent(targetUid)}`,
      req.authUser!.rawToken,
      fields,
      mask
    );
    if (!patchResp.ok) {
      return res.status(safeApiErrorStatus(patchResp.status)).json({ error: 'Failed to update account status.' });
    }

    const summary = `Admin ${req.authUser!.email} set account status of ${targetUid} to ${status}.`;
    recordServerEvent({
      eventType: 'ADMIN_STATUS_CHANGED',
      actorUid: req.authUser!.uid,
      actorEmail: req.authUser!.email,
      actorRole: authCheck.role,
      outcome: 'success',
      summary,
      source: 'server-verified',
    });

    await createAuditLogViaRest(req.authUser!.rawToken, {
      eventType: 'ADMIN_STATUS_CHANGED',
      actorUid: req.authUser!.uid,
      actorEmail: req.authUser!.email,
      actorRole: 'admin',
      targetUid,
      outcome: 'success',
      summary,
      source: 'server-verified',
    });

    return res.json({ updated: true, targetUid, status });
  });

  // Admin: revoke active user sessions
  app.post('/api/admin/users/:targetUid/revoke-session', adminRateLimiter, verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const authCheck = await requireServerRole(req, res, ['admin']);
    if (!authCheck) return;

    const targetUid = String(req.params.targetUid || '').trim();
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid)) {
      return res.status(400).json({ error: 'Invalid target user ID.' });
    }

    const revokedAtMs = Date.now();
    revokedSessions.set(targetUid, revokedAtMs);
    const patchResp = await patchFirestoreDocViaRest(
      `users/${encodeURIComponent(targetUid)}`,
      req.authUser!.rawToken,
      {
        sessionRevokedAt: { doubleValue: revokedAtMs },
      },
      ['sessionRevokedAt']
    );

    if (!patchResp.ok) {
      return res.status(safeApiErrorStatus(patchResp.status)).json({ error: 'Failed to persist session revocation timestamp.' });
    }

    const summary = `Admin ${req.authUser!.email} revoked active sessions for ${targetUid}.`;
    recordServerEvent({
      eventType: 'ADMIN_SESSION_REVOKED',
      actorUid: req.authUser!.uid,
      actorEmail: req.authUser!.email,
      actorRole: authCheck.role,
      outcome: 'success',
      summary,
      source: 'server-verified',
    });

    await createAuditLogViaRest(req.authUser!.rawToken, {
      eventType: 'ADMIN_SESSION_REVOKED',
      actorUid: req.authUser!.uid,
      actorEmail: req.authUser!.email,
      actorRole: 'admin',
      targetUid,
      outcome: 'success',
      summary,
      source: 'server-verified',
    });

    return res.json({ revoked: true, targetUid, sessionRevokedAt: revokedAtMs });
  });

  // Ensure unmatched /api/* routes and Express errors always return JSON (never HTML)
  app.use('/api', (_req, res) => {
    return res.status(404).json({ error: 'API route not found.', code: 'API_NOT_FOUND' });
  });

  app.use('/api', (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const status =
      typeof (err as { status?: number })?.status === 'number'
        ? (err as { status: number }).status
        : 500;
    const isSyntaxErr = err instanceof SyntaxError || status === 400;
    return res.status(isSyntaxErr ? 400 : status).json({
      error: isSyntaxErr ? 'Invalid JSON request payload.' : 'Internal API server error.',
      code: isSyntaxErr ? 'INVALID_JSON' : 'INTERNAL_SERVER_ERROR',
    });
  });

  // Vite middleware in development or static serving in production
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CampusPass server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start CampusPass server:', err);
  process.exit(1);
});
