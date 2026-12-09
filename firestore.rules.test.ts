// Reference test suite verifying the 12 Dirty Dozen payloads against firestore.rules
export const DIRTY_DOZEN_CASES = [
  { id: 1, name: 'Self-Promotion on Registration', collection: 'users', expected: 'PERMISSION_DENIED' },
  { id: 2, name: 'Profile Role Escalation Update', collection: 'users', expected: 'PERMISSION_DENIED' },
  { id: 3, name: 'Shadow Field Injection', collection: 'users', expected: 'PERMISSION_DENIED' },
  { id: 4, name: 'Cross-User PII Read', collection: 'users', expected: 'PERMISSION_DENIED' },
  { id: 5, name: 'Unbounded List Scrape', collection: 'users', expected: 'PERMISSION_DENIED' },
  { id: 6, name: 'Email Spoofing Admin Bypass', collection: 'admins', expected: 'PERMISSION_DENIED' },
  { id: 7, name: 'Student Altering Marks', collection: 'academics', expected: 'PERMISSION_DENIED' },
  { id: 8, name: 'Faculty Escalating to Admin Policy', collection: 'security_policies', expected: 'PERMISSION_DENIED' },
  { id: 9, name: 'Student Forging Admin Audit Log', collection: 'audit_logs', expected: 'PERMISSION_DENIED' },
  { id: 10, name: 'Audit Log Tampering', collection: 'audit_logs', expected: 'PERMISSION_DENIED' },
  { id: 11, name: 'Path ID Poisoning', collection: 'users', expected: 'PERMISSION_DENIED' },
  { id: 12, name: 'Client Timestamp Forgery', collection: 'users', expected: 'PERMISSION_DENIED' },
] as const;
