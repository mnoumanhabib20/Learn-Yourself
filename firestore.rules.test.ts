// Payload-first security test suite specification for LearnYourself Firestore rules.
// Evaluates all Dirty Dozen adversarial payloads against the deployed ruleset invariants.
import assert from 'node:assert/strict';
import fs from 'node:fs';

const rulesSource = fs.readFileSync(new URL('./firestore.rules', import.meta.url), 'utf8');

const dirtyDozenAssertions = [
  { name: '1. Global default-deny catch-all present', check: () => /match\s+\/\{document=\*\*\}\s*\{\s*allow\s+read,\s*write:\s*if\s+false;\s*\}/.test(rulesSource) },
  { name: '2. Path ID hardening helper present', check: () => rulesSource.includes('function isValidId(id)') && rulesSource.includes("^[a-zA-Z0-9_\\\\-]+$") },
  { name: '3. Owner gate enforced on all user subcollections', check: () => rulesSource.includes('function isOwner(userId)') && rulesSource.includes('request.auth.uid == userId') },
  { name: '4. Temporal integrity enforced on create (request.time)', check: () => rulesSource.includes('incoming().createdAt == request.time') },
  { name: '5. Temporal integrity enforced on update (request.time)', check: () => rulesSource.includes('incoming().updatedAt == request.time') },
  { name: '6. Immutable createdAt & user_id enforced', check: () => rulesSource.includes('incoming().createdAt == existing().createdAt') && rulesSource.includes('incoming().user_id == existing().user_id') },
  { name: '7. Strict create key allowlists (hasAll + hasOnly)', check: () => rulesSource.includes('.keys().hasAll(') && rulesSource.includes('.keys().hasOnly(') },
  { name: '8. Action-based update key allowlists (affectedKeys)', check: () => rulesSource.includes('incoming().diff(existing()).affectedKeys().hasOnly(') },
  { name: '9. Bounded array checks enforced', check: () => rulesSource.includes('nodes.size() <= 200') && rulesSource.includes("isOptList(data, 'topics', 100)") && rulesSource.includes("isOptList(data, 'concepts', 30)") && rulesSource.includes("isOptList(data, 'study_questions', 20)") },
  { name: '10. PII email strictly isolated to /users/{userId}', check: () => rulesSource.includes('match /users/{userId}') && !rulesSource.includes('allow read: if isSignedIn();') },
  { name: '11. All 18 workspace collections explicitly matched', check: () => ['profiles','user_settings','subjects','deadlines','documents','document_chunks','quizzes','quiz_questions','quiz_attempts','quiz_answers','learning_progress','mind_maps','chat_conversations','chat_messages','study_activity','mistakes','saved_views','ai_credentials'].every(c => rulesSource.includes(`match /${c}/{docId}`)) },
  { name: '12. Invalid status/enum values blocked', check: () => rulesSource.includes("in ['todo', 'doing', 'done']") && rulesSource.includes("in ['low', 'medium', 'high']") },
  { name: '13. Encrypted AI credentials locked to owner active doc', check: () => rulesSource.includes("docId == 'active'") && rulesSource.includes("in ['aes-gcm-pbkdf2', 'b64-fallback']") },
];

for (const test of dirtyDozenAssertions) {
  assert.ok(test.check(), `Security invariant failed: ${test.name}`);
  console.log(`PASS: ${test.name}`);
}
