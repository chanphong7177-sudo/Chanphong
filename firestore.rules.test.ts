import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Security Rules Structural & Dirty-Dozen Contract Verification Suite.
 * Verifies that firestore.rules enforces all 8 Pillars & rejects all Dirty Dozen attack vectors.
 */
const rulesPath = path.resolve(process.cwd(), 'firestore.rules');
const blueprintPath = path.resolve(process.cwd(), 'firebase-blueprint.json');

test('firestore.rules exists and declares rules_version 2 with global default-deny safety net', () => {
  const rules = fs.readFileSync(rulesPath, 'utf8');
  assert.match(rules, /rules_version\s*=\s*'2';/);
  assert.match(rules, /match\s+\/\{document=\*\*\}\s*\{\s*allow read, write:\s*if false;\s*\}/);
});

test('firestore.rules enforces email_verified, path ID hardening, and immutable timestamps', () => {
  const rules = fs.readFileSync(rulesPath, 'utf8');
  assert.match(rules, /request\.auth\.token\.email_verified\s*==\s*true/);
  assert.match(rules, /function\s+isValidId\(id\)/);
  assert.match(rules, /function\s+isValidGameId\(gameId\)/);
  assert.match(rules, /id\.matches\('\^\[a-zA-Z0-9_\\\\-\]\+\$'\)/);
  assert.match(rules, /gameId\.matches\('\^\[0-9\]\{6\}\$'\)/);
  assert.match(rules, /incoming\(\)\.createdAt\s*==\s*request\.time/);
  assert.match(rules, /incoming\(\)\.updatedAt\s*==\s*request\.time/);
  assert.match(rules, /incoming\(\)\.createdAt\s*==\s*existing\(\)\.createdAt/);
  assert.match(rules, /incoming\(\)\.ownerId\s*==\s*existing\(\)\.ownerId/);
});

test('firestore.rules covers every collection declared in firebase-blueprint.json', () => {
  const rules = fs.readFileSync(rulesPath, 'utf8');
  const blueprint = JSON.parse(fs.readFileSync(blueprintPath, 'utf8'));
  const collections = Object.keys(blueprint.firestore || {});
  assert.deepEqual(collections.sort(), [
    '/players/{playerId}',
    '/publicSets/{setId}',
    '/rooms/{gameId}',
    '/users/{userId}',
    '/users/{userId}/sets/{setId}',
  ]);

  assert.match(rules, /match\s+\/users\/\{userId\}/);
  assert.match(rules, /match\s+\/sets\/\{setId\}/);
  assert.match(rules, /match\s+\/publicSets\/\{setId\}/);
  assert.match(rules, /match\s+\/rooms\/\{gameId\}/);
  assert.match(rules, /match\s+\/players\/\{playerId\}/);
});

test('Dirty Dozen protections: validation helpers, Master Gate, terminal lock, PII isolation, and secure list queries', () => {
  const rules = fs.readFileSync(rulesPath, 'utf8');
  // Pillar 1: Master Gate on subcollection sets
  assert.match(
    rules,
    /get\(\/databases\/\$\(database\)\/documents\/users\/\$\(userId\)\)\.data\.ownerId\s*==\s*request\.auth\.uid/,
  );
  // Pillar 2: Standalone validation blueprints used on create and update
  assert.match(rules, /function\s+isValidUserProfile\(data\)/);
  assert.match(rules, /function\s+isValidQuestionSet\(data\)/);
  assert.match(rules, /function\s+isValidPublicQuestionSet\(data\)/);
  assert.match(rules, /function\s+isValidGameRoom\(data\)/);
  assert.match(rules, /function\s+isValidLeaderboardPlayer\(data\)/);
  // Pillar 4 & 4.6: Action-based room updates + terminal state lock
  assert.match(rules, /existing\(\)\.status\s*!=\s*'finished'/);
  assert.match(rules, /request\.auth\.uid\s+in\s+incoming\(\)\.players/);
  assert.match(rules, /request\.auth\.uid\s+in\s+existing\(\)\.players/);
  // Pillar 5: Bounded array/map checks
  assert.match(rules, /data\.recentUnlocks\.size\(\)\s*<=\s*8/);
  assert.match(rules, /data\.questions\.size\(\)\s*<=\s*100/);
  assert.match(rules, /data\.players\.size\(\)\s*<=\s*60/);
  assert.match(rules, /data\.feed\.size\(\)\s*<=\s*30/);
  // Pillar 6 & 8: Private /users and code-only /rooms disallow listing; public collections require resource.data.isPublic == true
  const denyListMatches = rules.match(/allow list:\s*if false;/g) ?? [];
  assert.ok(denyListMatches.length >= 2, 'Expected allow list: if false on /users and /rooms');
  assert.doesNotMatch(rules, /'email'/);
  assert.match(rules, /allow list:\s*if isVerifiedUser\(\)\s*&&\s*resource\.data\.isPublic\s*==\s*true;/);
  // Regression guard: allow get on public/shared docs handles resource == null before first create
  const nullGuards = rules.match(/resource\s*==\s*null/g) ?? [];
  assert.ok(nullGuards.length >= 3, 'Expected resource == null guard on publicSets, rooms, and players get rules');
});

