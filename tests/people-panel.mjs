import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const page = readFileSync(new URL('../web/project-board.html', import.meta.url), 'utf8');
const source = page.slice(page.indexOf('// people-merge:start'), page.indexOf('// people-merge:end'));
const mergePeople = new Function(`${source}; return mergePeople;`)();

test('merges members, board agents and invitations into one entry per account', () => {
  const people = mergePeople(
    [
      {did: 'did:plc:owner', role: 'owner', label: 'Brittany'},
      {did: 'did:plc:agent', role: 'agent', label: 'Attie'},
      {did: 'did:plc:pieter', role: 'human', label: 'Pieter', from_legacy_roster: true},
      {did: 'did:plc:admin', role: 'admin', label: 'Paul'},
    ],
    [
      {did: 'did:plc:owner', role: 'owner', label: 'Brittany'},
      {did: 'did:plc:agent', role: 'agent', label: 'Attie'},
      {did: 'did:plc:future', role: 'future_agent', label: 'Scout'},
    ],
    [
      {recipient: 'did:plc:future', accepted: false, invitation: 'at://invite/1'},
      {recipient: 'did:plc:agent', accepted: true, invitation: 'at://invite/0'},
    ],
  );
  assert.deepEqual(people.map(person => person.did), [
    'did:plc:owner', 'did:plc:admin', 'did:plc:pieter', 'did:plc:agent', 'did:plc:future',
  ]);
  const byDid = Object.fromEntries(people.map(person => [person.did, person]));
  assert.equal(byDid['did:plc:agent'].onBoard, true);
  assert.equal(byDid['did:plc:agent'].invited, false);
  assert.equal(byDid['did:plc:future'].invited, true);
  assert.equal(byDid['did:plc:future'].member, false);
  assert.equal(byDid['did:plc:future'].invitation.invitation, 'at://invite/1');
  assert.equal(byDid['did:plc:pieter'].fromRoster, true);
  assert.equal(byDid['did:plc:owner'].onBoard, false);
});

test('one People panel with Add someone, no invitation history and a separate Permissions section', () => {
  for (const removed of ["'Invite an agent'", "'On this board');", "'Invitations');", "'Add member'"]) {
    assert.ok(!page.includes(removed), removed);
  }
  assert.ok(page.includes("add(panelHead, 'h3', 'People');"));
  assert.ok(page.includes("add(form, 'h4', 'Add someone');"));
  assert.ok(!page.includes('Invitation history'));
  assert.ok(page.includes("'Could not revoke the invitation.'"));
  assert.ok(page.includes("add(permissions, 'h3', 'Permissions');"));
  // Keeps the typeahead from the members form and every existing action.
  assert.ok(page.includes('handleTypeahead(account);'));
  assert.ok(!page.includes('Display name (optional)'));
  for (const action of ["'/members/remove'", "'/members/import-roster'", "action: 'add_agent'", "'/invitations'", "'Copy invite'", "'Could not change the role.'"]) {
    assert.ok(page.includes(action), action);
  }
});

test('board picker lists invited Spaces with an Accept button that posts to /spaces/accept', () => {
  const block = page.slice(page.indexOf('// shared-invitations:start'), page.indexOf('// shared-invitations:end'));
  assert.ok(block.includes("'Invited'"));
  assert.ok(block.includes("'Accept'"));
  assert.ok(block.includes("postJson('/spaces/accept', {invitation: invite.invitation}"));
  assert.ok(page.includes("'Shared with you'"));
});

const guideSource = page.slice(page.indexOf('// agent-guide:start'), page.indexOf('// agent-guide:end'));
const guide = new Function(`${guideSource}; return {agentRoles, connectCommands, isGuideCraft};`)();

test('agent roles come from live agent-role crafts, sorted, ignoring invalid names', () => {
  const roles = guide.agentRoles({
    'agent-guide': {description: 'Guide', version: '3'},
    'agent-role-triage': {description: 'Triage', version: '2'},
    'agent-role-implementation': {description: 'Build', version: '1'},
    'agent-role-old': {description: 'Old', version: '1', archived: true},
    'agent-role-Bad Name': {description: 'Bad', version: '1'},
    'runbook': {description: 'Ops', version: '1'},
  });
  assert.deepEqual(roles.map(role => role.role), ['implementation', 'triage']);
  assert.equal(guide.isGuideCraft('agent-guide'), true);
  assert.equal(guide.isGuideCraft('runbook'), false);
});

test('Connect an agent fills the role into hosted and local setup commands', () => {
  const hosted = guide.connectCommands({hosted: true, url: 'https://project.crate.social/mcp', role: 'triage', board: 'shared:did:plc:x:ops'});
  assert.equal(hosted.command, "claude mcp add --transport http projects 'https://project.crate.social/mcp?board=shared%3Adid%3Aplc%3Ax%3Aops&role=triage'");
  assert.equal(JSON.parse(hosted.json).mcpServers.projects.url, 'https://project.crate.social/mcp?board=shared%3Adid%3Aplc%3Ax%3Aops&role=triage');
  const quoted = guide.connectCommands({hosted: true, url: 'https://project.crate.social/mcp', board: "x' && rm -rf ~"});
  assert.ok(!quoted.command.includes("' &&"));
  const none = guide.connectCommands({hosted: true, url: 'https://project.crate.social/mcp', role: ''});
  assert.ok(!none.command.includes('role='));
  const injected = guide.connectCommands({hosted: true, url: 'https://project.crate.social/mcp', role: "x' && rm -rf ~"});
  assert.ok(!injected.command.includes('rm'));
  const local = guide.connectCommands({hosted: false, role: 'implementation', board: 'crate'});
  assert.ok(local.command.includes("--env CRATE_BOARD_BOARD='crate' --env CRATE_BOARD_ROLE='implementation'"));
  assert.ok(!guide.connectCommands({hosted: false, board: "a' b"}).command.includes('CRATE_BOARD_BOARD'));
  assert.ok(local.command.endsWith('-- crate-projects project-board mcp <data-dir>'));
  assert.equal(JSON.parse(local.json).mcpServers.projects.env.CRATE_BOARD_ROLE, 'implementation');
  assert.ok(page.includes("connect.id = 'people-connect-agent';"));
});

test('Enable agents is an owner-only switch that starts the one-time consent', () => {
  const start = page.indexOf('function renderEnableAgents(');
  const body = page.slice(start, page.indexOf('\n  }\n', start));
  assert.ok(start > 0);
  assert.match(body, /typeof snapshot\.agents_toggle_path !== 'string'\) return;/);
  assert.match(body, /form\.method = 'post';/);
  assert.match(body, /form\.action = snapshot\.agents_toggle_path;/);
  assert.doesNotMatch(body, /disabled/);
  assert.match(body, /setAttribute\('role', 'switch'\)/);
  assert.doesNotMatch(body, /did:/);
  assert.match(page, /renderEnableAgents\(add\(parent, 'div'\), snapshot\);/);
});
