import { test } from 'node:test';
import assert from 'node:assert/strict';
import { correlate } from './correlate.mjs';

const event = (id, type, atMs, extra = {}) => ({
  id, appId: 'app.example', type, atMs, verified: true, source: 'android_os', ...extra
});

test('correlates sensor access followed by egress as inferred risk', () => {
  const result = correlate([
    event('egress', 'outbound_connection', 2_000, { payload: 'must never be copied' }),
    event('sensor', 'sensor_access', 1_000)
  ]);
  assert.deepEqual(result.map(x => x.rule), ['sensor_then_egress']);
  assert.equal(result[0].classification, 'inferred_risk');
  assert.equal('payload' in result[0], false);
  assert.deepEqual(result[0].observationIds, ['sensor', 'egress']);
});

test('correlates each supported pair without naming an attacker', () => {
  const cases = [
    ['background_then_upload', 'background_activity', 'unusual_upload'],
    ['accessibility_then_remote_access', 'accessibility_permission_added', 'remote_access_indicator'],
    ['sim_then_comms_change', 'sim_changed', 'communications_config_changed'],
    ['screen_share_then_egress', 'screen_sharing', 'outbound_connection']
  ];
  for (const [rule, first, second] of cases) {
    const finding = correlate([event('a', first, 10), event('b', second, 11)])[0];
    assert.equal(finding.rule, rule);
    assert.equal(finding.classification, 'inferred_risk');
    assert.equal('attacker' in finding, false);
  }
});

test('ignores unverified, app-asserted, malformed and out-of-window observations', () => {
  const events = [
    event('a', 'sensor_access', 1),
    event('b', 'outbound_connection', 2, { verified: false }),
    event('c', 'outbound_connection', 3, { source: 'app_assertion' }),
    event('d', 'outbound_connection', 400_000),
    { ...event('e', 'outbound_connection', 4), appId: '' }
  ];
  assert.deepEqual(correlate(events), []);
});

test('requires repeated violations to be observed inside one window', () => {
  const result = correlate([
    event('v1', 'policy_violation', 299_990),
    event('v2', 'policy_violation', 300_000),
    event('v3', 'policy_violation', 300_010)
  ]);
  assert.equal(result.length, 1);
  assert.equal(result[0].rule, 'repeated_policy_violations');
  assert.equal(result[0].severity, 'medium');
});

test('does not correlate repeated violations spread beyond the window', () => {
  const result = correlate([
    event('v1', 'policy_violation', 10),
    event('v2', 'policy_violation', 200_000),
    event('v3', 'policy_violation', 400_010)
  ]);
  assert.deepEqual(result, []);
});

test('returns no findings for invalid options or invalid collections', () => {
  assert.deepEqual(correlate(null), []);
  assert.deepEqual(correlate([], { windowMs: 0 }), []);
  assert.deepEqual(correlate([], { violationThreshold: 1 }), []);
});
