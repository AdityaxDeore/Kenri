import test from 'node:test';
import assert from 'node:assert/strict';
import { buildChecklist } from './checklist.mjs';
import { buildDeadlineICS } from './ics.mjs';
import { mapProfileToForm } from './form_fill.mjs';
import fs from 'node:fs';

test('buildChecklist extracts verify items with source and clause', () => {
  const res = buildChecklist({
    scheme_id: 'in.example.merit-scholarship',
    version: '0.2.0',
    outcome: 'eligible',
    as_of: '2026-06-01',
    verify: [
      { id: 'enrolment-certificate', text_key: 'v.enrolment_certificate', source_id: 'notif', clause: '5(a)' },
    ],
  });
  assert.equal(res.items.length, 1);
  assert.match(res.markdown, /Clause 5\(a\)/);
});

test('buildDeadlineICS generates valid RFC 5545 calendar event', () => {
  const ics = buildDeadlineICS({
    uid: 'kenri-123@local',
    summary: 'Scholarship Deadline, Phase 1',
    description: 'Submit packet\nBring certificate',
    dateISO: '2026-10-31',
  });
  assert.match(ics, /BEGIN:VCALENDAR/);
  assert.match(ics, /DTSTART;VALUE=DATE:20261031/);
  assert.match(ics, /SUMMARY:Scholarship Deadline\\, Phase 1/);
  assert.match(ics, /END:VCALENDAR/);
});

test('buildDeadlineICS does not let a CR or CRLF inject a property (#184)', () => {
  const ics = buildDeadlineICS({
    uid: 'kenri-123@local',
    summary: 'Deadline\r\nATTENDEE:mailto:attacker@example.com',
    description: 'Line one\rLine two\r\nLine three',
    dateISO: '2026-10-31',
  });
  assert.ok(!ics.includes('\r\nATTENDEE:'), 'a CRLF in the summary added an ATTENDEE line');
  assert.match(ics, /SUMMARY:Deadline\\nATTENDEE:mailto:attacker@example\.com/);
  assert.match(ics, /DESCRIPTION:Line one\\nLine two\\nLine three/);
});

test('buildDeadlineICS folds every content line at 75 octets (#184)', () => {
  const ics = buildDeadlineICS({
    uid: 'kenri-123@local',
    summary: 'A'.repeat(100),
    description: 'B'.repeat(200),
    dateISO: '2026-10-31',
  });
  const lines = ics.split('\r\n');
  for (const line of lines) {
    assert.ok(Buffer.byteLength(line, 'utf8') <= 75, `line is ${Buffer.byteLength(line, 'utf8')} octets: ${line}`);
  }
  const unfolded = ics.replace(/\r\n /g, '');
  assert.ok(unfolded.includes('SUMMARY:' + 'A'.repeat(100)), 'the folded summary does not unfold');
  assert.ok(unfolded.includes('DESCRIPTION:' + 'B'.repeat(200)), 'the folded description does not unfold');
});

test('buildDeadlineICS folds on octet boundaries, not inside a UTF-8 character (#184)', () => {
  const summary = 'é'.repeat(60);
  const ics = buildDeadlineICS({
    uid: 'kenri-123@local',
    summary,
    description: 'ok',
    dateISO: '2026-10-31',
  });
  const lines = ics.split('\r\n');
  for (const line of lines) {
    assert.ok(Buffer.byteLength(line, 'utf8') <= 75, `line is ${Buffer.byteLength(line, 'utf8')} octets`);
    assert.ok(!line.includes('\ufffd'), 'a multi-byte character was cut in half');
  }
  assert.ok(ics.replace(/\r\n /g, '').includes('SUMMARY:' + summary), 'the folded summary does not unfold');
});

test('mapProfileToForm maps declarative form-template fields', () => {
  const tpl = JSON.parse(fs.readFileSync('packages/form-templates/in.example.merit-scholarship.json', 'utf8'));
  const out = mapProfileToForm(tpl, { dob: '2007-01-01', annual_family_income: 500000, enrolled: true }, { decision_digest: 'abc' });
  assert.equal(out.fields.family_annual_income_inr, 500000);
  assert.equal(out.missing.length, 0);
});
