const path = require('node:path');

function overlaps(rows) {
  const conflicts = [];
  for (const [i, a] of rows.entries()) {
    const paths = new Set(a.observed_paths);
    for (const b of rows.slice(i + 1)) {
      if ((a.session.ended_at ?? Infinity) < b.session.started_at ||
          (b.session.ended_at ?? Infinity) < a.session.started_at) continue;
      for (const file of b.observed_paths) {
        if (paths.has(file)) conflicts.push({ file, first: a.session.id, second: b.session.id });
      }
    }
  }
  return conflicts;
}

function activityReport(rows) {
  const lines = ['Recent sessions · workspace observations', '',
    'Checkpoint changes can include your edits or another process. Authorship is unknown.',
    'Only observed traffic is included. Token totals may be partial. Provider billing is unknown.'];
  if (!rows.length) lines.push('', 'No sessions with checkpoints in this folder.');
  for (const row of rows) {
    const s = row.session;
    const duration = Math.round(((s.ended_at ?? Date.now()) - s.started_at) / 1000);
    lines.push('', JSON.stringify(path.basename(s.agent)) + ' · ' + s.id + ' · ' + s.status,
      new Date(s.started_at).toLocaleString() + ' · ' + duration + 's',
      row.turns + ' turns · ' + row.checkpoints + ' checkpoints · ' + row.requests +
      ' requests · ' + row.mcp_frames + ' MCP frames · ' + row.alerts + ' alerts');
    lines.push(row.reported_tokens == null ? 'Token usage unknown' :
      row.reported_tokens + ' reported tokens across ' + row.metered_turns + ' turns');
    for (const [decision, count] of Object.entries(row.decisions)) lines.push('  ' + decision + ' × ' + count);
    lines.push(row.observed_paths.length + ' paths changed between checkpoints');
    for (const name of row.observed_paths) lines.push('  ' + JSON.stringify(name));
  }
  const conflicts = overlaps(rows);
  lines.push('', 'Possible overlapping edits (' + conflicts.length + ')');
  for (const c of conflicts) lines.push(c.first.slice(0, 8) + ' / ' + c.second.slice(0, 8) + '  ' + JSON.stringify(c.file));
  return lines.join('\n');
}

function compareCharges(rows, statement) {
  if (!Array.isArray(statement) || !statement.length) throw new Error('Expected an array of session charges.');
  const sessions = new Map(rows.map(row => [row.session.id, row]));
  const seen = new Set();
  const lines = ['Local statement comparison · amounts supplied by the selected file'];
  let total = 0n;
  for (const item of statement) {
    const {session_id, provider, billed_usd_micros, billed_tokens} = item || {};
    if (typeof session_id !== 'string' || !sessions.has(session_id) || seen.has(session_id)) {
      throw new Error('Each full session ID must match one recent workspace session exactly once.');
    }
    const row = sessions.get(session_id);
    if (row.session.ended_at == null) throw new Error('Wait until the session has ended.');
    if (typeof provider !== 'string' || !/^[a-zA-Z0-9_.-]{1,64}$/.test(provider) ||
        ![billed_usd_micros, billed_tokens].every(n => Number.isSafeInteger(n) && n >= 0)) {
      throw new Error('Expected a provider name and nonnegative whole microdollars and tokens.');
    }
    seen.add(session_id);
    total += BigInt(billed_usd_micros);
    const delta = Number.isSafeInteger(row.reported_tokens) ? billed_tokens - row.reported_tokens : 'unknown';
    lines.push(provider + ' · ' + session_id, billed_usd_micros + ' micro USD · ' + billed_tokens +
      ' billed tokens · billed minus observed tokens ' + delta);
  }
  return lines.concat('Statement total in USD $' + (total / 1000000n) + '.' +
    String(total % 1000000n).padStart(6, '0')).join('\n');
}

module.exports = { activityReport, overlaps, compareCharges };
