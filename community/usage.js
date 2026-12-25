export function valid(body, month) {
  return Boolean(body && typeof body === "object" && !Array.isArray(body) &&
    Object.keys(body).length === 2 && body.month === month &&
    typeof body.id === "string" && /^[0-9a-f]{32}$/.test(body.id));
}

export function record(state, month, digest) {
  if (state.month !== month) {
    state.totals[state.month] = state.ids.length;
    state.month = month;
    state.ids = [];
  }
  if (state.ids.includes(digest)) return false;
  state.ids.push(digest);
  return true;
}

export function summary(state, month) {
  const totals = { ...state.totals, [state.month]: state.ids.length };
  return { month, activeInstallations: totals[month] || 0, totals };
}
