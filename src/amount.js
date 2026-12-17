// Stellar amounts have 7 decimal places; 1 unit = 10,000,000 stroops.
// All money math here is BigInt stroops — never floats.
export const STROOPS_PER_UNIT = 10_000_000n;

export function parseAmountToStroops(value) {
  if (typeof value !== 'string') {
    throw new Error(`amount must be a decimal string, got ${typeof value}`);
  }
  const match = /^(\d+)(?:\.(\d{1,7}))?$/.exec(value.trim());
  if (!match) {
    throw new Error(`invalid amount "${value}": use a non-negative decimal with at most 7 decimal places`);
  }
  const whole = BigInt(match[1]);
  const frac = BigInt((match[2] ?? '').padEnd(7, '0') || '0');
  return whole * STROOPS_PER_UNIT + frac;
}

export function formatStroops(stroops) {
  const negative = stroops < 0n;
  const abs = negative ? -stroops : stroops;
  const whole = abs / STROOPS_PER_UNIT;
  const frac = (abs % STROOPS_PER_UNIT).toString().padStart(7, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole.toString()}${frac ? `.${frac}` : ''}`;
}
