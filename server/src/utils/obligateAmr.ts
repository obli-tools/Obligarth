/**
 * The Obligate sign-in proved a second factor (RFC 8176 amr), same rule as Obligate's amrHasSecondFactor: 'mfa'
 * (Obligate >= 0.1.88), a TOTP code ('otp'), or a passkey / security key ('swk' / 'hwk') with user verification
 * ('user') or after the password ('pwd'). Anything else, a missing or malformed amr included, proves none.
 */
export function obligateAmrHasSecondFactor(amr: unknown): boolean {
  if (!Array.isArray(amr)) return false;
  if (amr.includes('mfa') || amr.includes('otp')) return true;
  const key = amr.includes('swk') || amr.includes('hwk');
  return key && (amr.includes('user') || amr.includes('pwd'));
}
