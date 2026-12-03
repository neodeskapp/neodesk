/**
 * How many passkeys the signed-in account has, as Your account › Passkeys
 * last loaded them (null before it did). The two-factor part reads it:
 * password sign-in asks for a passkey as the second factor, so an account
 * with one has two-factor sign-in on without the authenticator app (#613).
 */
export const ownPasskeys = $state<{ count: number | null }>({ count: null });
