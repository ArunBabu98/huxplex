//! Fresh secrets from the operating system's entropy, for keys made **offline** (G7 · S8, plan
//! D9; ADR-0014 rule 4): a validator's master seed and transport seed, a devnet's load key.
//!
//! Every other secret in Huxplex is *derived*: vote keys, the identity key and the
//! `Transaction` key from the master seed ([`crate::bip32`]), signing randomness inside the
//! primitives. This is the one door through which new secret bytes enter, so it lives in this
//! crate beside the signing randomness ([`crate::traits::SigningRandomness`]) and draws from the
//! same generator: `rand`'s thread-local CSPRNG, seeded and periodically reseeded from the
//! operating system.

use rand::Rng;
use zeroize::Zeroizing;

/// `N` fresh secret bytes, wiped from memory when dropped.
pub fn fresh_secret<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut secret = Zeroizing::new([0u8; N]);
    rand::rng().fill_bytes(secret.as_mut_slice());
    secret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_secrets_differ_and_neither_is_zero() {
        // A generator that returned a constant, or nothing at all, would fail one of these: the
        // chance that two honest 32-byte draws collide, or one is all zero, is 2⁻²⁵⁶.
        let (a, b) = (fresh_secret::<32>(), fresh_secret::<32>());
        assert_ne!(*a, *b);
        assert_ne!(*a, [0u8; 32]);
        assert_ne!(*fresh_secret::<64>(), [0u8; 64]);
    }
}
