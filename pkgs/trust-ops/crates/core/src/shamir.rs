// SPDX-License-Identifier: Apache-2.0
//! Shamir secret sharing over GF(256) (design 4.1), byte-wise.
//!
//! Field: GF(2^8) with the AES polynomial `x^8 + x^4 + x^3 + x + 1` (0x11b).
//! A share is `(x, y)` with `x` in `1..=255` and `y` the same length as the
//! secret. Fewer than the threshold shares reveal nothing about the secret;
//! combining fewer than the threshold yields an unrelated value and cannot be
//! detected here, so callers verify the result (fingerprint, certificate)
//! as the ceremony runbook requires.

use zeroize::Zeroizing;

use crate::secret::Secret;

/// Errors from splitting or combining.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShamirError {
    /// Threshold or share count outside `2 <= k <= n <= 255`.
    #[error("invalid parameters: need 2 <= threshold <= shares <= 255 (got k={k}, n={n})")]
    Params {
        /// Threshold requested.
        k: usize,
        /// Share count requested.
        n: usize,
    },
    /// The secret is empty.
    #[error("empty secret")]
    EmptySecret,
    /// Fewer than two shares, a duplicate or zero x, or unequal lengths.
    #[error("malformed share set: {0}")]
    Malformed(&'static str),
    /// The system random source failed.
    #[error("random source failure")]
    Random,
}

/// One share of a split secret.
pub struct Share {
    /// Evaluation point, never zero.
    pub x: u8,
    /// Share bytes, same length as the secret; wiped on drop.
    pub y: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Share(x={}, <redacted, {} bytes>)", self.x, self.y.len())
    }
}

/// Multiply in GF(256).
#[must_use]
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// Multiplicative inverse in GF(256); `inv(0)` is defined as 0.
#[must_use]
pub fn gf_inv(a: u8) -> u8 {
    // a^254 = a^-1 in GF(256)*.
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Smallest threshold. A threshold of 1 is no secret sharing at all; only the
/// test-only `one-card-test` feature allows it.
const MIN_K: usize = if cfg!(feature = "one-card-test") {
    1
} else {
    2
};

/// Split `secret` into `n` shares with threshold `k`, drawing randomness from
/// the operating system.
///
/// # Errors
/// On invalid parameters, an empty secret or a random-source failure.
pub fn split(secret: &Secret, n: usize, k: usize) -> Result<Vec<Share>, ShamirError> {
    split_with(secret, n, k, &mut |buf| {
        getrandom::fill(buf).map_err(|_| ShamirError::Random)
    })
}

/// Like [`split`] with an injectable random source (tests, known answers).
///
/// # Errors
/// On invalid parameters, an empty secret or a failing random source.
pub fn split_with(
    secret: &Secret,
    n: usize,
    k: usize,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), ShamirError>,
) -> Result<Vec<Share>, ShamirError> {
    if !(MIN_K..=255).contains(&k) || k > n || n > 255 {
        return Err(ShamirError::Params { k, n });
    }
    if secret.is_empty() {
        return Err(ShamirError::EmptySecret);
    }
    let len = secret.len();
    // coeffs[b] = [secret byte, random coefficients of degrees 1..k-1].
    let mut coeffs: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; len * k]);
    for (b, &s) in secret.expose().iter().enumerate() {
        let row = &mut coeffs[b * k..(b + 1) * k];
        row[0] = s;
        rng(&mut row[1..])?;
    }
    let mut shares = Vec::with_capacity(n);
    for xi in 1..=n {
        let x = u8::try_from(xi).map_err(|_| ShamirError::Params { k, n })?;
        let mut y = Zeroizing::new(vec![0u8; len]);
        for b in 0..len {
            let row = &coeffs[b * k..(b + 1) * k];
            // Horner evaluation.
            let mut acc = 0u8;
            for &c in row.iter().rev() {
                acc = gf_mul(acc, x) ^ c;
            }
            y[b] = acc;
        }
        shares.push(Share { x, y });
    }
    Ok(shares)
}

/// Recombine the secret from at least `threshold` shares (Lagrange at 0).
///
/// # Errors
/// On fewer than two shares, duplicate or zero `x`, or unequal lengths.
pub fn combine(shares: &[Share]) -> Result<Secret, ShamirError> {
    if shares.len() < MIN_K {
        return Err(ShamirError::Malformed("need at least two shares"));
    }
    let len = shares[0].y.len();
    if len == 0 || shares.iter().any(|s| s.y.len() != len) {
        return Err(ShamirError::Malformed("share lengths differ or are empty"));
    }
    for (i, a) in shares.iter().enumerate() {
        if a.x == 0 {
            return Err(ShamirError::Malformed("share index zero"));
        }
        if shares[..i].iter().any(|b| b.x == a.x) {
            return Err(ShamirError::Malformed("duplicate share index"));
        }
    }
    // Lagrange basis at 0: l_i = prod_{j != i} x_j / (x_i ^ x_j).
    let mut basis = Vec::with_capacity(shares.len());
    for (i, si) in shares.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in shares.iter().enumerate() {
            if i != j {
                num = gf_mul(num, sj.x);
                den = gf_mul(den, si.x ^ sj.x);
            }
        }
        basis.push(gf_mul(num, gf_inv(den)));
    }
    let mut out = vec![0u8; len];
    for (b, o) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (s, &l) in shares.iter().zip(&basis) {
            acc ^= gf_mul(s.y[b], l);
        }
        *o = acc;
    }
    Ok(Secret::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS-197 worked example: {57} x {83} = {c1}; and the AES inverse pair.
    #[test]
    fn field_known_answers() {
        assert_eq!(gf_mul(0x57, 0x83), 0xc1);
        assert_eq!(gf_mul(0x53, 0xca), 0x01);
        assert_eq!(gf_inv(0x53), 0xca);
        assert_eq!(gf_inv(0), 0);
    }

    #[test]
    fn every_nonzero_element_has_an_inverse() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "a={a}");
        }
    }

    /// Fixed coefficients give fixed shares: secret 0x2a, k=2, coefficient 0x07:
    /// y(x) = 0x2a ^ (0x07 * x).
    #[test]
    fn known_answer_split() {
        let secret = Secret::new(vec![0x2a]);
        let mut rng = |buf: &mut [u8]| {
            buf.fill(0x07);
            Ok(())
        };
        let shares = split_with(&secret, 3, 2, &mut rng).unwrap();
        let got: Vec<(u8, u8)> = shares.iter().map(|s| (s.x, s.y[0])).collect();
        assert_eq!(
            got,
            vec![
                (1, 0x2a ^ gf_mul(7, 1)),
                (2, 0x2a ^ gf_mul(7, 2)),
                (3, 0x2a ^ gf_mul(7, 3))
            ]
        );
        assert_eq!(got[0], (1, 0x2d));
        assert_eq!(got[1], (2, 0x24));
        assert_eq!(got[2], (3, 0x23));
    }

    fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
        fn go(start: usize, n: usize, k: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
            if cur.len() == k {
                out.push(cur.clone());
                return;
            }
            for i in start..n {
                cur.push(i);
                go(i + 1, n, k, cur, out);
                cur.pop();
            }
        }
        let mut out = Vec::new();
        go(0, n, k, &mut Vec::new(), &mut out);
        out
    }

    #[test]
    fn every_threshold_subset_reconstructs_5_of_8() {
        let secret: Vec<u8> = (0..48u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let shares = split(&Secret::new(secret.clone()), 8, 5).unwrap();
        for idx in subsets(8, 5) {
            let pick: Vec<Share> = idx
                .iter()
                .map(|&i| Share {
                    x: shares[i].x,
                    y: shares[i].y.clone(),
                })
                .collect();
            assert_eq!(
                combine(&pick).unwrap().expose(),
                secret.as_slice(),
                "{idx:?}"
            );
        }
    }

    #[test]
    fn below_threshold_does_not_reconstruct() {
        let secret: Vec<u8> = (0..48u8).collect();
        let shares = split(&Secret::new(secret.clone()), 8, 5).unwrap();
        for idx in subsets(8, 4) {
            let pick: Vec<Share> = idx
                .iter()
                .map(|&i| Share {
                    x: shares[i].x,
                    y: shares[i].y.clone(),
                })
                .collect();
            assert_ne!(combine(&pick).unwrap().expose(), secret.as_slice());
        }
    }

    #[test]
    fn parameter_and_set_errors() {
        let s = Secret::new(vec![1, 2, 3]);
        #[cfg(not(feature = "one-card-test"))]
        assert_eq!(
            split(&s, 3, 1).unwrap_err(),
            ShamirError::Params { k: 1, n: 3 }
        );
        assert_eq!(
            split(&s, 2, 3).unwrap_err(),
            ShamirError::Params { k: 3, n: 2 }
        );
        assert_eq!(
            split(&s, 256, 3).unwrap_err(),
            ShamirError::Params { k: 3, n: 256 }
        );
        assert_eq!(
            split(&Secret::new(vec![]), 3, 2).unwrap_err(),
            ShamirError::EmptySecret
        );
        let shares = split(&s, 3, 2).unwrap();
        let dup = [
            Share {
                x: shares[0].x,
                y: shares[0].y.clone(),
            },
            Share {
                x: shares[0].x,
                y: shares[0].y.clone(),
            },
        ];
        assert!(matches!(combine(&dup), Err(ShamirError::Malformed(_))));
        #[cfg(not(feature = "one-card-test"))]
        assert!(matches!(combine(&dup[..1]), Err(ShamirError::Malformed(_))));
    }

    /// The test-only feature allows a threshold of one: the share is the secret.
    #[cfg(feature = "one-card-test")]
    #[test]
    fn a_threshold_of_one_round_trips() {
        let s = Secret::new(vec![4, 5, 6]);
        let shares = split(&s, 1, 1).unwrap();
        assert_eq!(combine(&shares).unwrap().expose(), s.expose());
    }

    #[test]
    fn share_debug_is_redacted() {
        let s = split(&Secret::new(vec![9, 9]), 2, 2).unwrap();
        assert!(format!("{:?}", s[0]).contains("redacted"));
    }
}
