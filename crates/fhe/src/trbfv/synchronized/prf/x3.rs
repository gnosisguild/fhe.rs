//! Interfold C6's ciphertext packing and grouped residue extraction.

use super::sponge_absorb_squeeze;
use crate::{Error, bfv::Ciphertext};
use ark_ff::{PrimeField, Zero};
use e3_safe::Field;
use fhe_math::zq::Modulus;
use zeroize::Zeroizing;

fn commit(payload: Vec<Field>) -> Result<Field, Error> {
    sponge_absorb_squeeze(b"CIPHERTEXT", Zeroizing::new(payload), 1)?
        .first()
        .copied()
        .ok_or_else(|| Error::malformed_shares(0, "empty ciphertext commitment".into()))
}

/// The caller has validated both components at level zero. C6 centers and reverses each
/// CRT row, packs with the largest centered modulus width, then hashes c0 and c1 in order.
pub(super) fn ciphertext_commitment(ciphertext: &Ciphertext) -> Result<Field, Error> {
    let moduli = ciphertext.params.moduli();
    let max_q = *moduli.iter().max().ok_or(fhe_math::Error::EmptyModuli)?;
    let centered_bits = u64::BITS - ((max_q - 1) / 2).leading_zeros();
    let nibble_bits = centered_bits.max(1).next_multiple_of(4);
    let base = 1u128 << nibble_bits;
    let radix = Field::from(base << 4);
    let group = (254 / (nibble_bits + 4)) as usize;
    let mut components = Vec::with_capacity(2);
    for poly in &ciphertext.c {
        let power = poly.clone().into_power_basis();
        let mut payload = Vec::new();
        for (row, &q) in power.coefficients().outer_iter().zip(moduli) {
            let row = row
                .as_slice()
                .ok_or(fhe_math::Error::NonContiguousCoefficients)?;
            for chunk in row.rchunks(group) {
                let mut carrier = Field::zero();
                for &r in chunk.iter().rev() {
                    let mut digit = base + u128::from(r);
                    if r > q / 2 {
                        digit -= u128::from(q);
                    }
                    carrier = carrier * radix + Field::from(digit);
                }
                for _ in chunk.len()..group {
                    carrier = carrier * radix + Field::from(base);
                }
                payload.push(carrier);
            }
        }
        components.push(commit(payload)?);
    }
    commit(components)
}

/// Emit the low base-q digits of the canonical scalar. Each long-division window
/// is below q * 2^64, so its Barrett quotient fits in the word it replaces.
pub(super) fn write_digits(field: &Field, modulus: &Modulus, digits: &mut [u64]) {
    let mut words = Zeroizing::new(field.into_bigint().0);
    for digit in digits {
        let mut remainder = 0u64;
        for word in words.iter_mut().rev() {
            let window = (u128::from(remainder) << 64) | u128::from(*word);
            let (quotient, next_remainder) = modulus.div_rem_u128(window);
            *word = quotient as u64;
            remainder = next_remainder;
        }
        *digit = remainder;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use crate::bfv::BfvParametersBuilder;
    use crate::trbfv::synchronized::prf::{PrfKey, SynchronizedPrf, context_digest, evaluate};
    use ark_ff::{BigInteger, MontFp};
    use fhe_math::rq::{Poly, PowerBasis};
    use ndarray::Array2;
    use num_bigint::BigUint;

    #[test]
    fn grouped_digits_match_integer_division() {
        for q in [65_537, 134_217_089, 576_460_752_317_792_257] {
            let modulus = Modulus::new(q).unwrap();
            let base = Field::from(q);
            for field in [
                Field::zero(),
                -Field::from(1u8),
                base,
                base * base,
                base * base * base - Field::from(1u8),
            ] {
                let mut expected = BigUint::from_bytes_le(&field.into_bigint().to_bytes_le());
                let mut digits = [0; 3];
                write_digits(&field, &modulus, &mut digits);
                for digit in digits {
                    assert_eq!(BigUint::from(digit), &expected % q);
                    expected /= q;
                }
            }
        }
    }

    #[test]
    fn nonzero_ciphertext_directed_vector() {
        // Independently evaluated at 9c17c24f. Includes centered extrema, row padding,
        // component order, non-repeated key bytes and ascending output coefficients.
        let params = BfvParametersBuilder::new()
            .set_degree(8)
            .set_plaintext_modulus(17)
            .set_moduli(&[65537, 114689])
            .build_arc()
            .unwrap();
        let ctx = params.context_at_level(0).unwrap();
        let ct = Ciphertext::new(
            (0..2)
                .map(|c| {
                    let mut poly = Poly::<PowerBasis>::zero(ctx);
                    poly.set_coefficients(Array2::from_shape_fn((2, 8), |(l, j)| {
                        let q = params.moduli()[l];
                        [0, q - 1, 1, q / 2, q / 2 + 1, 7, q - 7, 42][(j + l + 2 * c) % 8]
                    }));
                    poly.into_ntt()
                })
                .collect(),
            &params,
        )
        .unwrap();
        assert_eq!(
            ciphertext_commitment(&ct).unwrap(),
            MontFp!(
                "18546569054755658446841485984037561748919964134309646489129877091417643985796"
            )
        );
        let prf = SynchronizedPrf::CommitmentX3;
        let digest = context_digest(&[1, 3], &ct, prf).unwrap();
        assert_eq!(
            digest,
            [
                MontFp!(
                    "4858721235799855648944152426849359579901169267400737619000659963705729872181"
                ),
                MontFp!(
                    "10069874206644170649601044045711113646065909949444388318257170476062311148742"
                ),
            ]
        );
        let key = PrfKey(std::array::from_fn(|b| b as u8));
        let directed = evaluate(&key, &digest, &ct, prf).unwrap();
        assert_eq!(
            directed.coefficients(),
            ndarray::array![
                [19945, 64195, 34966, 18466, 25043, 49277, 30405, 64391],
                [91773, 73591, 33408, 50601, 21202, 12788, 70400, 47024],
            ]
        );
    }
}
