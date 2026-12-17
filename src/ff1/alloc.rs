//! FF1 NumeralString implementations that require a global allocator.

use core::iter;

use alloc::{vec, vec::Vec};

use cipher::BlockCipherEncrypt;
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{Pow, ToPrimitive, identities::Zero};

use super::{NumeralString, Operations, private::Transform, round_block, round_output_len};

const INLINE_OPERAND_BYTES: usize = 32;

/// Extension trait adding FF1-relevant methods to `BigUint`.
trait Numeral {
    /// Type used for byte representations.
    type Bytes: AsRef<[u8]>;

    /// Returns the integer interpreted from the given bytes in big-endian order.
    fn from_bytes(s: impl Iterator<Item = u8>) -> Self;

    /// Returns the big-endian byte representation of this integer.
    fn to_bytes(&self, b: usize) -> Self::Bytes;

    /// Computes `(self + other) mod radix^m`.
    fn add_mod_exp(self, other: Self, radix: u32, m: usize) -> Self;

    /// Computes `(self - other) mod radix^m`.
    fn sub_mod_exp(self, other: Self, radix: u32, m: usize) -> Self;
}

impl Numeral for BigUint {
    type Bytes = Vec<u8>;

    fn from_bytes(s: impl Iterator<Item = u8>) -> Self {
        BigUint::from_bytes_be(&s.collect::<Vec<_>>())
    }

    fn to_bytes(&self, b: usize) -> Vec<u8> {
        if self.is_zero() {
            // Because self.to_bytes_be() returns vec![0u8] for zero, instead of vec![], we would
            // end up with a subtraction overflow on empty input (since (b - bytes.len()) < 0 or
            // (0 - 1) < 0). This optimization side-steps that special case.
            vec![0; b]
        } else {
            let mut bytes = self.to_bytes_le();
            let padding = b - bytes.len();
            bytes.reserve_exact(padding);
            bytes.extend(iter::repeat(0).take(padding));
            bytes.reverse();
            bytes
        }
    }

    fn add_mod_exp(self, other: Self, radix: u32, m: usize) -> Self {
        (self + other) % BigUint::from(radix).pow(m)
    }

    fn sub_mod_exp(self, other: Self, radix: u32, m: usize) -> Self {
        let modulus = BigInt::from(radix).pow(m);
        let mut c = (BigInt::from(self) - BigInt::from(other)) % &modulus;
        if c.sign() == Sign::Minus {
            // use ((x % m) + m) % m to ensure it is in range
            c += &modulus;
            c %= modulus;
        }
        c.to_biguint().unwrap()
    }
}

/// A numeral string that supports radixes in [2..2^16).
#[cfg_attr(test, derive(Debug))]
pub struct FlexibleNumeralString(Vec<u16>);

impl From<Vec<u16>> for FlexibleNumeralString {
    fn from(v: Vec<u16>) -> Self {
        FlexibleNumeralString(v)
    }
}

impl From<FlexibleNumeralString> for Vec<u16> {
    fn from(fns: FlexibleNumeralString) -> Self {
        fns.0
    }
}

impl NumeralString for FlexibleNumeralString {
    type Ops = Self;

    fn is_valid(&self, radix: u32) -> bool {
        self.0.iter().all(|n| u32::from(*n) < radix)
    }

    fn numeral_count(&self) -> usize {
        self.0.len()
    }

    fn split(&self) -> (Self, Self) {
        let mut front = self.0.clone();
        let back = front.split_off(self.0.len() / 2);
        (FlexibleNumeralString(front), FlexibleNumeralString(back))
    }

    fn concat(mut a: Self, mut b: Self) -> Self {
        a.0.append(&mut b.0);
        a
    }
}

impl Operations for FlexibleNumeralString {
    type Bytes = Vec<u8>;

    fn numeral_count(&self) -> usize {
        self.0.len()
    }

    fn to_be_bytes(&self, radix: u32, b: usize) -> Self::Bytes {
        self.num_radix(radix).to_bytes(b)
    }

    fn add_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, m: usize) -> Self {
        let other = BigUint::from_bytes(other);
        let c = self.num_radix(radix).add_mod_exp(other, radix, m);
        Self::str_radix(c, radix, m)
    }

    fn sub_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, m: usize) -> Self {
        let other = BigUint::from_bytes(other);
        let c = self.num_radix(radix).sub_mod_exp(other, radix, m);
        Self::str_radix(c, radix, m)
    }
}

impl FlexibleNumeralString {
    fn num_radix(&self, radix: u32) -> BigUint {
        let mut res = BigUint::zero();
        for i in &self.0 {
            res *= radix;
            res += BigUint::from(*i);
        }
        res
    }

    fn str_radix(mut x: BigUint, radix: u32, m: usize) -> Self {
        let mut res = vec![0; m];
        for i in 0..m {
            res[m - 1 - i] = (&x % radix).to_u16().unwrap();
            x /= radix;
        }
        FlexibleNumeralString(res)
    }
}

/// A numeral string with radix 2.
#[cfg_attr(test, derive(Debug))]
pub struct BinaryNumeralString {
    data: Vec<u8>,
    num_bits: usize,
}

impl BinaryNumeralString {
    /// Creates a BinaryNumeralString from a byte slice, with each byte
    /// interpreted in little-endian bit order.
    ///
    /// Panics if its length in bits exceeds `usize::MAX`.
    pub fn from_bytes_le(s: &[u8]) -> Self {
        let num_bits = s.len().checked_mul(8).expect("bit length overflow");
        Self {
            data: s.to_vec(),
            num_bits,
        }
    }

    /// Creates a numeral string from exactly `num_bits` packed bits in little-endian bit order.
    ///
    /// Returns `None` unless `s` has exactly `num_bits.div_ceil(8)` bytes. Unused high bits
    /// in the final byte are ignored.
    pub fn from_bits_le(s: &[u8], num_bits: usize) -> Option<Self> {
        if s.len() != num_bits.div_ceil(8) {
            return None;
        }

        let mut data = s.to_vec();
        let tail = num_bits % 8;
        if tail != 0 {
            data[s.len() - 1] &= u8::MAX >> (8 - tail);
        }
        Some(Self { data, num_bits })
    }

    /// Returns the number of bits in the numeral string.
    pub fn bit_len(&self) -> usize {
        self.num_bits
    }

    /// Returns a Vec, with each byte written from the BinaryNumeralString
    /// in little-endian bit order. Unused high bits in the final byte are zero.
    /// Use [`Self::bit_len`] to retain the exact length alongside the bytes.
    pub fn to_bytes_le(&self) -> Vec<u8> {
        self.data.to_vec()
    }
}

impl NumeralString for BinaryNumeralString {
    type Ops = BinaryOps;

    fn is_valid(&self, radix: u32) -> bool {
        // This struct is valid for radix 2 by construction.
        radix == 2
    }

    fn numeral_count(&self) -> usize {
        self.bit_len()
    }

    fn transform_for_ff1<CIPH: BlockCipherEncrypt, const DECRYPT: bool>(
        &self,
        rounds: Transform<'_, CIPH, DECRYPT>,
    ) -> Self {
        if CIPH::block_size() != 16 {
            return rounds.run_owned(self);
        }

        let num_bits = self.num_bits;
        let u = num_bits / 2;
        let v = num_bits - u;
        let a_len = u.div_ceil(8);
        let b_len = v.div_ceil(8);
        let operand_len = round_output_len(b_len);
        let mut inline = [0; INLINE_OPERAND_BYTES];
        let extra = if operand_len > inline.len() {
            operand_len
        } else {
            0
        };

        // The two halves and large round operands share the allocation returned as the result.
        let mut data = Vec::with_capacity(a_len + b_len + extra);
        BinaryOps::extend_substring(&mut data, &self.data, 0, u);
        BinaryOps::extend_substring(&mut data, &self.data, u, num_bits);
        data.resize(a_len + b_len + extra, 0);
        let (halves, extra) = data.split_at_mut(a_len + b_len);
        let (a, b) = halves.split_at_mut(a_len);
        let operand = if extra.is_empty() {
            &mut inline[..operand_len]
        } else {
            extra
        };

        rounds.run(a, b, [u, v], |a, b, round| {
            round.prf.update_zeros(round.width - b.len());
            round.prf.update_bytes::<true>(b);
            let r = round.prf.output();
            let operand = if operand.len() <= 16 {
                &r[..operand.len()]
            } else {
                let (first, rest) = operand.split_at_mut(16);
                first.copy_from_slice(r);
                for (index, dst) in rest.chunks_mut(16).enumerate() {
                    let block = round_block(rounds.cipher, r, index + 1);
                    dst.copy_from_slice(&block[..dst.len()]);
                }
                &*operand
            };
            BinaryOps::add_sub_bytes::<DECRYPT>(a, operand);
            BinaryOps::mask_tail(a, round.half_len);
            a
        });
        // After ten rounds the halves are back in their original slots.
        Self::join_halves(&mut data, u, num_bits);
        Self { data, num_bits }
    }

    fn split(&self) -> (Self::Ops, Self::Ops) {
        let u = self.num_bits / 2;
        (
            BinaryOps::from_substring(&self.data, 0, u),
            BinaryOps::from_substring(&self.data, u, self.num_bits),
        )
    }

    fn concat(a: Self::Ops, b: Self::Ops) -> Self {
        let num_bits = a
            .num_bits
            .checked_add(b.num_bits)
            .expect("bit length overflow");
        let mut data = a.data;
        data.reserve_exact(b.data.len());
        data.extend(b.data);
        Self::join_halves(&mut data, a.num_bits, num_bits);
        Self { data, num_bits }
    }
}

impl BinaryNumeralString {
    fn join_halves(data: &mut Vec<u8>, left_bits: usize, num_bits: usize) {
        let right_bits = num_bits - left_bits;
        let left_len = left_bits.div_ceil(8);
        let len = left_len + right_bits.div_ceil(8);
        let (left, right) = data[..len].split_at_mut(left_len);
        Self::reverse_half(left, left_bits);
        Self::reverse_half(right, right_bits);
        let offset = left_bits % 8;
        if offset != 0 {
            let mut carry = data[left_len - 1];
            for i in left_len..len {
                let byte = data[i];
                data[i - 1] = carry | (byte << offset);
                carry = byte >> (8 - offset);
            }
            data[len - 1] = carry;
        }
        data.truncate(num_bits.div_ceil(8));
    }

    fn reverse_half(data: &mut [u8], num_bits: usize) {
        data.reverse();
        let padding = (8 - num_bits % 8) % 8;
        if padding == 0 {
            data.iter_mut().for_each(|byte| *byte = byte.reverse_bits());
        } else {
            let mut carry = 0;
            for byte in data.iter_mut().rev() {
                let bits = byte.reverse_bits();
                *byte = (bits >> padding) | carry;
                carry = bits << (8 - padding);
            }
        }
    }
}

pub struct BinaryOps {
    /// The numeral string sub-section.
    ///
    /// Packed numeric value in little-endian byte order, least significant byte first.
    data: Vec<u8>,
    num_bits: usize,
}

impl Operations for BinaryOps {
    type Bytes = Vec<u8>;

    fn numeral_count(&self) -> usize {
        self.num_bits
    }

    fn to_be_bytes(&self, radix: u32, b: usize) -> Self::Bytes {
        assert_eq!(radix, 2);
        let (data, excess) = self.data.split_at(self.data.len().min(b));
        assert!(excess.iter().all(|&byte| byte == 0));
        let mut bytes = Vec::with_capacity(b);
        bytes.resize(b - data.len(), 0);
        bytes.extend(data.iter().rev().copied());
        bytes
    }

    fn add_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, m: usize) -> Self {
        self.add_sub::<false>(other, radix, m)
    }

    fn sub_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, m: usize) -> Self {
        self.add_sub::<true>(other, radix, m)
    }
}

impl BinaryOps {
    fn from_substring(data: &[u8], start: usize, end: usize) -> Self {
        let num_bits = end - start;
        let mut bytes = Vec::with_capacity(num_bits.div_ceil(8));
        Self::extend_substring(&mut bytes, data, start, end);
        Self {
            data: bytes,
            num_bits,
        }
    }

    fn extend_substring(bytes: &mut Vec<u8>, data: &[u8], start: usize, end: usize) {
        let num_bits = end - start;
        // Read from the least significant numerals at the end of the substring.
        let last = end / 8;
        let first = last - num_bits / 8;
        let offset = end % 8;
        if offset == 0 {
            bytes.extend(
                data[first..last]
                    .iter()
                    .rev()
                    .map(|byte| byte.reverse_bits()),
            );
        } else {
            bytes.extend(
                data[first..=last]
                    .windows(2)
                    .rev()
                    .map(|pair| ((pair[0] >> offset) | (pair[1] << (8 - offset))).reverse_bits()),
            );
        }
        let tail = num_bits % 8;
        if tail != 0 {
            let index = start / 8;
            let window =
                u16::from_le_bytes([data[index], data.get(index + 1).copied().unwrap_or(0)]);
            let byte = (window >> (start % 8)) as u8;
            bytes.push(byte.reverse_bits() >> (8 - tail));
        }
    }

    fn add_sub<const SUBTRACT: bool>(
        mut self,
        other: impl Iterator<Item = u8>,
        radix: u32,
        m: usize,
    ) -> Self {
        assert_eq!(radix, 2);
        assert_eq!(self.num_bits, m);

        // The operand arrives most significant byte first. Buffer short operands on the stack
        // so the arithmetic can run from the least significant byte in place.
        let mut inline = [0; INLINE_OPERAND_BYTES];
        let mut other = other.fuse();
        let mut len = 0;
        for (dst, src) in inline.iter_mut().zip(other.by_ref()) {
            *dst = src;
            len += 1;
        }
        if let Some(next) = other.next() {
            // Reuse capacity when operating on an owned half.
            let data_len = self.data.len();
            let remaining = other.size_hint().1.unwrap_or(0).min(data_len);
            self.data.reserve(inline.len() + 1 + remaining);
            self.data.extend_from_slice(&inline);
            self.data.push(next);
            self.data.extend(other);
            let (data, operand) = self.data.split_at_mut(data_len);
            Self::add_sub_bytes::<SUBTRACT>(data, operand);
            self.data.truncate(data_len);
        } else {
            Self::add_sub_bytes::<SUBTRACT>(&mut self.data, &inline[..len]);
        }

        Self::mask_tail(&mut self.data, m);
        self
    }

    fn mask_tail(data: &mut [u8], m: usize) {
        // Discarding bits above m gives the result modulo 2^m, including after a borrow.
        let tail = m % 8;
        if tail != 0 {
            data[m / 8] &= u8::MAX >> (8 - tail);
        }
    }

    fn add_sub_bytes<const SUBTRACT: bool>(data: &mut [u8], operand: &[u8]) {
        let word_bytes = data.len().min(operand.len()) / 8 * 8;
        let (words, tail) = data.split_at_mut(word_bytes);
        let (high, low) = operand.split_at(operand.len() - word_bytes);
        let mut carry = 0u16;
        for (dst, src) in words.chunks_exact_mut(8).zip(low.rchunks_exact(8)) {
            let lhs = u128::from(u64::from_le_bytes(dst.try_into().unwrap()));
            let rhs = u128::from(u64::from_be_bytes(src.try_into().unwrap())) + u128::from(carry);
            let value = if SUBTRACT {
                lhs.wrapping_sub(rhs)
            } else {
                lhs + rhs
            };
            dst.copy_from_slice(&(value as u64).to_le_bytes());
            carry = ((value >> 64) & 1) as u16;
        }
        let rhs = high.iter().rev().copied().chain(iter::repeat(0));
        for (dst, src) in tail.iter_mut().zip(rhs) {
            let rhs = u16::from(src) + carry;
            let value = if SUBTRACT {
                u16::from(*dst).wrapping_sub(rhs)
            } else {
                u16::from(*dst) + rhs
            };
            *dst = value as u8;
            carry = (value >> 8) & 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use aes::{Aes128, Aes192, Aes256};

    use super::{BigUint, BinaryNumeralString, BinaryOps, FlexibleNumeralString, Numeral};
    use crate::ff1::{
        FF1, NumeralString, NumeralStringError, Operations,
        test_vectors::{self, AesType},
    };

    #[test]
    fn ns_is_valid() {
        let radix = 10;
        let ns = FlexibleNumeralString::from(vec![0, 5, 9]);
        assert!(ns.is_valid(radix));

        let ns = FlexibleNumeralString::from(vec![0, 5, 10]);
        assert!(!ns.is_valid(radix));
    }

    #[test]
    fn radix_2_length_limits() {
        let ff = FF1::<Aes128>::new(&[0; 16], 2).unwrap();

        assert_eq!(
            ff.encrypt(&[], &BinaryNumeralString::from_bytes_le(&[]))
                .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 0,
                min_len: 20,
            },
        );
        assert_eq!(
            ff.encrypt(&[], &BinaryNumeralString::from_bytes_le(&[0]))
                .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 8,
                min_len: 20,
            },
        );
        assert_eq!(
            ff.encrypt(&[], &BinaryNumeralString::from_bytes_le(&[0; 2]))
                .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 16,
                min_len: 20,
            },
        );
        assert_eq!(
            ff.encrypt(
                &[],
                &BinaryNumeralString::from_bits_le(&[0; 3], 19).unwrap()
            )
            .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 19,
                min_len: 20
            },
        );
        assert!(
            ff.encrypt(&[], &BinaryNumeralString::from_bytes_le(&[0; 3]))
                .is_ok()
        );
    }

    #[test]
    fn radix_10_length_limits() {
        let ff = FF1::<Aes128>::new(&[0; 16], 10).unwrap();

        assert_eq!(
            ff.encrypt(&[], &FlexibleNumeralString::from(vec![]))
                .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 0,
                min_len: 6,
            },
        );
        assert_eq!(
            ff.encrypt(&[], &FlexibleNumeralString::from(vec![0]))
                .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 1,
                min_len: 6,
            },
        );
        assert_eq!(
            ff.encrypt(&[], &FlexibleNumeralString::from(vec![0; 2]))
                .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 2,
                min_len: 6,
            },
        );
        assert_eq!(
            ff.encrypt(&[], &FlexibleNumeralString::from(vec![0; 5]))
                .unwrap_err(),
            NumeralStringError::TooShort {
                ns_len: 5,
                min_len: 6,
            },
        );
        assert!(
            ff.encrypt(&[], &FlexibleNumeralString::from(vec![0; 6]))
                .is_ok()
        );
    }

    #[test]
    fn flexible_split_round_trip() {
        for tv in test_vectors::get() {
            {
                let pt = FlexibleNumeralString::from(tv.pt.clone());
                let (a, b) = pt.split();
                assert_eq!(FlexibleNumeralString::concat(a, b).0, tv.pt);
            }

            {
                let ct = FlexibleNumeralString::from(tv.ct.clone());
                let (a, b) = ct.split();
                assert_eq!(FlexibleNumeralString::concat(a, b).0, tv.ct);
            }
        }
    }

    #[test]
    fn flexible() {
        for tv in test_vectors::get() {
            let (ct, pt) = match tv.aes {
                AesType::AES128 => {
                    let ff = FF1::<Aes128>::new(&tv.key, tv.radix).unwrap();
                    (
                        ff.encrypt(&tv.tweak, &FlexibleNumeralString::from(tv.pt.clone())),
                        ff.decrypt(&tv.tweak, &FlexibleNumeralString::from(tv.ct.clone())),
                    )
                }
                AesType::AES192 => {
                    let ff = FF1::<Aes192>::new(&tv.key, tv.radix).unwrap();
                    (
                        ff.encrypt(&tv.tweak, &FlexibleNumeralString::from(tv.pt.clone())),
                        ff.decrypt(&tv.tweak, &FlexibleNumeralString::from(tv.ct.clone())),
                    )
                }
                AesType::AES256 => {
                    let ff = FF1::<Aes256>::new(&tv.key, tv.radix).unwrap();
                    (
                        ff.encrypt(&tv.tweak, &FlexibleNumeralString::from(tv.pt.clone())),
                        ff.decrypt(&tv.tweak, &FlexibleNumeralString::from(tv.ct.clone())),
                    )
                }
            };
            assert_eq!(Vec::from(ct.unwrap()), tv.ct);
            assert_eq!(Vec::from(pt.unwrap()), tv.pt);
        }
    }

    #[test]
    fn binary_split_round_trip() {
        for tv in test_vectors::get().filter(|tv| tv.binary.is_some()) {
            let tvb = tv.binary.unwrap();

            {
                let pt = BinaryNumeralString::from_bytes_le(&tvb.pt);
                let (a, b) = pt.split();
                assert_eq!(BinaryNumeralString::concat(a, b).to_bytes_le(), tvb.pt);
            }

            {
                let ct = BinaryNumeralString::from_bytes_le(&tvb.ct);
                let (a, b) = ct.split();
                assert_eq!(BinaryNumeralString::concat(a, b).to_bytes_le(), tvb.ct);
            }
        }
    }

    #[test]
    fn binary_packed_bit_lengths() {
        assert!(BinaryNumeralString::from_bits_le(&[0], 9).is_none());
        assert!(BinaryNumeralString::from_bits_le(&[0; 2], 8).is_none());

        let bytes = [0x9d, 0xee, 0xc3, 0xfa];
        for n in 0_usize..=32 {
            let pt = BinaryNumeralString::from_bits_le(&bytes[..n.div_ceil(8)], n).unwrap();
            let mask = ((1_u64 << n) - 1) as u32;
            let expected = (u32::from_le_bytes(bytes) & mask).to_le_bytes();
            assert_eq!(pt.to_bytes_le(), expected[..n.div_ceil(8)]);
            let (a, b) = pt.split();
            assert_eq!(a.num_bits, n / 2);
            assert_eq!(b.num_bits, n - n / 2);
            let joined = BinaryNumeralString::concat(a, b);
            assert_eq!(joined.bit_len(), n);
            assert_eq!(joined.to_bytes_le(), pt.to_bytes_le());
        }

        let ops = BinaryOps {
            data: vec![0x42, 0],
            num_bits: 10,
        };
        assert_eq!(ops.to_be_bytes(2, 1), [0x42]);
        assert_eq!(ops.to_be_bytes(2, 3), [0, 0, 0x42]);
    }

    #[test]
    fn binary_partial_bytes_match_flexible_ff1() {
        let ff = FF1::<Aes128>::new(&[0x42; 16], 2).unwrap();
        let bytes = [0x9d, 0xee, 0xc3, 0xfa, 0x17].repeat(21);
        for n in (20_usize..=35).chain(440..=455).chain(799..=801) {
            let pt = BinaryNumeralString::from_bits_le(&bytes[..n.div_ceil(8)], n).unwrap();
            let digits = (0..n).map(|i| u16::from((bytes[i / 8] >> (i % 8)) & 1));
            let flexible = FlexibleNumeralString::from(digits.collect::<Vec<_>>());
            let expected = Vec::from(ff.encrypt(b"tweak", &flexible).unwrap());
            let ct = ff.encrypt(b"tweak", &pt).unwrap();
            assert_eq!(ct.bit_len(), n);
            let packed = ct.to_bytes_le();
            let mut expected_bytes = vec![0; n.div_ceil(8)];
            for (i, bit) in expected.into_iter().enumerate() {
                expected_bytes[i / 8] |= (bit as u8) << (i % 8);
            }
            assert_eq!(packed, expected_bytes, "{n} bits");
            let decoded = ff.decrypt(b"tweak", &ct).unwrap();
            assert_eq!(decoded.bit_len(), n);
            assert_eq!(decoded.to_bytes_le(), pt.to_bytes_le());
        }
    }

    #[test]
    fn binary_round_arithmetic_matches_biguint() {
        let packed = [0x93; 65];
        let operand = [0xa7; 80];
        for width in [1_usize, 7, 8, 9, 255, 256, 257, 513] {
            for len in [0, 1, 7, 32, 33, 64, 80] {
                let ops = || BinaryOps::from_substring(&packed, 0, width);
                let x = || BigUint::from_bytes_le(&ops().data);
                let y = || BigUint::from_bytes_be(&operand[..len]);
                let bytes = || operand[..len].iter().copied();
                let sum = ops().add_mod_exp(bytes(), 2, width);
                let difference = ops().sub_mod_exp(bytes(), 2, width);
                assert_eq!(
                    BigUint::from_bytes_le(&sum.data),
                    x().add_mod_exp(y(), 2, width)
                );
                assert_eq!(
                    BigUint::from_bytes_le(&difference.data),
                    x().sub_mod_exp(y(), 2, width)
                );
            }
        }
    }

    #[test]
    fn binary_concat_unequal_halves() {
        let front = 0x2781a_u64;
        let back = 0x1acd5_u64;
        for u in 0_usize..=18 {
            for v in 0_usize..=18 {
                let a = BinaryOps::from_substring(&front.to_le_bytes(), 0, u);
                let b = BinaryOps::from_substring(&back.to_le_bytes(), 0, v);
                let expected = (front & ((1 << u) - 1)) | ((back & ((1 << v) - 1)) << u);
                let joined = BinaryNumeralString::concat(a, b);
                assert_eq!(joined.bit_len(), u + v);
                assert_eq!(
                    joined.to_bytes_le(),
                    expected.to_le_bytes()[..(u + v).div_ceil(8)]
                );
            }
        }
    }

    #[test]
    fn binary() {
        for tv in test_vectors::get().filter(|tv| tv.binary.is_some()) {
            assert_eq!(tv.aes, AesType::AES256);
            let tvb = tv.binary.unwrap();

            let (bct, bpt) = {
                let ff = FF1::<Aes256>::new(&tv.key, tv.radix).unwrap();
                (
                    ff.encrypt(&tv.tweak, &BinaryNumeralString::from_bytes_le(&tvb.pt))
                        .unwrap(),
                    ff.decrypt(&tv.tweak, &BinaryNumeralString::from_bytes_le(&tvb.ct))
                        .unwrap(),
                )
            };
            assert_eq!(bpt.to_bytes_le(), tvb.pt);
            assert_eq!(bct.to_bytes_le(), tvb.ct);
            assert_eq!(bpt.bit_len(), tvb.pt.len() * 8);
            assert_eq!(bct.bit_len(), tvb.ct.len() * 8);
        }
    }
}
