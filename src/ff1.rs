//! A Rust implementation of the FF1 algorithm, specified in
//! [NIST Special Publication 800-38G](http://dx.doi.org/10.6028/NIST.SP.800-38G).

use core::cmp;

use cipher::{
    Array, Block, BlockCipherEncrypt, BlockModeEncrypt, InnerIvInit, KeyInit, common::IvState,
};

#[cfg(test)]
use static_assertions::const_assert;

mod error;
pub use error::{InvalidRadix, NumeralStringError};

#[cfg(feature = "alloc")]
mod alloc;
#[cfg(feature = "alloc")]
pub use self::alloc::{BinaryNumeralString, FlexibleNumeralString};

#[cfg(test)]
mod proptests;

#[cfg(test)]
mod test_vectors;

/// The minimum allowed numeral string length for any radix.
const MIN_NS_LEN: u32 = 2;
/// The maximum allowed numeral string length for any radix.
const MAX_NS_LEN: usize = u32::MAX as usize;

/// The minimum allowed value of radix^minlen.
///
/// Defined in [NIST SP 800-38G Revision 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38Gr1-draft.pdf).
const MIN_NS_DOMAIN_SIZE: u64 = 1_000_000;

/// `minlen` such that `2^minlen >= MIN_NS_DOMAIN_SIZE`.
const MIN_RADIX_2_NS_LEN: u32 = 20;

#[cfg(test)]
const_assert!((1 << MIN_RADIX_2_NS_LEN) >= MIN_NS_DOMAIN_SIZE);

#[derive(Debug, PartialEq)]
enum Radix {
    /// A radix in [2..2^16]. It uses floating-point arithmetic.
    Any { radix: u32, min_len: u32 },
    /// A radix 2^i for i in [1..16]. It does not use floating-point arithmetic.
    PowerTwo {
        radix: u32,
        min_len: u32,
        log_radix: u8,
    },
}

impl Radix {
    fn from_u32(radix: u32) -> Result<Self, InvalidRadix> {
        // radix must be in range [2..=2^16]
        if !(2..=(1 << 16)).contains(&radix) {
            return Err(InvalidRadix(radix));
        }

        Ok(if radix.count_ones() == 1 {
            let log_radix = 31 - radix.leading_zeros();
            Radix::PowerTwo {
                radix,
                min_len: cmp::max(MIN_RADIX_2_NS_LEN.div_ceil(log_radix), MIN_NS_LEN),
                log_radix: u8::try_from(log_radix).unwrap(),
            }
        } else {
            // If radix is exactly 2^16 then the code below would overflow a u32.
            let radix_u64 = u64::from(radix);
            let mut min_len = 1u32;
            let mut domain = radix_u64;
            while domain < MIN_NS_DOMAIN_SIZE {
                domain *= radix_u64;
                min_len += 1;
            }
            Radix::Any { radix, min_len }
        })
    }

    fn check_ns_length(&self, ns_len: usize) -> Result<(), NumeralStringError> {
        let min_len = match *self {
            Radix::Any { min_len, .. } => min_len as usize,
            Radix::PowerTwo { min_len, .. } => min_len as usize,
        };
        let max_len = MAX_NS_LEN;

        if ns_len < min_len {
            Err(NumeralStringError::TooShort { ns_len, min_len })
        } else if ns_len > max_len {
            Err(NumeralStringError::TooLong { ns_len, max_len })
        } else {
            Ok(())
        }
    }

    /// Calculates b = ceil(ceil(v * log2(radix)) / 8).
    fn calculate_b(&self, v: usize) -> usize {
        use libm::{ceil, log2};
        match *self {
            Radix::Any { radix, .. } => ceil(v as f64 * log2(f64::from(radix)) / 8f64) as usize,
            Radix::PowerTwo { log_radix, .. } => ((v * log_radix as usize) + 7) / 8,
        }
    }

    fn to_u32(&self) -> u32 {
        match *self {
            Radix::Any { radix, .. } => radix,
            Radix::PowerTwo { radix, .. } => radix,
        }
    }
}

/// Type representing FF1 operations that can be performed on a sub-section of a
/// [`NumeralString`].
pub trait Operations: Sized {
    /// Type used for byte representations.
    type Bytes: AsRef<[u8]>;

    /// Returns the number of numerals in this numeral sub-string.
    fn numeral_count(&self) -> usize;

    /// Returns a `b`-byte big-endian representation of the number that is
    /// encoded in base `radix` by this numeral string. The numerals are
    /// valued in decreasing order of significance (big-endian order).
    /// This corresponds to $STR^{b}_{256}(NUM_{radix}(X))$ in the NIST spec.
    fn to_be_bytes(&self, radix: u32, b: usize) -> Self::Bytes;

    /// Computes `(self + other) mod radix^m`.
    fn add_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, m: usize) -> Self;

    /// Computes `(self - other) mod radix^m`.
    fn sub_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, m: usize) -> Self;
}

/// For a given base, a finite, ordered sequence of numerals for the base.
pub trait NumeralString: Sized {
    /// Type used for FF1 computations.
    ///
    /// This may be `Self`, or it may be a type that can operate more efficiently.
    type Ops: Operations;

    /// Returns whether this numeral string is valid for the base radix.
    fn is_valid(&self, radix: u32) -> bool;

    /// Returns the number of numerals in this numeral string.
    fn numeral_count(&self) -> usize;

    /// Splits this numeral string of length `n` into two sections of lengths
    /// `u = floor(n / 2)` and `v = n - u` that can be used for FF1 computations.
    fn split(&self) -> (Self::Ops, Self::Ops);

    /// Concatenates two strings used for FF1 computations into a single numeral string.
    fn concat(a: Self::Ops, b: Self::Ops) -> Self;

    #[doc(hidden)]
    fn transform_for_ff1<CIPH: BlockCipherEncrypt, const DECRYPT: bool>(
        &self,
        rounds: private::Transform<'_, CIPH, DECRYPT>,
    ) -> Self {
        rounds.run_owned(self)
    }
}

mod private {
    use super::Radix;

    pub struct Transform<'a, CIPH, const DECRYPT: bool> {
        pub(super) cipher: &'a CIPH,
        pub(super) radix: &'a Radix,
        pub(super) tweak: &'a [u8],
        pub(super) length: usize,
    }
}

struct Prf<'key, CIPH: BlockCipherEncrypt> {
    state: cbc::Encryptor<&'key CIPH>,
    // Contains the output when offset = 0, and partial input otherwise
    buf: [Block<CIPH>; 1],
    offset: usize,
}

impl<'key, CIPH: BlockCipherEncrypt> Prf<'key, CIPH> {
    fn fork(&self, ciph: &'key CIPH) -> Self {
        Self {
            state: cbc::Encryptor::inner_iv_init(ciph, &self.state.iv_state()),
            buf: self.buf.clone(),
            offset: self.offset,
        }
    }

    fn new(ciph: &'key CIPH) -> Self {
        Prf {
            state: cbc::Encryptor::inner_iv_init(ciph, &Array::from_fn(|_| 0)),
            buf: [Block::<CIPH>::from_fn(|_| 0)],
            offset: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.update_bytes::<false>(data);
    }

    fn update_zeros(&mut self, mut len: usize) {
        const ZEROS: [u8; 16] = [0; 16];
        while len >= ZEROS.len() {
            self.update(&ZEROS);
            len -= ZEROS.len();
        }
        self.update(&ZEROS[..len]);
    }

    fn update_bytes<const REVERSE: bool>(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let to_read = cmp::min(self.buf[0].len() - self.offset, data.len());
            let dst = &mut self.buf[0][self.offset..self.offset + to_read];
            if REVERSE {
                let (rest, chunk) = data.split_at(data.len() - to_read);
                if let Ok(block) = <[u8; 16]>::try_from(chunk) {
                    dst.copy_from_slice(&u128::from_le_bytes(block).to_be_bytes());
                } else {
                    for (dst, src) in dst.iter_mut().zip(chunk.iter().rev()) {
                        *dst = *src;
                    }
                }
                data = rest;
            } else {
                dst.copy_from_slice(&data[..to_read]);
                data = &data[to_read..];
            }
            self.offset += to_read;

            if self.offset == self.buf[0].len() {
                self.state.encrypt_blocks(&mut self.buf);
                self.offset = 0;
            }
        }
    }

    /// Returns the current PRF output.
    ///
    /// The caller MUST ensure that the PRF has processed an integer number of blocks.
    fn output(&self) -> &Block<CIPH> {
        assert_eq!(self.offset, 0);
        &self.buf[0]
    }
}

fn round_output_len(b: usize) -> usize {
    4 * b.div_ceil(4) + 4
}

fn generate_s<'a, CIPH: BlockCipherEncrypt>(
    ciph: &'a CIPH,
    r: &'a Block<CIPH>,
    d: usize,
) -> impl Iterator<Item = u8> + 'a {
    r.clone()
        .into_iter()
        .chain((1..d.div_ceil(16)).flat_map(move |j| round_block(ciph, r, j).into_iter()))
        .take(d)
}

fn round_block<CIPH: BlockCipherEncrypt>(
    ciph: &CIPH,
    r: &Block<CIPH>,
    index: usize,
) -> Block<CIPH> {
    let mut block = r.clone();
    for (byte, counter) in block.iter_mut().zip((index as u128).to_be_bytes()) {
        *byte ^= counter;
    }
    ciph.encrypt_block(&mut block);
    block
}

/// A struct for performing FF1 encryption and decryption operations.
pub struct FF1<CIPH> {
    ciph: CIPH,
    radix: Radix,
}

impl<CIPH: KeyInit> FF1<CIPH> {
    /// Creates a new FF1 object for the given key and radix.
    ///
    /// Returns an error if the given radix is not in [2..2^16].
    ///
    /// Panics if the key size does not match that expected by the cipher.
    pub fn new(key: &[u8], radix: u32) -> Result<Self, InvalidRadix> {
        let ciph = CIPH::new(key.try_into().expect("Invalid key length"));
        let radix = Radix::from_u32(radix)?;
        Ok(FF1 { ciph, radix })
    }
}

impl<CIPH: BlockCipherEncrypt + Clone> FF1<CIPH> {
    /// Encrypts the given numeral string.
    ///
    /// Returns an error if the numeral string is not in the required radix.
    pub fn encrypt<NS: NumeralString>(
        &self,
        tweak: &[u8],
        x: &NS,
    ) -> Result<NS, NumeralStringError> {
        self.transform::<_, false>(tweak, x)
    }

    /// Decrypts the given numeral string.
    ///
    /// Returns an error if the numeral string is not in the required radix.
    pub fn decrypt<NS: NumeralString>(
        &self,
        tweak: &[u8],
        x: &NS,
    ) -> Result<NS, NumeralStringError> {
        self.transform::<_, true>(tweak, x)
    }

    fn transform<NS: NumeralString, const DECRYPT: bool>(
        &self,
        tweak: &[u8],
        x: &NS,
    ) -> Result<NS, NumeralStringError> {
        if !x.is_valid(self.radix.to_u32()) {
            return Err(NumeralStringError::InvalidForRadix(self.radix.to_u32()));
        }
        let length = x.numeral_count();
        self.radix.check_ns_length(length)?;
        Ok(x.transform_for_ff1(private::Transform::<_, DECRYPT> {
            cipher: &self.ciph,
            radix: &self.radix,
            tweak,
            length,
        }))
    }
}

struct Round<'a, 'key, CIPH: BlockCipherEncrypt> {
    prf: &'a mut Prf<'key, CIPH>,
    width: usize,
    operand_len: usize,
    half_len: usize,
}

impl<'key, CIPH: BlockCipherEncrypt, const DECRYPT: bool> private::Transform<'key, CIPH, DECRYPT> {
    fn run_owned<NS: NumeralString>(&self, x: &NS) -> NS {
        let (a, b) = x.split();
        let lengths = [a.numeral_count(), b.numeral_count()];
        let radix = self.radix.to_u32();
        let (a, b) = self.run(a, b, lengths, |a, b, round| {
            round.prf.update(b.to_be_bytes(radix, round.width).as_ref());
            let s = generate_s(self.cipher, round.prf.output(), round.operand_len);
            if DECRYPT {
                a.sub_mod_exp(s, radix, round.half_len)
            } else {
                a.add_mod_exp(s, radix, round.half_len)
            }
        });
        NS::concat(a, b)
    }

    fn run<T>(
        &self,
        mut a: T,
        mut b: T,
        half_lengths: [usize; 2],
        mut step: impl FnMut(T, &T, Round<'_, 'key, CIPH>) -> T,
    ) -> (T, T) {
        let [u, v] = half_lengths;

        // 3. Let b = ceil(ceil(v * log2(radix)) / 8).
        let width = self.radix.calculate_b(v);

        // 4. Let d = 4 * ceil(b / 4) + 4.
        let operand_len = round_output_len(width);

        // 5. Let P = [1, 2, 1] || [radix] || [10] || [u mod 256] || [n] || [t].
        let mut p = [1, 2, 1, 0, 0, 0, 10, u as u8, 0, 0, 0, 0, 0, 0, 0, 0];
        p[3..6].copy_from_slice(&self.radix.to_u32().to_be_bytes()[1..]);
        p[8..12].copy_from_slice(&(self.length as u32).to_be_bytes());
        p[12..16].copy_from_slice(&(self.tweak.len() as u32).to_be_bytes());

        // The PRF prefix is shared by all ten rounds.
        let mut prefix = Prf::new(self.cipher);
        prefix.update(&p);
        prefix.update(self.tweak);
        prefix.update_zeros(15 - self.tweak.len().wrapping_add(width) % 16);

        // Decryption reverses the round order and uses the opposite half as input.
        if DECRYPT {
            core::mem::swap(&mut a, &mut b);
        }
        for i in 0..10u8 {
            let i = if DECRYPT { 9 - i } else { i };
            let mut prf = prefix.fork(self.cipher);
            prf.update(&[i]);
            let c = step(
                a,
                &b,
                Round {
                    prf: &mut prf,
                    width,
                    operand_len,
                    half_len: half_lengths[usize::from(i % 2)],
                },
            );
            a = b;
            b = c;
        }
        if DECRYPT {
            core::mem::swap(&mut a, &mut b);
        }
        (a, b)
    }
}

#[cfg(test)]
mod tests {
    use super::{InvalidRadix, MIN_NS_LEN, MIN_RADIX_2_NS_LEN, Radix};

    #[test]
    fn radix() {
        assert_eq!(Radix::from_u32(1), Err(InvalidRadix(1)));
        assert_eq!(
            Radix::from_u32(2),
            Ok(Radix::PowerTwo {
                radix: 2,
                min_len: MIN_RADIX_2_NS_LEN,
                log_radix: 1,
            })
        );
        assert_eq!(
            Radix::from_u32(3),
            Ok(Radix::Any {
                radix: 3,
                min_len: 13,
            })
        );
        assert_eq!(
            Radix::from_u32(4),
            Ok(Radix::PowerTwo {
                radix: 4,
                min_len: MIN_RADIX_2_NS_LEN / 2,
                log_radix: 2,
            })
        );
        assert_eq!(
            Radix::from_u32(5),
            Ok(Radix::Any {
                radix: 5,
                min_len: 9,
            })
        );
        assert_eq!(
            Radix::from_u32(6),
            Ok(Radix::Any {
                radix: 6,
                min_len: 8,
            })
        );
        assert_eq!(
            Radix::from_u32(7),
            Ok(Radix::Any {
                radix: 7,
                min_len: 8,
            })
        );
        assert_eq!(
            Radix::from_u32(8),
            Ok(Radix::PowerTwo {
                radix: 8,
                min_len: 7,
                log_radix: 3,
            })
        );
        assert_eq!(
            Radix::from_u32(10),
            Ok(Radix::Any {
                radix: 10,
                min_len: 6,
            })
        );
        assert_eq!(
            Radix::from_u32(32768),
            Ok(Radix::PowerTwo {
                radix: 32768,
                min_len: MIN_NS_LEN,
                log_radix: 15,
            })
        );
        assert_eq!(
            Radix::from_u32(65535),
            Ok(Radix::Any {
                radix: 65535,
                min_len: MIN_NS_LEN,
            })
        );
        assert_eq!(
            Radix::from_u32(65536),
            Ok(Radix::PowerTwo {
                radix: 65536,
                min_len: MIN_NS_LEN,
                log_radix: 16,
            })
        );
        assert_eq!(Radix::from_u32(65537), Err(InvalidRadix(65537)));
    }
}
