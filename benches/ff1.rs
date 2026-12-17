use aes::Aes256;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use criterion_cycles_per_byte::CyclesPerByte;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type Criterion_ = Criterion<CyclesPerByte>;

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
type Criterion_ = Criterion;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn setup_criterion() -> Criterion_ {
    Criterion::default().with_measurement(CyclesPerByte)
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn setup_criterion() -> Criterion_ {
    Criterion::default()
}

#[cfg(unix)]
use pprof::criterion::{Output, PProfProfiler};

fn ff1_binary_benchmark(c: &mut Criterion_) {
    let bytes = vec![7; 1000];

    let fpe_ff = fpe::ff1::FF1::<Aes256>::new(&[0; 32], 2).unwrap();
    let mut fpe_group = c.benchmark_group("fpe");

    let bit_len = 20;
    let packed = fpe::ff1::BinaryNumeralString::from_bits_le(&bytes[..3], bit_len).unwrap();
    let digits: Vec<_> = (0..bit_len)
        .map(|i| u16::from((bytes[i / 8] >> (i % 8)) & 1))
        .collect();
    let flexible = fpe::ff1::FlexibleNumeralString::from(digits);
    fpe_group.bench_function(BenchmarkId::new("packed_bits", bit_len), |b| {
        b.iter(|| fpe_ff.encrypt(&[], std::hint::black_box(&packed)).unwrap());
    });
    fpe_group.bench_function(BenchmarkId::new("flexible_bits", bit_len), |b| {
        b.iter(|| {
            fpe_ff
                .encrypt(&[], std::hint::black_box(&flexible))
                .unwrap()
        });
    });

    for size in [10, 100, 1000].iter() {
        fpe_group.throughput(Throughput::Bytes(*size as u64));
        fpe_group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, &size| {
            b.iter(|| {
                fpe_ff.encrypt(
                    &[],
                    &fpe::ff1::BinaryNumeralString::from_bytes_le(&bytes[..size]),
                )
            });
        });
    }
    fpe_group.finish();

    /*
    let mut binary_ff1_group = c.benchmark_group("binary-ff1");
    for size in [10, 100, 1000].iter() {
        use aes_old::{block_cipher_trait::BlockCipher, Aes256};

        let mut buf = bytes[..*size].to_vec();

        let cipher = Aes256::new([0; 32][..].into());
        let mut scratch = vec![0; size + 1];
        let mut binary_ff1_ff =
            binary_ff1::BinaryFF1::new(&cipher, *size, &[], &mut scratch).unwrap();

        binary_ff1_group.throughput(Throughput::Bytes(*size as u64));
        binary_ff1_group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, _| {
            b.iter(|| binary_ff1_ff.encrypt(&mut buf));
        });
    }
    binary_ff1_group.finish();
    */
}

fn ff1_decimal_benchmark(c: &mut Criterion_) {
    let fpe_ff = fpe::ff1::FF1::<Aes256>::new(&[0; 32], 10).unwrap();
    let mut fpe_group = c.benchmark_group("fpe_radix_10");
    for size in [6, 8, 10] {
        let modulus = 10u64.pow(size as u32);
        // Cycle through a fixed set of tokens at each width, including leading zeros.
        let tokens: Vec<_> = (0..16u64)
            .map(|i| {
                let mut value = i.wrapping_mul(11_400_714_819_323_198_485) % modulus;
                let mut digits = vec![0; size];
                for digit in digits.iter_mut().rev() {
                    *digit = (value % 10) as u16;
                    value /= 10;
                }
                fpe::ff1::FlexibleNumeralString::from(digits)
            })
            .collect();

        fpe_group.bench_function(BenchmarkId::new("encrypt", size), |b| {
            let mut tokens = tokens.iter().cycle();
            b.iter(|| {
                let pt = std::hint::black_box(tokens.next().unwrap());
                fpe_ff.encrypt(&[], pt).unwrap()
            });
        });
        fpe_group.bench_function(BenchmarkId::new("round_trip", size), |b| {
            let mut tokens = tokens.iter().cycle();
            b.iter(|| {
                let pt = std::hint::black_box(tokens.next().unwrap());
                let ct = fpe_ff.encrypt(&[], pt).unwrap();
                fpe_ff.decrypt(&[], &ct).unwrap()
            });
        });
    }
    fpe_group.finish();
}

#[cfg(unix)]
criterion_group!(
    name = benches;
    config = setup_criterion()
        .with_profiler(PProfProfiler::new(100, Output::Flamegraph(None)));
    targets = ff1_binary_benchmark, ff1_decimal_benchmark
);
#[cfg(not(unix))]
criterion_group!(
    name = benches;
    config = setup_criterion();
    targets = ff1_binary_benchmark, ff1_decimal_benchmark
);
criterion_main!(benches);
