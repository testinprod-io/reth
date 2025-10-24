use alloy_primitives::Address;
use reth_evm::precompiles::{DynPrecompile, Precompile, PrecompileInput};
use revm::precompile::{PrecompileId, PrecompileResult};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Aggregates total elapsed time per precompile (by address) during a single block execution.
#[derive(Clone, Default)]
pub struct PrecompileTimingAggregator(
    Arc<Mutex<(HashMap<Address, u128>, HashMap<Address, PrecompileId>)>>,
);

impl PrecompileTimingAggregator {
    /// Records elapsed time for the given precompile address and id.
    pub fn record(&self, address: Address, id: PrecompileId, elapsed: Duration) {
        let nanos = elapsed.as_nanos();
        let mut guard = self.0.lock().expect("precompile timing mutex poisoned");
        let (ref mut times, ref mut ids) = *guard;
        *times.entry(address).or_insert(0) += nanos;
        ids.entry(address).or_insert(id);
    }

    /// Returns a snapshot of the aggregated timings in nanoseconds keyed by address.
    pub fn snapshot(&self) -> (HashMap<Address, u128>, HashMap<Address, PrecompileId>) {
        self.0.lock().expect("precompile timing mutex poisoned").clone()
    }

    /// Formats the current snapshot as a compact string sorted by descending time.
    pub fn format_summary(&self) -> String {
        let (times, ids) = self.snapshot();
        let mut entries: Vec<(Address, u128)> = times.into_iter().collect();
        // Sort by descending elapsed nanos
        entries.sort_by(|a, b| b.1.cmp(&a.1));

        let mut parts = Vec::with_capacity(entries.len());
        for (address, nanos) in entries {
            // convert to milliseconds with 3 decimals
            let ms = nanos as f64 / 1_000_000.0;
            let label = ids
                .get(&address)
                .map(|id| precompile_label_for(address, id))
                .unwrap_or_else(|| format!("0x{address:02x}"));
            parts.push(format!("{}={:.3}ms", label, ms));
        }
        parts.join(", ")
    }
}

/// Wrapper that measures execution time of an inner precompile and updates the aggregator.
#[derive(Clone)]
pub struct TimingPrecompile {
    inner: DynPrecompile,
    id: PrecompileId,
    address: Address,
    aggregator: PrecompileTimingAggregator,
}

impl TimingPrecompile {
    pub fn new(inner: DynPrecompile, aggregator: PrecompileTimingAggregator, address: Address) -> Self {
        let id = inner.precompile_id().clone();
        Self { inner, id, address, aggregator }
    }

    /// Wraps a [`DynPrecompile`] with timing instrumentation.
    pub fn wrap(inner: DynPrecompile, aggregator: PrecompileTimingAggregator, address: Address) -> DynPrecompile {
        let wrapped = Self::new(inner, aggregator, address);
        let id = wrapped.id.clone();
        let wrapped_cloned = wrapped.clone();
        (id, move |input: PrecompileInput<'_>| -> PrecompileResult { wrapped_cloned.call(input) })
            .into()
    }
}

impl Precompile for TimingPrecompile {
    fn precompile_id(&self) -> &PrecompileId { &self.id }

    fn call(&self, input: PrecompileInput<'_>) -> PrecompileResult {
        let start = Instant::now();
        let result = self.inner.call(input);
        self.aggregator.record(self.address, self.id.clone(), start.elapsed());
        result
    }
}

/// Maps a precompile id to a concise label for logging.
pub fn precompile_id_to_str(id: &PrecompileId) -> String {
    use std::borrow::Borrow;
    let s: &str = match id {
        PrecompileId::EcRec => "ECREC",
        PrecompileId::Sha256 => "SHA256",
        PrecompileId::Ripemd160 => "RIPEMD160",
        PrecompileId::Identity => "ID",
        PrecompileId::ModExp => "MODEXP",
        PrecompileId::Bn254Add => "BN254_ADD",
        PrecompileId::Bn254Mul => "BN254_MUL",
        PrecompileId::Bn254Pairing => "BN254_PAIRING",
        PrecompileId::Blake2F => "BLAKE2F",
        PrecompileId::KzgPointEvaluation => "KZG_POINT_EVALUATION",
        PrecompileId::Bls12G1Add => "BLS12_G1ADD",
        PrecompileId::Bls12G1Msm => "BLS12_G1MSM",
        PrecompileId::Bls12G2Add => "BLS12_G2ADD",
        PrecompileId::Bls12G2Msm => "BLS12_G2MSM",
        PrecompileId::Bls12Pairing => "BLS12_PAIRING_CHECK",
        PrecompileId::Bls12MapFpToGp1 => "BLS12_MAP_FP_TO_G1",
        PrecompileId::Bls12MapFp2ToGp2 => "BLS12_MAP_FP2_TO_G2",
        PrecompileId::P256Verify => "P256_VERIFY",
        PrecompileId::Custom(custom) => custom.borrow(),
    };
    s.to_owned()
}

/// Returns a human-friendly label for a precompile, preferring the stable id string when available,
/// otherwise falling back to address-based well-known names or hex address.
pub fn precompile_label_for(address: Address, id: &PrecompileId) -> String {
    // Prefer canonical ID mapping if it's one of the known variants.
    match id {
        PrecompileId::Custom(s) if s == "closure" => {} // fall through to address mapping
        _ => return precompile_id_to_str(id),
    }

    // Fallback to address-based labels for common Ethereum precompiles.
    let last = address.as_slice()[19];
    let label = match last {
        0x01 => "ECREC",
        0x02 => "SHA256",
        0x03 => "RIPEMD160",
        0x04 => "ID",
        0x05 => "MODEXP",
        0x06 => "BN254_ADD",
        0x07 => "BN254_MUL",
        0x08 => "BN254_PAIRING",
        0x09 => "BLAKE2F",
        0x0a => "KZG_POINT_EVALUATION",
        _ => return format!("0x{address:02x}"),
    };
    label.to_owned()
}


