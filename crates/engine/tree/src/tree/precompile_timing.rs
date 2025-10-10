use reth_evm::precompiles::{DynPrecompile, Precompile, PrecompileInput};
use revm::precompile::{PrecompileId, PrecompileResult};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Aggregates total elapsed time per precompile during a single block execution.
#[derive(Clone, Default)]
pub struct PrecompileTimingAggregator(Arc<Mutex<HashMap<PrecompileId, u128>>>);

impl PrecompileTimingAggregator {
    /// Records elapsed time for the given precompile id.
    pub fn record(&self, id: PrecompileId, elapsed: Duration) {
        let nanos = elapsed.as_nanos();
        let mut guard = self.0.lock().expect("precompile timing mutex poisoned");
        *guard.entry(id).or_insert(0) += nanos;
    }

    /// Returns a snapshot of the aggregated timings in nanoseconds.
    pub fn snapshot(&self) -> HashMap<PrecompileId, u128> {
        self.0.lock().expect("precompile timing mutex poisoned").clone()
    }

    /// Formats the current snapshot as a compact string sorted by descending time.
    pub fn format_summary(&self) -> String {
        let mut entries: Vec<(PrecompileId, u128)> = self.snapshot().into_iter().collect();
        // Sort by descending elapsed nanos
        entries.sort_by(|a, b| b.1.cmp(&a.1));

        let mut parts = Vec::with_capacity(entries.len());
        for (id, nanos) in entries {
            // convert to milliseconds with 3 decimals
            let ms = nanos as f64 / 1_000_000.0;
            parts.push(format!("{}={:.3}ms", precompile_id_to_str(&id), ms));
        }
        parts.join(", ")
    }
}

/// Wrapper that measures execution time of an inner precompile and updates the aggregator.
#[derive(Clone)]
pub struct TimingPrecompile {
    inner: DynPrecompile,
    id: PrecompileId,
    aggregator: PrecompileTimingAggregator,
}

impl TimingPrecompile {
    pub fn new(inner: DynPrecompile, aggregator: PrecompileTimingAggregator) -> Self {
        let id = inner.precompile_id().clone();
        Self { inner, id, aggregator }
    }

    /// Wraps a [`DynPrecompile`] with timing instrumentation.
    pub fn wrap(inner: DynPrecompile, aggregator: PrecompileTimingAggregator) -> DynPrecompile {
        let wrapped = Self::new(inner, aggregator);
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
        self.aggregator.record(self.id.clone(), start.elapsed());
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


