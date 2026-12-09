use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rayon::prelude::*;
use serde::Serialize;

use crate::txv1::{
    CONFIG_BIT_PRIORITY_FEE, MAX_ACCOUNTS, MAX_INSTRUCTIONS, MAX_TX_V1_SIZE, Pubkey, SIGNATURE_LEN,
    TxV1Error, V1_VERSION_BYTE, decode_bs58_32,
};

/// Official IQLabs Code-In on-chain program ID.
pub const IQLABS_PROGRAM_ID_STR: &str = "9KLLchQVJpGkw4jPuUmnvqESdR7mtNCYr3qS4iQLabs";

/// Official Solana ComputeBudget program ID (optional helper alongside IQLabs instructions).
pub const COMPUTE_BUDGET_PROGRAM_ID_STR: &str = "ComputeBudget111111111111111111111111111111";

/// Anchor 8-byte discriminator for `code_in::post_chunk` from `idl/code_in.json`.
pub const POST_CHUNK_DISCRIMINATOR: [u8; 8] = [209, 8, 101, 123, 165, 205, 108, 54];

/// Default maximum signatures retained in the recent-signature dedup table.
pub const DEFAULT_DEDUP_MAX_ENTRIES: usize = 65_536;

/// Default short TTL for duplicate suppression so legitimate Pass-2 retries still succeed.
pub const DEFAULT_DEDUP_TTL: Duration = Duration::from_secs(2);

/// Standard Solana legacy/v0 wire transaction MTU packet cap (1,232 bytes).
pub const MAX_LEGACY_TX_SIZE: usize = 1232;

/// Solana v0 versioned message prefix byte (`0x80 | 0`).
pub const V0_MESSAGE_PREFIX: u8 = 0x80;

/// Structured reason why a transaction was rejected by the relay allowlist filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FilterRejectReason {
    NonAllowlistedProgram,
    V0AltUnsupported,
    NoIqlabsInstruction,
    InvalidSignature,
    MalformedTransaction,
    OversizedTransaction,
}

impl FilterRejectReason {
    /// Canonical HTTP status code for this rejection reason.
    pub const fn http_status_code(self) -> u16 {
        match self {
            Self::NonAllowlistedProgram
            | Self::V0AltUnsupported
            | Self::NoIqlabsInstruction
            | Self::InvalidSignature => 403,
            Self::MalformedTransaction => 400,
            Self::OversizedTransaction => 413,
        }
    }
}

/// Detailed filter rejection payload returned to callers and serialized to HTTP JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterRejection {
    pub reason: FilterRejectReason,
    pub message: String,
    pub program_id: Option<String>,
}

impl FilterRejection {
    fn non_allowlisted(program_id: &Pubkey) -> Self {
        let bs58_id = bs58::encode(program_id).into_string();
        Self {
            reason: FilterRejectReason::NonAllowlistedProgram,
            message: format!("program {bs58_id} is not in the IQLabs allowlist"),
            program_id: Some(bs58_id),
        }
    }

    fn v0_alt_unsupported() -> Self {
        Self {
            reason: FilterRejectReason::V0AltUnsupported,
            message: "v0 versioned transactions with Address Lookup Tables are rejected by policy"
                .to_string(),
            program_id: None,
        }
    }

    fn no_iqlabs_instruction() -> Self {
        Self {
            reason: FilterRejectReason::NoIqlabsInstruction,
            message: format!(
                "transaction must contain at least one instruction targeting {IQLABS_PROGRAM_ID_STR}"
            ),
            program_id: None,
        }
    }

    fn invalid_signature(msg: impl Into<String>) -> Self {
        Self {
            reason: FilterRejectReason::InvalidSignature,
            message: msg.into(),
            program_id: None,
        }
    }

    fn malformed(msg: impl Into<String>) -> Self {
        Self {
            reason: FilterRejectReason::MalformedTransaction,
            message: msg.into(),
            program_id: None,
        }
    }

    fn oversized(len: usize, max: usize) -> Self {
        Self {
            reason: FilterRejectReason::OversizedTransaction,
            message: format!("transaction size {len} exceeds maximum {max} bytes"),
            program_id: None,
        }
    }
}

/// Wire format of a validated Solana transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxFormat {
    /// SIMD-0296 / SIMD-0385 4 KB v1 transaction (`0x81` header, trailing signatures).
    V1,
    /// Legacy Solana transaction (leading short_u16 signature count, message prefix `< 0x80`).
    Legacy,
}

/// Decoded IQLabs `post_chunk` instruction metadata extracted from a verified transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostChunkMeta {
    pub user_bs58: String,
    pub session_pda_bs58: String,
    pub index: u32,
    pub chunk_len: usize,
    pub method: u8,
    pub decode_break: u8,
}

/// Summary metadata returned after a transaction passes structural, program allowlist,
/// and Ed25519 signature checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTx {
    pub format: TxFormat,
    pub num_signatures: usize,
    pub num_accounts: usize,
    pub num_instructions: usize,
    pub iqlabs_instructions: usize,
    pub tx_sig: [u8; SIGNATURE_LEN],
    pub tx_sig_bs58: String,
    pub fee_payer_bs58: String,
    pub post_chunk_meta: Option<PostChunkMeta>,
}

/// Bounded in-memory recent-signature dedup table with short TTL.
/// Suppresses immediate duplicate spam without breaking legitimate Pass-2 retries
/// once the configured TTL expires.
pub struct RecentSigDedup {
    max_entries: usize,
    ttl: Duration,
    inner: Mutex<DedupInner>,
}

struct DedupEntry {
    expires_at: Instant,
    seq: u64,
}

struct DedupInner {
    next_seq: u64,
    entries: HashMap<[u8; SIGNATURE_LEN], DedupEntry>,
    order: VecDeque<([u8; SIGNATURE_LEN], u64)>,
}

impl RecentSigDedup {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries,
            ttl,
            inner: Mutex::new(DedupInner {
                next_seq: 0,
                entries: HashMap::with_capacity(max_entries.min(1024)),
                order: VecDeque::with_capacity(max_entries.min(1024)),
            }),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Returns `true` if `sig` was already seen within `ttl` (caller should skip),
    /// or `false` if fresh (recorded now).
    pub fn check_and_insert(&self, sig: [u8; SIGNATURE_LEN]) -> bool {
        self.check_and_insert_at(sig, Instant::now())
    }

    /// Deterministic clock variant for unit tests.
    pub fn check_and_insert_at(&self, sig: [u8; SIGNATURE_LEN], now: Instant) -> bool {
        if self.max_entries == 0 || self.ttl.is_zero() {
            return false;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut guard, now, 64);

        if let Some(existing) = guard.entries.get(&sig)
            && existing.expires_at > now
        {
            return true;
        }

        if guard.entries.len() >= self.max_entries {
            let order_len = guard.order.len();
            Self::prune_expired(&mut guard, now, order_len);
            while guard.entries.len() >= self.max_entries {
                let Some((old_sig, old_seq)) = guard.order.pop_front() else {
                    guard.entries.clear();
                    break;
                };
                if let Some(e) = guard.entries.get(&old_sig)
                    && e.seq == old_seq
                {
                    guard.entries.remove(&old_sig);
                }
            }
        }

        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.wrapping_add(1);
        guard.entries.insert(
            sig,
            DedupEntry {
                expires_at: now + self.ttl,
                seq,
            },
        );
        guard.order.push_back((sig, seq));

        if guard.order.len() > self.max_entries.saturating_mul(2) {
            let inner = &mut *guard;
            let entries = &inner.entries;
            inner
                .order
                .retain(|(k, s)| entries.get(k).is_some_and(|e| e.seq == *s));
        }

        false
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn prune_expired(inner: &mut DedupInner, now: Instant, max_steps: usize) {
        let mut steps = 0usize;
        while steps < max_steps {
            let Some(&(front_sig, front_seq)) = inner.order.front() else {
                break;
            };
            match inner.entries.get(&front_sig) {
                Some(entry) if entry.seq != front_seq => {
                    inner.order.pop_front();
                    steps += 1;
                }
                Some(entry) if entry.expires_at <= now => {
                    inner.order.pop_front();
                    inner.entries.remove(&front_sig);
                    steps += 1;
                }
                Some(_) => break,
                None => {
                    inner.order.pop_front();
                    steps += 1;
                }
            }
        }
    }
}

/// Strict program allowlist filter guarding the QUIC TPU relay.
///
/// Only allows transactions whose EVERY top-level instruction targets either a required
/// IQLabs program or an optional helper program (ComputeBudget), AND that contain at least
/// one instruction targeting a required IQLabs program. Explicitly rejects v0 ALT transactions.
#[derive(Debug, Clone)]
pub struct TxAllowlistFilter {
    iqlabs_program_id: Pubkey,
    required_programs: Vec<(Pubkey, String)>,
    optional_programs: Vec<(Pubkey, String)>,
}

impl Default for TxAllowlistFilter {
    fn default() -> Self {
        Self::default_iqlabs()
    }
}

impl TxAllowlistFilter {
    /// Default strict IQLabs-only allowlist:
    /// - Required (at least 1 instruction): `9KLLchQVJpGkw4jPuUmnvqESdR7mtNCYr3qS4iQLabs`
    /// - Optional helper: `ComputeBudget111111111111111111111111111111`
    pub fn default_iqlabs() -> Self {
        let iqlabs = decode_bs58_32(IQLABS_PROGRAM_ID_STR)
            .expect("hardcoded IQLabs program ID must be valid 32-byte base58");
        let compute_budget = decode_bs58_32(COMPUTE_BUDGET_PROGRAM_ID_STR)
            .expect("hardcoded ComputeBudget program ID must be valid 32-byte base58");

        Self {
            iqlabs_program_id: iqlabs,
            required_programs: vec![(iqlabs, IQLABS_PROGRAM_ID_STR.to_string())],
            optional_programs: vec![(compute_budget, COMPUTE_BUDGET_PROGRAM_ID_STR.to_string())],
        }
    }

    /// Return all allowlisted program IDs in base58 (for `/health` reporting).
    pub fn allowlist_strings(&self) -> Vec<String> {
        let mut out =
            Vec::with_capacity(self.required_programs.len() + self.optional_programs.len());
        for (_, s) in &self.required_programs {
            out.push(s.clone());
        }
        for (_, s) in &self.optional_programs {
            out.push(s.clone());
        }
        out
    }

    #[inline]
    fn is_required(&self, program_id: &Pubkey) -> bool {
        self.required_programs.iter().any(|(pk, _)| pk == program_id)
    }

    #[inline]
    fn is_allowed(&self, program_id: &Pubkey) -> bool {
        self.is_required(program_id)
            || self.optional_programs.iter().any(|(pk, _)| pk == program_id)
    }

    /// Parse and validate a single raw wire transaction (txv1 or legacy).
    pub fn validate_tx(&self, raw: &[u8]) -> Result<ValidatedTx, FilterRejection> {
        if raw.is_empty() {
            return Err(FilterRejection::malformed("empty transaction"));
        }
        if raw.len() > MAX_TX_V1_SIZE {
            return Err(FilterRejection::oversized(raw.len(), MAX_TX_V1_SIZE));
        }

        let first = raw[0];
        if first == V1_VERSION_BYTE {
            return self.validate_v1(raw);
        }
        if first >= 0x80 {
            return Err(FilterRejection::malformed(format!(
                "unsupported leading transaction byte 0x{first:02x}"
            )));
        }

        self.validate_legacy_or_reject_v0(raw)
    }

    /// Validate EVERY transaction in a batch atomically (structure, allowlist, and Ed25519).
    /// Returns the first failing index and structured rejection reason if any tx fails.
    pub fn validate_batch(
        &self,
        txs: &[Bytes],
    ) -> Result<Vec<ValidatedTx>, (usize, FilterRejection)> {
        if txs.len() < 16 {
            let mut validated = Vec::with_capacity(txs.len());
            for (idx, tx) in txs.iter().enumerate() {
                match self.validate_tx(tx) {
                    Ok(v) => validated.push(v),
                    Err(rej) => return Err((idx, rej)),
                }
            }
            return Ok(validated);
        }

        let results: Vec<Result<ValidatedTx, FilterRejection>> =
            txs.par_iter().map(|tx| self.validate_tx(tx)).collect();
        let mut validated = Vec::with_capacity(results.len());
        for (idx, res) in results.into_iter().enumerate() {
            match res {
                Ok(v) => validated.push(v),
                Err(rej) => return Err((idx, rej)),
            }
        }
        Ok(validated)
    }

    /// Validate SIMD-0296 / SIMD-0385 `txv1` format matching `src/txv1.rs` and
    /// `@iqlabs-official/solana-sdk/dist/sdk/writer/v1_tx.js`.
    fn validate_v1(&self, raw: &[u8]) -> Result<ValidatedTx, FilterRejection> {
        // Minimum fixed prefix: 4 header + 4 config_mask + 32 blockhash + 2 counts = 42 bytes.
        if raw.len() < 42 {
            return Err(FilterRejection::malformed("txv1 truncated header"));
        }

        let num_required_signatures = raw[1];
        let num_readonly_signed_accounts = raw[2];
        let num_readonly_unsigned_accounts = raw[3];

        if num_required_signatures == 0 {
            return Err(FilterRejection::malformed("txv1 zero required signatures"));
        }

        let config_mask = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let fee_bits = config_mask & CONFIG_BIT_PRIORITY_FEE;
        if fee_bits != 0 && fee_bits != CONFIG_BIT_PRIORITY_FEE {
            return Err(FilterRejection::malformed(
                "txv1 invalid priority fee config mask bits",
            ));
        }
        if (config_mask & !0x1f) != 0 {
            return Err(FilterRejection::malformed("txv1 unknown config mask bits"));
        }

        let num_instructions = raw[40] as usize;
        let num_accounts = raw[41] as usize;

        if num_accounts > MAX_ACCOUNTS {
            return Err(FilterRejection::malformed(
                "txv1 account count exceeds 64",
            ));
        }
        if num_instructions > MAX_INSTRUCTIONS {
            return Err(FilterRejection::malformed(
                "txv1 instruction count exceeds 64",
            ));
        }
        let num_sigs = num_required_signatures as usize;
        if num_sigs > num_accounts {
            return Err(FilterRejection::malformed(
                "txv1 required signatures exceed account count",
            ));
        }
        if num_readonly_signed_accounts >= num_required_signatures {
            return Err(FilterRejection::malformed(
                "txv1 fee payer must be a writable signer",
            ));
        }
        if (num_readonly_unsigned_accounts as usize) > (num_accounts - num_sigs) {
            return Err(FilterRejection::malformed(
                "txv1 readonly unsigned accounts exceed unsigned account count",
            ));
        }

        let mut offset = 42usize;
        let accounts_bytes_len = num_accounts
            .checked_mul(32)
            .ok_or_else(|| FilterRejection::malformed("txv1 account length overflow"))?;
        let accounts_end = offset
            .checked_add(accounts_bytes_len)
            .ok_or_else(|| FilterRejection::malformed("txv1 account offset overflow"))?;
        if accounts_end > raw.len() {
            return Err(FilterRejection::malformed("txv1 truncated account keys"));
        }
        let accounts_slice = &raw[offset..accounts_end];
        offset = accounts_end;

        let config_bytes_len = (config_mask.count_ones() as usize) * 4;
        let config_end = offset
            .checked_add(config_bytes_len)
            .ok_or_else(|| FilterRejection::malformed("txv1 config offset overflow"))?;
        if config_end > raw.len() {
            return Err(FilterRejection::malformed("txv1 truncated config values"));
        }
        offset = config_end;

        let ix_headers_len = num_instructions
            .checked_mul(4)
            .ok_or_else(|| FilterRejection::malformed("txv1 instruction header overflow"))?;
        let ix_headers_end = offset
            .checked_add(ix_headers_len)
            .ok_or_else(|| FilterRejection::malformed("txv1 instruction header offset overflow"))?;
        if ix_headers_end > raw.len() {
            return Err(FilterRejection::malformed(
                "txv1 truncated instruction headers",
            ));
        }
        let ix_headers = &raw[offset..ix_headers_end];
        offset = ix_headers_end;

        let mut program_indices = Vec::with_capacity(num_instructions);
        let mut ix_views: Vec<(usize, &[u8], &[u8])> = Vec::with_capacity(num_instructions);
        for i in 0..num_instructions {
            let h = &ix_headers[i * 4..(i + 1) * 4];
            let prog_idx = h[0] as usize;
            let acct_count = h[1] as usize;
            let data_len = u16::from_le_bytes([h[2], h[3]]) as usize;

            if prog_idx >= num_accounts {
                return Err(FilterRejection::malformed(
                    "txv1 instruction program_id_index out of bounds",
                ));
            }
            let payload_len = acct_count
                .checked_add(data_len)
                .ok_or_else(|| FilterRejection::malformed("txv1 instruction payload overflow"))?;
            let payload_end = offset
                .checked_add(payload_len)
                .ok_or_else(|| FilterRejection::malformed("txv1 payload offset overflow"))?;
            if payload_end > raw.len() {
                return Err(FilterRejection::malformed(
                    "txv1 truncated instruction payload",
                ));
            }
            let ix_accts = &raw[offset..offset + acct_count];
            for &a_idx in ix_accts {
                if (a_idx as usize) >= num_accounts {
                    return Err(FilterRejection::malformed(
                        "txv1 instruction account index out of bounds",
                    ));
                }
            }
            let ix_data = &raw[offset + acct_count..payload_end];
            offset = payload_end;
            program_indices.push(prog_idx);
            ix_views.push((prog_idx, ix_accts, ix_data));
        }

        let sigs_len = num_sigs
            .checked_mul(SIGNATURE_LEN)
            .ok_or_else(|| FilterRejection::malformed("txv1 signature section overflow"))?;
        let expected_total = offset
            .checked_add(sigs_len)
            .ok_or_else(|| FilterRejection::malformed("txv1 total length overflow"))?;
        if expected_total != raw.len() {
            return Err(FilterRejection::malformed(
                "txv1 trailing or missing signature bytes",
            ));
        }

        let iqlabs_instructions =
            self.check_program_allowlist(accounts_slice, &program_indices)?;

        let message_bytes = &raw[..offset];
        let signatures_slice = &raw[offset..];
        verify_ed25519_signatures(accounts_slice, signatures_slice, num_sigs, message_bytes)?;

        let tx_sig: [u8; SIGNATURE_LEN] = signatures_slice[..SIGNATURE_LEN]
            .try_into()
            .map_err(|_| FilterRejection::malformed("txv1 primary signature slice error"))?;
        let tx_sig_bs58 = bs58::encode(tx_sig).into_string();
        let fee_payer_bs58 = bs58::encode(&accounts_slice[..32]).into_string();
        let post_chunk_meta =
            self.extract_post_chunk_meta(accounts_slice, num_sigs, &ix_views);

        Ok(ValidatedTx {
            format: TxFormat::V1,
            num_signatures: num_sigs,
            num_accounts,
            num_instructions,
            iqlabs_instructions,
            tx_sig,
            tx_sig_bs58,
            fee_payer_bs58,
            post_chunk_meta,
        })
    }

    /// Parse legacy Solana wire format and explicitly reject v0 (`0x80`) ALT transactions.
    fn validate_legacy_or_reject_v0(&self, raw: &[u8]) -> Result<ValidatedTx, FilterRejection> {
        let mut offset = 0usize;
        let sig_count = read_short_u16(raw, &mut offset)
            .ok_or_else(|| FilterRejection::malformed("invalid compact-u16 signature count"))?;
        if sig_count == 0 {
            return Err(FilterRejection::malformed(
                "transaction requires at least 1 signature",
            ));
        }

        let sigs_start = offset;
        let sigs_bytes = sig_count
            .checked_mul(SIGNATURE_LEN)
            .ok_or_else(|| FilterRejection::malformed("signature byte count overflow"))?;
        let msg_start = offset
            .checked_add(sigs_bytes)
            .ok_or_else(|| FilterRejection::malformed("signature offset overflow"))?;
        if msg_start >= raw.len() {
            return Err(FilterRejection::malformed(
                "truncated signature section or missing message",
            ));
        }
        let signatures_slice = &raw[sigs_start..msg_start];
        let message_bytes = &raw[msg_start..];
        offset = msg_start;

        let msg_prefix = raw[offset];
        if msg_prefix == V0_MESSAGE_PREFIX {
            return Err(FilterRejection::v0_alt_unsupported());
        }
        if msg_prefix > V0_MESSAGE_PREFIX {
            return Err(FilterRejection::malformed(format!(
                "unsupported versioned message prefix 0x{msg_prefix:02x}"
            )));
        }

        // Standard Solana legacy wire packet cap is 1,232 bytes.
        if raw.len() > MAX_LEGACY_TX_SIZE {
            return Err(FilterRejection::oversized(raw.len(), MAX_LEGACY_TX_SIZE));
        }

        // Legacy MessageHeader (3 bytes):
        // [num_required_signatures, num_readonly_signed_accounts, num_readonly_unsigned_accounts]
        if offset + 3 > raw.len() {
            return Err(FilterRejection::malformed("truncated legacy message header"));
        }
        let num_required_signatures = raw[offset];
        let num_readonly_signed_accounts = raw[offset + 1];
        let num_readonly_unsigned_accounts = raw[offset + 2];
        offset += 3;

        if num_required_signatures as usize != sig_count {
            return Err(FilterRejection::malformed(format!(
                "signature count mismatch: header requires {num_required_signatures}, wire carries {sig_count}"
            )));
        }
        if num_readonly_signed_accounts >= num_required_signatures {
            return Err(FilterRejection::malformed(
                "legacy fee payer must be a writable signer",
            ));
        }

        // Static account keys: compact-u16 count followed by count * 32 bytes.
        let num_accounts = read_short_u16(raw, &mut offset)
            .ok_or_else(|| FilterRejection::malformed("invalid compact-u16 account count"))?;
        if num_accounts < sig_count {
            return Err(FilterRejection::malformed(
                "legacy account count is smaller than required signatures",
            ));
        }
        if (num_readonly_unsigned_accounts as usize) > (num_accounts - sig_count) {
            return Err(FilterRejection::malformed(
                "legacy readonly unsigned accounts exceed unsigned account count",
            ));
        }
        let accounts_bytes_len = num_accounts
            .checked_mul(32)
            .ok_or_else(|| FilterRejection::malformed("legacy account length overflow"))?;
        let accounts_end = offset
            .checked_add(accounts_bytes_len)
            .ok_or_else(|| FilterRejection::malformed("legacy account offset overflow"))?;
        if accounts_end > raw.len() {
            return Err(FilterRejection::malformed("legacy truncated account keys"));
        }
        let accounts_slice = &raw[offset..accounts_end];
        offset = accounts_end;

        // Recent blockhash (32 bytes).
        let bh_end = offset
            .checked_add(32)
            .ok_or_else(|| FilterRejection::malformed("legacy blockhash offset overflow"))?;
        if bh_end > raw.len() {
            return Err(FilterRejection::malformed("legacy truncated blockhash"));
        }
        offset = bh_end;

        // Compiled instructions: compact-u16 count.
        let num_instructions = read_short_u16(raw, &mut offset)
            .ok_or_else(|| FilterRejection::malformed("invalid compact-u16 instruction count"))?;
        let mut program_indices = Vec::with_capacity(num_instructions.min(64));
        let mut ix_views: Vec<(usize, &[u8], &[u8])> = Vec::with_capacity(num_instructions.min(64));

        for _ in 0..num_instructions {
            if offset >= raw.len() {
                return Err(FilterRejection::malformed(
                    "legacy truncated instruction program_id_index",
                ));
            }
            let prog_idx = raw[offset] as usize;
            offset += 1;
            if prog_idx >= num_accounts {
                return Err(FilterRejection::malformed(
                    "legacy instruction program_id_index out of bounds",
                ));
            }

            let ix_acct_len = read_short_u16(raw, &mut offset).ok_or_else(|| {
                FilterRejection::malformed("legacy invalid compact-u16 instruction accounts len")
            })?;
            let ix_acct_end = offset
                .checked_add(ix_acct_len)
                .ok_or_else(|| FilterRejection::malformed("legacy ix accounts offset overflow"))?;
            if ix_acct_end > raw.len() {
                return Err(FilterRejection::malformed(
                    "legacy truncated instruction account indices",
                ));
            }
            let ix_accts = &raw[offset..ix_acct_end];
            for &a_idx in ix_accts {
                if (a_idx as usize) >= num_accounts {
                    return Err(FilterRejection::malformed(
                        "legacy instruction account index out of bounds",
                    ));
                }
            }
            offset = ix_acct_end;

            let ix_data_len = read_short_u16(raw, &mut offset).ok_or_else(|| {
                FilterRejection::malformed("legacy invalid compact-u16 instruction data len")
            })?;
            let ix_data_end = offset
                .checked_add(ix_data_len)
                .ok_or_else(|| FilterRejection::malformed("legacy ix data offset overflow"))?;
            if ix_data_end > raw.len() {
                return Err(FilterRejection::malformed(
                    "legacy truncated instruction data",
                ));
            }
            let ix_data = &raw[offset..ix_data_end];
            offset = ix_data_end;

            program_indices.push(prog_idx);
            ix_views.push((prog_idx, ix_accts, ix_data));
        }

        if offset != raw.len() {
            return Err(FilterRejection::malformed(
                "legacy transaction has trailing unparsed bytes",
            ));
        }

        let iqlabs_instructions =
            self.check_program_allowlist(accounts_slice, &program_indices)?;

        verify_ed25519_signatures(accounts_slice, signatures_slice, sig_count, message_bytes)?;

        let tx_sig: [u8; SIGNATURE_LEN] = signatures_slice[..SIGNATURE_LEN]
            .try_into()
            .map_err(|_| FilterRejection::malformed("legacy primary signature slice error"))?;
        let tx_sig_bs58 = bs58::encode(tx_sig).into_string();
        let fee_payer_bs58 = bs58::encode(&accounts_slice[..32]).into_string();
        let post_chunk_meta =
            self.extract_post_chunk_meta(accounts_slice, sig_count, &ix_views);

        Ok(ValidatedTx {
            format: TxFormat::Legacy,
            num_signatures: sig_count,
            num_accounts,
            num_instructions,
            iqlabs_instructions,
            tx_sig,
            tx_sig_bs58,
            fee_payer_bs58,
            post_chunk_meta,
        })
    }

    fn extract_post_chunk_meta(
        &self,
        accounts_slice: &[u8],
        num_sigs: usize,
        ix_views: &[(usize, &[u8], &[u8])],
    ) -> Option<PostChunkMeta> {
        let mut found: Option<PostChunkMeta> = None;
        for &(prog_idx, ix_accts, ix_data) in ix_views {
            let p_start = prog_idx * 32;
            if &accounts_slice[p_start..p_start + 32] != self.iqlabs_program_id.as_slice() {
                continue;
            }
            if ix_data.len() < 18 || ix_data[..8] != POST_CHUNK_DISCRIMINATOR {
                continue;
            }
            if ix_accts.len() < 2 {
                return None;
            }
            let user_idx = ix_accts[0] as usize;
            let session_idx = ix_accts[1] as usize;
            if user_idx >= num_sigs {
                return None;
            }

            let index = u32::from_le_bytes([ix_data[8], ix_data[9], ix_data[10], ix_data[11]]);
            let chunk_len =
                u32::from_le_bytes([ix_data[12], ix_data[13], ix_data[14], ix_data[15]]) as usize;
            let expected_len = 16usize.checked_add(chunk_len)?.checked_add(2)?;
            if expected_len != ix_data.len() {
                return None;
            }
            if std::str::from_utf8(&ix_data[16..16 + chunk_len]).is_err() {
                return None;
            }
            let method = ix_data[16 + chunk_len];
            let decode_break = ix_data[17 + chunk_len];

            let user_bs58 =
                bs58::encode(&accounts_slice[user_idx * 32..(user_idx + 1) * 32]).into_string();
            let session_pda_bs58 =
                bs58::encode(&accounts_slice[session_idx * 32..(session_idx + 1) * 32])
                    .into_string();

            if found.is_some() {
                return None;
            }
            found = Some(PostChunkMeta {
                user_bs58,
                session_pda_bs58,
                index,
                chunk_len,
                method,
                decode_break,
            });
        }
        found
    }

    fn check_program_allowlist(
        &self,
        accounts_slice: &[u8],
        program_indices: &[usize],
    ) -> Result<usize, FilterRejection> {
        let mut iqlabs_count = 0usize;
        for &prog_idx in program_indices {
            let start = prog_idx * 32;
            let pk: Pubkey = accounts_slice[start..start + 32]
                .try_into()
                .map_err(|_| FilterRejection::malformed("invalid account key slice"))?;

            if !self.is_allowed(&pk) {
                return Err(FilterRejection::non_allowlisted(&pk));
            }
            if self.is_required(&pk) {
                iqlabs_count += 1;
            }
        }
        if iqlabs_count == 0 {
            return Err(FilterRejection::no_iqlabs_instruction());
        }
        Ok(iqlabs_count)
    }
}

fn verify_ed25519_signatures(
    accounts_slice: &[u8],
    signatures_slice: &[u8],
    num_sigs: usize,
    message_bytes: &[u8],
) -> Result<(), FilterRejection> {
    for s in 0..num_sigs {
        let pk_bytes: [u8; 32] = accounts_slice[s * 32..(s + 1) * 32]
            .try_into()
            .map_err(|_| FilterRejection::malformed("invalid signer pubkey slice"))?;
        let sig_bytes: [u8; 64] = signatures_slice[s * 64..(s + 1) * 64]
            .try_into()
            .map_err(|_| FilterRejection::malformed("invalid signature slice"))?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
            FilterRejection::invalid_signature(format!("signer {s} public key is not valid Ed25519"))
        })?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(message_bytes, &sig).map_err(|_| {
            FilterRejection::invalid_signature(format!("Ed25519 signature {s} verification failed"))
        })?;
    }
    Ok(())
}

/// Strictly decode a canonical Solana `short_u16` (compact-u16) length prefix.
/// Rejects non-canonical encodings (trailing zero continuation byte) and overflow > u16::MAX.
pub fn read_short_u16(bytes: &[u8], offset: &mut usize) -> Option<usize> {
    let b0 = *bytes.get(*offset)?;
    *offset += 1;
    if b0 < 0x80 {
        return Some(b0 as usize);
    }

    let b1 = *bytes.get(*offset)?;
    *offset += 1;
    if b1 == 0 {
        return None; // non-canonical
    }
    if b1 < 0x80 {
        return Some(((b0 & 0x7f) as usize) | ((b1 as usize) << 7));
    }

    let b2 = *bytes.get(*offset)?;
    *offset += 1;
    if b2 == 0 || b2 > 0x03 {
        return None; // non-canonical or overflows u16::MAX
    }
    Some(((b0 & 0x7f) as usize) | (((b1 & 0x7f) as usize) << 7) | ((b2 as usize) << 14))
}

/// Encode a `u16` value in Solana canonical compact-u16 (`short_u16`) format.
pub fn write_short_u16(out: &mut Vec<u8>, mut val: u16) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(elem);
            break;
        }
        elem |= 0x80;
        out.push(elem);
    }
}

/// Verify structure and Ed25519 signatures of a legacy Solana wire transaction.
/// Used by `MockTpuValidator` so local mock leaders validate both `txv1` and `legacy` txs.
pub fn verify_legacy_tx_signatures(raw: &[u8]) -> Result<(), TxV1Error> {
    if raw.is_empty() || raw.len() > MAX_LEGACY_TX_SIZE {
        return Err(TxV1Error::ParseError("invalid legacy transaction length"));
    }
    let mut offset = 0usize;
    let sig_count =
        read_short_u16(raw, &mut offset).ok_or(TxV1Error::ParseError("bad short_u16 sig count"))?;
    if sig_count == 0 {
        return Err(TxV1Error::ParseError("zero signatures"));
    }
    let sigs_end = offset
        .checked_add(sig_count.saturating_mul(SIGNATURE_LEN))
        .ok_or(TxV1Error::ParseError("sig offset overflow"))?;
    if sigs_end >= raw.len() {
        return Err(TxV1Error::ParseError("truncated signatures"));
    }
    let signatures = &raw[offset..sigs_end];
    let message = &raw[sigs_end..];
    if message.len() < 3 || message[0] >= 0x80 || message[0] as usize != sig_count {
        return Err(TxV1Error::ParseError("invalid legacy message header"));
    }

    let mut msg_off = 3usize;
    let num_accounts = read_short_u16(message, &mut msg_off)
        .ok_or(TxV1Error::ParseError("bad legacy account count"))?;
    if num_accounts < sig_count {
        return Err(TxV1Error::ParseError("more signers than accounts"));
    }
    let accts_end = msg_off
        .checked_add(num_accounts.saturating_mul(32))
        .ok_or(TxV1Error::ParseError("account offset overflow"))?;
    if accts_end + 32 > message.len() {
        return Err(TxV1Error::ParseError("truncated legacy accounts/blockhash"));
    }
    let accounts = &message[msg_off..accts_end];

    for s in 0..sig_count {
        let pk_bytes: [u8; 32] = accounts[s * 32..(s + 1) * 32]
            .try_into()
            .map_err(|_| TxV1Error::ParseError("bad pubkey slice"))?;
        let sig_bytes: [u8; 64] = signatures[s * 64..(s + 1) * 64]
            .try_into()
            .map_err(|_| TxV1Error::ParseError("bad signature slice"))?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| TxV1Error::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(message, &sig)
            .map_err(|_| TxV1Error::InvalidSignature)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::txv1::{AccountMeta, Instruction, TxV1Config, build_v1_transaction};
    use ed25519_dalek::{Signer, SigningKey};

    const SYSTEM_PROGRAM_STR: &str = "11111111111111111111111111111111";
    const MEMO_PROGRAM_STR: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

    /// Build a real Anchor `post_chunk` instruction matching
    /// `@iqlabs-official/solana-sdk` (`idl/code_in.json`).
    fn build_post_chunk_ix(
        user: Pubkey,
        session_pda: Pubkey,
        index: u32,
        chunk: &str,
        method: u8,
        decode_break: u8,
    ) -> Instruction {
        const POST_CHUNK_DISCRIMINATOR: [u8; 8] = [209, 8, 101, 123, 165, 205, 108, 54];
        let mut data = Vec::with_capacity(8 + 4 + 4 + chunk.len() + 2);
        data.extend_from_slice(&POST_CHUNK_DISCRIMINATOR);
        data.extend_from_slice(&index.to_le_bytes());
        data.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        data.extend_from_slice(chunk.as_bytes());
        data.push(method);
        data.push(decode_break);

        Instruction {
            program_id: decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap(),
            accounts: vec![
                AccountMeta::new(user, true, true),
                AccountMeta::writable(session_pda),
            ],
            data,
        }
    }

    /// Build a signed legacy Solana transaction with 1 signer and arbitrary instructions.
    fn build_signed_legacy_tx(
        signer: &SigningKey,
        recent_blockhash: [u8; 32],
        accounts: &[Pubkey],
        readonly_unsigned: u8,
        instructions: &[(u8, &[u8], &[u8])],
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.push(1u8); // num_required_signatures
        msg.push(0u8); // num_readonly_signed_accounts
        msg.push(readonly_unsigned);
        write_short_u16(&mut msg, accounts.len() as u16);
        for k in accounts {
            msg.extend_from_slice(k);
        }
        msg.extend_from_slice(&recent_blockhash);
        write_short_u16(&mut msg, instructions.len() as u16);
        for &(prog_idx, ix_accts, ix_data) in instructions {
            msg.push(prog_idx);
            write_short_u16(&mut msg, ix_accts.len() as u16);
            msg.extend_from_slice(ix_accts);
            write_short_u16(&mut msg, ix_data.len() as u16);
            msg.extend_from_slice(ix_data);
        }

        let sig = signer.sign(&msg).to_bytes();
        let mut raw = Vec::with_capacity(1 + 64 + msg.len());
        raw.push(1u8);
        raw.extend_from_slice(&sig);
        raw.extend_from_slice(&msg);
        raw
    }

    #[test]
    fn accepts_real_txv1_iqlabs_post_chunk() {
        let filter = TxAllowlistFilter::default_iqlabs();
        let signer = SigningKey::from_bytes(&[0x11; 32]);
        let user = signer.verifying_key().to_bytes();
        let session = [0x22; 32];
        let bh = [0x33; 32];

        let chunk_payload = "A".repeat(3600);
        let ix = build_post_chunk_ix(user, session, 7, &chunk_payload, 0, 0);
        let built = build_v1_transaction(&signer, &[ix], bh, TxV1Config::default()).unwrap();

        let res = filter.validate_tx(&built.raw).unwrap();
        assert_eq!(res.format, TxFormat::V1);
        assert_eq!(res.num_signatures, 1);
        assert_eq!(res.num_instructions, 1);
        assert_eq!(res.iqlabs_instructions, 1);
        assert_eq!(res.tx_sig_bs58, built.signature_bs58());
        assert_eq!(res.fee_payer_bs58, bs58::encode(user).into_string());
        let meta = res.post_chunk_meta.expect("post_chunk_meta must be extracted");
        assert_eq!(meta.user_bs58, bs58::encode(user).into_string());
        assert_eq!(meta.session_pda_bs58, bs58::encode(session).into_string());
        assert_eq!(meta.index, 7);
        assert_eq!(meta.chunk_len, 3600);
        assert_eq!(meta.method, 0);
        assert_eq!(meta.decode_break, 0);
    }

    #[test]
    fn accepts_txv1_with_compute_budget_plus_iqlabs() {
        let filter = TxAllowlistFilter::default_iqlabs();
        let signer = SigningKey::from_bytes(&[0x12; 32]);
        let user = signer.verifying_key().to_bytes();
        let cb_ix = Instruction {
            program_id: decode_bs58_32(COMPUTE_BUDGET_PROGRAM_ID_STR).unwrap(),
            accounts: vec![],
            data: vec![2, 0x40, 0x0d, 0x03, 0x00],
        };
        let iq_ix = build_post_chunk_ix(user, [0x44; 32], 0, "hello-iqlabs", 0, 0);
        let built = build_v1_transaction(&signer, &[cb_ix, iq_ix], [0x55; 32], TxV1Config::default())
            .unwrap();

        let res = filter.validate_tx(&built.raw).unwrap();
        assert_eq!(res.format, TxFormat::V1);
        assert_eq!(res.num_instructions, 2);
        assert_eq!(res.iqlabs_instructions, 1);
    }

    #[test]
    fn accepts_legacy_iqlabs_and_compute_budget() {
        let filter = TxAllowlistFilter::default_iqlabs();
        let signer = SigningKey::from_bytes(&[0x13; 32]);
        let user = signer.verifying_key().to_bytes();
        let session = [0x24; 32];
        let iq_prog = decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap();
        let cb_prog = decode_bs58_32(COMPUTE_BUDGET_PROGRAM_ID_STR).unwrap();

        let accounts = [user, session, iq_prog, cb_prog];
        let raw = build_signed_legacy_tx(
            &signer,
            [0x66; 32],
            &accounts,
            2,
            &[
                (3, &[], &[2, 0x40, 0x0d, 0x03, 0x00]),
                (2, &[0, 1], b"post-chunk-data"),
            ],
        );

        let res = filter.validate_tx(&raw).unwrap();
        assert_eq!(res.format, TxFormat::Legacy);
        assert_eq!(res.num_instructions, 2);
        assert_eq!(res.iqlabs_instructions, 1);
        verify_legacy_tx_signatures(&raw).unwrap();
    }

    #[test]
    fn rejects_pure_compute_budget_spam_tx() {
        let filter = TxAllowlistFilter::default_iqlabs();
        let signer = SigningKey::from_bytes(&[0x14; 32]);
        let cb_ix = Instruction {
            program_id: decode_bs58_32(COMPUTE_BUDGET_PROGRAM_ID_STR).unwrap(),
            accounts: vec![],
            data: vec![2, 0x40, 0x0d, 0x03, 0x00],
        };
        let built = build_v1_transaction(&signer, &[cb_ix], [0x55; 32], TxV1Config::default())
            .unwrap();

        let err = filter.validate_tx(&built.raw).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::NoIqlabsInstruction);
        assert_eq!(err.reason.http_status_code(), 403);
    }

    #[test]
    fn rejects_system_program_memo_and_unknown_programs() {
        let filter = TxAllowlistFilter::default_iqlabs();
        let signer = SigningKey::from_bytes(&[0x15; 32]);
        let user = signer.verifying_key().to_bytes();

        for prog_str in [
            SYSTEM_PROGRAM_STR,
            MEMO_PROGRAM_STR,
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        ] {
            let ix = Instruction {
                program_id: decode_bs58_32(prog_str).unwrap(),
                accounts: vec![AccountMeta::new(user, true, true)],
                data: vec![2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            };
            let built =
                build_v1_transaction(&signer, &[ix], [0x77; 32], TxV1Config::default()).unwrap();
            let err = filter.validate_tx(&built.raw).unwrap_err();
            assert_eq!(err.reason, FilterRejectReason::NonAllowlistedProgram);
            assert_eq!(err.reason.http_status_code(), 403);
            assert_eq!(err.program_id.as_deref(), Some(prog_str));
        }

        // Mixed tx (IQLabs + SystemProgram) must ALSO be rejected!
        let iq_ix = build_post_chunk_ix(user, [0x22; 32], 1, "chunk", 0, 0);
        let sys_ix = Instruction {
            program_id: decode_bs58_32(SYSTEM_PROGRAM_STR).unwrap(),
            accounts: vec![
                AccountMeta::new(user, true, true),
                AccountMeta::writable([0x99; 32]),
            ],
            data: vec![2, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0],
        };
        let mixed =
            build_v1_transaction(&signer, &[iq_ix, sys_ix], [0x88; 32], TxV1Config::default())
                .unwrap();
        let err = filter.validate_tx(&mixed.raw).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::NonAllowlistedProgram);
        assert_eq!(err.program_id.as_deref(), Some(SYSTEM_PROGRAM_STR));
    }

    #[test]
    fn rejects_v0_alt_transaction() {
        let filter = TxAllowlistFilter::default_iqlabs();
        let mut raw = Vec::new();
        raw.push(1u8); // 1 signature
        raw.extend_from_slice(&[0xaa; 64]); // signature
        raw.push(0x80); // v0 version prefix
        raw.extend_from_slice(&[1, 0, 1]); // header
        raw.push(2); // 2 static keys
        raw.extend_from_slice(&[0x11; 32]);
        raw.extend_from_slice(&decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap());
        raw.extend_from_slice(&[0x22; 32]); // blockhash
        raw.push(1); // 1 ix
        raw.extend_from_slice(&[1, 0, 0]); // ix
        raw.push(0); // 0 lookup tables

        let err = filter.validate_tx(&raw).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::V0AltUnsupported);
        assert_eq!(err.reason.http_status_code(), 403);
    }

    #[test]
    fn rejects_malformed_and_oversized_transactions() {
        let filter = TxAllowlistFilter::default_iqlabs();

        // Empty
        let err = filter.validate_tx(&[]).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::MalformedTransaction);

        // Oversized (> 4096)
        let huge = vec![0x81; MAX_TX_V1_SIZE + 1];
        let err = filter.validate_tx(&huge).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::OversizedTransaction);
        assert_eq!(err.reason.http_status_code(), 413);

        // Oversized legacy (> 1232)
        let signer = SigningKey::from_bytes(&[0x19; 32]);
        let user = signer.verifying_key().to_bytes();
        let iq_prog = decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap();
        let big_data = vec![0x41; 1200];
        let big_legacy =
            build_signed_legacy_tx(&signer, [0x11; 32], &[user, iq_prog], 1, &[(1, &[0], &big_data)]);
        assert!(big_legacy.len() > MAX_LEGACY_TX_SIZE);
        let err = filter.validate_tx(&big_legacy).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::OversizedTransaction);
        assert_eq!(err.reason.http_status_code(), 413);

        // Truncated txv1
        let err = filter.validate_tx(&[0x81, 1, 0, 1]).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::MalformedTransaction);

        // Trailing garbage on valid txv1
        let ix = build_post_chunk_ix(user, [0x22; 32], 0, "ok", 0, 0);
        let mut raw = build_v1_transaction(&signer, &[ix], [0x33; 32], TxV1Config::default())
            .unwrap()
            .raw
            .to_vec();
        raw.push(0x00);
        let err = filter.validate_tx(&raw).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::MalformedTransaction);

        // Non-canonical short_u16
        assert_eq!(read_short_u16(&[0x81, 0x00], &mut 0), None);
    }

    #[test]
    fn rejects_invalid_or_tampered_ed25519_signatures_for_v1_and_legacy() {
        let filter = TxAllowlistFilter::default_iqlabs();
        let signer = SigningKey::from_bytes(&[0x21; 32]);
        let user = signer.verifying_key().to_bytes();
        let session = [0x31; 32];

        // 1. txv1 with flipped signature byte -> 403 InvalidSignature
        let ix = build_post_chunk_ix(user, session, 3, "verified-chunk-v1", 0, 0);
        let built = build_v1_transaction(&signer, &[ix], [0x41; 32], TxV1Config::default()).unwrap();
        let mut bad_sig_v1 = built.raw.to_vec();
        let last = bad_sig_v1.len() - 1;
        bad_sig_v1[last] ^= 0x01;
        let err = filter.validate_tx(&bad_sig_v1).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::InvalidSignature);
        assert_eq!(err.reason.http_status_code(), 403);

        // 2. txv1 with flipped chunk byte -> 403 InvalidSignature
        let mut tampered_body_v1 = built.raw.to_vec();
        let body_pos = tampered_body_v1.len() - SIGNATURE_LEN - 4;
        tampered_body_v1[body_pos] ^= 0xff;
        let err = filter.validate_tx(&tampered_body_v1).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::InvalidSignature);
        assert_eq!(err.reason.http_status_code(), 403);

        // 3. legacy post_chunk valid extraction + flipped signature rejection
        let iq_prog = decode_bs58_32(IQLABS_PROGRAM_ID_STR).unwrap();
        let mut pc_data = Vec::new();
        pc_data.extend_from_slice(&POST_CHUNK_DISCRIMINATOR);
        pc_data.extend_from_slice(&9u32.to_le_bytes());
        pc_data.extend_from_slice(&12u32.to_le_bytes());
        pc_data.extend_from_slice(b"legacy-chunk");
        pc_data.push(1u8);
        pc_data.push(0u8);

        let legacy_raw = build_signed_legacy_tx(
            &signer,
            [0x51; 32],
            &[user, session, iq_prog],
            1,
            &[(2, &[0, 1], &pc_data)],
        );
        let ok = filter.validate_tx(&legacy_raw).unwrap();
        let meta = ok.post_chunk_meta.expect("legacy post_chunk_meta");
        assert_eq!(meta.index, 9);
        assert_eq!(meta.chunk_len, 12);
        assert_eq!(meta.method, 1);
        assert_eq!(meta.session_pda_bs58, bs58::encode(session).into_string());

        let mut bad_sig_legacy = legacy_raw.clone();
        bad_sig_legacy[10] ^= 0x80;
        let err = filter.validate_tx(&bad_sig_legacy).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::InvalidSignature);
        assert_eq!(err.reason.http_status_code(), 403);

        // 4. legacy with flipped message byte -> 403 InvalidSignature
        let mut tampered_legacy = legacy_raw;
        let tail = tampered_legacy.len() - 3;
        tampered_legacy[tail] ^= 0x01;
        let err = filter.validate_tx(&tampered_legacy).unwrap_err();
        assert_eq!(err.reason, FilterRejectReason::InvalidSignature);
        assert_eq!(err.reason.http_status_code(), 403);
    }

    #[test]
    fn recent_sig_dedup_suppresses_immediate_dups_allows_retry_after_ttl_and_bounds_capacity() {
        let dedup = RecentSigDedup::new(3, Duration::from_secs(2));
        let t0 = Instant::now();
        let s1 = [1u8; SIGNATURE_LEN];
        let s2 = [2u8; SIGNATURE_LEN];
        let s3 = [3u8; SIGNATURE_LEN];
        let s4 = [4u8; SIGNATURE_LEN];

        assert!(!dedup.check_and_insert_at(s1, t0));
        assert!(dedup.check_and_insert_at(s1, t0 + Duration::from_millis(500)));
        // Pass-2 retry after TTL expires must succeed cleanly.
        assert!(!dedup.check_and_insert_at(s1, t0 + Duration::from_secs(2)));
        assert!(dedup.check_and_insert_at(s1, t0 + Duration::from_millis(2500)));

        // Capacity bound: inserting s2, s3, s4 evicts oldest (s1) without exceeding max_entries.
        let t1 = t0 + Duration::from_secs(3);
        assert!(!dedup.check_and_insert_at(s2, t1));
        assert!(!dedup.check_and_insert_at(s3, t1));
        assert!(!dedup.check_and_insert_at(s4, t1));
        assert!(dedup.len() <= 3);
        assert!(!dedup.check_and_insert_at(s1, t1));
        assert!(dedup.len() <= 3);
    }
}
