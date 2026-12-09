use std::cmp::Ordering;
use std::fs;
use std::path::Path;

use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rayon::prelude::*;
use thiserror::Error;

/// Maximum serialized size of a Solana v1 transaction (SIMD-0296/0385).
pub const MAX_TX_V1_SIZE: usize = 4096;

/// Version byte for Solana v1 transactions (0x80 | 1 = 129).
pub const V1_VERSION_BYTE: u8 = 129;

/// Default compute unit limit matching iqlabs-solana-sdk v1_tx.ts.
pub const DEFAULT_COMPUTE_UNIT_LIMIT: u32 = 200_000;

/// Default loaded accounts data size limit (32 MiB) matching v1_tx.ts.
pub const DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 32 * 1024 * 1024;

/// Config mask bits defined by SIMD-0385:
/// bits 0+1 = priority fee (u64 LE, occupying two 32-bit slots),
/// bit 2 = compute unit limit (u32 LE),
/// bit 3 = loaded accounts data size limit (u32 LE),
/// bit 4 = heap size (u32 LE).
pub const CONFIG_BIT_PRIORITY_FEE: u32 = (1 << 0) | (1 << 1);
pub const CONFIG_BIT_COMPUTE_UNIT_LIMIT: u32 = 1 << 2;
pub const CONFIG_BIT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 1 << 3;
pub const CONFIG_BIT_HEAP_SIZE: u32 = 1 << 4;

/// Default config mask matching v1_tx.ts: (1 << 2) | (1 << 3).
pub const DEFAULT_CONFIG_MASK: u32 =
    CONFIG_BIT_COMPUTE_UNIT_LIMIT | CONFIG_BIT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT;

pub const MAX_ACCOUNTS: usize = 64;
pub const MAX_INSTRUCTIONS: usize = 64;
pub const SIGNATURE_LEN: usize = 64;

pub type Pubkey = [u8; 32];
pub type Hash = [u8; 32];

#[derive(Debug, Error)]
pub enum TxV1Error {
    #[error("v1 transaction requires exactly 1 signer, got {0}")]
    UnsupportedSignerCount(usize),
    #[error("v1 transaction allows at most {MAX_ACCOUNTS} accounts, got {0}")]
    TooManyAccounts(usize),
    #[error("v1 transaction allows at most {MAX_INSTRUCTIONS} instructions, got {0}")]
    TooManyInstructions(usize),
    #[error("instruction data length {0} exceeds u16::MAX")]
    InstructionDataTooLarge(usize),
    #[error("instruction account count {0} exceeds u8::MAX")]
    InstructionAccountsTooMany(usize),
    #[error("serialized transaction size {0} exceeds max {MAX_TX_V1_SIZE} bytes")]
    TransactionTooLarge(usize),
    #[error("target transaction size {target} is smaller than fixed overhead {overhead}")]
    TargetSizeTooSmall { target: usize, overhead: usize },
    #[error("invalid base58 encoding: {0}")]
    InvalidBase58(String),
    #[error("invalid length for 32-byte key/hash: got {0}")]
    Invalid32ByteLen(usize),
    #[error("parse error: {0}")]
    ParseError(&'static str),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountMeta {
    pub pubkey: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AccountMeta {
    pub const fn new(pubkey: Pubkey, is_signer: bool, is_writable: bool) -> Self {
        Self {
            pubkey,
            is_signer,
            is_writable,
        }
    }

    pub const fn writable(pubkey: Pubkey) -> Self {
        Self::new(pubkey, false, true)
    }

    pub const fn readonly(pubkey: Pubkey) -> Self {
        Self::new(pubkey, false, false)
    }
}

#[derive(Debug, Clone)]
pub struct Instruction {
    pub program_id: Pubkey,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

/// Optional SIMD-0385 transaction config fields encoded via config_mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxV1Config {
    /// Priority fee in micro-lamports per CU (sets mask bits 0 and 1, u64 LE).
    pub priority_fee_micro_lamports: Option<u64>,
    /// Compute unit limit (sets mask bit 2, u32 LE).
    pub compute_unit_limit: Option<u32>,
    /// Loaded accounts data size limit in bytes (sets mask bit 3, u32 LE).
    pub loaded_accounts_data_size_limit: Option<u32>,
    /// Requested heap size in bytes (sets mask bit 4, u32 LE).
    pub heap_size: Option<u32>,
}

impl Default for TxV1Config {
    fn default() -> Self {
        Self {
            priority_fee_micro_lamports: None,
            compute_unit_limit: Some(DEFAULT_COMPUTE_UNIT_LIMIT),
            loaded_accounts_data_size_limit: Some(DEFAULT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT),
            heap_size: None,
        }
    }
}

impl TxV1Config {
    pub fn config_mask(&self) -> u32 {
        let mut mask = 0u32;
        if self.priority_fee_micro_lamports.is_some() {
            mask |= CONFIG_BIT_PRIORITY_FEE;
        }
        if self.compute_unit_limit.is_some() {
            mask |= CONFIG_BIT_COMPUTE_UNIT_LIMIT;
        }
        if self.loaded_accounts_data_size_limit.is_some() {
            mask |= CONFIG_BIT_LOADED_ACCOUNTS_DATA_SIZE_LIMIT;
        }
        if self.heap_size.is_some() {
            mask |= CONFIG_BIT_HEAP_SIZE;
        }
        mask
    }

    pub fn encoded_values_len(&self) -> usize {
        let mut len = 0usize;
        if self.priority_fee_micro_lamports.is_some() {
            len += 8;
        }
        if self.compute_unit_limit.is_some() {
            len += 4;
        }
        if self.loaded_accounts_data_size_limit.is_some() {
            len += 4;
        }
        if self.heap_size.is_some() {
            len += 4;
        }
        len
    }

    fn write_values(&self, out: &mut BytesMut) {
        if let Some(fee) = self.priority_fee_micro_lamports {
            out.put_u64_le(fee);
        }
        if let Some(cu_limit) = self.compute_unit_limit {
            out.put_u32_le(cu_limit);
        }
        if let Some(loaded_limit) = self.loaded_accounts_data_size_limit {
            out.put_u32_le(loaded_limit);
        }
        if let Some(heap) = self.heap_size {
            out.put_u32_le(heap);
        }
    }
}

#[derive(Debug, Clone)]
pub struct BuiltTxV1 {
    pub raw: Bytes,
    pub signature: [u8; SIGNATURE_LEN],
}

impl BuiltTxV1 {
    pub fn signature_bs58(&self) -> String {
        bs58::encode(self.signature).into_string()
    }
}

/// Decode a base58 string into a fixed 32-byte Solana pubkey or blockhash.
pub fn decode_bs58_32(s: &str) -> Result<[u8; 32], TxV1Error> {
    let bytes = bs58::decode(s)
        .into_vec()
        .map_err(|e| TxV1Error::InvalidBase58(e.to_string()))?;
    if bytes.len() != 32 {
        return Err(TxV1Error::Invalid32ByteLen(bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Compare two base58-encoded ASCII strings using the exact en-US UCA
/// primary + tertiary (caseFirst: "lower") ordering used by @solana/web3.js
/// Transaction.compileMessage().
fn cmp_base58_web3_locale(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let min_len = ab.len().min(bb.len());

    // Pass 1: primary weight (case-insensitive ASCII: digits '1'..'9' < letters 'a'..'z').
    for i in 0..min_len {
        let la = ab[i].to_ascii_lowercase();
        let lb = bb[i].to_ascii_lowercase();
        match la.cmp(&lb) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    if ab.len() != bb.len() {
        return ab.len().cmp(&bb.len());
    }

    // Pass 2: tertiary weight (caseFirst: "lower", so lowercase/digit < uppercase).
    for i in 0..min_len {
        let ua = ab[i].is_ascii_uppercase() as u8;
        let ub = bb[i].is_ascii_uppercase() as u8;
        match ua.cmp(&ub) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    Ordering::Equal
}

struct CompiledAccounts {
    keys: Vec<Pubkey>,
    num_required_signatures: u8,
    num_readonly_signed_accounts: u8,
    num_readonly_unsigned_accounts: u8,
}

fn compile_accounts(
    fee_payer: Pubkey,
    instructions: &[Instruction],
) -> Result<CompiledAccounts, TxV1Error> {
    let mut unique: Vec<AccountMeta> = Vec::with_capacity(instructions.len() * 4 + 2);

    // 1. Collect all instruction accounts in instruction order.
    for ix in instructions {
        for meta in &ix.accounts {
            if let Some(existing) = unique.iter_mut().find(|m| m.pubkey == meta.pubkey) {
                existing.is_writable |= meta.is_writable;
                existing.is_signer |= meta.is_signer;
            } else {
                unique.push(*meta);
            }
        }
    }

    // 2. Append unique program IDs as readonly non-signers (preserving existing privileges).
    for ix in instructions {
        if !unique.iter().any(|m| m.pubkey == ix.program_id) {
            unique.push(AccountMeta::readonly(ix.program_id));
        }
    }

    // 3. Sort matching @solana/web3.js compileMessage():
    //    signers first, then writable, then base58 localeCompare('en', { caseFirst: 'lower' }).
    let mut keyed: Vec<(AccountMeta, String)> = unique
        .into_iter()
        .map(|meta| {
            let b58 = bs58::encode(meta.pubkey).into_string();
            (meta, b58)
        })
        .collect();

    keyed.sort_by(|(x, xb), (y, yb)| {
        y.is_signer
            .cmp(&x.is_signer)
            .then_with(|| y.is_writable.cmp(&x.is_writable))
            .then_with(|| cmp_base58_web3_locale(xb, yb))
    });

    let mut ordered: Vec<AccountMeta> = keyed.into_iter().map(|(m, _)| m).collect();

    // 4. Move fee payer to index 0 as writable signer.
    if let Some(pos) = ordered.iter().position(|m| m.pubkey == fee_payer) {
        let mut payer = ordered.remove(pos);
        payer.is_signer = true;
        payer.is_writable = true;
        ordered.insert(0, payer);
    } else {
        ordered.insert(0, AccountMeta::new(fee_payer, true, true));
    }

    if ordered.len() > MAX_ACCOUNTS {
        return Err(TxV1Error::TooManyAccounts(ordered.len()));
    }

    let mut num_required_signatures = 0usize;
    let mut num_readonly_signed_accounts = 0usize;
    let mut num_readonly_unsigned_accounts = 0usize;

    for meta in &ordered {
        if meta.is_signer {
            num_required_signatures += 1;
            if !meta.is_writable {
                num_readonly_signed_accounts += 1;
            }
        } else if !meta.is_writable {
            num_readonly_unsigned_accounts += 1;
        }
    }

    if num_required_signatures != 1 {
        return Err(TxV1Error::UnsupportedSignerCount(num_required_signatures));
    }

    Ok(CompiledAccounts {
        keys: ordered.into_iter().map(|m| m.pubkey).collect(),
        num_required_signatures: num_required_signatures as u8,
        num_readonly_signed_accounts: num_readonly_signed_accounts as u8,
        num_readonly_unsigned_accounts: num_readonly_unsigned_accounts as u8,
    })
}

/// Build and sign a Solana v1 transaction (SIMD-0296/0385) into a single
/// pre-allocated Bytes buffer matching v1_tx.ts byte-for-byte.
pub fn build_v1_transaction(
    signer: &SigningKey,
    instructions: &[Instruction],
    recent_blockhash: Hash,
    config: TxV1Config,
) -> Result<BuiltTxV1, TxV1Error> {
    if instructions.len() > MAX_INSTRUCTIONS {
        return Err(TxV1Error::TooManyInstructions(instructions.len()));
    }

    let fee_payer = signer.verifying_key().to_bytes();
    let compiled = compile_accounts(fee_payer, instructions)?;

    // Resolve indices and compute exact final wire size upfront for single allocation.
    let mut ix_program_indices = Vec::with_capacity(instructions.len());
    let mut ix_account_indices: Vec<Vec<u8>> = Vec::with_capacity(instructions.len());
    let mut payloads_len = 0usize;

    for ix in instructions {
        if ix.accounts.len() > u8::MAX as usize {
            return Err(TxV1Error::InstructionAccountsTooMany(ix.accounts.len()));
        }
        if ix.data.len() > u16::MAX as usize {
            return Err(TxV1Error::InstructionDataTooLarge(ix.data.len()));
        }
        let prog_idx = compiled
            .keys
            .iter()
            .position(|k| *k == ix.program_id)
            .expect("program_id was inserted during compile_accounts") as u8;
        ix_program_indices.push(prog_idx);

        let mut acct_idxs = Vec::with_capacity(ix.accounts.len());
        for meta in &ix.accounts {
            let idx = compiled
                .keys
                .iter()
                .position(|k| *k == meta.pubkey)
                .expect("account was inserted during compile_accounts") as u8;
            acct_idxs.push(idx);
        }
        payloads_len += acct_idxs.len() + ix.data.len();
        ix_account_indices.push(acct_idxs);
    }

    let config_values_len = config.encoded_values_len();
    let message_len = 4 // version + 3 header counts
        + 4 // config_mask (u32 LE)
        + 32 // lifetime specifier (recent blockhash)
        + 2 // num_instructions + num_accounts
        + compiled.keys.len() * 32
        + config_values_len
        + instructions.len() * 4 // instruction headers (prog_idx, num_accts, data_len u16 LE)
        + payloads_len;

    let total_len = message_len + SIGNATURE_LEN;
    if total_len > MAX_TX_V1_SIZE {
        return Err(TxV1Error::TransactionTooLarge(total_len));
    }

    let mut buf = BytesMut::with_capacity(total_len);

    // Header (4 bytes)
    buf.put_u8(V1_VERSION_BYTE);
    buf.put_u8(compiled.num_required_signatures);
    buf.put_u8(compiled.num_readonly_signed_accounts);
    buf.put_u8(compiled.num_readonly_unsigned_accounts);

    // Config mask (4 bytes LE)
    buf.put_u32_le(config.config_mask());

    // Lifetime specifier / recent blockhash (32 bytes)
    buf.put_slice(&recent_blockhash);

    // Counts (2 bytes)
    buf.put_u8(instructions.len() as u8);
    buf.put_u8(compiled.keys.len() as u8);

    // Account keys (32 * num_accounts bytes)
    for key in &compiled.keys {
        buf.put_slice(key);
    }

    // Config values (4 or 8 bytes per enabled bit group, ascending bit order)
    config.write_values(&mut buf);

    // Instruction headers (4 bytes each)
    for (idx, ix) in instructions.iter().enumerate() {
        buf.put_u8(ix_program_indices[idx]);
        buf.put_u8(ix_account_indices[idx].len() as u8);
        buf.put_u16_le(ix.data.len() as u16);
    }

    // Instruction payloads (account indices followed by raw instruction data)
    for (idx, ix) in instructions.iter().enumerate() {
        buf.put_slice(&ix_account_indices[idx]);
        buf.put_slice(&ix.data);
    }

    debug_assert_eq!(buf.len(), message_len);

    // Sign message bytes and append 64-byte Ed25519 signature at the tail.
    let sig = signer.sign(&buf[..message_len]).to_bytes();
    buf.put_slice(&sig);

    debug_assert_eq!(buf.len(), total_len);

    Ok(BuiltTxV1 {
        raw: buf.freeze(),
        signature: sig,
    })
}

/// Shared zero-copy instruction view used by both v1 and legacy transaction parsers.
#[derive(Debug, Clone, Copy)]
pub struct ParsedInstruction<'a> {
    pub program_idx: usize,
    pub accounts: &'a [u8],
    pub data: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed25519VerifyError {
    InvalidPubkey(usize),
    InvalidSignature(usize),
    BadSlice,
}

/// Verify `num_sigs` Ed25519 signatures from packed 32-byte account keys and 64-byte signatures
/// against `message`.
pub fn verify_ed25519_signatures(
    accounts: &[u8],
    signatures: &[u8],
    num_sigs: usize,
    message: &[u8],
) -> Result<(), Ed25519VerifyError> {
    for s in 0..num_sigs {
        let pk_bytes: [u8; 32] = accounts
            .get(s * 32..(s + 1) * 32)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(Ed25519VerifyError::BadSlice)?;
        let sig_bytes: [u8; 64] = signatures
            .get(s * 64..(s + 1) * 64)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(Ed25519VerifyError::BadSlice)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| Ed25519VerifyError::InvalidPubkey(s))?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(message, &sig)
            .map_err(|_| Ed25519VerifyError::InvalidSignature(s))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleDecodeError {
    Empty,
    BatchTooLarge { index: usize, max: usize },
    TruncatedLength { index: usize },
    ZeroLength { index: usize },
    Oversized { index: usize, len: usize },
    TruncatedFrame { index: usize },
}

/// Decode a length-prefixed binary bundle: repeated `[u16 LE len][raw tx bytes]`.
pub fn decode_length_prefixed_bundle(
    body: &[u8],
    max_batch: Option<usize>,
) -> Result<Vec<Bytes>, BundleDecodeError> {
    if body.is_empty() {
        return Err(BundleDecodeError::Empty);
    }

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let index = out.len();
        if let Some(max) = max_batch
            && index >= max
        {
            return Err(BundleDecodeError::BatchTooLarge { index, max });
        }
        if pos + 2 > body.len() {
            return Err(BundleDecodeError::TruncatedLength { index });
        }
        let frame_len = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if frame_len == 0 {
            return Err(BundleDecodeError::ZeroLength { index });
        }
        if frame_len > MAX_TX_V1_SIZE {
            return Err(BundleDecodeError::Oversized {
                index,
                len: frame_len,
            });
        }
        if pos + frame_len > body.len() {
            return Err(BundleDecodeError::TruncatedFrame { index });
        }
        out.push(Bytes::copy_from_slice(&body[pos..pos + frame_len]));
        pos += frame_len;
    }

    Ok(out)
}

/// Generate and sign `count` exact-size (e.g. 4,096-byte) v1 transactions in parallel
/// across all CPU cores using rayon.
pub fn generate_v1_batch_parallel(
    signer: &SigningKey,
    recent_blockhash: Hash,
    program_id: Pubkey,
    config: TxV1Config,
    count: usize,
    target_size: usize,
    nonce_start: u64,
) -> Result<Vec<BuiltTxV1>, TxV1Error> {
    if target_size > MAX_TX_V1_SIZE {
        return Err(TxV1Error::TransactionTooLarge(target_size));
    }

    let fee_payer = signer.verifying_key().to_bytes();
    let ix_accounts = vec![AccountMeta::new(fee_payer, true, true)];

    let probe_ix = Instruction {
        program_id,
        accounts: ix_accounts.clone(),
        data: Vec::new(),
    };
    let compiled = compile_accounts(fee_payer, std::slice::from_ref(&probe_ix))?;

    let prog_idx = compiled
        .keys
        .iter()
        .position(|k| *k == program_id)
        .expect("program_id present") as u8;
    let acct_indices: Vec<u8> = ix_accounts
        .iter()
        .map(|m| {
            compiled
                .keys
                .iter()
                .position(|k| *k == m.pubkey)
                .expect("account present") as u8
        })
        .collect();

    let fixed_overhead = 4
        + 4
        + 32
        + 2
        + compiled.keys.len() * 32
        + config.encoded_values_len()
        + 4
        + acct_indices.len()
        + SIGNATURE_LEN;

    if target_size < fixed_overhead {
        return Err(TxV1Error::TargetSizeTooSmall {
            target: target_size,
            overhead: fixed_overhead,
        });
    }

    let data_len = target_size - fixed_overhead;
    if data_len > u16::MAX as usize {
        return Err(TxV1Error::InstructionDataTooLarge(data_len));
    }

    // Build shared invariant prefix once: header + mask + blockhash + counts + accounts + config + ix header + ix acct indices.
    let prefix_len = target_size - data_len - SIGNATURE_LEN;
    let mut template_prefix = BytesMut::with_capacity(prefix_len);
    template_prefix.put_u8(V1_VERSION_BYTE);
    template_prefix.put_u8(compiled.num_required_signatures);
    template_prefix.put_u8(compiled.num_readonly_signed_accounts);
    template_prefix.put_u8(compiled.num_readonly_unsigned_accounts);
    template_prefix.put_u32_le(config.config_mask());
    template_prefix.put_slice(&recent_blockhash);
    template_prefix.put_u8(1); // 1 instruction
    template_prefix.put_u8(compiled.keys.len() as u8);
    for key in &compiled.keys {
        template_prefix.put_slice(key);
    }
    config.write_values(&mut template_prefix);
    template_prefix.put_u8(prog_idx);
    template_prefix.put_u8(acct_indices.len() as u8);
    template_prefix.put_u16_le(data_len as u16);
    template_prefix.put_slice(&acct_indices);
    let prefix = template_prefix.freeze();
    debug_assert_eq!(prefix.len(), prefix_len);

    let message_len = target_size - SIGNATURE_LEN;
    let signing_bytes = signer.to_bytes();

    let txs: Vec<BuiltTxV1> = (0..count)
        .into_par_iter()
        .map(|i| {
            let local_signer = SigningKey::from_bytes(&signing_bytes);
            let nonce = nonce_start.wrapping_add(i as u64);
            let mut buf = BytesMut::with_capacity(target_size);
            buf.put_slice(&prefix);

            // Fill payload directly in buffer with valid printable ASCII (valid UTF-8 for Memo)
            // and unique nonce prefix so every tx in a batch has a distinct signature.
            const ASCII_ALPHABET: &[u8; 64] =
                b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
            let payload_start = buf.len();
            buf.resize(message_len, b'0');
            let payload = &mut buf[payload_start..message_len];
            let mut tag = [b'0'; 24];
            let prefix_tag = b"sqj:";
            tag[..4].copy_from_slice(prefix_tag);
            for k in 0..16 {
                let nibble = ((nonce >> ((15 - k) * 4)) & 0xf) as usize;
                tag[4 + k] = ASCII_ALPHABET[nibble];
            }
            tag[20] = b':';
            tag[21] = b'v';
            tag[22] = b'1';
            tag[23] = b':';
            let head = payload.len().min(tag.len());
            payload[..head].copy_from_slice(&tag[..head]);
            for (j, byte) in payload[head..].iter_mut().enumerate() {
                let idx = ((j as u64).wrapping_mul(31).wrapping_add(nonce) & 63) as usize;
                *byte = ASCII_ALPHABET[idx];
            }

            let sig = local_signer.sign(&buf[..message_len]).to_bytes();
            buf.put_slice(&sig);
            debug_assert_eq!(buf.len(), target_size);

            BuiltTxV1 {
                raw: buf.freeze(),
                signature: sig,
            }
        })
        .collect();

    Ok(txs)
}

/// Zero-copy parsed view of a v1 wire transaction, shared by both the relay allowlist
/// filter and the mock TPU QUIC validator.
#[derive(Debug)]
pub struct ParsedTxV1<'a> {
    pub num_required_signatures: u8,
    pub num_readonly_signed_accounts: u8,
    pub num_readonly_unsigned_accounts: u8,
    pub config_mask: u32,
    pub recent_blockhash: &'a [u8],
    pub num_instructions: u8,
    pub num_accounts: u8,
    pub accounts: &'a [u8],
    pub instructions: Vec<ParsedInstruction<'a>>,
    pub message: &'a [u8],
    pub signatures: &'a [u8],
}

impl<'a> ParsedTxV1<'a> {
    /// Structurally parse a SIMD-0296/0385 v1 wire transaction without running Ed25519 verification.
    pub fn parse(raw: &'a [u8]) -> Result<Self, TxV1Error> {
        if raw.is_empty() || raw.len() > MAX_TX_V1_SIZE {
            return Err(TxV1Error::ParseError("invalid transaction length"));
        }
        if raw.len() < 42 {
            return Err(TxV1Error::ParseError("txv1 truncated header"));
        }
        if raw[0] != V1_VERSION_BYTE {
            return Err(TxV1Error::ParseError("invalid v1 version byte"));
        }

        let num_required_signatures = raw[1];
        let num_readonly_signed_accounts = raw[2];
        let num_readonly_unsigned_accounts = raw[3];
        if num_required_signatures == 0 {
            return Err(TxV1Error::ParseError("txv1 zero required signatures"));
        }

        let config_mask = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        // Bits 0 and 1 must either both be set (u64 priority fee) or both be zero.
        let fee_bits = config_mask & CONFIG_BIT_PRIORITY_FEE;
        if fee_bits != 0 && fee_bits != CONFIG_BIT_PRIORITY_FEE {
            return Err(TxV1Error::ParseError(
                "txv1 invalid priority fee config mask bits",
            ));
        }
        // Only bits 0..=4 are defined in SIMD-0385.
        if (config_mask & !0x1f) != 0 {
            return Err(TxV1Error::ParseError("txv1 unknown config mask bits"));
        }

        let recent_blockhash = &raw[8..40];
        let num_instructions = raw[40];
        let num_accounts = raw[41];
        let num_sigs = num_required_signatures as usize;
        let num_accts = num_accounts as usize;
        let num_ixs = num_instructions as usize;

        if num_accts > MAX_ACCOUNTS {
            return Err(TxV1Error::ParseError("txv1 account count exceeds 64"));
        }
        if num_ixs > MAX_INSTRUCTIONS {
            return Err(TxV1Error::ParseError("txv1 instruction count exceeds 64"));
        }
        if num_sigs > num_accts {
            return Err(TxV1Error::ParseError(
                "txv1 required signatures exceed account count",
            ));
        }
        if num_readonly_signed_accounts >= num_required_signatures {
            return Err(TxV1Error::ParseError(
                "txv1 fee payer must be a writable signer",
            ));
        }
        if (num_readonly_unsigned_accounts as usize) > (num_accts - num_sigs) {
            return Err(TxV1Error::ParseError(
                "txv1 readonly unsigned accounts exceed unsigned account count",
            ));
        }

        let mut offset = 42usize;
        let accounts_end = offset
            .checked_add(num_accts * 32)
            .ok_or(TxV1Error::ParseError("txv1 account offset overflow"))?;
        if accounts_end > raw.len() {
            return Err(TxV1Error::ParseError("txv1 truncated account keys"));
        }
        let accounts = &raw[offset..accounts_end];
        offset = accounts_end;

        // Config values: 4 bytes per set bit in bits 0..=4.
        let config_end = offset
            .checked_add((config_mask.count_ones() as usize) * 4)
            .ok_or(TxV1Error::ParseError("txv1 config offset overflow"))?;
        if config_end > raw.len() {
            return Err(TxV1Error::ParseError("txv1 truncated config values"));
        }
        offset = config_end;

        // Instruction headers: 4 bytes each -> (program_id_idx, num_accts, data_len u16 LE).
        let ix_headers_end = offset
            .checked_add(num_ixs * 4)
            .ok_or(TxV1Error::ParseError("txv1 instruction header overflow"))?;
        if ix_headers_end > raw.len() {
            return Err(TxV1Error::ParseError("txv1 truncated instruction headers"));
        }
        let ix_headers = &raw[offset..ix_headers_end];
        offset = ix_headers_end;

        let mut instructions = Vec::with_capacity(num_ixs);
        for i in 0..num_ixs {
            let h = &ix_headers[i * 4..(i + 1) * 4];
            let program_idx = h[0] as usize;
            let acct_count = h[1] as usize;
            let data_len = u16::from_le_bytes([h[2], h[3]]) as usize;
            if program_idx >= num_accts {
                return Err(TxV1Error::ParseError(
                    "txv1 instruction program_id_index out of bounds",
                ));
            }
            let payload_end = offset
                .checked_add(acct_count)
                .and_then(|n| n.checked_add(data_len))
                .ok_or(TxV1Error::ParseError("txv1 instruction payload overflow"))?;
            if payload_end > raw.len() {
                return Err(TxV1Error::ParseError("txv1 truncated instruction payload"));
            }
            let ix_accts = &raw[offset..offset + acct_count];
            for &a_idx in ix_accts {
                if (a_idx as usize) >= num_accts {
                    return Err(TxV1Error::ParseError(
                        "txv1 instruction account index out of bounds",
                    ));
                }
            }
            let ix_data = &raw[offset + acct_count..payload_end];
            offset = payload_end;
            instructions.push(ParsedInstruction {
                program_idx,
                accounts: ix_accts,
                data: ix_data,
            });
        }

        let expected_total = offset
            .checked_add(num_sigs * SIGNATURE_LEN)
            .ok_or(TxV1Error::ParseError("txv1 total length overflow"))?;
        if expected_total != raw.len() {
            return Err(TxV1Error::ParseError(
                "txv1 trailing or missing signature bytes",
            ));
        }

        Ok(Self {
            num_required_signatures,
            num_readonly_signed_accounts,
            num_readonly_unsigned_accounts,
            config_mask,
            recent_blockhash,
            num_instructions,
            num_accounts,
            accounts,
            instructions,
            message: &raw[..offset],
            signatures: &raw[offset..],
        })
    }

    pub fn parse_and_verify(raw: &'a [u8]) -> Result<Self, TxV1Error> {
        let parsed = Self::parse(raw)?;
        verify_ed25519_signatures(
            parsed.accounts,
            parsed.signatures,
            parsed.num_required_signatures as usize,
            parsed.message,
        )
        .map_err(|err| match err {
            Ed25519VerifyError::BadSlice => TxV1Error::ParseError("bad signature or pubkey slice"),
            Ed25519VerifyError::InvalidPubkey(_) | Ed25519VerifyError::InvalidSignature(_) => {
                TxV1Error::InvalidSignature
            }
        })?;
        Ok(parsed)
    }
}

/// Load pre-signed raw wire transactions from either:
/// - a directory of binary tx files (sorted by filename),
/// - a single raw binary tx file (<= 4096 bytes), or
/// - a length-prefixed binary bundle: repeated [u16 LE len][raw tx bytes] when file > 4096 bytes.
pub fn load_raw_txs_from_path(path: &Path) -> Result<Vec<Bytes>, TxV1Error> {
    let meta = fs::metadata(path)?;
    if meta.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|e| e.path().is_file())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let data = fs::read(entry.path())?;
            if data.is_empty() || data.len() > MAX_TX_V1_SIZE {
                return Err(TxV1Error::TransactionTooLarge(data.len()));
            }
            out.push(Bytes::from(data));
        }
        return Ok(out);
    }

    let data = fs::read(path)?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() <= MAX_TX_V1_SIZE {
        return Ok(vec![Bytes::from(data)]);
    }

    decode_length_prefixed_bundle(&data, None).map_err(|err| match err {
        BundleDecodeError::TruncatedLength { .. } => {
            TxV1Error::ParseError("truncated length prefix in tx bundle")
        }
        _ => TxV1Error::ParseError("invalid frame length in tx bundle"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Byte-for-byte parity test against iqlabs-solana-sdk/src/sdk/writer/v1_tx.ts
    /// for a single-instruction v1 transaction.
    #[test]
    fn parity_v1_tx_ts_single_instruction() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let signer = SigningKey::from_bytes(&seed);
        let pubkey = signer.verifying_key().to_bytes();
        assert_eq!(
            pubkey.as_slice(),
            hex_to_bytes("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664")
                .as_slice()
        );

        let blockhash = decode_bs58_32("11111111111111111111111111111111").unwrap();
        let prog1 = [0xaa; 32];
        let acct1 = [0xbb; 32];
        let acct2 = [0xcc; 32];

        let ix = Instruction {
            program_id: prog1,
            accounts: vec![
                AccountMeta::new(pubkey, true, true),
                AccountMeta::writable(acct1),
                AccountMeta::readonly(acct2),
            ],
            data: vec![1, 2, 3, 4, 5],
        };

        let built = build_v1_transaction(&signer, &[ix], blockhash, TxV1Config::default()).unwrap();

        let expected_hex = "810100020c0000000000000000000000000000000000000000000000000000000000000000000000010479b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaacccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc400d0300000000020203050000010301020304054b126427eba0442700dbbe882aca2364b314d3948f731670719cbcd4f942d115c8ba151ee6810b215620396aa51c59cb0b6f6af2de8901d553fe681eafc52f08";
        let expected = hex_to_bytes(expected_hex);

        assert_eq!(built.raw.len(), 254);
        assert_eq!(built.raw.as_ref(), expected.as_slice());
        assert_eq!(
            built.signature_bs58(),
            "2W47nHV3ydeLVkQdG3ttN53BrDVLNF9VSVWmB1CzZNETKa3zcUwP5eUwBy9AD5c5GvoCScn1vGqhpUx6rFaLZZpK"
        );

        let parsed = ParsedTxV1::parse_and_verify(&built.raw).unwrap();
        assert_eq!(parsed.config_mask, DEFAULT_CONFIG_MASK);
        assert_eq!(parsed.num_accounts, 4);
        assert_eq!(parsed.num_instructions, 1);
    }

    /// Byte-for-byte parity test against v1_tx.ts for an exact 4,096-byte transaction.
    #[test]
    fn parity_v1_tx_ts_exact_4096_bytes() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let signer = SigningKey::from_bytes(&seed);
        let pubkey = signer.verifying_key().to_bytes();
        let blockhash =
            decode_bs58_32("4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi").unwrap();
        let prog1 = [0xaa; 32];
        let acct1 = [0xbb; 32];
        let acct2 = [0xcc; 32];

        let mut payload = vec![0u8; MAX_TX_V1_SIZE - 249];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }
        let ix = Instruction {
            program_id: prog1,
            accounts: vec![
                AccountMeta::new(pubkey, true, true),
                AccountMeta::writable(acct1),
                AccountMeta::readonly(acct2),
            ],
            data: payload,
        };

        let built = build_v1_transaction(&signer, &[ix], blockhash, TxV1Config::default()).unwrap();
        assert_eq!(built.raw.len(), 4096);
        assert_eq!(
            built.signature_bs58(),
            "reNjLCV9mZPcDMq79Adaw6L8vyexYwyAyhpJ7GGW6JBdFScC7ScuyQV4AHw5du7TKr1VKUWHhz7sDLgwYrxNQfW"
        );

        let expected_head = hex_to_bytes("810100020c0000000101010101010101010101010101010101010101010101010101010101010101010479b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaacccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc400d0300000000020203070f0001030726456483a2c1e0ff1e3d5c7b9ab9d8f71635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd");
        let expected_tail = hex_to_bytes("e80726456483a2c12acfba6623422c9ab4c4f06cad32e353dea9400ee2a753f51af08201ac717ef0d2f5fb7b133614812a6147cd68ceebc4acc9268b6419c5155a62bec606a1dc0d");

        assert_eq!(&built.raw[..260], expected_head.as_slice());
        assert_eq!(&built.raw[built.raw.len() - 72..], expected_tail.as_slice());

        ParsedTxV1::parse_and_verify(&built.raw).unwrap();
    }

    /// Byte-for-byte parity test against v1_tx.ts for multi-instruction, mixed-case
    /// base58 sorting and readonly-to-writable promotion.
    #[test]
    fn parity_v1_tx_ts_multi_instruction_sorting() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = 0x55 ^ (i as u8);
        }
        let signer = SigningKey::from_bytes(&seed);
        let pubkey = signer.verifying_key().to_bytes();
        let bh = decode_bs58_32("EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N").unwrap();
        let prog_a = decode_bs58_32("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr").unwrap();
        let prog_b = decode_bs58_32("11111111111111111111111111111111").unwrap();
        let k1 = decode_bs58_32("SysvarRent111111111111111111111111111111111").unwrap();
        let k2 = decode_bs58_32("SysvarC1ock11111111111111111111111111111111").unwrap();
        let k3 = decode_bs58_32("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap();
        let k4 = decode_bs58_32("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL").unwrap();

        let ix1 = Instruction {
            program_id: prog_a,
            accounts: vec![
                AccountMeta::readonly(k1),
                AccountMeta::writable(k2),
                AccountMeta::new(pubkey, true, false),
            ],
            data: b"hello-txv1-ix1".to_vec(),
        };
        let ix2 = Instruction {
            program_id: prog_b,
            accounts: vec![
                AccountMeta::readonly(k3),
                AccountMeta::writable(k1),
                AccountMeta::readonly(k4),
            ],
            data: vec![0xde, 0xad, 0xbe, 0xef],
        };

        let built = build_v1_transaction(&signer, &[ix1, ix2], bh, TxV1Config::default()).unwrap();
        let expected_hex = "810100040c000000cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b9020706d6fa0d1601bc9668b7c078134d65e9b30a34153a32b267f668d668f415ac1e06a7d51718c774c928566398691d5eb68b5eb8a39b4b6d5c73555b210000000006a7d517192c5c51218cc94c3d4af17f58daee089ba1fd44e3dbd98a0000000000000000000000000000000000000000000000000000000000000000000000008c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f859054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9400d03000000000205030e000303040002010068656c6c6f2d747876312d697831060204deadbeefd2c6657f39c00022257bbc59570d942c11f583bd2e015431b24240a584d2116415dbcb33e6e4dac5890472a9ccb0ed71f7388e0633989e4ae76c4e86fb92680a";
        let expected = hex_to_bytes(expected_hex);

        assert_eq!(built.raw.len(), 370);
        assert_eq!(built.raw.as_ref(), expected.as_slice());
        assert_eq!(
            built.signature_bs58(),
            "5DR84ELxvjTfRxsMDVuJpLHrXcDgzJXJWEs1ERhRQ9k7H5oF3azrWnEx8skx2NjAtJPWggH9KtqXPyN2TkH48xwB"
        );
        ParsedTxV1::parse_and_verify(&built.raw).unwrap();
    }

    #[test]
    fn priority_fee_config_bits_and_parallel_4kb_batch() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let bh = [0x42; 32];
        let prog = [0x11; 32];
        let cfg = TxV1Config {
            priority_fee_micro_lamports: Some(25_000),
            ..TxV1Config::default()
        };
        assert_eq!(cfg.config_mask(), 0b0_1111);

        let batch =
            generate_v1_batch_parallel(&signer, bh, prog, cfg, 64, MAX_TX_V1_SIZE, 100)
                .unwrap();
        assert_eq!(batch.len(), 64);
        for tx in &batch {
            assert_eq!(tx.raw.len(), 4096);
            let parsed = ParsedTxV1::parse_and_verify(&tx.raw).unwrap();
            assert_eq!(parsed.config_mask, 0b0_1111);
        }
        // Corrupting a single byte must fail signature verification.
        let mut corrupted = batch[0].raw.to_vec();
        corrupted[100] ^= 0x01;
        assert!(ParsedTxV1::parse_and_verify(&corrupted).is_err());
    }
}
