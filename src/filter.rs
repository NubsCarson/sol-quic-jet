use bytes::Bytes;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Serialize;

use crate::txv1::{
    CONFIG_BIT_PRIORITY_FEE, MAX_ACCOUNTS, MAX_INSTRUCTIONS, MAX_TX_V1_SIZE, Pubkey, SIGNATURE_LEN,
    TxV1Error, V1_VERSION_BYTE, decode_bs58_32,
};

/// Official IQLabs Code-In on-chain program ID.
pub const IQLABS_PROGRAM_ID_STR: &str = "9KLLchQVJpGkw4jPuUmnvqESdR7mtNCYr3qS4iQLabs";

/// Official Solana ComputeBudget program ID (optional helper alongside IQLabs instructions).
pub const COMPUTE_BUDGET_PROGRAM_ID_STR: &str = "ComputeBudget111111111111111111111111111111";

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
    MalformedTransaction,
    OversizedTransaction,
}

impl FilterRejectReason {
    /// Canonical HTTP status code for this rejection reason.
    pub const fn http_status_code(self) -> u16 {
        match self {
            Self::NonAllowlistedProgram | Self::V0AltUnsupported | Self::NoIqlabsInstruction => 403,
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

/// Summary metadata returned after a transaction passes structural and program allowlist checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTx {
    pub format: TxFormat,
    pub num_signatures: usize,
    pub num_accounts: usize,
    pub num_instructions: usize,
    pub iqlabs_instructions: usize,
}

/// Strict program allowlist filter guarding the QUIC TPU relay.
///
/// Only allows transactions whose EVERY top-level instruction targets either a required
/// IQLabs program or an optional helper program (ComputeBudget), AND that contain at least
/// one instruction targeting a required IQLabs program. Explicitly rejects v0 ALT transactions.
#[derive(Debug, Clone)]
pub struct TxAllowlistFilter {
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

    /// Validate EVERY transaction in a batch atomically.
    /// Returns the first failing index and structured rejection reason if any tx fails.
    pub fn validate_batch(
        &self,
        txs: &[Bytes],
    ) -> Result<Vec<ValidatedTx>, (usize, FilterRejection)> {
        let mut validated = Vec::with_capacity(txs.len());
        for (idx, tx) in txs.iter().enumerate() {
            match self.validate_tx(tx) {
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
            for &a_idx in &raw[offset..offset + acct_count] {
                if (a_idx as usize) >= num_accounts {
                    return Err(FilterRejection::malformed(
                        "txv1 instruction account index out of bounds",
                    ));
                }
            }
            offset = payload_end;
            program_indices.push(prog_idx);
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

        Ok(ValidatedTx {
            format: TxFormat::V1,
            num_signatures: num_sigs,
            num_accounts,
            num_instructions,
            iqlabs_instructions,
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
            for &a_idx in &raw[offset..ix_acct_end] {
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
            offset = ix_data_end;

            program_indices.push(prog_idx);
        }

        if offset != raw.len() {
            return Err(FilterRejection::malformed(
                "legacy transaction has trailing unparsed bytes",
            ));
        }

        let iqlabs_instructions =
            self.check_program_allowlist(accounts_slice, &program_indices)?;

        Ok(ValidatedTx {
            format: TxFormat::Legacy,
            num_signatures: sig_count,
            num_accounts,
            num_instructions,
            iqlabs_instructions,
        })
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
}
