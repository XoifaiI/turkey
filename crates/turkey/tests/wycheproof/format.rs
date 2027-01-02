pub const MAGIC: &[u8; 8] = b"TRKWYP01";
pub const MAX_FIELDS: usize = 8;
const MAX_FAILURE_REPORTS: usize = 32;

pub const OP_AES256GCM: u16 = 1;
pub const OP_AEGIS128L: u16 = 2;
pub const OP_AEGIS256: u16 = 3;
pub const OP_CHACHA20POLY1305: u16 = 4;
pub const OP_XCHACHA20POLY1305: u16 = 5;
pub const OP_X25519: u16 = 6;
pub const OP_ED25519_VERIFY: u16 = 7;
pub const OP_HMAC_SHA256: u16 = 8;
pub const OP_HMAC_SHA512: u16 = 9;
pub const OP_HKDF_SHA256: u16 = 10;
pub const OP_HKDF_SHA512: u16 = 11;
pub const OP_MLKEM_KEYGEN: u16 = 12;
pub const OP_MLKEM_ENCAPS: u16 = 13;
pub const OP_MLKEM_DECAPS_SEED: u16 = 14;
pub const OP_MLKEM_DECAPS_EXP: u16 = 15;
pub const OP_MLDSA_VERIFY: u16 = 16;
pub const OP_MLDSA_SIGN: u16 = 17;
pub const OP_SHA256: u16 = 18;
pub const OP_SHA512: u16 = 19;
pub const OP_SHA3_256: u16 = 20;
pub const OP_SHA3_512: u16 = 21;
pub const OP_SHAKE128: u16 = 22;
pub const OP_SHAKE256: u16 = 23;
pub const OP_AEGIS128X2: u16 = 24;
pub const OP_AEGIS128X4: u16 = 25;
pub const OP_AEGIS256X2: u16 = 26;
pub const OP_AEGIS256X4: u16 = 27;
pub const OP_AEGIS_MAC: u16 = 28;
pub const OP_BLAKE3: u16 = 29;
pub const OP_XWING: u16 = 30;
pub const OP_ED25519_SIGN: u16 = 31;
pub const OP_SLHDSA_KEYGEN: u16 = 32;
pub const OP_SLHDSA_SIGN: u16 = 33;
pub const OP_SLHDSA_VERIFY: u16 = 34;

pub const FLAG_X25519_ZERO_SHARED: u8 = 1 << 0;
pub const FLAG_ED25519_SMALL_ORDER: u8 = 1 << 0;
pub const FLAG_ED25519_MIXED_ORDER: u8 = 1 << 1;

pub const FLAG_MLDSA_FROM_SEED: u8 = 1 << 2;
pub const FLAG_MLDSA_INTERNAL_MU: u8 = 1 << 3;
pub const FLAG_MLDSA_RANDOMIZED: u8 = 1 << 4;

pub const FLAG_SLHDSA_INTERNAL: u8 = 1 << 4;
pub const FLAG_SLHDSA_RANDOMIZED: u8 = 1 << 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Invalid,
    Valid,
    Acceptable,
}

#[derive(Debug, Clone, Copy)]
pub struct VecRecord<'a> {
    pub op: u16,
    pub tc_id: u32,
    pub expect: Expect,
    pub flags: u8,
    pub n_fields: usize,
    pub fields: [&'a [u8]; MAX_FIELDS],
}

impl<'a> VecRecord<'a> {
    pub fn field(&self, idx: usize) -> &'a [u8] {
        assert!(
            idx < self.n_fields,
            "record op {} tc {} only has {} fields (requested {idx})",
            self.op,
            self.tc_id,
            self.n_fields
        );
        self.fields[idx]
    }
}

pub struct RecordIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> RecordIter<'a> {
    pub fn new(buf: &'a [u8]) -> Result<Self, String> {
        if buf.len() < MAGIC.len() || &buf[..MAGIC.len()] != MAGIC {
            return Err("invalid TRKWYP01 magic header".to_owned());
        }
        Ok(Self {
            buf,
            pos: MAGIC.len(),
        })
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "offset overflow".to_owned())?;
        if end > self.buf.len() {
            return Err(format!(
                "truncated TRKWYP01 stream at byte {} (need {n})",
                self.pos
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| "short u16".to_owned())?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| "short u32".to_owned())?;
        Ok(u32::from_le_bytes(b))
    }
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = Result<VecRecord<'a>, String>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() {
            return None;
        }
        Some(self.parse_one())
    }
}

impl<'a> RecordIter<'a> {
    fn parse_one(&mut self) -> Result<VecRecord<'a>, String> {
        let op = self.read_u16()?;
        let tc_id = self.read_u32()?;
        let meta = self.take(2)?;
        let expect = match meta[0] {
            0 => Expect::Invalid,
            1 => Expect::Valid,
            2 => Expect::Acceptable,
            other => {
                return Err(format!(
                    "invalid expect byte {other} for op {op} tc {tc_id}"
                ));
            }
        };
        let flags = meta[1];
        let n_fields = usize::from(self.read_u16()?);
        if n_fields > MAX_FIELDS {
            return Err(format!(
                "record op {op} tc {tc_id} has {n_fields} fields (max {MAX_FIELDS})"
            ));
        }
        let mut fields = [&b""[..]; MAX_FIELDS];
        for slot in fields.iter_mut().take(n_fields) {
            let len = self.read_u32()? as usize;
            *slot = self.take(len)?;
        }
        Ok(VecRecord {
            op,
            tc_id,
            expect,
            flags,
            n_fields,
            fields,
        })
    }
}

#[derive(Default)]
pub struct Stats {
    pub passed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub failures: Vec<String>,
}

impl Stats {
    pub fn pass(&mut self) {
        self.passed += 1;
    }

    pub fn skip(&mut self) {
        self.skipped += 1;
    }

    pub fn fail(&mut self, suite: &str, tc_id: u32, detail: &str) {
        self.failed += 1;
        if self.failures.len() < MAX_FAILURE_REPORTS {
            self.failures
                .push(format!("FAIL {suite} tc={tc_id}: {detail}"));
        }
    }
}
