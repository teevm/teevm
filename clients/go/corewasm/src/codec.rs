//! Length-prefixed binary encoding shared with the Go host.
//!
//! Integers are little-endian. A blob is `u32` length followed by that many bytes.
//! A string is a blob of UTF-8. An optional blob is a `u8` present flag (`0` or `1`)
//! and, when present, a blob. `u128` values are 16 little-endian bytes.

pub struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub fn finish(&self) -> Result<(), String> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err("trailing bytes in wasm input".to_string())
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| "wasm input overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| "truncated wasm input".to_string())?;
        self.offset = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, String> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("4 bytes");
        Ok(u32::from_le_bytes(bytes))
    }

    #[cfg(feature = "prove")]
    pub fn u64(&mut self) -> Result<u64, String> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("8 bytes");
        Ok(u64::from_le_bytes(bytes))
    }

    #[cfg(feature = "ic-cert")]
    pub fn u128(&mut self) -> Result<u128, String> {
        let bytes: [u8; 16] = self.take(16)?.try_into().expect("16 bytes");
        Ok(u128::from_le_bytes(bytes))
    }

    pub fn blob(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.u32()?).map_err(|_| "blob length overflow".to_string())?;
        self.take(len)
    }

    pub fn string(&mut self) -> Result<&'a str, String> {
        std::str::from_utf8(self.blob()?).map_err(|_| "wasm input is not UTF-8".to_string())
    }

    pub fn optional_blob(&mut self) -> Result<Option<&'a [u8]>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.blob()?)),
            _ => Err("optional flag must be 0 or 1".to_string()),
        }
    }

    pub fn bytes32(&mut self) -> Result<[u8; 32], String> {
        self.blob()?.try_into().map_err(|_| "expected 32 bytes".to_string())
    }
}

#[derive(Default)]
pub struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    #[cfg(feature = "prove")]
    pub fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    #[cfg(feature = "prove")]
    pub fn i64(&mut self, value: i64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub fn blob(&mut self, value: &[u8]) {
        self.u32(u32::try_from(value.len()).expect("blob fits in u32"));
        self.bytes.extend_from_slice(value);
    }

    pub fn string(&mut self, value: &str) {
        self.blob(value.as_bytes());
    }

    pub fn optional_blob(&mut self, value: Option<&[u8]>) {
        match value {
            None => self.u8(0),
            Some(bytes) => {
                self.u8(1);
                self.blob(bytes);
            }
        }
    }
}
