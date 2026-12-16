//! virtio-net framing rules that need no hardware: the per-packet header and the validation of the
//! length the device reports. The kernel driver only moves buffers across the virtqueues.
use crate::{Error, eth};

/// Net header size: 10 bytes for legacy devices, 12 once VIRTIO_F_VERSION_1 is negotiated (the
/// `num_buffers` field is then always present).
pub const fn header_len(modern: bool) -> usize {
    if modern { 12 } else { 10 }
}

/// Header to prepend to every transmitted frame: no checksum offload, no GSO, so all zero.
pub fn tx_header(modern: bool) -> [u8; 12] {
    let _ = modern;
    [0; 12]
}

/// Validates a received buffer. `buf` is the whole receive buffer, `used_len` the length the device
/// wrote (device input: not trusted). The device must have written at least the header and at most
/// the buffer, the header must request nothing (flags and gso_type zero, as no offload was
/// negotiated), and the frame must hold at least an Ethernet header and at most
/// [`eth::MAX_FRAME`] bytes (the caller copies it into a buffer of that size). Returns the frame.
pub fn rx_frame(buf: &[u8], used_len: u32, modern: bool) -> Result<&[u8], Error> {
    let hl = header_len(modern);
    let n = usize::try_from(used_len).map_err(|_| Error::BadLength)?;
    if n > buf.len() {
        return Err(Error::BadLength);
    }
    if n < hl + eth::HEADER_LEN {
        return Err(Error::Truncated);
    }
    if n - hl > eth::MAX_FRAME {
        return Err(Error::BadLength);
    }
    if buf[0] != 0 || buf[1] != 0 {
        return Err(Error::Unsupported);
    }
    Ok(&buf[hl..n])
}
