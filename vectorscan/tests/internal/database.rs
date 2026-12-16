//! Native database header and running CRC adapters.
use vectorscan::{crc32c_update, target_to_platform};

#[no_mangle]
unsafe extern "C" fn Crc32c_ComputeBuf(seed: u32, p: *const u8, n: usize) -> u32 {
    if n == 0 {
        return seed;
    }
    crc32c_update(seed, std::slice::from_raw_parts(p, n))
}

#[no_mangle]
extern "C" fn rust_target_to_platform(features: u64) -> u64 {
    target_to_platform(features)
}
