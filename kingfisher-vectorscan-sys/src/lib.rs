#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

// Keep bindgen's original types and use the same exported C symbols as other
// callers. Explicitly selecting the reference library overrides the default.
#[cfg(all(feature = "rust", not(feature = "native")))]
extern crate vectorscan_capi as _;

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
