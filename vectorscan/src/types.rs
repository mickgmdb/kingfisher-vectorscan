use bitflags::bitflags;

// Public bit values must match hs_compile.h even in a build without the sys crate.
bitflags! {
    #[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Flag: u32 {
        const CASELESS = 1;
        const DOTALL = 2;
        const MULTILINE = 4;
        const SINGLEMATCH = 8;
        const ALLOWEMPTY = 16;
        const UTF8 = 32;
        const UCP = 64;
        const PREFILTER = 128;
        const SOM_LEFTMOST = 256;
        const COMBINATION = 512;
        const QUIET = 1024;
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Pattern {
    pub(crate) expression: Vec<u8>,
    pub(crate) flags: Flag,
    pub(crate) id: Option<u32>,
}

impl Pattern {
    pub fn into_parts(self) -> (Vec<u8>, Flag, Option<u32>) {
        (self.expression, self.flags, self.id)
    }

    pub fn new(expression: Vec<u8>, flags: Flag, id: Option<u32>) -> Self {
        Self {
            expression,
            flags,
            id,
        }
    }
}

bitflags! {
    #[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
    pub struct ScanMode: u32 {
        const BLOCK = 1;
        const VECTORED = 4;
        const STREAM = 2;
        const SOM_SMALL = 67108864;
        const SOM_MEDIUM = 33554432;
        const SOM_LARGE = 16777216;
    }
}

/// The result returned by a scan callback
///
/// This is also called a "match event handler" in the Vectorscan C API documentation.
pub enum Scan {
    Continue,
    Terminate,
}
