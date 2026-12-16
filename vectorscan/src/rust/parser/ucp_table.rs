/*
 * Copyright (c) 2015, Intel Corporation
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *  * Neither the name of Intel Corporation nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

// Generated from parser/ucp_table.h and Utf8ComponentClass.cpp.
// Regenerate with python3 scripts/generate-ucp.py.

#[rustfmt::skip]
pub(super) const PROPERTIES: &[&str] = &[
    "C", "Cc", "Cf", "Cn", "Co", "Cs",
    "L", "Ll", "Lm", "Lo", "Lt", "Lu",
    "L&", "M", "Mc", "Me", "Mn", "N",
    "Nd", "Nl", "No", "P", "Pc", "Pd",
    "Pe", "Pf", "Pi", "Po", "Ps", "S",
    "Sc", "Sk", "Sm", "So", "Z", "Zl",
    "Zp", "Zs", "Xan", "Xps", "Xsp", "Xwd",
    "Arabic", "Armenian", "Avestan", "Balinese", "Bamum", "Batak",
    "Bengali", "Bopomofo", "Brahmi", "Braille", "Buginese", "Buhid",
    "Canadian_Aboriginal", "Carian", "Cham", "Cherokee", "Common", "Coptic",
    "Cuneiform", "Cypriot", "Cyrillic", "Deseret", "Devanagari", "Egyptian_Hieroglyphs",
    "Ethiopic", "Georgian", "Glagolitic", "Gothic", "Greek", "Gujarati",
    "Gurmukhi", "Han", "Hangul", "Hanunoo", "Hebrew", "Hiragana",
    "Imperial_Aramaic", "Inherited", "Inscriptional_Pahlavi", "Inscriptional_Parthian", "Javanese", "Kaithi",
    "Kannada", "Katakana", "Kayah_Li", "Kharoshthi", "Khmer", "Lao",
    "Latin", "Lepcha", "Limbu", "Linear_B", "Lisu", "Lycian",
    "Lydian", "Malayalam", "Mandaic", "Meetei_Mayek", "Mongolian", "Myanmar",
    "New_Tai_Lue", "Nko", "Ogham", "Ol_Chiki", "Old_Italic", "Old_Persian",
    "Old_South_Arabian", "Old_Turkic", "Oriya", "Osmanya", "Phags_Pa", "Phoenician",
    "Rejang", "Runic", "Samaritan", "Saurashtra", "Shavian", "Sinhala",
    "Sundanese", "Syloti_Nagri", "Syriac", "Tagalog", "Tagbanwa", "Tai_Le",
    "Tai_Tham", "Tai_Viet", "Tamil", "Telugu", "Thaana", "Thai",
    "Tibetan", "Tifinagh", "Ugaritic", "Vai", "Yi", "Any",
];

#[rustfmt::skip]
const OFFSETS: &[usize] = &[
    0, 1280, 1284, 1332, 2610, 2625, 2630, 3759, 5024, 5165, 6053, 6075,
    7333, 7589, 8087, 8402, 8417, 8969, 9232, 9363, 9397, 9534, 9892, 9908,
    9951, 10107, 10130, 10155, 10501, 10663, 11143, 11190, 11256, 11402, 11783, 11802,
    11805, 11808, 11825, 13091, 13117, 13143, 14411, 14530, 14545, 14551, 14556, 14565,
    14570, 14599, 14607, 14615, 14619, 14624, 14627, 14634, 14638, 14648, 14651, 15853,
    15861, 15870, 15884, 15905, 15909, 15920, 15925, 15993, 16011, 16016, 16020, 16102,
    16129, 16162, 16209, 16246, 16249, 16270, 16283, 16289, 16362, 16368, 16374, 16382,
    16386, 16415, 16438, 16444, 16462, 16472, 16509, 16587, 16594, 16605, 16621, 16625,
    16629, 16635, 16658, 16663, 16672, 16685, 16695, 16704, 16707, 16710, 16713, 16717,
    16723, 16727, 16731, 16760, 16766, 16770, 16776, 16782, 16787, 16792, 16798, 16802,
    16831, 16837, 16841, 16848, 16853, 16860, 16865, 16876, 16882, 16915, 16942, 16945,
    16950, 16965, 16972, 16978, 16983, 16990, 16994, 18274, 19548, 19896,
];

const DATA: &[u8] = include_bytes!("ucp_table.bin");

fn number(data: &mut &[u8]) -> u32 {
    let mut value = 0;
    let mut shift = 0;
    loop {
        let b = data[0];
        *data = &data[1..];
        value |= u32::from(b & 127) << shift;
        if b < 128 {
            return value;
        }
        shift += 7;
    }
}

// Each interval records the gap since the previous interval, then its
// inclusive length minus one. Keep surrogate code points in these ranges.
pub(super) fn ranges(name: &str) -> impl Iterator<Item = (u32, u32)> {
    let id = match name {
        "Xgraph" => Some(PROPERTIES.len()),
        "Xprint" => Some(PROPERTIES.len() + 1),
        "Xpunct" => Some(PROPERTIES.len() + 2),
        _ => PROPERTIES.iter().position(|&p| p == name),
    };
    let mut data = id.map_or(&DATA[..0], |i| &DATA[OFFSETS[i]..OFFSETS[i + 1]]);
    let mut last = 0;
    std::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        let lo = last + number(&mut data);
        let hi = lo + number(&mut data);
        last = hi + 1;
        Some((lo, hi))
    })
}

// Case pairs are sorted by source. Multiple destinations for the same
// source have a zero source delta and an independently signed distance.
pub(super) fn case_pairs() -> impl Iterator<Item = (u32, u32)> {
    let mut data = &DATA[*OFFSETS.last().unwrap()..];
    let mut base = 0;
    std::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        base += number(&mut data);
        let value = number(&mut data);
        let delta = ((value >> 1) as i32) ^ -((value & 1) as i32);
        Some((base, (base as i32 + delta) as u32))
    })
}
