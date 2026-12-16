//! Unicode property sets used by the 8-bit PCRE1 verifier. Its Unicode
//! data follows 7.0. Restrict newer Unicode sets to code points already
//! assigned in that version, then restore assignments that moved between
//! categories or scripts. The table can be checked against pcre_exec
//! without linking PCRE into the scanner.

macro_rules! assigned {
    ($body:literal) => {
        concat!(r"[[", $body, r"]&&\p{Age=7.0}]")
    };
}

const LETTER: &str =
    assigned!(r"[[\p{L}\x{1885}-\x{1886}]--[\x{19b0}-\x{19c0}\x{19c8}\x{19c9}\x{1cf2}\x{1cf3}]]");
const ALNUM: &str = assigned!(
    r"[[\p{L}\p{N}\x{1885}-\x{1886}]--[\x{19b0}-\x{19c0}\x{19c8}\x{19c9}\x{1cf2}\x{1cf3}]]"
);
const WORD: &str = assigned!(
    r"[[\p{L}\p{N}_\x{1885}-\x{1886}]--[\x{19b0}-\x{19c0}\x{19c8}\x{19c9}\x{1cf2}\x{1cf3}]]"
);
const LOWER: &str = assigned!(r"[\p{Ll}--[\x{10d0}-\x{10fa}\x{10fd}-\x{10ff}]]");
const UPPER: &str = assigned!(r"[\p{Lu}--[\x{13a0}-\x{13f4}]]");
const DIGIT: &str = assigned!(r"\p{Nd}");
const SPACE: &str = r"\x09-\x0d\x85\x{180e}\p{Z}";

// PCRE only consults Unicode properties for these escapes in UCP mode.
// The character width comes from UTF-8 mode independently.
pub(super) fn class_body(c: char, ucp: bool) -> &'static str {
    match (c.to_ascii_lowercase(), ucp) {
        ('w', false) => "a-zA-Z0-9_",
        ('d', false) => "0-9",
        ('s', false) => r"\x09-\x0d\x20",
        ('w', true) => WORD,
        ('d', true) => DIGIT,
        ('s', true) => SPACE,
        _ => unreachable!(),
    }
}

// PCRE1 recognizes the exact Unicode 7 property and script names.
// regex-syntax also accepts aliases, newer scripts, and loose casing.
// Filter those out before constructing the Unicode set.
#[rustfmt::skip]
const NAMES:&[&str]=&[
    "Any", "Arabic", "Armenian", "Avestan", "Balinese", "Bamum",
    "Bassa_Vah", "Batak", "Bengali", "Bopomofo", "Brahmi", "Braille",
    "Buginese", "Buhid", "C", "Canadian_Aboriginal", "Carian", "Caucasian_Albanian",
    "Cc", "Cf", "Chakma", "Cham", "Cherokee", "Cn",
    "Co", "Common", "Coptic", "Cs", "Cuneiform", "Cypriot",
    "Cyrillic", "Deseret", "Devanagari", "Duployan", "Egyptian_Hieroglyphs", "Elbasan",
    "Ethiopic", "Georgian", "Glagolitic", "Gothic", "Grantha", "Greek",
    "Gujarati", "Gurmukhi", "Han", "Hangul", "Hanunoo", "Hebrew",
    "Hiragana", "Imperial_Aramaic", "Inherited", "Inscriptional_Pahlavi", "Inscriptional_Parthian", "Javanese",
    "Kaithi", "Kannada", "Katakana", "Kayah_Li", "Kharoshthi", "Khmer",
    "Khojki", "Khudawadi", "L", "L&", "Lao", "Latin",
    "Lepcha", "Limbu", "Linear_A", "Linear_B", "Lisu", "Ll",
    "Lm", "Lo", "Lt", "Lu", "Lycian", "Lydian",
    "M", "Mahajani", "Malayalam", "Mandaic", "Manichaean", "Mc",
    "Me", "Meetei_Mayek", "Mende_Kikakui", "Meroitic_Cursive", "Meroitic_Hieroglyphs", "Miao",
    "Mn", "Modi", "Mongolian", "Mro", "Myanmar", "N",
    "Nabataean", "Nd", "New_Tai_Lue", "Nko", "Nl", "No",
    "Ogham", "Ol_Chiki", "Old_Italic", "Old_North_Arabian", "Old_Permic", "Old_Persian",
    "Old_South_Arabian", "Old_Turkic", "Oriya", "Osmanya", "P", "Pahawh_Hmong",
    "Palmyrene", "Pau_Cin_Hau", "Pc", "Pd", "Pe", "Pf",
    "Phags_Pa", "Phoenician", "Pi", "Po", "Ps", "Psalter_Pahlavi",
    "Rejang", "Runic", "S", "Samaritan", "Saurashtra", "Sc",
    "Sharada", "Shavian", "Siddham", "Sinhala", "Sk", "Sm",
    "So", "Sora_Sompeng", "Sundanese", "Syloti_Nagri", "Syriac", "Tagalog",
    "Tagbanwa", "Tai_Le", "Tai_Tham", "Tai_Viet", "Takri", "Tamil",
    "Telugu", "Thaana", "Thai", "Tibetan", "Tifinagh", "Tirhuta",
    "Ugaritic", "Vai", "Warang_Citi", "Xan", "Xps", "Xsp",
    "Xuc", "Xwd", "Yi", "Z", "Zl", "Zp",
    "Zs",
];

pub(super) fn recognized(name: &str) -> bool {
    NAMES.binary_search(&name).is_ok()
}

// Names added by PCRE1 to the ordinary Unicode property names.
// Xuc encompasses characters allowed in the C/C++ universal character
// name syntax, including three ASCII punctuation characters.
pub(super) fn property(name: &str) -> Option<&'static str> {
    match name {
        "L&" => Some(assigned!(
            r"[[\p{Lu}\p{Ll}\p{Lt}]--[\x{10d0}-\x{10fa}\x{10fd}-\x{10ff}\x{13a0}-\x{13f4}]]"
        )),
        "Any" => Some(r"\x00-\x{10ffff}"),
        "C" => Some(r"\p{C}\P{Age=7.0}"),
        "Cn" => Some(r"\p{Cn}\P{Age=7.0}"),
        "Cs" => Some(r"[^\x00-\x{10ffff}]"),
        "L" => Some(LETTER),
        "Ll" => Some(LOWER),
        "Lu" => Some(UPPER),
        "Lo" => Some(assigned!(
            r"[[\p{Lo}\x{10d0}-\x{10fa}\x{10fd}-\x{10ff}\x{13a0}-\x{13f4}\x{1885}-\x{1886}]--[\x{19b0}-\x{19c0}\x{19c8}\x{19c9}\x{1cf2}\x{1cf3}]]"
        )),
        "M" => Some(assigned!(
            r"[[\p{M}\x{19b0}-\x{19c0}\x{19c8}\x{19c9}\x{1cf2}\x{1cf3}]--[\x{1885}-\x{1886}]]"
        )),
        "Mc" => Some(assigned!(
            r"[[\p{Mc}\x{19b0}-\x{19c0}\x{19c8}\x{19c9}\x{1cf2}\x{1cf3}\x{a9bd}]--[\x{1734}]]"
        )),
        "Mn" => Some(assigned!(
            r"[[\p{Mn}\x{1734}]--[\x{1885}-\x{1886}\x{a9bd}]]"
        )),
        "P" => Some(assigned!(r"\p{P}\x{166d}")),
        "Po" => Some(assigned!(r"\p{Po}\x{166d}")),
        "S" => Some(assigned!(r"[\p{S}--[\x{166d}]]")),
        "So" => Some(assigned!(r"[\p{So}--[\x{166d}]]")),
        "Arabic" => Some(assigned!(r"[\p{Arabic}--[\x{61c}\x{660}-\x{669}]]")),
        "Armenian" => Some(assigned!(r"[\p{Armenian}--[\x{589}]]")),
        "Common" => Some(r"\p{Common}\p{Cn}\p{Co}\P{Age=7.0}\x{589}\x{61c}\x{660}-\x{669}"),
        "Devanagari" => Some(assigned!(r"\p{Devanagari}\x{953}\x{954}")),
        "Inherited" => Some(assigned!(r"[\p{Inherited}--[\x{953}\x{954}]]")),
        "Xan" => Some(ALNUM),
        "Xps" | "Xsp" => Some(class_body('s', true)),
        "Xwd" => Some(class_body('w', true)),
        "Xuc" => Some(r"\x24\x40\x60\x{a0}-\x{10ffff}"),
        _ => None,
    }
}

pub(super) fn unicode_posix(name: &str, caseless: bool) -> Option<&'static str> {
    match name {
        "alnum" => Some(ALNUM),
        "alpha" => Some(LETTER),
        "blank" => Some(r"\x09\x{180e}\p{Zs}"),
        "digit" => Some(class_body('d', true)),
        // PCRE's PT_PXGRAPH and PT_PXPRINT include most format
        // characters. Only printable characters include space separators.
        "graph" => Some(assigned!(
            r"\p{L}\p{M}\p{N}\p{P}\p{S}[\p{Cf}&&[^\x{061c}\x{180e}\x{2066}-\x{2069}]]"
        )),
        "print" => Some(assigned!(
            r"\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}[\p{Cf}&&[^\x{061c}\x{2066}-\x{2069}]]"
        )),
        "punct" => Some(assigned!(r"\p{P}\x{166d}\x24\x2b\x3c-\x3e\x5e\x60\x7c\x7e")),
        "lower" | "upper" if caseless => Some(LETTER),
        "lower" => Some(LOWER),
        "upper" => Some(UPPER),
        "space" => Some(class_body('s', true)),
        "word" => Some(class_body('w', true)),
        _ => None,
    }
}
