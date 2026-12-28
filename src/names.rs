//! The encodings of names that are not UTF-8.

use std::sync::OnceLock;

/// How names are encoded that are not UTF-8, for
/// [`Archive::set_name_encoding`](crate::Archive::set_name_encoding).
///
/// Older archives do not say which encoding they use. It is mostly the one of the computer where
/// they were made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameEncoding {
    /// In ZIP and RAR archives, Japanese names are recognized. All others are taken as `Cp437` in
    /// ZIP archives, which is what the format says, and as `Windows1252` in the other formats.
    #[default]
    Auto,
    /// MS-DOS in the USA.
    Cp437,
    /// MS-DOS in Central Europe. ZIP archives made by Windows there use it, too.
    Cp852,
    /// Windows in Central Europe.
    Windows1250,
    /// Windows in Western Europe. This includes Latin-1.
    Windows1252,
    /// Shift-JIS, with the additions of Windows, for Japanese.
    ShiftJis,
}

// The characters from 0x80 on. Bytes without a character are control characters here, so that
// different names stay different.
const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐\
    └┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{A0}";
const CP852: &str = "ÇüéâäůćçłëŐőîŹÄĆÉĹĺôöĽľŚśÖÜŤťŁ×čáíóúĄąŽžĘę¬źČş«»░▒▓│┤ÁÂĚŞ╣║╗╝Żż┐\
    └┴┬├─┼Ăă╚╔╩╦╠═╬¤đĐĎËďŇÍÎě┘┌█▄ŢŮ▀ÓßÔŃńňŠšŔÚŕŰýÝţ´\u{AD}˝˛ˇ˘§÷¸°¨˙űŘř■\u{A0}";
const WINDOWS_1250: &str = "€\u{81}‚\u{83}„…†‡\u{88}‰Š‹ŚŤŽŹ\u{90}‘’“”•–—\u{98}™š›śťžź\u{A0}ˇ˘Ł¤Ą¦§¨©Ş«¬\u{AD}®Ż°±˛ł´µ¶·¸ąş»Ľ˝ľż\
    ŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙";
const WINDOWS_1252: &str = "€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8D}Ž\u{8F}\u{90}‘’“”•–—˜™š›œ\u{9D}žŸ\u{A0}¡¢£¤¥¦§¨©ª«¬\u{AD}®¯°±²³´µ¶·¸¹º»¼½¾¿\
    ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ";

/// The characters of two bytes in Shift-JIS. Each line is for a first byte, from 0x81 to 0x9F and
/// from 0xE0 to 0xFC, and has a character for each second byte, from 0x40 to 0xFC without 0x7F.
/// U+FFFD is where there is none.
const SHIFT_JIS: &str = include_str!("shift_jis.txt");
/// How many second bytes there are.
const SECOND: usize = 188;

/// All characters of two bytes, line after line.
fn shift_jis_table() -> &'static [char] {
    static TABLE: OnceLock<Vec<char>> = OnceLock::new();
    TABLE.get_or_init(|| SHIFT_JIS.lines().flat_map(str::chars).collect())
}

fn shift_jis(first: u8, second: u8) -> Option<char> {
    let line = match first {
        0x81..=0x9F => first - 0x81,
        0xE0..=0xFC => first - 0xE0 + 31,
        _ => return None,
    };
    let column = match second {
        0x40..=0x7E => second - 0x40,
        0x80..=0xFC => second - 0x41,
        _ => return None,
    };
    let c = shift_jis_table().get(line as usize * SECOND + column as usize);
    c.copied().filter(|c| *c != char::REPLACEMENT_CHARACTER)
}

/// Calls `f` for each character with its bytes, or with None if these bytes have no character.
fn each_shift_jis(name: &[u8], mut f: impl FnMut(&[u8], Option<char>)) {
    let mut rest = name;
    while let &[first, ..] = rest {
        let (len, c) = match first {
            0..0x80 => (1, Some(first as char)),
            // Narrow katakana.
            0xA1..=0xDF => (1, char::from_u32(0xFF61 + (first - 0xA1) as u32)),
            _ => match rest.get(1).and_then(|second| shift_jis(first, *second)) {
                Some(c) => (2, Some(c)),
                None => (1, None),
            },
        };
        f(&rest[..len], c);
        rest = &rest[len..];
    }
}

impl NameEncoding {
    /// The characters from 0x80 on, for the encodings with one byte for each.
    fn table(self) -> Option<&'static str> {
        match self {
            NameEncoding::Cp437 => Some(CP437),
            NameEncoding::Cp852 => Some(CP852),
            NameEncoding::Windows1250 => Some(WINDOWS_1250),
            NameEncoding::Windows1252 | NameEncoding::Auto => Some(WINDOWS_1252),
            NameEncoding::ShiftJis => None,
        }
    }

    fn decode(self, name: &[u8]) -> String {
        let mut out = String::new();
        match self.table() {
            Some(table) => {
                let high: Vec<char> = table.chars().collect();
                out.extend(name.iter().map(|&b| match b {
                    0..0x80 => b as char,
                    _ => high[b as usize - 0x80],
                }));
            }
            // Wrong bytes stay different here, too.
            None => each_shift_jis(name, |bytes, c| out.push(c.unwrap_or(bytes[0] as char))),
        }
        out
    }
}

/// Decodes the names of an archive, and finds out whether they could be Japanese.
pub(crate) struct Names {
    encoding: NameEncoding,
    is_auto: bool,
    /// Whether all names so far are possible in Shift-JIS.
    fits: bool,
    score: i64,
}

impl Names {
    /// `usual` is what to use for [`NameEncoding::Auto`].
    pub(crate) fn new(encoding: NameEncoding, usual: NameEncoding) -> Self {
        let is_auto = encoding == NameEncoding::Auto;
        Names {
            encoding: if is_auto { usual } else { encoding },
            is_auto,
            fits: true,
            score: 0,
        }
    }

    pub(crate) fn decode(&mut self, name: &[u8]) -> String {
        if let Ok(s) = std::str::from_utf8(name) {
            return s.to_owned();
        }
        if self.is_auto && self.fits {
            self.look_at(name);
        }
        self.encoding.decode(name)
    }

    /// Most European names are not possible in Shift-JIS. In those that are, the second byte of a
    /// character is mostly a normal letter, and there are seldom two such characters in a row.
    fn look_at(&mut self, name: &[u8]) {
        // Whether the last character was a kana, and what it did to the score.
        let mut last_kana = None;
        each_shift_jis(name, |bytes, c| {
            let Some(c) = c else {
                self.fits = false;
                return;
            };
            if bytes.len() == 1 {
                last_kana = None;
                return;
            }
            let mut change = if bytes[1].is_ascii_alphabetic() {
                -1
            } else {
                1
            };
            let is_kana = matches!(c, '\u{3041}'..='\u{30FF}');
            if let Some(last) = last_kana.filter(|_| is_kana) {
                // Two in a row are a good sign, whatever their bytes are.
                self.score += 1 - last;
                change = 1;
            }
            self.score += change;
            last_kana = is_kana.then_some(change);
        });
    }

    /// Whether the names are most likely in Shift-JIS, but were decoded as something else.
    pub(crate) fn are_japanese(&self) -> bool {
        self.is_auto && self.fits && self.score >= 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use NameEncoding::*;

    /// None if a character is not in the encoding.
    fn encode(encoding: NameEncoding, name: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for c in name.chars() {
            if c.is_ascii() {
                out.push(c as u8);
            } else if let Some(table) = encoding.table() {
                out.push(table.chars().position(|t| t == c)? as u8 + 0x80);
            } else {
                let i = shift_jis_table().iter().position(|t| *t == c)?;
                let (line, column) = ((i / SECOND) as u8, (i % SECOND) as u8);
                out.push(line + if line < 31 { 0x81 } else { 0xE0 - 31 });
                out.push(column + if column < 63 { 0x40 } else { 0x41 });
            }
        }
        Some(out)
    }

    #[test]
    fn known_names() {
        for (encoding, bytes, name) in [
            (Cp437, &b"\x81\xE1\xFF"[..], "üß\u{A0}"),
            (Cp852, b"\xA7lt\xEC k\x93\xE5", "žltý kôň"),
            (Windows1250, b"\x9Elt\xFD k\xF4\xF2", "žltý kôň"),
            (Windows1252, b"\x80\xE9\x81", "€é\u{81}"),
            // Here 0x5C and 0x7C are parts of characters.
            (ShiftJis, b"\x83\x5C\x83\x7C\\\xB1", "ソポ\\ｱ"),
            (ShiftJis, b"\x95\x5C\xFC\x4B\xFF\x81", "表黑\u{FF}\u{81}"),
        ] {
            assert_eq!(encoding.decode(bytes), name);
        }
        for encoding in [Cp437, Cp852, Windows1250, Windows1252] {
            assert_eq!(encoding.table().unwrap().chars().count(), 128);
        }
        assert_eq!(shift_jis_table().len(), 60 * SECOND);
    }

    fn are_japanese(encoding: NameEncoding, name: &str) -> Option<bool> {
        let mut names = Names::new(Auto, Cp437);
        names.decode(&encode(encoding, name)?);
        Some(names.are_japanese())
    }

    #[test]
    fn recognize_japanese() {
        for name in [
            "ソフト/表紙.txt",
            "テスト.txt",
            "ポスター.txt",
            "第1巻.txt",
            "ほしのうた.mp3",
        ] {
            assert_eq!(are_japanese(ShiftJis, name), Some(true), "{name}");
        }
        for name in [
            "château.txt",
            "café.txt",
            "Müller.txt",
            "čučoriedka.txt",
            "žltý kôň.txt",
            "šéf.txt",
            "kľúče.txt",
            "Ľuboš.txt",
            "příliš žluťoučký kůň.txt",
            "ÄÖÜ.txt",
            "façade à côté.txt",
        ] {
            for encoding in [Cp437, Cp852, Windows1250, Windows1252] {
                assert_ne!(
                    are_japanese(encoding, name),
                    Some(true),
                    "{name} {encoding:?}"
                );
            }
        }
    }
}
