//! Zero-allocation ASCII case-insensitive keys (`IndexMap`/`IndexSet` compatible without `unsafe`)
//! and zero-dependency wildcard matching for NSIS identifiers, filenames, and patterns.

use std::fmt;
use std::hash::{Hash, Hasher};

use indexmap::Equivalent;

#[inline]
fn hash_ascii_ci<H: Hasher>(s: &str, state: &mut H) {
    for &b in s.as_bytes() {
        state.write_u8(b.to_ascii_lowercase());
    }
    state.write_u8(0xff);
}

/// Owned ASCII case-insensitive key preserving original casing.
#[derive(Debug, Clone)]
pub(crate) struct AsciiCi(pub String);

impl AsciiCi {
    #[inline]
    pub(crate) fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for AsciiCi {
    #[inline]
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for AsciiCi {
    #[inline]
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl AsRef<str> for AsciiCi {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq for AsciiCi {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for AsciiCi {}

impl Hash for AsciiCi {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_ascii_ci(&self.0, state);
    }
}

impl fmt::Display for AsciiCi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Borrowed zero-allocation lookup key for `IndexMap<AsciiCi, _>` / `IndexMap<AsciiCiStatic, _>`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AsciiCiRef<'a>(pub &'a str);

impl PartialEq for AsciiCiRef<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for AsciiCiRef<'_> {}

impl Hash for AsciiCiRef<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_ascii_ci(self.0, state);
    }
}

impl Equivalent<AsciiCi> for AsciiCiRef<'_> {
    #[inline]
    fn equivalent(&self, key: &AsciiCi) -> bool {
        self.0.eq_ignore_ascii_case(&key.0)
    }
}

/// Static ASCII case-insensitive key for `OnceLock` lookup tables.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AsciiCiStatic(pub &'static str);

impl PartialEq for AsciiCiStatic {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for AsciiCiStatic {}

impl Hash for AsciiCiStatic {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_ascii_ci(self.0, state);
    }
}

impl Equivalent<AsciiCiStatic> for AsciiCiRef<'_> {
    #[inline]
    fn equivalent(&self, key: &AsciiCiStatic) -> bool {
        self.0.eq_ignore_ascii_case(key.0)
    }
}

/// Zero-allocation, stack-free ASCII case-insensitive wildcard matcher supporting `*` and `?`.
pub(crate) fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let mut p = pattern;
    let mut t = text;
    let mut star_p: Option<&str> = None;
    let mut star_t: &str = "";

    loop {
        match (p.chars().next(), t.chars().next()) {
            (Some('*'), _) => {
                p = &p[1..];
                star_p = Some(p);
                star_t = t;
            }
            (Some('?'), Some(tc)) => {
                p = &p[1..];
                t = &t[tc.len_utf8()..];
            }
            (Some(pc), Some(tc)) if pc.eq_ignore_ascii_case(&tc) => {
                p = &p[pc.len_utf8()..];
                t = &t[tc.len_utf8()..];
            }
            (None, None) => return true,
            _ => {
                if let Some(sp) = star_p {
                    if let Some(tc) = star_t.chars().next() {
                        star_t = &star_t[tc.len_utf8()..];
                        t = star_t;
                        p = sp;
                        continue;
                    }
                }
                return false;
            }
        }
    }
}

/// Windows/NSIS filename wildcard matcher (`*.*` matches names with or without an extension).
#[inline]
pub(crate) fn nsis_file_wildcard_match_ci(pattern: &str, name: &str) -> bool {
    if pattern == "*.*" {
        true
    } else {
        wildcard_match_ci(pattern, name)
    }
}
