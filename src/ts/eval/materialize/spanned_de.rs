//! Span-preserving direct `serde::Deserializer` over evaluated TypeScript config trees (`ARCH-TS-01`).
//!
//! Eliminates the span-destroying `EvalValue -> serde_json::Value -> serde_json::from_value`
//! roundtrip so unknown-field diagnostics and schema type errors report exact `file:line:col`
//! spans and source snippets.

use std::collections::HashMap;
use std::fmt;

use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

use crate::spec::unknown_fields::{
    format_unknown_field_with_candidates, SPEC_CUSTOM_CONTROL_FIELDS, SPEC_LAYOUT_CONTAINER_FIELDS,
};
use crate::ts::error::TsSpan;

/// Evaluated declarative node carrying its exact origin [`TsSpan`].
#[derive(Debug, Clone)]
pub(super) struct SpannedNode {
    pub(super) val: SpannedVal,
    pub(super) span: TsSpan,
}

#[derive(Debug, Clone)]
pub(super) enum SpannedVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Seq(Vec<SpannedNode>),
    Map(Vec<(String, TsSpan, SpannedNode)>),
}

impl SpannedNode {
    pub(super) fn new(val: SpannedVal, span: TsSpan) -> Self {
        Self { val, span }
    }

    pub(super) fn null(span: TsSpan) -> Self {
        Self::new(SpannedVal::Null, span)
    }

    pub(super) fn str(s: impl Into<String>, span: TsSpan) -> Self {
        Self::new(SpannedVal::Str(s.into()), span)
    }
}

/// Populate a map from dotted/indexed field path (e.g. `"compression.level"`,
/// `"sections[0].files[1].dest"`) to its exact [`TsSpan`].
pub(super) fn collect_path_spans(
    node: &SpannedNode,
    prefix: &str,
    out: &mut HashMap<String, TsSpan>,
) {
    if !prefix.is_empty() {
        out.entry(prefix.to_string())
            .or_insert_with(|| node.span.clone());
    }
    match &node.val {
        SpannedVal::Map(entries) => {
            for (k, kspan, v) in entries {
                let child_path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                // Key-level lookup uses value span for type mismatches, and we also record
                // `"<path>.__key"` for unknown-field errors pointing at the misspelled key itself.
                out.insert(child_path.clone(), v.span.clone());
                out.insert(format!("{child_path}.__key"), kspan.clone());
                collect_path_spans(v, &child_path, out);
            }
        }
        SpannedVal::Seq(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{prefix}[{idx}]");
                out.insert(child_path.clone(), item.span.clone());
                collect_path_spans(item, &child_path, out);
            }
        }
        _ => {}
    }
}

/// Look up the most specific [`TsSpan`] for `path`, walking up parent segments if needed.
pub(super) fn lookup_best_span(
    spans: &HashMap<String, TsSpan>,
    path: &str,
    prefer_key: bool,
    fallback: &TsSpan,
) -> TsSpan {
    if prefer_key {
        if let Some(s) = spans.get(&format!("{path}.__key")) {
            return s.clone();
        }
    }
    if let Some(s) = spans.get(path) {
        return s.clone();
    }
    let mut cur = path;
    while !cur.is_empty() {
        let next_dot = cur.rfind('.');
        let next_brk = cur.rfind('[');
        let cut = match (next_dot, next_brk) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        cur = &cur[..cut];
        if let Some(s) = spans.get(cur) {
            return s.clone();
        }
    }
    fallback.clone()
}

/// Recursively validate unknown keys inside untagged `layout` trees (`SpecLayoutNode`) with exact spans.
pub(super) fn check_spanned_layout_unknown_fields(
    root: &SpannedNode,
    errors: &mut Vec<(TsSpan, String)>,
) {
    let SpannedVal::Map(entries) = &root.val else {
        return;
    };
    for (k, _, v) in entries {
        if k == "ui" {
            if let SpannedVal::Map(ui_entries) = &v.val {
                for (uk, _, uv) in ui_entries {
                    if uk == "pages" {
                        check_pages_layouts(uv, "ui.pages", errors);
                    }
                }
            }
        } else if k == "uninstall" {
            if let SpannedVal::Map(un_entries) = &v.val {
                for (uk, _, uv) in un_entries {
                    if uk == "pages" {
                        check_pages_layouts(uv, "uninstall.pages", errors);
                    }
                }
            }
        }
    }
}

fn check_pages_layouts(
    pages: &SpannedNode,
    prefix: &str,
    errors: &mut Vec<(TsSpan, String)>,
) {
    let SpannedVal::Seq(items) = &pages.val else {
        return;
    };
    for (idx, page) in items.iter().enumerate() {
        let SpannedVal::Map(entries) = &page.val else {
            continue;
        };
        for (k, _, v) in entries {
            if k == "layout" {
                check_layout_node(v, &format!("{prefix}[{idx}].layout"), errors);
            }
        }
    }
}

fn check_layout_node(node: &SpannedNode, path: &str, errors: &mut Vec<(TsSpan, String)>) {
    let SpannedVal::Map(entries) = &node.val else {
        return;
    };
    let is_container = entries.iter().any(|(k, _, _)| k == "type");
    let is_control = entries.iter().any(|(k, _, _)| k == "kind");
    let allowed: &[&str] = if is_container && !is_control {
        SPEC_LAYOUT_CONTAINER_FIELDS
    } else if is_control && !is_container {
        SPEC_CUSTOM_CONTROL_FIELDS
    } else {
        return;
    };

    for (k, kspan, v) in entries {
        if !allowed.contains(&k.as_str()) {
            errors.push((
                kspan.clone(),
                format!(
                    "{path}.{k}: {}",
                    format_unknown_field_with_candidates(k, allowed)
                ),
            ));
        }
        if k == "children" {
            if let SpannedVal::Seq(children) = &v.val {
                for (i, ch) in children.iter().enumerate() {
                    check_layout_node(ch, &format!("{path}.children[{i}]"), errors);
                }
            }
        }
    }
}

// ============================================================================
// Direct `serde::Deserializer` for `&SpannedNode`
// ============================================================================

#[derive(Debug, Clone)]
pub(super) struct SpannedDeError(pub(super) String);

impl fmt::Display for SpannedDeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SpannedDeError {}

impl de::Error for SpannedDeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl SpannedNode {
    fn unexpected(&self) -> de::Unexpected<'_> {
        match &self.val {
            SpannedVal::Null => de::Unexpected::Unit,
            SpannedVal::Bool(b) => de::Unexpected::Bool(*b),
            SpannedVal::Int(i) => de::Unexpected::Signed(*i),
            SpannedVal::Float(f) => de::Unexpected::Float(*f),
            SpannedVal::Str(s) => de::Unexpected::Str(s),
            SpannedVal::Seq(_) => de::Unexpected::Seq,
            SpannedVal::Map(_) => de::Unexpected::Map,
        }
    }
}

impl<'de> Deserializer<'de> for &'de SpannedNode {
    type Error = SpannedDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Null => visitor.visit_unit(),
            SpannedVal::Bool(b) => visitor.visit_bool(*b),
            SpannedVal::Int(i) => {
                if *i >= 0 {
                    visitor.visit_u64(*i as u64)
                } else {
                    visitor.visit_i64(*i)
                }
            }
            SpannedVal::Float(f) => visitor.visit_f64(*f),
            SpannedVal::Str(s) => visitor.visit_borrowed_str(s),
            SpannedVal::Seq(items) => visitor.visit_seq(SpannedSeqAccess {
                iter: items.iter(),
            }),
            SpannedVal::Map(entries) => visitor.visit_map(SpannedMapAccess {
                iter: entries.iter(),
                pending_val: None,
            }),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Bool(b) => visitor.visit_bool(*b),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_i64(visitor)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_i64(visitor)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_i64(visitor)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Int(i) => visitor.visit_i64(*i),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_u64(visitor)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_u64(visitor)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_u64(visitor)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Int(i) if *i >= 0 => visitor.visit_u64(*i as u64),
            SpannedVal::Int(i) => Err(de::Error::invalid_value(
                de::Unexpected::Signed(*i),
                &visitor,
            )),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_f64(visitor)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Int(i) => visitor.visit_f64(*i as f64),
            SpannedVal::Float(f) => visitor.visit_f64(*f),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Str(s) => visitor.visit_borrowed_str(s),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Null => visitor.visit_unit(),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Seq(items) => visitor.visit_seq(SpannedSeqAccess {
                iter: items.iter(),
            }),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Map(entries) => visitor.visit_map(SpannedMapAccess {
                iter: entries.iter(),
                pending_val: None,
            }),
            _ => Err(de::Error::invalid_type(self.unexpected(), &visitor)),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match &self.val {
            SpannedVal::Str(s) => visitor.visit_enum(s.as_str().into_deserializer()),
            SpannedVal::Map(entries) => {
                if entries.len() != 1 {
                    return Err(de::Error::invalid_value(
                        de::Unexpected::Map,
                        &"map with a single key",
                    ));
                }
                let (key, _, val) = &entries[0];
                visitor.visit_enum(SpannedEnumAccess { key, val })
            }
            _ => Err(de::Error::invalid_type(
                self.unexpected(),
                &"string or map",
            )),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }
}

struct SpannedSeqAccess<'de> {
    iter: std::slice::Iter<'de, SpannedNode>,
}

impl<'de> SeqAccess<'de> for SpannedSeqAccess<'de> {
    type Error = SpannedDeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        match self.iter.next() {
            Some(item) => seed.deserialize(item).map(Some),
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct SpannedMapAccess<'de> {
    iter: std::slice::Iter<'de, (String, TsSpan, SpannedNode)>,
    pending_val: Option<&'de SpannedNode>,
}

impl<'de> MapAccess<'de> for SpannedMapAccess<'de> {
    type Error = SpannedDeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.iter.next() {
            Some((k, _, v)) => {
                self.pending_val = Some(v);
                seed.deserialize(k.as_str().into_deserializer()).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let val = self
            .pending_val
            .take()
            .ok_or_else(|| de::Error::custom("value is missing"))?;
        seed.deserialize(val)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct SpannedEnumAccess<'de> {
    key: &'de str,
    val: &'de SpannedNode,
}

impl<'de> EnumAccess<'de> for SpannedEnumAccess<'de> {
    type Error = SpannedDeError;
    type Variant = SpannedVariantAccess<'de>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let v = seed.deserialize(self.key.into_deserializer())?;
        Ok((v, SpannedVariantAccess { val: self.val }))
    }
}

struct SpannedVariantAccess<'de> {
    val: &'de SpannedNode,
}

impl<'de> VariantAccess<'de> for SpannedVariantAccess<'de> {
    type Error = SpannedDeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        match &self.val.val {
            SpannedVal::Null => Ok(()),
            _ => Err(de::Error::invalid_type(
                self.val.unexpected(),
                &"unit variant",
            )),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(self.val)
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.val.deserialize_seq(visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.val.deserialize_map(visitor)
    }
}
