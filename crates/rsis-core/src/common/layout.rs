//! Zero-dependency pure-Rust Flexbox / Stack / Grid layout engine for RSIS declarative screens.
//!
//! Shared between the compiler (compile-time validation & tests) and `rsis-stub` (live `WM_INITDIALOG`
//! and `WM_SIZE` reflow on DPI-scaled and resizable Win32 windows). Compiles with
//! `default-features = false` with zero `serde` or `unsafe` code.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::cursor::{CursorReader, CursorWriter};
use super::error::ContainerError;

/// Maximum layout tree recursion depth enforced during binary decode and solving.
pub const MAX_LAYOUT_DEPTH: usize = 32;
/// Maximum children per layout node enforced during binary decode.
pub const MAX_LAYOUT_CHILDREN: usize = 512;

/// Container layout mode for a [`LayoutNode`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum LayoutKind {
    /// Leaf referring to `page.controls[control_index]`.
    #[default]
    Control = 0,
    /// Vertical flex stack (top -> bottom).
    Column = 1,
    /// Horizontal flex stack (left -> right).
    Row = 2,
    /// Equal-width N-column grid (`columns >= 1`) flowing row-by-row.
    Grid = 3,
    /// Layered overlay stack (children share the padded container box).
    Stack = 4,
    /// Flexible empty spacer.
    Spacer = 5,
    /// Direct2D rounded card container (`control_index` identifies the card control itself,
    /// while `children` are laid out vertically inside the card's padded client region).
    Card = 6,
}

impl LayoutKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Control),
            1 => Some(Self::Column),
            2 => Some(Self::Row),
            3 => Some(Self::Grid),
            4 => Some(Self::Stack),
            5 => Some(Self::Spacer),
            6 => Some(Self::Card),
            _ => None,
        }
    }
}

/// Cross-axis alignment (`align-items`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum LayoutAlign {
    Start = 0,
    Center = 1,
    End = 2,
    #[default]
    Stretch = 3,
}

impl LayoutAlign {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Start),
            1 => Some(Self::Center),
            2 => Some(Self::End),
            3 => Some(Self::Stretch),
            _ => None,
        }
    }
}

/// Main-axis content distribution (`justify-content`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum LayoutJustify {
    #[default]
    Start = 0,
    Center = 1,
    End = 2,
    SpaceBetween = 3,
    SpaceAround = 4,
}

impl LayoutJustify {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Start),
            1 => Some(Self::Center),
            2 => Some(Self::End),
            3 => Some(Self::SpaceBetween),
            4 => Some(Self::SpaceAround),
            _ => None,
        }
    }
}

/// Recursive declarative layout node stored inside `ManifestMui2PageMeta`.
///
/// All dimensions (`width`, `height`, `min_width`, `min_height`, `gap`, `padding`, `margin`) are
/// expressed in logical dialog units (DLUs) and scaled smoothly to screen pixels by [`solve_layout`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct LayoutNode {
    pub kind: LayoutKind,
    /// Index into `ManifestPage::controls` for `Control` and `Card` nodes.
    pub control_index: Option<u16>,
    /// Explicit width in DLUs (`0` = auto / flex / stretch).
    pub width: i16,
    /// Explicit height in DLUs (`0` = auto / flex / intrinsic default).
    pub height: i16,
    pub min_width: i16,
    pub min_height: i16,
    /// Flex grow weight (`0` = fixed/intrinsic, `> 0` shares remaining main-axis space proportionally).
    pub flex: u16,
    /// Inner spacing between children (DLUs).
    pub gap: i16,
    /// Padding `[top, right, bottom, left]` (DLUs).
    pub padding: [i16; 4],
    /// Margin `[top, right, bottom, left]` (DLUs).
    pub margin: [i16; 4],
    pub align: LayoutAlign,
    pub justify: LayoutJustify,
    /// Number of columns for [`LayoutKind::Grid`] (defaults to `2` if `0`).
    pub columns: u16,
    pub children: Vec<LayoutNode>,
}

impl LayoutNode {
    /// Validate recursion depth (`<= MAX_LAYOUT_DEPTH`), grid columns, and child counts
    /// (`<= MAX_LAYOUT_CHILDREN`) before serialization.
    pub fn validate(&self) -> Result<(), ContainerError> {
        self.validate_depth(0)
    }

    fn validate_depth(&self, depth: usize) -> Result<(), ContainerError> {
        if depth > MAX_LAYOUT_DEPTH {
            return Err(ContainerError::LimitExceeded {
                kind: "layout.depth",
                limit: MAX_LAYOUT_DEPTH,
            });
        }
        if (self.columns as usize) > MAX_LAYOUT_CHILDREN {
            return Err(ContainerError::LimitExceeded {
                kind: "layout.columns",
                limit: MAX_LAYOUT_CHILDREN,
            });
        }
        if self.children.len() > MAX_LAYOUT_CHILDREN {
            return Err(ContainerError::LimitExceeded {
                kind: "layout.children",
                limit: MAX_LAYOUT_CHILDREN,
            });
        }
        for ch in &self.children {
            ch.validate_depth(depth + 1)?;
        }
        Ok(())
    }

    /// Validate that every `control_index` referenced in this tree is `< control_count`.
    pub fn validate_control_indices(&self, control_count: usize) -> Result<(), ContainerError> {
        self.validate_control_indices_depth(control_count, 0)
    }

    fn validate_control_indices_depth(
        &self,
        control_count: usize,
        depth: usize,
    ) -> Result<(), ContainerError> {
        if depth > MAX_LAYOUT_DEPTH {
            return Err(ContainerError::LimitExceeded {
                kind: "layout.depth",
                limit: MAX_LAYOUT_DEPTH,
            });
        }
        if let Some(idx) = self.control_index {
            if (idx as usize) >= control_count {
                return Err(ContainerError::InvalidLayout(
                    "LayoutNode control_index exceeds page.controls length",
                ));
            }
        }
        for ch in &self.children {
            ch.validate_control_indices_depth(control_count, depth + 1)?;
        }
        Ok(())
    }

    pub fn write_to(&self, w: &mut CursorWriter) -> Result<(), ContainerError> {
        self.validate()?;
        self.write_depth(w, 0)
    }

    fn write_depth(&self, w: &mut CursorWriter, depth: usize) -> Result<(), ContainerError> {
        if depth > MAX_LAYOUT_DEPTH {
            return Err(ContainerError::LimitExceeded {
                kind: "layout.depth",
                limit: MAX_LAYOUT_DEPTH,
            });
        }
        w.write_u8(self.kind.to_u8());
        match self.control_index {
            Some(idx) => {
                w.write_bool(true);
                w.write_u16(idx);
            }
            None => w.write_bool(false),
        }
        w.write_i16(self.width);
        w.write_i16(self.height);
        w.write_i16(self.min_width);
        w.write_i16(self.min_height);
        w.write_u16(self.flex);
        w.write_i16(self.gap);
        for p in self.padding {
            w.write_i16(p);
        }
        for m in self.margin {
            w.write_i16(m);
        }
        w.write_u8(self.align.to_u8());
        w.write_u8(self.justify.to_u8());
        w.write_u16(self.columns);
        w.try_write_count(self.children.len(), "layout.children")?;
        for ch in &self.children {
            ch.write_depth(w, depth + 1)?;
        }
        Ok(())
    }

    pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        Self::read_depth(r, 0)
    }

    fn read_depth(r: &mut CursorReader<'_>, depth: usize) -> Result<Self, ContainerError> {
        if depth > MAX_LAYOUT_DEPTH {
            return Err(ContainerError::LimitExceeded {
                kind: "layout.depth",
                limit: MAX_LAYOUT_DEPTH,
            });
        }
        let kind_raw = r.read_u8()?;
        let kind = LayoutKind::from_u8(kind_raw).ok_or(ContainerError::InvalidEnum {
            kind: "LayoutKind",
            value: kind_raw as u32,
        })?;
        let control_index = if r.read_bool()? {
            Some(r.read_u16()?)
        } else {
            None
        };
        let width = r.read_i16()?;
        let height = r.read_i16()?;
        let min_width = r.read_i16()?;
        let min_height = r.read_i16()?;
        let flex = r.read_u16()?;
        let gap = r.read_i16()?;
        let padding = [r.read_i16()?, r.read_i16()?, r.read_i16()?, r.read_i16()?];
        let margin = [r.read_i16()?, r.read_i16()?, r.read_i16()?, r.read_i16()?];
        let align_raw = r.read_u8()?;
        let align = LayoutAlign::from_u8(align_raw).ok_or(ContainerError::InvalidEnum {
            kind: "LayoutAlign",
            value: align_raw as u32,
        })?;
        let justify_raw = r.read_u8()?;
        let justify = LayoutJustify::from_u8(justify_raw).ok_or(ContainerError::InvalidEnum {
            kind: "LayoutJustify",
            value: justify_raw as u32,
        })?;
        let columns = r.read_u16()?;
        if (columns as usize) > MAX_LAYOUT_CHILDREN {
            return Err(ContainerError::LimitExceeded {
                kind: "layout.columns",
                limit: MAX_LAYOUT_CHILDREN,
            });
        }
        let child_count = r.read_count(MAX_LAYOUT_CHILDREN, "layout.children")?;
        let mut children = Vec::with_capacity(child_count.min(64));
        for _ in 0..child_count {
            children.push(Self::read_depth(r, depth + 1)?);
        }
        Ok(Self {
            kind,
            control_index,
            width,
            height,
            min_width,
            min_height,
            flex,
            gap,
            padding,
            margin,
            align,
            justify,
            columns,
            children,
        })
    }
}

/// Computed pixel rectangle for a control or container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LayoutRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// Pixel-scaling context converting DLUs (`100` DLU -> `scale_x_100` px) with integer precision.
#[derive(Debug, Clone, Copy)]
pub struct LayoutMetrics {
    /// Pixels per 100 horizontal DLUs (e.g. `150` at 96 DPI MS Shell Dlg 8pt).
    pub px_per_100_dlu_x: i32,
    /// Pixels per 100 vertical DLUs (e.g. `163` at 96 DPI MS Shell Dlg 8pt).
    pub px_per_100_dlu_y: i32,
}

impl Default for LayoutMetrics {
    fn default() -> Self {
        Self {
            px_per_100_dlu_x: 150,
            px_per_100_dlu_y: 163,
        }
    }
}

impl LayoutMetrics {
    #[inline]
    pub fn sx(self, dlu: i16) -> i32 {
        ((dlu as i64 * self.px_per_100_dlu_x as i64 + 50) / 100) as i32
    }

    #[inline]
    pub fn sy(self, dlu: i16) -> i32 {
        ((dlu as i64 * self.px_per_100_dlu_y as i64 + 50) / 100) as i32
    }
}

/// Solved placement for a single control index (`ManifestPage::controls[control_index]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedControl {
    pub control_index: u16,
    pub rect: LayoutRect,
}

/// Solves a [`LayoutNode`] tree into exact pixel rectangles inside `(0, 0, avail_w, avail_h)`.
///
/// Returned placements preserve tree pre-order (parent `Card` containers appear before their
/// nested children, making Win32 Z-order painting clean and predictable).
pub fn solve_layout(
    root: &LayoutNode,
    avail_w: i32,
    avail_h: i32,
    metrics: LayoutMetrics,
) -> Vec<PlacedControl> {
    let mut out = Vec::new();
    let root_rect = LayoutRect {
        x: 0,
        y: 0,
        w: avail_w.max(1),
        h: avail_h.max(1),
    };
    layout_node(root, root_rect, metrics, 0, &mut out);
    out
}

/// Computes the intrinsic/minimum `(width_px, height_px)` desired by a node (excluding its own margin).
fn measure_node(node: &LayoutNode, avail_w: i32, metrics: LayoutMetrics, depth: usize) -> (i32, i32) {
    if depth > MAX_LAYOUT_DEPTH {
        return (0, 0);
    }
    let exp_w = if node.width > 0 { metrics.sx(node.width) } else { 0 };
    let exp_h = if node.height > 0 { metrics.sy(node.height) } else { 0 };
    let min_w = metrics.sx(node.min_width).max(0);
    let min_h = metrics.sy(node.min_height).max(0);

    match node.kind {
        LayoutKind::Control => {
            let w = exp_w.max(min_w).max(metrics.sx(40));
            let h = if exp_h > 0 {
                exp_h.max(min_h)
            } else {
                min_h.max(metrics.sy(14))
            };
            (w, h)
        }
        LayoutKind::Spacer => (exp_w.max(min_w), exp_h.max(min_h)),
        LayoutKind::Column | LayoutKind::Card => {
            let pad_t = metrics.sy(node.padding[0]).max(0);
            let pad_r = metrics.sx(node.padding[1]).max(0);
            let pad_b = metrics.sy(node.padding[2]).max(0);
            let pad_l = metrics.sx(node.padding[3]).max(0);
            let gap = metrics.sy(node.gap).max(0);
            let inner_avail_w = (if exp_w > 0 { exp_w } else { avail_w })
                .saturating_sub(pad_l)
                .saturating_sub(pad_r)
                .max(1);
            let mut max_cw = 0i32;
            let mut sum_ch = 0i32;
            for (i, ch) in node.children.iter().enumerate() {
                if i > 0 {
                    sum_ch = sum_ch.saturating_add(gap);
                }
                let ml = metrics.sx(ch.margin[3]).max(0);
                let mr = metrics.sx(ch.margin[1]).max(0);
                let mt = metrics.sy(ch.margin[0]).max(0);
                let mb = metrics.sy(ch.margin[2]).max(0);
                let child_avail = inner_avail_w.saturating_sub(ml).saturating_sub(mr).max(1);
                let (cw, ch_h) = measure_node(ch, child_avail, metrics, depth + 1);
                max_cw = max_cw.max(cw.saturating_add(ml).saturating_add(mr));
                sum_ch = sum_ch.saturating_add(ch_h.saturating_add(mt).saturating_add(mb));
            }
            let w = if exp_w > 0 {
                exp_w
            } else {
                max_cw.saturating_add(pad_l).saturating_add(pad_r)
            }
            .max(min_w);
            let h = if exp_h > 0 {
                exp_h
            } else {
                sum_ch.saturating_add(pad_t).saturating_add(pad_b)
            }
            .max(min_h);
            (w, h)
        }
        LayoutKind::Row => {
            let pad_t = metrics.sy(node.padding[0]).max(0);
            let pad_r = metrics.sx(node.padding[1]).max(0);
            let pad_b = metrics.sy(node.padding[2]).max(0);
            let pad_l = metrics.sx(node.padding[3]).max(0);
            let gap = metrics.sx(node.gap).max(0);
            let mut sum_cw = 0i32;
            let mut max_ch = 0i32;
            for (i, ch) in node.children.iter().enumerate() {
                if i > 0 {
                    sum_cw = sum_cw.saturating_add(gap);
                }
                let ml = metrics.sx(ch.margin[3]).max(0);
                let mr = metrics.sx(ch.margin[1]).max(0);
                let mt = metrics.sy(ch.margin[0]).max(0);
                let mb = metrics.sy(ch.margin[2]).max(0);
                let (cw, ch_h) = measure_node(ch, avail_w, metrics, depth + 1);
                sum_cw = sum_cw.saturating_add(cw.saturating_add(ml).saturating_add(mr));
                max_ch = max_ch.max(ch_h.saturating_add(mt).saturating_add(mb));
            }
            let w = if exp_w > 0 {
                exp_w
            } else {
                sum_cw.saturating_add(pad_l).saturating_add(pad_r)
            }
            .max(min_w);
            let h = if exp_h > 0 {
                exp_h
            } else {
                max_ch.saturating_add(pad_t).saturating_add(pad_b)
            }
            .max(min_h);
            (w, h)
        }
        LayoutKind::Grid => {
            let cols = if node.columns == 0 {
                2
            } else {
                (node.columns as usize).min(MAX_LAYOUT_CHILDREN)
            };
            let pad_t = metrics.sy(node.padding[0]).max(0);
            let pad_r = metrics.sx(node.padding[1]).max(0);
            let pad_b = metrics.sy(node.padding[2]).max(0);
            let pad_l = metrics.sx(node.padding[3]).max(0);
            let gap_x = metrics.sx(node.gap).max(0);
            let gap_y = metrics.sy(node.gap).max(0);
            let inner_w = (if exp_w > 0 { exp_w } else { avail_w })
                .saturating_sub(pad_l)
                .saturating_sub(pad_r)
                .max(1);
            let total_col_gaps = gap_x.saturating_mul((cols as i32).saturating_sub(1));
            let col_w = inner_w.saturating_sub(total_col_gaps).max(1) / (cols as i32);
            let rows = node.children.len().div_ceil(cols);
            let mut total_h = 0i32;
            for r in 0..rows {
                if r > 0 {
                    total_h = total_h.saturating_add(gap_y);
                }
                let mut row_h = 0i32;
                for c in 0..cols {
                    if let Some(ch) = node.children.get(r * cols + c) {
                        let mt = metrics.sy(ch.margin[0]).max(0);
                        let mb = metrics.sy(ch.margin[2]).max(0);
                        let (_, ch_h) = measure_node(ch, col_w, metrics, depth + 1);
                        row_h = row_h.max(ch_h.saturating_add(mt).saturating_add(mb));
                    }
                }
                total_h = total_h.saturating_add(row_h);
            }
            let w = if exp_w > 0 { exp_w } else { avail_w }.max(min_w);
            let h = if exp_h > 0 {
                exp_h
            } else {
                total_h.saturating_add(pad_t).saturating_add(pad_b)
            }
            .max(min_h);
            (w, h)
        }
        LayoutKind::Stack => {
            let pad_t = metrics.sy(node.padding[0]).max(0);
            let pad_r = metrics.sx(node.padding[1]).max(0);
            let pad_b = metrics.sy(node.padding[2]).max(0);
            let pad_l = metrics.sx(node.padding[3]).max(0);
            let mut max_w = 0i32;
            let mut max_h = 0i32;
            for ch in &node.children {
                let (cw, ch_h) = measure_node(ch, avail_w, metrics, depth + 1);
                max_w = max_w.max(cw);
                max_h = max_h.max(ch_h);
            }
            let w = if exp_w > 0 {
                exp_w
            } else {
                max_w.saturating_add(pad_l).saturating_add(pad_r)
            }
            .max(min_w);
            let h = if exp_h > 0 {
                exp_h
            } else {
                max_h.saturating_add(pad_t).saturating_add(pad_b)
            }
            .max(min_h);
            (w, h)
        }
    }
}

fn layout_node(
    node: &LayoutNode,
    bounds: LayoutRect,
    metrics: LayoutMetrics,
    depth: usize,
    out: &mut Vec<PlacedControl>,
) {
    if depth > MAX_LAYOUT_DEPTH {
        return;
    }

    // Apply this node's own margin inside `bounds`.
    let mt = metrics.sy(node.margin[0]).max(0);
    let mr = metrics.sx(node.margin[1]).max(0);
    let mb = metrics.sy(node.margin[2]).max(0);
    let ml = metrics.sx(node.margin[3]).max(0);
    let bx = bounds.x.saturating_add(ml);
    let by = bounds.y.saturating_add(mt);
    let bw = bounds.w.saturating_sub(ml).saturating_sub(mr).max(1);
    let bh = bounds.h.saturating_sub(mt).saturating_sub(mb).max(1);
    let my_rect = LayoutRect {
        x: bx,
        y: by,
        w: bw,
        h: bh,
    };

    if matches!(node.kind, LayoutKind::Control | LayoutKind::Card) {
        if let Some(idx) = node.control_index {
            out.push(PlacedControl {
                control_index: idx,
                rect: my_rect,
            });
        }
    }
    if matches!(node.kind, LayoutKind::Control | LayoutKind::Spacer) || node.children.is_empty() {
        return;
    }

    let pad_t = metrics.sy(node.padding[0]).max(0);
    let pad_r = metrics.sx(node.padding[1]).max(0);
    let pad_b = metrics.sy(node.padding[2]).max(0);
    let pad_l = metrics.sx(node.padding[3]).max(0);
    let inner_x = bx.saturating_add(pad_l);
    let inner_y = by.saturating_add(pad_t);
    let inner_w = bw.saturating_sub(pad_l).saturating_sub(pad_r).max(1);
    let inner_h = bh.saturating_sub(pad_t).saturating_sub(pad_b).max(1);

    match node.kind {
        LayoutKind::Column | LayoutKind::Card => {
            let n = node.children.len();
            let gap = metrics.sy(node.gap).max(0);
            let total_gaps = gap.saturating_mul(n.saturating_sub(1) as i32);

            let mut base_sizes = Vec::with_capacity(n);
            let mut measured_ws = Vec::with_capacity(n);
            let mut total_fixed = 0i32;
            let mut total_flex = 0u64;
            for ch in &node.children {
                let cmt = metrics.sy(ch.margin[0]).max(0);
                let cmb = metrics.sy(ch.margin[2]).max(0);
                let (mw, mh) = measure_node(ch, inner_w, metrics, depth + 1);
                measured_ws.push(mw);
                if ch.flex > 0 {
                    total_flex = total_flex.saturating_add(ch.flex as u64);
                    let min_h = metrics.sy(ch.min_height).max(0).saturating_add(cmt).saturating_add(cmb);
                    base_sizes.push(min_h);
                    total_fixed = total_fixed.saturating_add(min_h);
                } else {
                    let sz = mh.saturating_add(cmt).saturating_add(cmb);
                    base_sizes.push(sz);
                    total_fixed = total_fixed.saturating_add(sz);
                }
            }

            let remaining = inner_h
                .saturating_sub(total_fixed)
                .saturating_sub(total_gaps)
                .max(0);
            let mut child_hs = Vec::with_capacity(n);
            let mut used_h = total_gaps;
            for (i, ch) in node.children.iter().enumerate() {
                let extra = if total_flex > 0 && ch.flex > 0 {
                    ((remaining as i128 * ch.flex as i128) / total_flex as i128) as i32
                } else {
                    0
                };
                let h = base_sizes[i].saturating_add(extra).max(1);
                child_hs.push(h);
                used_h = used_h.saturating_add(h);
            }

            let free = inner_h.saturating_sub(used_h).max(0);
            let (mut cursor_y, extra_gap) = distribute_main_axis(inner_y, free, n, node.justify);

            for (i, ch) in node.children.iter().enumerate() {
                let ch_h = child_hs[i];
                let mw = measured_ws[i];
                let cml = metrics.sx(ch.margin[3]).max(0);
                let cmr = metrics.sx(ch.margin[1]).max(0);
                let (cx, cw) = match node.align {
                    LayoutAlign::Stretch if ch.width <= 0 => (inner_x, inner_w),
                    LayoutAlign::Start => (inner_x, mw.saturating_add(cml).saturating_add(cmr).min(inner_w)),
                    LayoutAlign::Center => {
                        let w = mw.saturating_add(cml).saturating_add(cmr).min(inner_w);
                        (inner_x.saturating_add(inner_w.saturating_sub(w) / 2), w)
                    }
                    LayoutAlign::End => {
                        let w = mw.saturating_add(cml).saturating_add(cmr).min(inner_w);
                        (inner_x.saturating_add(inner_w.saturating_sub(w)), w)
                    }
                    LayoutAlign::Stretch => {
                        let w = metrics.sx(ch.width).saturating_add(cml).saturating_add(cmr).min(inner_w);
                        (inner_x, w)
                    }
                };
                layout_node(
                    ch,
                    LayoutRect {
                        x: cx,
                        y: cursor_y,
                        w: cw.max(1),
                        h: ch_h,
                    },
                    metrics,
                    depth + 1,
                    out,
                );
                cursor_y = cursor_y.saturating_add(ch_h).saturating_add(gap).saturating_add(extra_gap);
            }
        }
        LayoutKind::Row => {
            let n = node.children.len();
            let gap = metrics.sx(node.gap).max(0);
            let total_gaps = gap.saturating_mul(n.saturating_sub(1) as i32);

            let mut base_sizes = Vec::with_capacity(n);
            let mut total_fixed = 0i32;
            let mut total_flex = 0u64;
            for ch in &node.children {
                let cml = metrics.sx(ch.margin[3]).max(0);
                let cmr = metrics.sx(ch.margin[1]).max(0);
                if ch.flex > 0 {
                    total_flex = total_flex.saturating_add(ch.flex as u64);
                    let min_w = metrics.sx(ch.min_width).max(0).saturating_add(cml).saturating_add(cmr);
                    base_sizes.push(min_w);
                    total_fixed = total_fixed.saturating_add(min_w);
                } else {
                    let (mw, _) = measure_node(ch, inner_w, metrics, depth + 1);
                    let sz = mw.saturating_add(cml).saturating_add(cmr);
                    base_sizes.push(sz);
                    total_fixed = total_fixed.saturating_add(sz);
                }
            }

            let remaining = inner_w
                .saturating_sub(total_fixed)
                .saturating_sub(total_gaps)
                .max(0);
            let mut child_ws = Vec::with_capacity(n);
            let mut used_w = total_gaps;
            for (i, ch) in node.children.iter().enumerate() {
                let extra = if total_flex > 0 && ch.flex > 0 {
                    ((remaining as i128 * ch.flex as i128) / total_flex as i128) as i32
                } else {
                    0
                };
                let w = base_sizes[i].saturating_add(extra).max(1);
                child_ws.push(w);
                used_w = used_w.saturating_add(w);
            }

            let free = inner_w.saturating_sub(used_w).max(0);
            let (mut cursor_x, extra_gap) = distribute_main_axis(inner_x, free, n, node.justify);

            for (i, ch) in node.children.iter().enumerate() {
                let ch_w = child_ws[i];
                let (_, mh) = measure_node(ch, ch_w, metrics, depth + 1);
                let cmt = metrics.sy(ch.margin[0]).max(0);
                let cmb = metrics.sy(ch.margin[2]).max(0);
                let (cy, ch_h) = match node.align {
                    LayoutAlign::Stretch if ch.height <= 0 => (inner_y, inner_h),
                    LayoutAlign::Start => (inner_y, mh.saturating_add(cmt).saturating_add(cmb).min(inner_h)),
                    LayoutAlign::Center => {
                        let h = mh.saturating_add(cmt).saturating_add(cmb).min(inner_h);
                        (inner_y.saturating_add(inner_h.saturating_sub(h) / 2), h)
                    }
                    LayoutAlign::End => {
                        let h = mh.saturating_add(cmt).saturating_add(cmb).min(inner_h);
                        (inner_y.saturating_add(inner_h.saturating_sub(h)), h)
                    }
                    LayoutAlign::Stretch => {
                        let h = metrics.sy(ch.height).saturating_add(cmt).saturating_add(cmb).min(inner_h);
                        (inner_y, h)
                    }
                };
                layout_node(
                    ch,
                    LayoutRect {
                        x: cursor_x,
                        y: cy,
                        w: ch_w,
                        h: ch_h.max(1),
                    },
                    metrics,
                    depth + 1,
                    out,
                );
                cursor_x = cursor_x.saturating_add(ch_w).saturating_add(gap).saturating_add(extra_gap);
            }
        }
        LayoutKind::Grid => {
            let cols = if node.columns == 0 {
                2
            } else {
                (node.columns as usize).min(MAX_LAYOUT_CHILDREN)
            };
            let gap_x = metrics.sx(node.gap).max(0);
            let gap_y = metrics.sy(node.gap).max(0);
            let total_col_gaps = gap_x.saturating_mul((cols as i32).saturating_sub(1));
            let col_w = inner_w.saturating_sub(total_col_gaps).max(1) / (cols as i32);
            let rows = node.children.len().div_ceil(cols);
            let mut cursor_y = inner_y;
            for r in 0..rows {
                let mut row_h = 0i32;
                for c in 0..cols {
                    if let Some(ch) = node.children.get(r * cols + c) {
                        let cmt = metrics.sy(ch.margin[0]).max(0);
                        let cmb = metrics.sy(ch.margin[2]).max(0);
                        let (_, mh) = measure_node(ch, col_w, metrics, depth + 1);
                        row_h = row_h.max(mh.saturating_add(cmt).saturating_add(cmb));
                    }
                }
                row_h = row_h.max(1);
                let cell_step = col_w.saturating_add(gap_x);
                for c in 0..cols {
                    if let Some(ch) = node.children.get(r * cols + c) {
                        let cell_x = inner_x.saturating_add((c as i32).saturating_mul(cell_step));
                        layout_node(
                            ch,
                            LayoutRect {
                                x: cell_x,
                                y: cursor_y,
                                w: col_w,
                                h: row_h,
                            },
                            metrics,
                            depth + 1,
                            out,
                        );
                    }
                }
                cursor_y = cursor_y.saturating_add(row_h).saturating_add(gap_y);
            }
        }
        LayoutKind::Stack => {
            for ch in &node.children {
                layout_node(
                    ch,
                    LayoutRect {
                        x: inner_x,
                        y: inner_y,
                        w: inner_w,
                        h: inner_h,
                    },
                    metrics,
                    depth + 1,
                    out,
                );
            }
        }
        LayoutKind::Control | LayoutKind::Spacer => {}
    }
}

fn distribute_main_axis(start: i32, free: i32, count: usize, justify: LayoutJustify) -> (i32, i32) {
    if free <= 0 || count == 0 {
        return (start, 0);
    }
    match justify {
        LayoutJustify::Start => (start, 0),
        LayoutJustify::Center => (start + free / 2, 0),
        LayoutJustify::End => (start + free, 0),
        LayoutJustify::SpaceBetween => {
            if count > 1 {
                (start, free / (count as i32 - 1))
            } else {
                (start, 0)
            }
        }
        LayoutJustify::SpaceAround => {
            let step = free / (count as i32);
            (start + step / 2, step)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_row_flex_and_card_solve_and_roundtrip() {
        let tree = LayoutNode {
            kind: LayoutKind::Column,
            padding: [10, 10, 10, 10],
            gap: 6,
            align: LayoutAlign::Stretch,
            children: vec![
                LayoutNode {
                    kind: LayoutKind::Card,
                    control_index: Some(0),
                    padding: [8, 8, 8, 8],
                    gap: 4,
                    align: LayoutAlign::Stretch,
                    children: vec![
                        LayoutNode {
                            kind: LayoutKind::Control,
                            control_index: Some(1),
                            height: 12,
                            ..Default::default()
                        },
                        LayoutNode {
                            kind: LayoutKind::Row,
                            gap: 4,
                            height: 16,
                            align: LayoutAlign::Center,
                            children: vec![
                                LayoutNode {
                                    kind: LayoutKind::Control,
                                    control_index: Some(2),
                                    flex: 1,
                                    height: 14,
                                    ..Default::default()
                                },
                                LayoutNode {
                                    kind: LayoutKind::Control,
                                    control_index: Some(3),
                                    width: 60,
                                    height: 16,
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                LayoutNode {
                    kind: LayoutKind::Spacer,
                    flex: 1,
                    ..Default::default()
                },
                LayoutNode {
                    kind: LayoutKind::Control,
                    control_index: Some(4),
                    height: 12,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        // Binary roundtrip
        let mut w = CursorWriter::new();
        tree.write_to(&mut w).expect("encode layout tree");
        let bytes = w.into_vec();
        let mut r = CursorReader::new(&bytes);
        let decoded = LayoutNode::read_from(&mut r).expect("decode layout tree");
        assert_eq!(tree, decoded);

        // Solve at 1:1 metrics (100 px per 100 DLU) for exact math verification
        let metrics = LayoutMetrics {
            px_per_100_dlu_x: 100,
            px_per_100_dlu_y: 100,
        };
        let placed = solve_layout(&decoded, 300, 140, metrics);
        assert_eq!(placed.len(), 5);
        // Card spans inner width 280 (300 - 10 - 10)
        assert_eq!(placed[0].control_index, 0);
        assert_eq!(placed[0].rect.x, 10);
        assert_eq!(placed[0].rect.y, 10);
        assert_eq!(placed[0].rect.w, 280);
        // Row input flexes to fill remaining width inside card (280 - 16 padding - 60 btn - 4 gap = 200)
        assert_eq!(placed[2].control_index, 2);
        assert_eq!(placed[2].rect.w, 200);
        assert_eq!(placed[3].control_index, 3);
        assert_eq!(placed[3].rect.x, placed[2].rect.x + 200 + 4);
        assert_eq!(placed[3].rect.w, 60);
        // Bottom control pushed to bottom edge by flex spacer (140 - 10 padding - 12 height = 118)
        assert_eq!(placed[4].control_index, 4);
        assert_eq!(placed[4].rect.y, 118);
    }

    #[test]
    fn grid_places_equal_columns_cleanly() {
        let tree = LayoutNode {
            kind: LayoutKind::Grid,
            columns: 2,
            gap: 10,
            children: vec![
                LayoutNode {
                    kind: LayoutKind::Control,
                    control_index: Some(0),
                    height: 20,
                    ..Default::default()
                },
                LayoutNode {
                    kind: LayoutKind::Control,
                    control_index: Some(1),
                    height: 20,
                    ..Default::default()
                },
                LayoutNode {
                    kind: LayoutKind::Control,
                    control_index: Some(2),
                    height: 20,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let metrics = LayoutMetrics {
            px_per_100_dlu_x: 100,
            px_per_100_dlu_y: 100,
        };
        let placed = solve_layout(&tree, 210, 100, metrics);
        assert_eq!(placed.len(), 3);
        assert_eq!(placed[0].rect, LayoutRect { x: 0, y: 0, w: 100, h: 20 });
        assert_eq!(placed[1].rect, LayoutRect { x: 110, y: 0, w: 100, h: 20 });
        assert_eq!(placed[2].rect, LayoutRect { x: 0, y: 30, w: 100, h: 20 });
    }

    #[test]
    fn repro_grid_extreme_columns_and_gap_do_not_overflow() {
        let tree = LayoutNode {
            kind: LayoutKind::Grid,
            columns: u16::MAX,
            gap: i16::MAX,
            children: vec![LayoutNode {
                kind: LayoutKind::Control,
                control_index: Some(0),
                width: 10,
                height: 10,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut w = CursorWriter::new();
        assert!(tree.write_to(&mut w).is_err());
        // Craft raw bytes with extreme columns to verify decode cap as well.
        let mut valid_tree = tree.clone();
        valid_tree.columns = 2;
        let mut w2 = CursorWriter::new();
        valid_tree.write_to(&mut w2).expect("encode valid layout");
        let mut bytes = w2.into_vec();
        // Patch columns u16 (precedes children count u32 + single child).
        let cols_off = 1 + 1 + 2 * 4 + 2 + 2 + 2 * 8 + 1 + 1;
        bytes[cols_off..cols_off + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        let mut r = CursorReader::new(&bytes);
        assert!(LayoutNode::read_from(&mut r).is_err());

        // Even an in-memory LayoutNode with extreme columns/gap must not panic in solve_layout.
        let placed = solve_layout(&tree, 300, 200, LayoutMetrics::default());
        assert_eq!(placed.len(), 1);
    }
}
