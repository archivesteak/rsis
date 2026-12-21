//! Component section-group hierarchy and install-type state machine.

use rsis_core::common::{
    NSIS_MAX_INST_TYPES, SF_PSELECTED, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED, SF_TOGGLED,
};
use windows_sys::Win32::UI::Controls::HTREEITEM;

use crate::state::RuntimeSection;

/// Propagates `SF_SELECTED` from a section group down to its non-readonly children.
pub fn section_flags_changed(sections: &mut [RuntimeSection], index: usize) {
    if index >= sections.len() {
        return;
    }
    let flags = sections[index].meta.flags;
    if (flags & SF_SECGRP) == 0 {
        return;
    }

    let mut level: usize = 0;
    for sec in &mut sections[index + 1..] {
        if (sec.meta.flags & SF_SECGRP) != 0 {
            level += 1;
            continue;
        }
        if (sec.meta.flags & SF_SECGRPEND) != 0 {
            if level == 0 {
                break;
            }
            level -= 1;
            continue;
        }
        if (sec.meta.flags & SF_RO) == 0 {
            sec.meta.flags &= !SF_SELECTED;
            sec.meta.flags |= flags & SF_SELECTED;
        }
    }
}

/// Recomputes `SF_SELECTED` / `SF_PSELECTED` on all section groups bottom-up.
pub fn refresh_section_groups(sections: &mut [RuntimeSection]) {
    if !sections.is_empty() {
        refresh_section_groups_inner(sections, 0, false);
    }
}

fn refresh_section_groups_inner(
    sections: &mut [RuntimeSection],
    start: usize,
    not_first_call: bool,
) -> usize {
    let mut selected: u32 = 0;
    let mut not_selected: u32 = 0;
    let mut i = start;

    if (sections[start].meta.flags & SF_SECGRP) != 0 && not_first_call {
        sections[start].meta.flags &= !(SF_SELECTED | SF_PSELECTED);
        i += 1;
    }

    while i < sections.len() {
        let mut flags = sections[i].meta.flags;
        let mut ni = i + 1;

        if (flags & SF_SECGRP) != 0 {
            ni = refresh_section_groups_inner(sections, i, true);
            flags = sections[i].meta.flags;
        }

        if (flags & SF_SECGRPEND) != 0 {
            if not_first_call {
                if selected != 0 {
                    if not_selected != 0 {
                        sections[start].meta.flags |= SF_PSELECTED;
                    } else {
                        sections[start].meta.flags |= SF_SELECTED;
                        sections[start].meta.flags &= !SF_TOGGLED;
                    }
                }
                return ni;
            }
            // Ignore unmatched top-level SF_SECGRPEND without mutating sections[start].
            i = ni;
            continue;
        }

        if (flags & SF_PSELECTED) != 0 {
            selected += 1;
        }
        if (flags & SF_SELECTED) != 0 {
            selected += 1;
        } else {
            not_selected += 1;
        }

        i = ni;
    }

    if not_first_call && selected != 0 {
        if not_selected != 0 {
            sections[start].meta.flags |= SF_PSELECTED;
        } else {
            sections[start].meta.flags |= SF_SELECTED;
            sections[start].meta.flags &= !SF_TOGGLED;
        }
    }

    // Always return EOF (`sections.len()`) so an unclosed SF_SECGRP cannot loop infinitely.
    sections.len()
}

/// Applies `inst_type` (`0..NSIS_MAX_INST_TYPES`) to all leaf sections.
pub fn set_inst_type(sections: &mut [RuntimeSection], inst_type: usize) {
    if inst_type >= NSIS_MAX_INST_TYPES {
        return;
    }
    let bit = 1u32 << inst_type;
    for sec in sections {
        if (sec.meta.flags & (SF_SECGRP | SF_SECGRPEND)) != 0 {
            continue;
        }
        if (sec.meta.inst_types_mask & bit) != 0 {
            sec.meta.flags |= SF_SELECTED;
        } else {
            sec.meta.flags &= !SF_SELECTED;
        }
    }
}

/// Determines which install type (`0..NSIS_MAX_INST_TYPES`, or `NSIS_MAX_INST_TYPES` for Custom)
/// matches the current section selection.
pub fn get_inst_type(
    inst_types: &[String],
    sections: &[RuntimeSection],
    tree_items: Option<&[HTREEITEM]>,
) -> usize {
    for (i, it_name) in inst_types.iter().enumerate().take(NSIS_MAX_INST_TYPES) {
        if it_name.is_empty() {
            continue;
        }
        let bit = 1u32 << i;
        let mut all_match = true;
        for (j, sec) in sections.iter().enumerate() {
            if (sec.meta.flags & (SF_SECGRP | SF_SECGRPEND)) != 0 {
                continue;
            }
            if let Some(items) = tree_items {
                if items.get(j).copied().unwrap_or(0) == 0 {
                    continue;
                }
            }
            let expected_selected = (sec.meta.inst_types_mask & bit) != 0;
            let actual_selected = (sec.meta.flags & SF_SELECTED) != 0;
            if expected_selected != actual_selected {
                all_match = false;
                break;
            }
        }
        if all_match {
            return i;
        }
    }
    NSIS_MAX_INST_TYPES
}
