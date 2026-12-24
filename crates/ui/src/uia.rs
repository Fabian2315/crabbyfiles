//! Windows UI Automation provider skeleton: pure-Rust COM FFI
//! declarations (no `windows` crate, no C), following the same
//! pattern as `platform::windows_com` — the provider logic and
//! vtables compile on every OS so they are unit-tested on Linux,
//! and only the final OS calls (`UiaReturnRawElementProvider`,
//! BSTR/SAFEARRAY allocation, event raising) are `cfg(windows)`.
//!
//! Served interfaces: `IRawElementProviderSimple`,
//! `IRawElementProviderFragment`, `IRawElementProviderFragmentRoot`
//! (root only), and the Invoke / Toggle / Selection /
//! SelectionItem / Value / RangeValue / ExpandCollapse control
//! patterns, gated per node exactly like AT-SPI advertisement
//! (actionable nodes only). Pattern methods queue
//! [`A11yCommand`]s to the app; they do not touch UI state from
//! the UIA client thread.
//!
//! Honest limits: **never run on Windows or against Narrator** —
//! compile-checked for `x86_64-pc-windows-gnu` only. No Text
//! pattern (declared below, not served), no Grid/Table, bounding
//! rectangles are window-client coordinates plus the client
//! origin when the HWND is known, and event raising helpers exist
//! but only focus-change notification is wired from the app.
//! See `docs/ACCESSIBILITY.md`.

use crate::accessibility::{A11yCommand, A11yNode, A11yShared, Role, SelectMode};
#[cfg(not(windows))]
use platform::windows_com::E_NOTIMPL;
use platform::windows_com::{
    Guid, HResult, IUnknownVtbl, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_POINTER, S_OK,
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

// ---------------------------------------------------------------------------
// Interface ids (UIAutomationClient.h; cross-checked against the
// Qt apisupport copy of the server interfaces header)
// ---------------------------------------------------------------------------

pub const IID_IUNKNOWN: Guid =
    Guid::new(0x0000_0000, 0x0000, 0x0000, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
pub const IID_I_RAW_ELEMENT_PROVIDER_SIMPLE: Guid = Guid::new(
    0xd6dd_68d1,
    0x86fd,
    0x4332,
    [0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c],
);
pub const IID_I_RAW_ELEMENT_PROVIDER_FRAGMENT: Guid = Guid::new(
    0xf706_3da8,
    0x8359,
    0x439c,
    [0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87],
);
pub const IID_I_RAW_ELEMENT_PROVIDER_FRAGMENT_ROOT: Guid = Guid::new(
    0x620c_e2a5,
    0xab8f,
    0x40a9,
    [0x86, 0xcb, 0xde, 0x3c, 0x75, 0x59, 0x9b, 0x58],
);
pub const IID_I_INVOKE_PROVIDER: Guid = Guid::new(
    0x54fc_b24b,
    0xe18e,
    0x47a2,
    [0xb4, 0xd3, 0xec, 0xcb, 0xe7, 0x75, 0x99, 0xa2],
);
pub const IID_I_TOGGLE_PROVIDER: Guid = Guid::new(
    0x56d0_0bd0,
    0xc4f4,
    0x433c,
    [0xa8, 0x36, 0x1a, 0x52, 0xa5, 0x7e, 0x08, 0x92],
);
pub const IID_I_SELECTION_PROVIDER: Guid = Guid::new(
    0xfb8b_03af,
    0x3bdf,
    0x48d4,
    [0xbd, 0x36, 0x1a, 0x65, 0x79, 0x3b, 0xe1, 0x68],
);
pub const IID_I_SELECTION_ITEM_PROVIDER: Guid = Guid::new(
    0x2aca_d808,
    0xb2d4,
    0x452d,
    [0xa4, 0x07, 0x91, 0xff, 0x1a, 0xd1, 0x67, 0xb2],
);
pub const IID_I_VALUE_PROVIDER: Guid = Guid::new(
    0xc793_5180,
    0x6fb3,
    0x4201,
    [0xb1, 0x74, 0x7d, 0xf7, 0x3a, 0xdb, 0xf6, 0x4a],
);
pub const IID_I_RANGE_VALUE_PROVIDER: Guid = Guid::new(
    0x36dc_7aef,
    0x33e6,
    0x4691,
    [0xaf, 0xe1, 0x2b, 0xe7, 0x27, 0x4b, 0x3d, 0x33],
);
pub const IID_I_EXPAND_COLLAPSE_PROVIDER: Guid = Guid::new(
    0xd847_d3a5,
    0xcab0,
    0x4a98,
    [0x8c, 0x32, 0xec, 0xb4, 0x5c, 0x59, 0xad, 0x24],
);
/// Declared for completeness; the Text pattern is **not served**
/// (GetPatternProvider returns null for it) until an
/// ITextRangeProvider implementation exists.
pub const IID_I_TEXT_PROVIDER: Guid = Guid::new(
    0x3589_c92c,
    0x63f3,
    0x4367,
    [0x99, 0xbb, 0xad, 0xa6, 0x53, 0xb7, 0x7c, 0xf2],
);

// Pattern ids (UIA_*PatternId).
pub const PATTERN_INVOKE: i32 = 10000;
pub const PATTERN_SELECTION: i32 = 10001;
pub const PATTERN_VALUE: i32 = 10002;
pub const PATTERN_RANGE_VALUE: i32 = 10003;
pub const PATTERN_SCROLL: i32 = 10004;
pub const PATTERN_EXPAND_COLLAPSE: i32 = 10005;
pub const PATTERN_SELECTION_ITEM: i32 = 10010;
pub const PATTERN_TEXT: i32 = 10014;
pub const PATTERN_TOGGLE: i32 = 10015;

// Property ids (UIA_*PropertyId), the subset we answer.
pub const PROP_RUNTIME_ID: i32 = 30000;
pub const PROP_BOUNDING_RECTANGLE: i32 = 30001;
pub const PROP_PROCESS_ID: i32 = 30002;
pub const PROP_CONTROL_TYPE: i32 = 30003;
pub const PROP_LOCALIZED_CONTROL_TYPE: i32 = 30004;
pub const PROP_NAME: i32 = 30005;
pub const PROP_HAS_KEYBOARD_FOCUS: i32 = 30008;
pub const PROP_IS_KEYBOARD_FOCUSABLE: i32 = 30009;
pub const PROP_IS_ENABLED: i32 = 30010;
pub const PROP_AUTOMATION_ID: i32 = 30011;
pub const PROP_CLASS_NAME: i32 = 30012;
pub const PROP_HELP_TEXT: i32 = 30013;
pub const PROP_IS_CONTROL_ELEMENT: i32 = 30016;
pub const PROP_IS_CONTENT_ELEMENT: i32 = 30017;
pub const PROP_IS_PASSWORD: i32 = 30019;
pub const PROP_NATIVE_WINDOW_HANDLE: i32 = 30020;
pub const PROP_ITEM_TYPE: i32 = 30021;
pub const PROP_IS_OFFSCREEN: i32 = 30022;
pub const PROP_FRAMEWORK_ID: i32 = 30024;
pub const PROP_ITEM_STATUS: i32 = 30026;
pub const PROP_IS_EXPAND_COLLAPSE_PATTERN_AVAILABLE: i32 = 30028;
pub const PROP_IS_INVOKE_PATTERN_AVAILABLE: i32 = 30031;
pub const PROP_IS_RANGE_VALUE_PATTERN_AVAILABLE: i32 = 30033;
pub const PROP_IS_SELECTION_ITEM_PATTERN_AVAILABLE: i32 = 30036;
pub const PROP_IS_SELECTION_PATTERN_AVAILABLE: i32 = 30037;
pub const PROP_IS_TEXT_PATTERN_AVAILABLE: i32 = 30040;
pub const PROP_IS_TOGGLE_PATTERN_AVAILABLE: i32 = 30041;
pub const PROP_IS_VALUE_PATTERN_AVAILABLE: i32 = 30043;
pub const PROP_VALUE_VALUE: i32 = 30045;
pub const PROP_VALUE_IS_READ_ONLY: i32 = 30046;
pub const PROP_RANGE_VALUE_VALUE: i32 = 30047;
pub const PROP_RANGE_VALUE_IS_READ_ONLY: i32 = 30048;
pub const PROP_RANGE_VALUE_MINIMUM: i32 = 30049;
pub const PROP_RANGE_VALUE_MAXIMUM: i32 = 30050;
pub const PROP_RANGE_VALUE_LARGE_CHANGE: i32 = 30051;
pub const PROP_RANGE_VALUE_SMALL_CHANGE: i32 = 30052;
pub const PROP_SELECTION_CAN_SELECT_MULTIPLE: i32 = 30060;
pub const PROP_SELECTION_IS_SELECTION_REQUIRED: i32 = 30061;
pub const PROP_EXPAND_COLLAPSE_STATE: i32 = 30070;
pub const PROP_SELECTION_ITEM_IS_SELECTED: i32 = 30079;
pub const PROP_TOGGLE_STATE: i32 = 30084;

// Control types (UIA_*ControlTypeId).
pub const CONTROL_BUTTON: i32 = 50000;
pub const CONTROL_CHECK_BOX: i32 = 50002;
pub const CONTROL_EDIT: i32 = 50004;
pub const CONTROL_HYPERLINK: i32 = 50005;
pub const CONTROL_IMAGE: i32 = 50006;
pub const CONTROL_LIST_ITEM: i32 = 50007;
pub const CONTROL_LIST: i32 = 50008;
pub const CONTROL_MENU: i32 = 50009;
pub const CONTROL_MENU_ITEM: i32 = 50011;
pub const CONTROL_PROGRESS_BAR: i32 = 50012;
pub const CONTROL_RADIO_BUTTON: i32 = 50013;
pub const CONTROL_SCROLL_BAR: i32 = 50014;
pub const CONTROL_STATUS_BAR: i32 = 50017;
pub const CONTROL_TAB: i32 = 50018;
pub const CONTROL_TAB_ITEM: i32 = 50019;
pub const CONTROL_TEXT: i32 = 50020;
pub const CONTROL_TOOL_BAR: i32 = 50021;
pub const CONTROL_TREE: i32 = 50023;
pub const CONTROL_TREE_ITEM: i32 = 50024;
pub const CONTROL_GROUP: i32 = 50026;
pub const CONTROL_WINDOW: i32 = 50032;
pub const CONTROL_PANE: i32 = 50033;

/// `WM_GETOBJECT` lParam value that asks for the UIA root provider
/// (`UiaRootObjectId`).
pub const UIA_ROOT_OBJECT_ID: isize = -25;
/// ProviderOptions::ServerSideProvider.
pub const PROVIDER_OPTIONS_SERVER_SIDE: i32 = 2;

// NavigateDirection.
pub const NAVIGATE_PARENT: i32 = 0;
pub const NAVIGATE_NEXT_SIBLING: i32 = 1;
pub const NAVIGATE_PREVIOUS_SIBLING: i32 = 2;
pub const NAVIGATE_FIRST_CHILD: i32 = 3;
pub const NAVIGATE_LAST_CHILD: i32 = 4;

/// Map a tree role to a UIA control type. ToggleButton has no UIA
/// control type of its own: it is a Button with the Toggle pattern
/// (the documented UIA convention).
pub fn control_type(role: Role) -> i32 {
    match role {
        Role::Window => CONTROL_WINDOW,
        Role::Button | Role::ToggleButton => CONTROL_BUTTON,
        Role::CheckBox => CONTROL_CHECK_BOX,
        Role::RadioButton => CONTROL_RADIO_BUTTON,
        Role::TextField => CONTROL_EDIT,
        Role::Label => CONTROL_TEXT,
        Role::List => CONTROL_LIST,
        Role::ListItem => CONTROL_LIST_ITEM,
        Role::Tree => CONTROL_TREE,
        Role::TreeItem => CONTROL_TREE_ITEM,
        Role::Tab => CONTROL_TAB_ITEM,
        Role::TabList => CONTROL_TAB,
        Role::Menu => CONTROL_MENU,
        Role::MenuItem => CONTROL_MENU_ITEM,
        Role::Dialog => CONTROL_WINDOW,
        Role::ProgressBar => CONTROL_PROGRESS_BAR,
        Role::ScrollBar => CONTROL_SCROLL_BAR,
        Role::Toolbar => CONTROL_TOOL_BAR,
        Role::StatusBar => CONTROL_STATUS_BAR,
        Role::Image => CONTROL_IMAGE,
        Role::Link => CONTROL_HYPERLINK,
        Role::Group => CONTROL_GROUP,
    }
}

/// Patterns served for a node. Same gating as AT-SPI: actionable
/// (stable id, enabled) for Invoke/Toggle/SelectionItem, range
/// payload for RangeValue, editable field for Value.
pub fn patterns_for(node: &A11yNode) -> Vec<i32> {
    let mut patterns = Vec::new();
    match node.role {
        Role::Button | Role::Link | Role::MenuItem if node.is_actionable() => {
            patterns.push(PATTERN_INVOKE);
        }
        Role::ToggleButton | Role::CheckBox | Role::RadioButton if node.is_actionable() => {
            patterns.push(PATTERN_TOGGLE);
            patterns.push(PATTERN_INVOKE);
        }
        Role::Tab | Role::ListItem | Role::TreeItem if node.is_actionable() => {
            patterns.push(PATTERN_SELECTION_ITEM);
            patterns.push(PATTERN_INVOKE);
        }
        _ => {}
    }
    if matches!(node.role, Role::List | Role::Tree | Role::TabList) && node.has_valid_action_id() {
        patterns.push(PATTERN_SELECTION);
    }
    if node.role == Role::TextField && node.has_valid_action_id() {
        patterns.push(PATTERN_VALUE);
    }
    if node.range.is_some() && matches!(node.role, Role::ProgressBar | Role::ScrollBar) {
        patterns.push(PATTERN_RANGE_VALUE);
    }
    if matches!(node.role, Role::TreeItem | Role::Menu)
        && !node.children.is_empty()
        && node.has_valid_action_id()
    {
        patterns.push(PATTERN_EXPAND_COLLAPSE);
    }
    patterns
}

/// A property value in pure form; the COM layer converts it to a
/// VARIANT (BSTR/SAFEARRAY allocation is Windows-only).
#[derive(Clone, Debug, PartialEq)]
pub enum UiaValue {
    Empty,
    Bool(bool),
    I4(i32),
    R8(f64),
    Bstr(String),
    /// Bounding rectangle (left, top, width, height), screen coords.
    Rect([f64; 4]),
}

/// Pure property mapping. `origin` is the client area's screen
/// origin (0,0 when unknown, e.g. in tests); `hwnd` is the native
/// window handle for the root (0 for fragments).
pub fn property_value(
    node: &A11yNode,
    property_id: i32,
    origin: (f64, f64),
    hwnd: isize,
) -> UiaValue {
    let patterns = patterns_for(node);
    let has = |p: i32| UiaValue::Bool(patterns.contains(&p));
    match property_id {
        PROP_CONTROL_TYPE => UiaValue::I4(control_type(node.role)),
        PROP_LOCALIZED_CONTROL_TYPE => UiaValue::Bstr(
            crate::atspi::AtspiRole::from_role(node.role)
                .name()
                .to_string(),
        ),
        PROP_NAME => UiaValue::Bstr(crate::accessibility::clean_display_text(&node.name, false)),
        PROP_AUTOMATION_ID => UiaValue::Bstr(
            node.action_id
                .as_deref()
                .filter(|id| crate::accessibility::valid_action_id(id))
                .unwrap_or_default()
                .to_string(),
        ),
        PROP_CLASS_NAME => UiaValue::Bstr("CrabbyFiles".to_string()),
        PROP_FRAMEWORK_ID => UiaValue::Bstr("crabby-ui".to_string()),
        // Description/value text rides in HelpText/ItemStatus: UIA
        // has no general description property.
        PROP_HELP_TEXT => UiaValue::Bstr(node.value.clone().unwrap_or_default()),
        PROP_ITEM_STATUS => UiaValue::Bstr(node.value.clone().unwrap_or_default()),
        PROP_IS_ENABLED => UiaValue::Bool(!node.state.disabled),
        PROP_HAS_KEYBOARD_FOCUS => UiaValue::Bool(node.state.focused),
        PROP_IS_KEYBOARD_FOCUSABLE => UiaValue::Bool(node.is_focusable()),
        PROP_IS_CONTROL_ELEMENT | PROP_IS_CONTENT_ELEMENT => UiaValue::Bool(true),
        PROP_IS_PASSWORD => UiaValue::Bool(false),
        PROP_IS_OFFSCREEN => {
            UiaValue::Bool(node.bounds.width() <= 0.0 || node.bounds.height() <= 0.0)
        }
        PROP_NATIVE_WINDOW_HANDLE => {
            if hwnd != 0 {
                UiaValue::I4(hwnd as i32)
            } else {
                UiaValue::Empty
            }
        }
        PROP_PROCESS_ID => UiaValue::I4(std::process::id() as i32),
        PROP_BOUNDING_RECTANGLE => {
            fn coord(origin: f64, v: f32) -> f64 {
                let v = origin + v as f64;
                if v.is_finite() {
                    v
                } else {
                    0.0
                }
            }
            fn size(v: f32) -> f64 {
                if v.is_finite() {
                    (v as f64).max(0.0)
                } else {
                    0.0
                }
            }
            UiaValue::Rect([
                coord(origin.0, node.bounds.x()),
                coord(origin.1, node.bounds.y()),
                size(node.bounds.width()),
                size(node.bounds.height()),
            ])
        }
        PROP_IS_INVOKE_PATTERN_AVAILABLE => has(PATTERN_INVOKE),
        PROP_IS_TOGGLE_PATTERN_AVAILABLE => has(PATTERN_TOGGLE),
        PROP_IS_SELECTION_PATTERN_AVAILABLE => has(PATTERN_SELECTION),
        PROP_IS_SELECTION_ITEM_PATTERN_AVAILABLE => has(PATTERN_SELECTION_ITEM),
        PROP_IS_VALUE_PATTERN_AVAILABLE => has(PATTERN_VALUE),
        PROP_IS_RANGE_VALUE_PATTERN_AVAILABLE => has(PATTERN_RANGE_VALUE),
        PROP_IS_EXPAND_COLLAPSE_PATTERN_AVAILABLE => has(PATTERN_EXPAND_COLLAPSE),
        PROP_IS_TEXT_PATTERN_AVAILABLE => UiaValue::Bool(false),
        PROP_VALUE_VALUE if node.role == Role::TextField => {
            UiaValue::Bstr(node.value.clone().unwrap_or_default())
        }
        PROP_VALUE_IS_READ_ONLY if node.role == Role::TextField => {
            UiaValue::Bool(node.state.read_only || node.state.disabled)
        }
        PROP_RANGE_VALUE_VALUE => node
            .range
            .map(|r| UiaValue::R8(r.clamped_value()))
            .unwrap_or(UiaValue::Empty),
        PROP_RANGE_VALUE_MINIMUM => node
            .range
            .map(|r| UiaValue::R8(r.sanitized().min))
            .unwrap_or(UiaValue::Empty),
        PROP_RANGE_VALUE_MAXIMUM => node
            .range
            .map(|r| UiaValue::R8(r.sanitized().max))
            .unwrap_or(UiaValue::Empty),
        PROP_RANGE_VALUE_SMALL_CHANGE => node
            .range
            .map(|r| UiaValue::R8(r.sanitized().step))
            .unwrap_or(UiaValue::Empty),
        PROP_RANGE_VALUE_LARGE_CHANGE => node
            .range
            .map(|r| {
                let r = r.sanitized();
                let v = (r.max - r.min) / 10.0;
                UiaValue::R8(if v.is_finite() { v } else { f64::MAX })
            })
            .unwrap_or(UiaValue::Empty),
        PROP_RANGE_VALUE_IS_READ_ONLY => {
            UiaValue::Bool(node.role == Role::ProgressBar || !node.is_actionable())
        }
        PROP_TOGGLE_STATE => UiaValue::I4(i32::from(node.state.checked)),
        PROP_SELECTION_ITEM_IS_SELECTED => UiaValue::Bool(node.state.selected),
        PROP_SELECTION_CAN_SELECT_MULTIPLE => UiaValue::Bool(node.state.multi_selectable),
        PROP_SELECTION_IS_SELECTION_REQUIRED => UiaValue::Bool(false),
        PROP_EXPAND_COLLAPSE_STATE => UiaValue::I4(if node.children.is_empty() {
            3 // LeafNode
        } else if node.state.expanded {
            1 // Expanded
        } else {
            0 // Collapsed
        }),
        _ => UiaValue::Empty,
    }
}

/// Stable runtime id: the semantic id hashed (FNV-1a) so a row
/// keeps its identity across scrolls, falling back to the
/// positional id for structural nodes. The leading element marks
/// these as provider-assigned (UIA convention: first element is
/// the provider's runtime-id prefix; the host adds its own for
/// the root, whose runtime id we return as null).
pub fn runtime_id(node: &A11yNode) -> Vec<i32> {
    fn fnv(bytes: &[u8]) -> i32 {
        let mut hash: u32 = 0x811c_9dc5;
        for byte in bytes {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash as i32
    }
    let key = match node
        .action_id
        .as_deref()
        .filter(|id| crate::accessibility::valid_action_id(id))
    {
        Some(action_id) => fnv(action_id.as_bytes()),
        // Positional fallback: small ids verbatim (stable for
        // existing clients), larger ids hashed instead of
        // truncating into collisions.
        None if node.id <= i32::MAX as u64 => node.id as i32,
        None => fnv(&node.id.to_le_bytes()),
    };
    vec![0x43_46, key] // "CF" prefix marker
}

// ---------------------------------------------------------------------------
// COM provider object
// ---------------------------------------------------------------------------

// Vtable layouts. Each starts with IUnknown (QueryInterface,
// AddRef, Release); method order is the IDL order.

type HResultFn = unsafe extern "system" fn(*mut c_void) -> HResult;

#[repr(C)]
pub struct IRawElementProviderSimpleVtbl {
    pub base: IUnknownVtbl,
    pub get_provider_options: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
    pub get_pattern_provider:
        unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HResult,
    pub get_property_value: unsafe extern "system" fn(*mut c_void, i32, *mut Variant) -> HResult,
    pub get_host_raw_element_provider:
        unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
}

#[repr(C)]
pub struct UiaRect {
    pub left: f64,
    pub top: f64,
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
pub struct IRawElementProviderFragmentVtbl {
    pub base: IUnknownVtbl,
    pub navigate: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HResult,
    pub get_runtime_id: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
    pub get_bounding_rectangle: unsafe extern "system" fn(*mut c_void, *mut UiaRect) -> HResult,
    pub get_embedded_fragment_roots:
        unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
    pub set_focus: HResultFn,
    pub get_fragment_root: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
}

#[repr(C)]
pub struct IRawElementProviderFragmentRootVtbl {
    pub base: IUnknownVtbl,
    pub element_provider_from_point:
        unsafe extern "system" fn(*mut c_void, f64, f64, *mut *mut c_void) -> HResult,
    pub get_focus: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
}

#[repr(C)]
pub struct IInvokeProviderVtbl {
    pub base: IUnknownVtbl,
    pub invoke: HResultFn,
}

#[repr(C)]
pub struct IToggleProviderVtbl {
    pub base: IUnknownVtbl,
    pub toggle: HResultFn,
    pub get_toggle_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
}

#[repr(C)]
pub struct ISelectionProviderVtbl {
    pub base: IUnknownVtbl,
    pub get_selection: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
    pub get_can_select_multiple: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
    pub get_is_selection_required: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
}

#[repr(C)]
pub struct ISelectionItemProviderVtbl {
    pub base: IUnknownVtbl,
    pub select: HResultFn,
    pub add_to_selection: HResultFn,
    pub remove_from_selection: HResultFn,
    pub get_is_selected: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
    pub get_selection_container:
        unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
}

#[repr(C)]
pub struct IValueProviderVtbl {
    pub base: IUnknownVtbl,
    pub set_value: unsafe extern "system" fn(*mut c_void, *const u16) -> HResult,
    pub get_value: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> HResult,
    pub get_is_read_only: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
}

#[repr(C)]
pub struct IRangeValueProviderVtbl {
    pub base: IUnknownVtbl,
    pub set_value: unsafe extern "system" fn(*mut c_void, f64) -> HResult,
    pub get_value: unsafe extern "system" fn(*mut c_void, *mut f64) -> HResult,
    pub get_is_read_only: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
    pub get_maximum: unsafe extern "system" fn(*mut c_void, *mut f64) -> HResult,
    pub get_minimum: unsafe extern "system" fn(*mut c_void, *mut f64) -> HResult,
    pub get_large_change: unsafe extern "system" fn(*mut c_void, *mut f64) -> HResult,
    pub get_small_change: unsafe extern "system" fn(*mut c_void, *mut f64) -> HResult,
}

#[repr(C)]
pub struct IExpandCollapseProviderVtbl {
    pub base: IUnknownVtbl,
    pub expand: HResultFn,
    pub collapse: HResultFn,
    pub get_expand_collapse_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HResult,
}

/// `VARIANT` (oleauto): tag + reserved + union. 24 bytes on
/// 64-bit, 16 on 32-bit, matching the C layout.
#[repr(C)]
pub struct Variant {
    pub vt: u16,
    pub reserved1: u16,
    pub reserved2: u16,
    pub reserved3: u16,
    pub data: [usize; 2],
}

impl Variant {
    pub fn empty() -> Variant {
        Variant {
            vt: 0, // VT_EMPTY
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: [0, 0],
        }
    }
}

const VT_I4: u16 = 3;
const VT_R8: u16 = 5;
const VT_BSTR: u16 = 8;
const VT_BOOL: u16 = 11;
const VT_UNKNOWN: u16 = 13;
const VT_ARRAY: u16 = 0x2000;

/// Interface slots inside the provider object, in layout order.
mod slot {
    pub const SIMPLE: usize = 0;
    pub const FRAGMENT: usize = 1;
    pub const ROOT: usize = 2;
    pub const INVOKE: usize = 3;
    pub const TOGGLE: usize = 4;
    pub const SELECTION: usize = 5;
    pub const SELECTION_ITEM: usize = 6;
    pub const VALUE: usize = 7;
    pub const RANGE_VALUE: usize = 8;
    pub const EXPAND_COLLAPSE: usize = 9;
    pub const COUNT: usize = 10;
}

/// One UIA element provider. Identity is the node's `action_id`
/// when it has one (stable across snapshots), else its positional
/// id. Every call re-resolves the node from the latest snapshot,
/// so a provider held by a client tracks live state; a vanished
/// node answers `E_FAIL`/empty rather than stale data.
#[repr(C)]
pub struct UiaProvider {
    slots: [*const c_void; slot::COUNT],
    refs: AtomicU32,
    shared: A11yShared,
    action_id: Option<String>,
    node_id: u64,
    is_root: bool,
    hwnd: isize,
}

// SAFETY: UIA may call from client threads; the refcount is
// atomic and all shared state goes through A11yShared's locks.
unsafe impl Send for UiaProvider {}
unsafe impl Sync for UiaProvider {}

impl UiaProvider {
    fn new(
        shared: A11yShared,
        action_id: Option<String>,
        node_id: u64,
        is_root: bool,
        hwnd: isize,
    ) -> *mut UiaProvider {
        let provider = Box::new(UiaProvider {
            slots: [
                &SIMPLE_VTBL as *const _ as *const c_void,
                &FRAGMENT_VTBL as *const _ as *const c_void,
                &ROOT_VTBL as *const _ as *const c_void,
                &INVOKE_VTBL as *const _ as *const c_void,
                &TOGGLE_VTBL as *const _ as *const c_void,
                &SELECTION_VTBL as *const _ as *const c_void,
                &SELECTION_ITEM_VTBL as *const _ as *const c_void,
                &VALUE_VTBL as *const _ as *const c_void,
                &RANGE_VALUE_VTBL as *const _ as *const c_void,
                &EXPAND_COLLAPSE_VTBL as *const _ as *const c_void,
            ],
            refs: AtomicU32::new(1),
            shared,
            action_id,
            node_id,
            is_root,
            hwnd,
        });
        Box::into_raw(provider)
    }

    /// Interface pointer for a slot (borrowed; AddRef before
    /// handing it out).
    fn interface_ptr(&self, slot_index: usize) -> *mut c_void {
        let base = self as *const UiaProvider as *mut u8;
        unsafe { base.add(slot_index * std::mem::size_of::<usize>()) as *mut c_void }
    }

    fn add_ref(&self) -> u32 {
        self.refs.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Resolve this provider's node in the latest snapshot.
    fn node(&self) -> Option<(A11yNode, A11yNode)> {
        let (tree, _) = self.shared.snapshot();
        let root = tree?;
        if self.is_root {
            return Some((root.clone(), root));
        }
        let node = match &self.action_id {
            Some(action_id) => root.find_by_action_id(action_id).cloned(),
            None => root.find(self.node_id).cloned(),
        }?;
        Some((root, node))
    }

    fn queue(&self, command: A11yCommand) -> HResult {
        self.shared.push_command(command);
        S_OK
    }

    fn activate(&self) -> HResult {
        match self.node() {
            Some((_, node)) if node.is_actionable() => self.queue(A11yCommand::Activate {
                action_id: node.action_id.unwrap_or_default(),
            }),
            _ => E_FAIL,
        }
    }

    fn origin(&self) -> (f64, f64) {
        #[cfg(windows)]
        {
            if self.hwnd != 0 {
                return client_origin(self.hwnd);
            }
        }
        (0.0, 0.0)
    }
}

unsafe fn provider_from(this: *mut c_void, slot_index: usize) -> *mut UiaProvider {
    (this as *mut u8).sub(slot_index * std::mem::size_of::<usize>()) as *mut UiaProvider
}

/// Create the root provider for a window (refcount 1; caller
/// releases after `UiaReturnRawElementProvider`).
pub fn create_root_provider(shared: A11yShared, hwnd: isize) -> *mut c_void {
    let (tree, _) = shared.snapshot();
    let node_id = tree.map(|t| t.id).unwrap_or(0);
    let provider = UiaProvider::new(shared, None, node_id, true, hwnd);
    unsafe { (*provider).interface_ptr(slot::SIMPLE) }
}

fn create_child_provider(parent: &UiaProvider, node: &A11yNode, slot_index: usize) -> *mut c_void {
    let provider = UiaProvider::new(
        parent.shared.clone(),
        node.action_id.clone(),
        node.id,
        false,
        parent.hwnd,
    );
    unsafe { (*provider).interface_ptr(slot_index) }
}

// --- IUnknown (shared shape per slot via macro) ----------------------------

macro_rules! unknown_fns {
    ($qi:ident, $add_ref:ident, $release:ident, $slot:expr) => {
        unsafe extern "system" fn $qi(
            this: *mut c_void,
            iid: *const Guid,
            out: *mut *mut c_void,
        ) -> HResult {
            if out.is_null() || iid.is_null() {
                return E_POINTER;
            }
            *out = std::ptr::null_mut();
            let provider = &*provider_from(this, $slot);
            let iid = &*iid;
            let target = if *iid == IID_IUNKNOWN || *iid == IID_I_RAW_ELEMENT_PROVIDER_SIMPLE {
                Some(slot::SIMPLE)
            } else if *iid == IID_I_RAW_ELEMENT_PROVIDER_FRAGMENT {
                Some(slot::FRAGMENT)
            } else if *iid == IID_I_RAW_ELEMENT_PROVIDER_FRAGMENT_ROOT {
                if provider.is_root {
                    Some(slot::ROOT)
                } else {
                    None
                }
            } else {
                // Pattern interfaces answer only when the pattern
                // is actually served for the current node.
                let pattern = if *iid == IID_I_INVOKE_PROVIDER {
                    Some((PATTERN_INVOKE, slot::INVOKE))
                } else if *iid == IID_I_TOGGLE_PROVIDER {
                    Some((PATTERN_TOGGLE, slot::TOGGLE))
                } else if *iid == IID_I_SELECTION_PROVIDER {
                    Some((PATTERN_SELECTION, slot::SELECTION))
                } else if *iid == IID_I_SELECTION_ITEM_PROVIDER {
                    Some((PATTERN_SELECTION_ITEM, slot::SELECTION_ITEM))
                } else if *iid == IID_I_VALUE_PROVIDER {
                    Some((PATTERN_VALUE, slot::VALUE))
                } else if *iid == IID_I_RANGE_VALUE_PROVIDER {
                    Some((PATTERN_RANGE_VALUE, slot::RANGE_VALUE))
                } else if *iid == IID_I_EXPAND_COLLAPSE_PROVIDER {
                    Some((PATTERN_EXPAND_COLLAPSE, slot::EXPAND_COLLAPSE))
                } else {
                    None
                };
                match pattern {
                    Some((pattern_id, slot_index)) => match provider.node() {
                        Some((_, node)) if patterns_for(&node).contains(&pattern_id) => {
                            Some(slot_index)
                        }
                        _ => None,
                    },
                    None => None,
                }
            };
            match target {
                Some(slot_index) => {
                    *out = provider.interface_ptr(slot_index);
                    provider.add_ref();
                    S_OK
                }
                None => E_NOINTERFACE,
            }
        }
        unsafe extern "system" fn $add_ref(this: *mut c_void) -> u32 {
            (*provider_from(this, $slot)).add_ref()
        }
        unsafe extern "system" fn $release(this: *mut c_void) -> u32 {
            let provider = provider_from(this, $slot);
            let refs = (*provider).refs.fetch_sub(1, Ordering::SeqCst) - 1;
            if refs == 0 {
                drop(Box::from_raw(provider));
            }
            refs
        }
    };
}

unknown_fns!(simple_qi, simple_add_ref, simple_release, slot::SIMPLE);
unknown_fns!(
    fragment_qi,
    fragment_add_ref,
    fragment_release,
    slot::FRAGMENT
);
unknown_fns!(root_qi, root_add_ref, root_release, slot::ROOT);
unknown_fns!(invoke_qi, invoke_add_ref, invoke_release, slot::INVOKE);
unknown_fns!(toggle_qi, toggle_add_ref, toggle_release, slot::TOGGLE);
unknown_fns!(
    selection_qi,
    selection_add_ref,
    selection_release,
    slot::SELECTION
);
unknown_fns!(
    selection_item_qi,
    selection_item_add_ref,
    selection_item_release,
    slot::SELECTION_ITEM
);
unknown_fns!(value_qi, value_add_ref, value_release, slot::VALUE);
unknown_fns!(
    range_value_qi,
    range_value_add_ref,
    range_value_release,
    slot::RANGE_VALUE
);
unknown_fns!(
    expand_collapse_qi,
    expand_collapse_add_ref,
    expand_collapse_release,
    slot::EXPAND_COLLAPSE
);

// --- IRawElementProviderSimple ----------------------------------------------

unsafe extern "system" fn simple_get_provider_options(
    _this: *mut c_void,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = PROVIDER_OPTIONS_SERVER_SIDE;
    S_OK
}

unsafe extern "system" fn simple_get_pattern_provider(
    this: *mut c_void,
    pattern_id: i32,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::SIMPLE);
    let slot_index = match pattern_id {
        PATTERN_INVOKE => slot::INVOKE,
        PATTERN_TOGGLE => slot::TOGGLE,
        PATTERN_SELECTION => slot::SELECTION,
        PATTERN_SELECTION_ITEM => slot::SELECTION_ITEM,
        PATTERN_VALUE => slot::VALUE,
        PATTERN_RANGE_VALUE => slot::RANGE_VALUE,
        PATTERN_EXPAND_COLLAPSE => slot::EXPAND_COLLAPSE,
        _ => return S_OK, // not served: null provider, S_OK per UIA convention
    };
    match provider.node() {
        Some((_, node)) if patterns_for(&node).contains(&pattern_id) => {
            *out = provider.interface_ptr(slot_index);
            provider.add_ref();
            S_OK
        }
        _ => S_OK,
    }
}

unsafe extern "system" fn simple_get_property_value(
    this: *mut c_void,
    property_id: i32,
    out: *mut Variant,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = Variant::empty();
    let provider = &*provider_from(this, slot::SIMPLE);
    let Some((_, node)) = provider.node() else {
        return S_OK;
    };
    // SelectionSelection is an array of providers, built here
    // rather than in the pure mapping.
    if property_id == 30059 {
        // UIA_SelectionSelectionPropertyId
        let selected: Vec<*mut c_void> = node
            .children
            .iter()
            .filter(|c| c.state.selected)
            .map(|c| create_child_provider(provider, c, slot::SIMPLE))
            .collect();
        return write_unknown_array(out, selected);
    }
    let hwnd = if provider.is_root { provider.hwnd } else { 0 };
    let value = property_value(&node, property_id, provider.origin(), hwnd);
    write_variant(out, value)
}

unsafe extern "system" fn simple_get_host_provider(
    this: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::SIMPLE);
    if provider.is_root && provider.hwnd != 0 {
        #[cfg(windows)]
        {
            return host_provider_from_hwnd(provider.hwnd, out);
        }
        #[cfg(not(windows))]
        {
            return E_NOTIMPL;
        }
    }
    S_OK
}

static SIMPLE_VTBL: IRawElementProviderSimpleVtbl = IRawElementProviderSimpleVtbl {
    base: IUnknownVtbl {
        query_interface: simple_qi,
        add_ref: simple_add_ref,
        release: simple_release,
    },
    get_provider_options: simple_get_provider_options,
    get_pattern_provider: simple_get_pattern_provider,
    get_property_value: simple_get_property_value,
    get_host_raw_element_provider: simple_get_host_provider,
};

// --- IRawElementProviderFragment ---------------------------------------------

unsafe extern "system" fn fragment_navigate(
    this: *mut c_void,
    direction: i32,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::FRAGMENT);
    let Some((root, node)) = provider.node() else {
        return S_OK;
    };
    let target: Option<A11yNode> = match direction {
        NAVIGATE_PARENT => {
            if provider.is_root {
                None // host provider is the parent
            } else {
                root.parent_of(node.id).cloned()
            }
        }
        NAVIGATE_FIRST_CHILD => node.children.first().cloned(),
        NAVIGATE_LAST_CHILD => node.children.last().cloned(),
        NAVIGATE_NEXT_SIBLING | NAVIGATE_PREVIOUS_SIBLING => {
            let parent = root.parent_of(node.id);
            match parent {
                Some(parent) => {
                    let index = parent.children.iter().position(|c| c.id == node.id);
                    match (index, direction) {
                        (Some(i), NAVIGATE_NEXT_SIBLING) => parent.children.get(i + 1).cloned(),
                        (Some(i), _) if i > 0 => parent.children.get(i - 1).cloned(),
                        _ => None,
                    }
                }
                None => None,
            }
        }
        _ => return E_INVALIDARG,
    };
    if let Some(target) = target {
        let is_root_target = target.id == root.id
            && provider.is_root == false
            && root.parent_of(node.id).map(|p| p.id) == Some(root.id)
            && direction == NAVIGATE_PARENT;
        let child = UiaProvider::new(
            provider.shared.clone(),
            target.action_id.clone(),
            target.id,
            is_root_target,
            provider.hwnd,
        );
        *out = (*child).interface_ptr(slot::FRAGMENT);
    }
    S_OK
}

unsafe extern "system" fn fragment_get_runtime_id(
    this: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::FRAGMENT);
    if provider.is_root {
        return S_OK; // host provider supplies the root runtime id
    }
    match provider.node() {
        Some((_, node)) => write_i4_array(out, &runtime_id(&node)),
        None => S_OK,
    }
}

unsafe extern "system" fn fragment_get_bounding_rectangle(
    this: *mut c_void,
    out: *mut UiaRect,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::FRAGMENT);
    let (ox, oy) = provider.origin();
    *out = match provider.node() {
        Some((_, node)) => UiaRect {
            left: ox + node.bounds.x() as f64,
            top: oy + node.bounds.y() as f64,
            width: node.bounds.width() as f64,
            height: node.bounds.height() as f64,
        },
        None => UiaRect {
            left: 0.0,
            top: 0.0,
            width: 0.0,
            height: 0.0,
        },
    };
    S_OK
}

unsafe extern "system" fn fragment_get_embedded_roots(
    _this: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut(); // no embedded HWND fragment roots
    S_OK
}

unsafe extern "system" fn fragment_set_focus(this: *mut c_void) -> HResult {
    let provider = &*provider_from(this, slot::FRAGMENT);
    match provider.node() {
        Some((_, node)) => match node.action_id {
            Some(action_id) if node.is_focusable() => {
                provider.queue(A11yCommand::Focus { action_id })
            }
            _ => E_FAIL,
        },
        None => E_FAIL,
    }
}

unsafe extern "system" fn fragment_get_fragment_root(
    this: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::FRAGMENT);
    let (tree, _) = provider.shared.snapshot();
    let root_id = tree.map(|t| t.id).unwrap_or(0);
    let root = UiaProvider::new(provider.shared.clone(), None, root_id, true, provider.hwnd);
    *out = (*root).interface_ptr(slot::ROOT);
    S_OK
}

static FRAGMENT_VTBL: IRawElementProviderFragmentVtbl = IRawElementProviderFragmentVtbl {
    base: IUnknownVtbl {
        query_interface: fragment_qi,
        add_ref: fragment_add_ref,
        release: fragment_release,
    },
    navigate: fragment_navigate,
    get_runtime_id: fragment_get_runtime_id,
    get_bounding_rectangle: fragment_get_bounding_rectangle,
    get_embedded_fragment_roots: fragment_get_embedded_roots,
    set_focus: fragment_set_focus,
    get_fragment_root: fragment_get_fragment_root,
};

// --- IRawElementProviderFragmentRoot -----------------------------------------

unsafe extern "system" fn root_element_from_point(
    this: *mut c_void,
    x: f64,
    y: f64,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::ROOT);
    let (ox, oy) = provider.origin();
    let (px, py) = ((x - ox) as f32, (y - oy) as f32);
    fn deepest<'a>(node: &'a A11yNode, px: f32, py: f32) -> Option<&'a A11yNode> {
        if !node.bounds.contains(foundation::Point::new(px, py)) {
            return None;
        }
        for child in &node.children {
            if let Some(found) = deepest(child, px, py) {
                return Some(found);
            }
        }
        Some(node)
    }
    if let Some((root, _)) = provider.node() {
        if let Some(found) = deepest(&root, px, py) {
            *out = create_child_provider(provider, found, slot::FRAGMENT);
        }
    }
    S_OK
}

unsafe extern "system" fn root_get_focus(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::ROOT);
    fn deepest_focused(node: &A11yNode) -> Option<&A11yNode> {
        for child in &node.children {
            if let Some(found) = deepest_focused(child) {
                return Some(found);
            }
        }
        if node.state.focused && node.role != Role::Window {
            Some(node)
        } else {
            None
        }
    }
    if let Some((root, _)) = provider.node() {
        if let Some(found) = deepest_focused(&root) {
            *out = create_child_provider(provider, found, slot::FRAGMENT);
        }
    }
    S_OK
}

static ROOT_VTBL: IRawElementProviderFragmentRootVtbl = IRawElementProviderFragmentRootVtbl {
    base: IUnknownVtbl {
        query_interface: root_qi,
        add_ref: root_add_ref,
        release: root_release,
    },
    element_provider_from_point: root_element_from_point,
    get_focus: root_get_focus,
};

// --- Patterns -----------------------------------------------------------------

unsafe extern "system" fn invoke_invoke(this: *mut c_void) -> HResult {
    (*provider_from(this, slot::INVOKE)).activate()
}

static INVOKE_VTBL: IInvokeProviderVtbl = IInvokeProviderVtbl {
    base: IUnknownVtbl {
        query_interface: invoke_qi,
        add_ref: invoke_add_ref,
        release: invoke_release,
    },
    invoke: invoke_invoke,
};

unsafe extern "system" fn toggle_toggle(this: *mut c_void) -> HResult {
    (*provider_from(this, slot::TOGGLE)).activate()
}

unsafe extern "system" fn toggle_get_state(this: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::TOGGLE);
    *out = match provider.node() {
        Some((_, node)) => i32::from(node.state.checked),
        None => 0,
    };
    S_OK
}

static TOGGLE_VTBL: IToggleProviderVtbl = IToggleProviderVtbl {
    base: IUnknownVtbl {
        query_interface: toggle_qi,
        add_ref: toggle_add_ref,
        release: toggle_release,
    },
    toggle: toggle_toggle,
    get_toggle_state: toggle_get_state,
};

unsafe extern "system" fn selection_get_selection(
    this: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::SELECTION);
    match provider.node() {
        Some((_, node)) => {
            let selected: Vec<*mut c_void> = node
                .children
                .iter()
                .filter(|c| c.state.selected)
                .map(|c| create_child_provider(provider, c, slot::SIMPLE))
                .collect();
            write_unknown_safearray(out, selected)
        }
        None => S_OK,
    }
}

unsafe extern "system" fn selection_get_can_select_multiple(
    this: *mut c_void,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::SELECTION);
    *out = match provider.node() {
        Some((_, node)) => i32::from(node.state.multi_selectable),
        None => 0,
    };
    S_OK
}

unsafe extern "system" fn selection_get_is_required(_this: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = 0;
    S_OK
}

static SELECTION_VTBL: ISelectionProviderVtbl = ISelectionProviderVtbl {
    base: IUnknownVtbl {
        query_interface: selection_qi,
        add_ref: selection_add_ref,
        release: selection_release,
    },
    get_selection: selection_get_selection,
    get_can_select_multiple: selection_get_can_select_multiple,
    get_is_selection_required: selection_get_is_required,
};

fn selection_item_command(provider: &UiaProvider, mode: SelectMode) -> HResult {
    let Some((root, node)) = provider.node() else {
        return E_FAIL;
    };
    let Some(parent) = root.parent_of(node.id) else {
        return E_FAIL;
    };
    let Some(index) = parent.children.iter().position(|c| c.id == node.id) else {
        return E_FAIL;
    };
    match parent.action_id.clone() {
        Some(action_id) => provider.queue(A11yCommand::SelectChild {
            action_id,
            index,
            mode,
        }),
        // No container id: fall back to focusing the item, which
        // selects it in our list model.
        None => match node.action_id {
            Some(action_id) => provider.queue(A11yCommand::Focus { action_id }),
            None => E_FAIL,
        },
    }
}

unsafe extern "system" fn selection_item_select(this: *mut c_void) -> HResult {
    selection_item_command(
        &*provider_from(this, slot::SELECTION_ITEM),
        SelectMode::Replace,
    )
}

unsafe extern "system" fn selection_item_add(this: *mut c_void) -> HResult {
    selection_item_command(&*provider_from(this, slot::SELECTION_ITEM), SelectMode::Add)
}

unsafe extern "system" fn selection_item_remove(this: *mut c_void) -> HResult {
    selection_item_command(
        &*provider_from(this, slot::SELECTION_ITEM),
        SelectMode::Remove,
    )
}

unsafe extern "system" fn selection_item_get_is_selected(
    this: *mut c_void,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::SELECTION_ITEM);
    *out = match provider.node() {
        Some((_, node)) => i32::from(node.state.selected),
        None => 0,
    };
    S_OK
}

unsafe extern "system" fn selection_item_get_container(
    this: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::SELECTION_ITEM);
    if let Some((root, node)) = provider.node() {
        if let Some(parent) = root.parent_of(node.id) {
            *out = create_child_provider(provider, parent, slot::SIMPLE);
        }
    }
    S_OK
}

static SELECTION_ITEM_VTBL: ISelectionItemProviderVtbl = ISelectionItemProviderVtbl {
    base: IUnknownVtbl {
        query_interface: selection_item_qi,
        add_ref: selection_item_add_ref,
        release: selection_item_release,
    },
    select: selection_item_select,
    add_to_selection: selection_item_add,
    remove_from_selection: selection_item_remove,
    get_is_selected: selection_item_get_is_selected,
    get_selection_container: selection_item_get_container,
};

unsafe extern "system" fn value_set_value(this: *mut c_void, val: *const u16) -> HResult {
    let provider = &*provider_from(this, slot::VALUE);
    let Some((_, node)) = provider.node() else {
        return E_FAIL;
    };
    if node.state.read_only || node.state.disabled {
        return E_FAIL;
    }
    let text = read_bstr(val);
    match node.action_id {
        Some(action_id) => provider.queue(A11yCommand::SetText { action_id, text }),
        None => E_FAIL,
    }
}

unsafe extern "system" fn value_get_value(this: *mut c_void, out: *mut *mut u16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let provider = &*provider_from(this, slot::VALUE);
    match provider.node() {
        Some((_, node)) => write_bstr(out, &node.value.clone().unwrap_or_default()),
        None => S_OK,
    }
}

unsafe extern "system" fn value_get_is_read_only(this: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::VALUE);
    *out = match provider.node() {
        Some((_, node)) => i32::from(node.state.read_only || node.state.disabled),
        None => 1,
    };
    S_OK
}

static VALUE_VTBL: IValueProviderVtbl = IValueProviderVtbl {
    base: IUnknownVtbl {
        query_interface: value_qi,
        add_ref: value_add_ref,
        release: value_release,
    },
    set_value: value_set_value,
    get_value: value_get_value,
    get_is_read_only: value_get_is_read_only,
};

unsafe extern "system" fn range_set_value(this: *mut c_void, val: f64) -> HResult {
    let provider = &*provider_from(this, slot::RANGE_VALUE);
    match provider.node() {
        Some((_, node)) if node.is_actionable() && node.role != Role::ProgressBar => provider
            .queue(A11yCommand::SetValue {
                action_id: node.action_id.unwrap_or_default(),
                value: val,
            }),
        _ => E_FAIL,
    }
}

macro_rules! range_getter {
    ($name:ident, $field:expr) => {
        unsafe extern "system" fn $name(this: *mut c_void, out: *mut f64) -> HResult {
            if out.is_null() {
                return E_POINTER;
            }
            let provider = &*provider_from(this, slot::RANGE_VALUE);
            *out = match provider.node().and_then(|(_, node)| node.range) {
                Some(range) => $field(range),
                None => 0.0,
            };
            S_OK
        }
    };
}

range_getter!(range_get_value, |r: crate::accessibility::RangeValue| r
    .clamped_value());
range_getter!(range_get_maximum, |r: crate::accessibility::RangeValue| r
    .max);
range_getter!(range_get_minimum, |r: crate::accessibility::RangeValue| r
    .min);
range_getter!(
    range_get_large_change,
    |r: crate::accessibility::RangeValue| { ((r.max - r.min) / 10.0).abs() }
);
range_getter!(
    range_get_small_change,
    |r: crate::accessibility::RangeValue| r.step
);

unsafe extern "system" fn range_get_is_read_only(this: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::RANGE_VALUE);
    *out = match provider.node() {
        Some((_, node)) => i32::from(node.role == Role::ProgressBar || !node.is_actionable()),
        None => 1,
    };
    S_OK
}

static RANGE_VALUE_VTBL: IRangeValueProviderVtbl = IRangeValueProviderVtbl {
    base: IUnknownVtbl {
        query_interface: range_value_qi,
        add_ref: range_value_add_ref,
        release: range_value_release,
    },
    set_value: range_set_value,
    get_value: range_get_value,
    get_is_read_only: range_get_is_read_only,
    get_maximum: range_get_maximum,
    get_minimum: range_get_minimum,
    get_large_change: range_get_large_change,
    get_small_change: range_get_small_change,
};

unsafe extern "system" fn expand_collapse_expand(this: *mut c_void) -> HResult {
    // Expand/collapse routes as Activate; the app toggles the
    // node's expanded state (tree item / menu).
    (*provider_from(this, slot::EXPAND_COLLAPSE)).activate()
}

unsafe extern "system" fn expand_collapse_collapse(this: *mut c_void) -> HResult {
    (*provider_from(this, slot::EXPAND_COLLAPSE)).activate()
}

unsafe extern "system" fn expand_collapse_get_state(this: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let provider = &*provider_from(this, slot::EXPAND_COLLAPSE);
    *out = match provider.node() {
        Some((_, node)) => {
            if node.children.is_empty() {
                3
            } else if node.state.expanded {
                1
            } else {
                0
            }
        }
        None => 3,
    };
    S_OK
}

static EXPAND_COLLAPSE_VTBL: IExpandCollapseProviderVtbl = IExpandCollapseProviderVtbl {
    base: IUnknownVtbl {
        query_interface: expand_collapse_qi,
        add_ref: expand_collapse_add_ref,
        release: expand_collapse_release,
    },
    expand: expand_collapse_expand,
    collapse: expand_collapse_collapse,
    get_expand_collapse_state: expand_collapse_get_state,
};

// ---------------------------------------------------------------------------
// VARIANT / BSTR / SAFEARRAY conversion (Windows allocation,
// honest E_NOTIMPL elsewhere so Linux tests use the pure layer)
// ---------------------------------------------------------------------------

unsafe fn write_variant(out: *mut Variant, value: UiaValue) -> HResult {
    match value {
        UiaValue::Empty => {
            *out = Variant::empty();
            S_OK
        }
        UiaValue::Bool(b) => {
            (*out).vt = VT_BOOL;
            (*out).data[0] = if b { 0xFFFF } else { 0 }; // VARIANT_TRUE
            S_OK
        }
        UiaValue::I4(v) => {
            (*out).vt = VT_I4;
            (*out).data[0] = v as u32 as usize;
            S_OK
        }
        UiaValue::R8(v) => {
            (*out).vt = VT_R8;
            (*out).data[0] = v.to_bits() as usize;
            S_OK
        }
        UiaValue::Bstr(s) => {
            let mut bstr: *mut u16 = std::ptr::null_mut();
            let hr = write_bstr(&mut bstr, &s);
            if hr == S_OK {
                (*out).vt = VT_BSTR;
                (*out).data[0] = bstr as usize;
            }
            hr
        }
        UiaValue::Rect(rect) => write_r8_array(out, &rect),
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    #[link(name = "oleaut32")]
    extern "system" {
        pub fn SysAllocStringLen(psz: *const u16, len: u32) -> *mut u16;
        pub fn SafeArrayCreateVector(vt: u16, lower: i32, count: u32) -> *mut c_void;
        pub fn SafeArrayPutElement(
            array: *mut c_void,
            indices: *const i32,
            element: *mut c_void,
        ) -> HResult;
        pub fn SafeArrayDestroy(array: *mut c_void) -> HResult;
    }
    #[link(name = "UIAutomationCore")]
    extern "system" {
        pub fn UiaReturnRawElementProvider(
            hwnd: isize,
            w_param: usize,
            l_param: isize,
            provider: *mut c_void,
        ) -> isize;
        pub fn UiaHostProviderFromHwnd(hwnd: isize, out: *mut *mut c_void) -> HResult;
        pub fn UiaRaiseAutomationEvent(provider: *mut c_void, event_id: i32) -> HResult;
        pub fn UiaRaiseStructureChangedEvent(
            provider: *mut c_void,
            change_type: i32,
            runtime_id: *const i32,
            runtime_id_len: i32,
        ) -> HResult;
    }
    #[link(name = "user32")]
    extern "system" {
        pub fn ClientToScreen(hwnd: isize, point: *mut Point) -> i32;
    }
    #[repr(C)]
    pub struct Point {
        pub x: i32,
        pub y: i32,
    }
}

#[cfg(windows)]
fn client_origin(hwnd: isize) -> (f64, f64) {
    let mut point = win::Point { x: 0, y: 0 };
    let ok = unsafe { win::ClientToScreen(hwnd, &mut point) };
    if ok != 0 {
        (point.x as f64, point.y as f64)
    } else {
        (0.0, 0.0)
    }
}

#[cfg(windows)]
unsafe fn host_provider_from_hwnd(hwnd: isize, out: *mut *mut c_void) -> HResult {
    win::UiaHostProviderFromHwnd(hwnd, out)
}

unsafe fn write_bstr(out: *mut *mut u16, s: &str) -> HResult {
    #[cfg(windows)]
    {
        let wide: Vec<u16> = s.encode_utf16().collect();
        let bstr = win::SysAllocStringLen(wide.as_ptr(), wide.len() as u32);
        if bstr.is_null() && !wide.is_empty() {
            return E_FAIL;
        }
        *out = bstr;
        S_OK
    }
    #[cfg(not(windows))]
    {
        let _ = s;
        *out = std::ptr::null_mut();
        E_NOTIMPL
    }
}

/// Read a BSTR (length-prefixed on Windows; NUL-terminated
/// fallback elsewhere so the conversion is testable on Linux).
unsafe fn read_bstr(val: *const u16) -> String {
    if val.is_null() {
        return String::new();
    }
    #[cfg(windows)]
    {
        let len = *(val.sub(2) as *const u32) as usize / 2;
        let slice = std::slice::from_raw_parts(val, len);
        String::from_utf16_lossy(slice)
    }
    #[cfg(not(windows))]
    {
        let mut len = 0usize;
        while *val.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(val, len))
    }
}

unsafe fn write_r8_array(out: *mut Variant, values: &[f64]) -> HResult {
    #[cfg(windows)]
    {
        let array = win::SafeArrayCreateVector(VT_R8, 0, values.len() as u32);
        if array.is_null() {
            return E_FAIL;
        }
        for (i, value) in values.iter().enumerate() {
            let index = i as i32;
            let hr = win::SafeArrayPutElement(array, &index, value as *const f64 as *mut c_void);
            if hr != S_OK {
                win::SafeArrayDestroy(array);
                return hr;
            }
        }
        (*out).vt = VT_ARRAY | VT_R8;
        (*out).data[0] = array as usize;
        S_OK
    }
    #[cfg(not(windows))]
    {
        let _ = values;
        *out = Variant::empty();
        E_NOTIMPL
    }
}

unsafe fn write_i4_array(out: *mut *mut c_void, values: &[i32]) -> HResult {
    #[cfg(windows)]
    {
        let array = win::SafeArrayCreateVector(VT_I4, 0, values.len() as u32);
        if array.is_null() {
            return E_FAIL;
        }
        for (i, value) in values.iter().enumerate() {
            let index = i as i32;
            let hr = win::SafeArrayPutElement(array, &index, value as *const i32 as *mut c_void);
            if hr != S_OK {
                win::SafeArrayDestroy(array);
                return hr;
            }
        }
        *out = array;
        S_OK
    }
    #[cfg(not(windows))]
    {
        let _ = values;
        *out = std::ptr::null_mut();
        E_NOTIMPL
    }
}

unsafe fn write_unknown_safearray(out: *mut *mut c_void, providers: Vec<*mut c_void>) -> HResult {
    #[cfg(windows)]
    {
        let array = win::SafeArrayCreateVector(VT_UNKNOWN, 0, providers.len() as u32);
        if array.is_null() {
            for provider in providers {
                release_interface(provider);
            }
            return E_FAIL;
        }
        for (i, provider) in providers.iter().enumerate() {
            let index = i as i32;
            // SafeArrayPutElement AddRefs VT_UNKNOWN elements.
            let hr = win::SafeArrayPutElement(array, &index, *provider);
            if hr != S_OK {
                win::SafeArrayDestroy(array);
                for provider in providers {
                    release_interface(provider);
                }
                return hr;
            }
        }
        for provider in providers {
            release_interface(provider);
        }
        *out = array;
        S_OK
    }
    #[cfg(not(windows))]
    {
        for provider in providers {
            release_interface(provider);
        }
        *out = std::ptr::null_mut();
        E_NOTIMPL
    }
}

unsafe fn write_unknown_array(out: *mut Variant, providers: Vec<*mut c_void>) -> HResult {
    let mut array: *mut c_void = std::ptr::null_mut();
    let hr = write_unknown_safearray(&mut array, providers);
    if hr == S_OK {
        (*out).vt = VT_ARRAY | VT_UNKNOWN;
        (*out).data[0] = array as usize;
    }
    hr
}

/// Release an interface pointer obtained from this module.
pub unsafe fn release_interface(interface: *mut c_void) -> u32 {
    if interface.is_null() {
        return 0;
    }
    let vtbl = *(interface as *const *const IUnknownVtbl);
    ((*vtbl).release)(interface)
}

/// `WM_GETOBJECT` handler body: when `l_param` is
/// [`UIA_ROOT_OBJECT_ID`], hand UIA the root provider and return
/// the `UiaReturnRawElementProvider` result; otherwise `None`
/// (caller falls through to DefWindowProc, e.g. for MSAA).
/// Off Windows this always returns `None`.
pub fn handle_get_object(
    shared: &A11yShared,
    hwnd: isize,
    w_param: usize,
    l_param: isize,
) -> Option<isize> {
    if l_param != UIA_ROOT_OBJECT_ID {
        return None;
    }
    #[cfg(windows)]
    {
        let root = create_root_provider(shared.clone(), hwnd);
        let result = unsafe { win::UiaReturnRawElementProvider(hwnd, w_param, l_param, root) };
        unsafe { release_interface(root) };
        Some(result)
    }
    #[cfg(not(windows))]
    {
        let _ = (shared, hwnd, w_param);
        None
    }
}

/// UIA event ids we raise.
pub const EVENT_STRUCTURE_CHANGED: i32 = 20002;
pub const EVENT_AUTOMATION_FOCUS_CHANGED: i32 = 20005;

/// Notify UIA that keyboard focus moved to the tree's focused
/// node. No-op off Windows. Called by the app when the focused
/// action id changes between snapshots.
pub fn notify_focus_changed(shared: &A11yShared, hwnd: isize) {
    #[cfg(windows)]
    {
        let (tree, _) = shared.snapshot();
        let Some(root) = tree else { return };
        fn deepest_focused(node: &A11yNode) -> Option<&A11yNode> {
            for child in &node.children {
                if let Some(found) = deepest_focused(child) {
                    return Some(found);
                }
            }
            if node.state.focused && node.role != Role::Window {
                Some(node)
            } else {
                None
            }
        }
        if let Some(node) = deepest_focused(&root) {
            let provider =
                UiaProvider::new(shared.clone(), node.action_id.clone(), node.id, false, hwnd);
            let interface = unsafe { (*provider).interface_ptr(slot::SIMPLE) };
            unsafe {
                win::UiaRaiseAutomationEvent(interface, EVENT_AUTOMATION_FOCUS_CHANGED);
                release_interface(interface);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (shared, hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accessibility::{A11yState, RangeValue};
    use foundation::Rect;

    fn sample_shared() -> (A11yShared, u64, u64) {
        let list_item = A11yNode::new(
            3,
            Role::ListItem,
            "file.txt",
            Rect::new(0.0, 40.0, 200.0, 30.0),
        )
        .action_id("row:/home/file.txt")
        .state(A11yState {
            selected: true,
            focused: true,
            ..Default::default()
        });
        let button = A11yNode::new(2, Role::Button, "Back", Rect::new(0.0, 0.0, 40.0, 30.0))
            .action_id("nav.back");
        let list = A11yNode::new(4, Role::List, "Files", Rect::new(0.0, 40.0, 200.0, 300.0))
            .action_id("list.files")
            .state(A11yState {
                multi_selectable: true,
                ..Default::default()
            })
            .children(vec![list_item]);
        let root = A11yNode::new(
            1,
            Role::Window,
            "CrabbyFiles",
            Rect::new(0.0, 0.0, 800.0, 600.0),
        )
        .children(vec![button, list]);
        let shared = A11yShared::new();
        shared.set(root);
        (shared, 2, 3)
    }

    #[test]
    fn control_types_and_patterns() {
        assert_eq!(control_type(Role::ToggleButton), CONTROL_BUTTON);
        assert_eq!(control_type(Role::TextField), CONTROL_EDIT);
        assert_eq!(control_type(Role::Tab), CONTROL_TAB_ITEM);
        let toggle =
            A11yNode::new(1, Role::ToggleButton, "Preview", Rect::ZERO).action_id("top.preview");
        assert_eq!(patterns_for(&toggle), vec![PATTERN_TOGGLE, PATTERN_INVOKE]);
        let no_id = A11yNode::new(2, Role::Button, "Back", Rect::ZERO);
        assert!(patterns_for(&no_id).is_empty());
        let field =
            A11yNode::new(3, Role::TextField, "Search", Rect::ZERO).action_id("field.search");
        assert_eq!(patterns_for(&field), vec![PATTERN_VALUE]);
        // Text pattern is never advertised.
        assert!(!patterns_for(&field).contains(&PATTERN_TEXT));
        let bar = A11yNode::new(4, Role::ScrollBar, "Scroll", Rect::ZERO)
            .action_id("list.scroll")
            .range(RangeValue::new(0.5, 0.0, 1.0));
        assert_eq!(patterns_for(&bar), vec![PATTERN_RANGE_VALUE]);
    }

    #[test]
    fn property_mapping() {
        let node = A11yNode::new(
            1,
            Role::ListItem,
            "file.txt",
            Rect::new(10.0, 20.0, 200.0, 30.0),
        )
        .action_id("row:/home/file.txt")
        .value("Text, 12 B")
        .state(A11yState {
            selected: true,
            focused: true,
            ..Default::default()
        });
        assert_eq!(
            property_value(&node, PROP_NAME, (100.0, 50.0), 0),
            UiaValue::Bstr("file.txt".into())
        );
        assert_eq!(
            property_value(&node, PROP_AUTOMATION_ID, (0.0, 0.0), 0),
            UiaValue::Bstr("row:/home/file.txt".into())
        );
        assert_eq!(
            property_value(&node, PROP_BOUNDING_RECTANGLE, (100.0, 50.0), 0),
            UiaValue::Rect([110.0, 70.0, 200.0, 30.0])
        );
        assert_eq!(
            property_value(&node, PROP_SELECTION_ITEM_IS_SELECTED, (0.0, 0.0), 0),
            UiaValue::Bool(true)
        );
        assert_eq!(
            property_value(&node, PROP_IS_TEXT_PATTERN_AVAILABLE, (0.0, 0.0), 0),
            UiaValue::Bool(false)
        );
        assert_eq!(property_value(&node, 99999, (0.0, 0.0), 0), UiaValue::Empty);
        // Runtime id stable for same action id, distinct per node.
        let same = A11yNode::new(99, Role::ListItem, "file.txt", Rect::ZERO)
            .action_id("row:/home/file.txt");
        assert_eq!(runtime_id(&node), runtime_id(&same));
    }

    #[test]
    fn com_qi_navigate_and_invoke() {
        let (shared, _button_id, _item_id) = sample_shared();
        unsafe {
            let root = create_root_provider(shared.clone(), 0);
            // QI: fragment root only on the root; invoke not on window.
            let mut out: *mut c_void = std::ptr::null_mut();
            let vtbl = *(root as *const *const IRawElementProviderSimpleVtbl);
            assert_eq!(
                ((*vtbl).base.query_interface)(
                    root,
                    &IID_I_RAW_ELEMENT_PROVIDER_FRAGMENT_ROOT,
                    &mut out
                ),
                S_OK
            );
            assert!(!out.is_null());
            release_interface(out);
            assert_eq!(
                ((*vtbl).base.query_interface)(root, &IID_I_INVOKE_PROVIDER, &mut out),
                E_NOINTERFACE
            );
            assert_eq!(
                ((*vtbl).base.query_interface)(root, &IID_I_TEXT_PROVIDER, &mut out),
                E_NOINTERFACE
            );
            // Provider options.
            let mut options = 0;
            assert_eq!(((*vtbl).get_provider_options)(root, &mut options), S_OK);
            assert_eq!(options, PROVIDER_OPTIONS_SERVER_SIDE);
            // Navigate: root -> first child (button) -> next sibling (list).
            let mut fragment: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*vtbl).base.query_interface)(
                    root,
                    &IID_I_RAW_ELEMENT_PROVIDER_FRAGMENT,
                    &mut fragment
                ),
                S_OK
            );
            let fvtbl = *(fragment as *const *const IRawElementProviderFragmentVtbl);
            let mut child: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*fvtbl).navigate)(fragment, NAVIGATE_FIRST_CHILD, &mut child),
                S_OK
            );
            assert!(!child.is_null());
            let cvtbl = *(child as *const *const IRawElementProviderFragmentVtbl);
            // Button: pattern provider for Invoke, invoke queues command.
            let mut simple: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*cvtbl).base.query_interface)(
                    child,
                    &IID_I_RAW_ELEMENT_PROVIDER_SIMPLE,
                    &mut simple
                ),
                S_OK
            );
            let svtbl = *(simple as *const *const IRawElementProviderSimpleVtbl);
            let mut pattern: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*svtbl).get_pattern_provider)(simple, PATTERN_INVOKE, &mut pattern),
                S_OK
            );
            assert!(!pattern.is_null());
            let ivtbl = *(pattern as *const *const IInvokeProviderVtbl);
            assert_eq!(((*ivtbl).invoke)(pattern), S_OK);
            assert_eq!(
                shared.drain_commands(),
                vec![A11yCommand::Activate {
                    action_id: "nav.back".into()
                }]
            );
            release_interface(pattern);
            // Text pattern not served.
            let mut text_pattern: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*svtbl).get_pattern_provider)(simple, PATTERN_TEXT, &mut text_pattern),
                S_OK
            );
            assert!(text_pattern.is_null());
            release_interface(simple);
            release_interface(child);
            release_interface(fragment);
            release_interface(root);
        }
    }

    #[test]
    fn variant_layout() {
        // 24 bytes on 64-bit, 16 on 32-bit (oleauto VARIANT).
        assert_eq!(
            std::mem::size_of::<Variant>(),
            if cfg!(target_pointer_width = "64") {
                24
            } else {
                16
            }
        );
    }

    #[test]
    fn proof43_range_bounds_and_runtime_id_are_honest() {
        let mut range = RangeValue::new(0.5, f64::NAN, f64::INFINITY);
        range.step = -1.0;
        let node = A11yNode::new(
            1,
            Role::ScrollBar,
            "S",
            foundation::Rect::new(f32::NAN, 0.0, -3.0, 10.0),
        )
        .range(range);
        for prop in [
            PROP_RANGE_VALUE_MINIMUM,
            PROP_RANGE_VALUE_MAXIMUM,
            PROP_RANGE_VALUE_SMALL_CHANGE,
            PROP_RANGE_VALUE_LARGE_CHANGE,
        ] {
            match property_value(&node, prop, (f64::INFINITY, 0.0), 0) {
                UiaValue::R8(v) => assert!(v.is_finite() && v >= 0.0, "{prop} {v}"),
                other => panic!("{prop} {other:?}"),
            }
        }
        assert_eq!(
            property_value(&node, PROP_BOUNDING_RECTANGLE, (f64::INFINITY, 0.0), 0),
            UiaValue::Rect([0.0, 0.0, 0.0, 10.0])
        );
        // Empty/invisible ids fall back to positional runtime ids
        // instead of colliding on the hash of "".
        let a = A11yNode::new(7, Role::Button, "A", foundation::Rect::ZERO).action_id("");
        let b = A11yNode::new(8, Role::Button, "B", foundation::Rect::ZERO).action_id("\u{200b}");
        assert_ne!(runtime_id(&a), runtime_id(&b));
        // Patterns are not advertised for unaddressable nodes.
        let field = A11yNode::new(9, Role::TextField, "F", foundation::Rect::ZERO).action_id("  ");
        assert!(!patterns_for(&field).contains(&PATTERN_VALUE));
    }
}
