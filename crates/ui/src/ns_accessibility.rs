//! macOS NSAccessibility bridge design + skeleton: pure-Rust
//! Objective-C runtime FFI (no `objc`/`cocoa` crates), mirroring
//! `platform::macos`. The role/value mapping compiles and is
//! unit-tested on every OS; the element class registration and
//! AppKit calls are `cfg(target_os = "macos")`.
//!
//! Design: the custom-drawn content view gets one
//! `CrabbyA11yElement` (runtime subclass of
//! `NSAccessibilityElement`) per tree node, installed as the
//! view's `accessibilityChildren`. Elements are rebuilt when the
//! snapshot generation changes (the app calls
//! [`NsA11yBridge::update`] per frame; unchanged generations are
//! a no-op). `accessibilityPerformPress` and
//! `setAccessibilityFocused:`/`setAccessibilityValue:` queue
//! [`A11yCommand`]s to the app, same as AT-SPI/UIA.
//!
//! Honest limits: **never run on a Mac or against VoiceOver** —
//! type-checked for `aarch64-apple-darwin` /
//! `x86_64-apple-darwin` only. Frames use
//! `accessibilityFrameInParentSpace` relative to the parent
//! node's bounds; whether the flipped content view makes that
//! land correctly in VoiceOver's screen coordinates is
//! unverified. Element identity churns on rebuild (a held
//! element whose record was replaced answers defaults), there is
//! no `NSAccessibility` text-marker/range support for fields
//! (value is the whole string), and announcements
//! (`NSAccessibilityAnnouncementNotification`) are not wired.
//! See `docs/ACCESSIBILITY.md`.

use crate::accessibility::{A11yCommand, A11yNode, A11yShared, Role};

/// NSAccessibility role string for a tree role.
pub fn ns_role(role: Role) -> &'static str {
    match role {
        Role::Window => "AXWindow",
        Role::Button => "AXButton",
        // No AXToggleButton; a check box with a switch subrole is
        // the closest native shape (value carries on/off).
        Role::ToggleButton => "AXCheckBox",
        Role::CheckBox => "AXCheckBox",
        Role::RadioButton => "AXRadioButton",
        Role::TextField => "AXTextField",
        Role::Label => "AXStaticText",
        Role::List => "AXList",
        Role::ListItem => "AXRow",
        Role::Tree => "AXOutline",
        Role::TreeItem => "AXOutlineRow",
        // Tabs are radio buttons with the tab subrole inside an
        // AXTabGroup, per AppKit convention.
        Role::Tab => "AXRadioButton",
        Role::TabList => "AXTabGroup",
        Role::Menu => "AXMenu",
        Role::MenuItem => "AXMenuItem",
        Role::Dialog => "AXWindow",
        Role::ProgressBar => "AXProgressIndicator",
        Role::ScrollBar => "AXScrollBar",
        Role::Toolbar => "AXToolbar",
        Role::StatusBar => "AXGroup",
        Role::Image => "AXImage",
        Role::Link => "AXLink",
        Role::Group => "AXGroup",
    }
}

/// NSAccessibility subrole, when the role alone would misdescribe
/// the node.
pub fn ns_subrole(role: Role) -> Option<&'static str> {
    match role {
        Role::ToggleButton => Some("AXSwitch"),
        Role::Tab => Some("AXTabButton"),
        Role::Dialog => Some("AXDialog"),
        Role::StatusBar => Some("AXStatusBar"),
        _ => None,
    }
}

/// Element value in pure form (`accessibilityValue`).
#[derive(Clone, Debug, PartialEq)]
pub enum NsValue {
    None,
    Text(String),
    Number(f64),
    Bool(bool),
}

/// Everything one `CrabbyA11yElement` answers, derived purely
/// from a tree node. `frame_in_parent` is `(x, y, width, height)`
/// relative to the parent node's origin.
#[derive(Clone, Debug, PartialEq)]
pub struct NsElementData {
    pub role: &'static str,
    pub subrole: Option<&'static str>,
    pub label: String,
    pub value: NsValue,
    pub identifier: Option<String>,
    pub frame_in_parent: (f64, f64, f64, f64),
    pub enabled: bool,
    pub focused: bool,
    pub selected: bool,
    /// Whether `accessibilityPerformPress` should succeed.
    pub pressable: bool,
}

pub fn element_data(node: &A11yNode, parent_origin: (f32, f32)) -> NsElementData {
    let value = match node.role {
        Role::ToggleButton | Role::CheckBox | Role::RadioButton | Role::Tab => {
            NsValue::Bool(node.state.checked || node.state.selected)
        }
        Role::TextField => NsValue::Text(crate::accessibility::clean_display_text(
            node.value.as_deref().unwrap_or_default(),
            true,
        )),
        Role::ProgressBar | Role::ScrollBar => node
            .range
            .map(|r| NsValue::Number(r.clamped_value()))
            .unwrap_or(NsValue::None),
        Role::ListItem | Role::TreeItem | Role::MenuItem => node
            .value
            .as_deref()
            .map(|v| NsValue::Text(crate::accessibility::clean_display_text(v, true)))
            .unwrap_or(NsValue::None),
        _ => NsValue::None,
    };
    NsElementData {
        role: ns_role(node.role),
        subrole: ns_subrole(node.role),
        label: crate::accessibility::clean_display_text(&node.name, false),
        value,
        identifier: node
            .action_id
            .as_deref()
            .filter(|id| crate::accessibility::valid_action_id(id))
            .map(str::to_string),
        frame_in_parent: {
            fn coord(v: f32, origin: f32) -> f64 {
                let v = v - origin;
                if v.is_finite() {
                    v as f64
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
            (
                coord(node.bounds.x(), parent_origin.0),
                coord(node.bounds.y(), parent_origin.1),
                size(node.bounds.width()),
                size(node.bounds.height()),
            )
        },
        enabled: !node.state.disabled,
        focused: node.state.focused,
        selected: node.state.selected,
        pressable: node.is_actionable()
            && matches!(
                node.role,
                Role::Button
                    | Role::ToggleButton
                    | Role::CheckBox
                    | Role::RadioButton
                    | Role::Link
                    | Role::MenuItem
                    | Role::Tab
                    | Role::ListItem
                    | Role::TreeItem
            ),
    }
}

/// Command for `accessibilityPerformPress`, if the node is
/// pressable. Pure so the gating is tested off macOS.
pub fn press_command(node: &A11yNode) -> Option<A11yCommand> {
    if element_data(node, (0.0, 0.0)).pressable {
        node.action_id
            .clone()
            .map(|action_id| A11yCommand::Activate { action_id })
    } else {
        None
    }
}

/// Bridge handle owned by the app. On macOS it owns the installed
/// element tree; elsewhere it is an inert stub with the same API
/// so app wiring needs no cfg at the call site beyond creation.
pub struct NsA11yBridge {
    shared: A11yShared,
    last_generation: u64,
    last_focused: Option<String>,
    #[cfg(target_os = "macos")]
    view: usize,
    #[cfg(target_os = "macos")]
    root_element: usize,
}

impl NsA11yBridge {
    /// Install on the content view (`NSView*` as `usize`; 0 when
    /// unavailable). Safe to call with 0: the bridge stays inert.
    pub fn install(view: usize, shared: A11yShared) -> NsA11yBridge {
        #[cfg(target_os = "macos")]
        {
            let mut bridge = NsA11yBridge {
                shared,
                last_generation: u64::MAX,
                last_focused: None,
                view,
                root_element: 0,
            };
            if view != 0 {
                macos::prepare_view(view);
                bridge.update();
            }
            bridge
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = view;
            NsA11yBridge {
                shared,
                last_generation: u64::MAX,
                last_focused: None,
            }
        }
    }

    /// Rebuild elements if the snapshot changed; post a focus
    /// notification when the focused node's identity changes.
    /// Called per frame by the app; cheap when nothing changed.
    pub fn update(&mut self) {
        let (tree, generation) = self.shared.snapshot();
        if generation == self.last_generation {
            return;
        }
        self.last_generation = generation;
        let focused = tree.as_ref().and_then(|root| {
            fn deepest(node: &A11yNode) -> Option<&A11yNode> {
                for child in &node.children {
                    if let Some(found) = deepest(child) {
                        return Some(found);
                    }
                }
                if node.state.focused && node.role != Role::Window {
                    Some(node)
                } else {
                    None
                }
            }
            deepest(root).and_then(|n| n.action_id.clone())
        });
        let focus_changed = focused != self.last_focused;
        self.last_focused = focused;
        #[cfg(target_os = "macos")]
        {
            if self.view != 0 {
                if let Some(root) = &tree {
                    self.root_element =
                        macos::rebuild(self.view, root, &self.shared, self.root_element);
                }
                if focus_changed {
                    macos::post_focus_changed(self.view);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = focus_changed;
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::{c_char, c_void, CString};
    use std::sync::{Mutex, OnceLock};

    type Id = *mut c_void;
    type Sel = *mut c_void;
    type Class = *mut c_void;
    type Bool = i8;
    const YES: Bool = 1;
    const NO: Bool = 0;
    const NIL: Id = std::ptr::null_mut();

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NSPoint {
        x: f64,
        y: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NSSize {
        width: f64,
        height: f64,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NSRect {
        origin: NSPoint,
        size: NSSize,
    }

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> Class;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_allocateClassPair(superclass: Class, name: *const c_char, extra: usize) -> Class;
        fn objc_registerClassPair(cls: Class);
        fn class_addMethod(cls: Class, name: Sel, imp: *mut c_void, types: *const c_char) -> Bool;
        fn objc_msgSend(receiver: Id, op: Sel, ...) -> Id;
    }

    #[link(name = "AppKit", kind = "framework")]
    extern "C" {
        static NSAccessibilityFocusedUIElementChangedNotification: Id;
        static NSAccessibilityLayoutChangedNotification: Id;
        fn NSAccessibilityPostNotification(element: Id, notification: Id);
    }

    macro_rules! msg {
        ($recv:expr, $sel:expr, $sig:ty $(, $arg:expr)* $(,)?) => {{
            let f: $sig = std::mem::transmute(objc_msgSend as *const c_void);
            f($recv, $sel $(, $arg)*)
        }};
    }

    fn cls(name: &str) -> Class {
        let c = CString::new(name).unwrap();
        unsafe { objc_getClass(c.as_ptr()) }
    }
    fn sel(name: &str) -> Sel {
        let c = CString::new(name).unwrap();
        unsafe { sel_registerName(c.as_ptr()) }
    }
    fn nsstring(s: &str) -> Id {
        let c = CString::new(s).unwrap_or_else(|_| CString::new("").unwrap());
        unsafe {
            msg!(
                cls("NSString"),
                sel("stringWithUTF8String:"),
                unsafe extern "C" fn(Id, Sel, *const c_char) -> Id,
                c.as_ptr()
            )
        }
    }
    fn nsnumber_bool(b: bool) -> Id {
        unsafe {
            msg!(
                cls("NSNumber"),
                sel("numberWithBool:"),
                unsafe extern "C" fn(Id, Sel, Bool) -> Id,
                if b { YES } else { NO }
            )
        }
    }
    fn nsnumber_double(v: f64) -> Id {
        unsafe {
            msg!(
                cls("NSNumber"),
                sel("numberWithDouble:"),
                unsafe extern "C" fn(Id, Sel, f64) -> Id,
                v
            )
        }
    }
    fn nsarray(items: &[Id]) -> Id {
        unsafe {
            msg!(
                cls("NSArray"),
                sel("arrayWithObjects:count:"),
                unsafe extern "C" fn(Id, Sel, *const Id, usize) -> Id,
                items.as_ptr(),
                items.len()
            )
        }
    }
    fn retain(obj: Id) -> Id {
        unsafe { msg!(obj, sel("retain"), unsafe extern "C" fn(Id, Sel) -> Id) }
    }
    fn release(obj: Id) {
        if !obj.is_null() {
            unsafe { msg!(obj, sel("release"), unsafe extern "C" fn(Id, Sel)) }
        }
    }

    /// Per-element record, keyed by element pointer. Elements are
    /// retained by us (and by their parent's children array);
    /// records are dropped on rebuild.
    struct Record {
        data: NsElementData,
        shared: A11yShared,
        children: Vec<usize>,
        parent: usize,
    }

    fn registry() -> &'static Mutex<HashMap<usize, Record>> {
        static REGISTRY: OnceLock<Mutex<HashMap<usize, Record>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn with_record<R>(this: Id, f: impl FnOnce(&Record) -> R) -> Option<R> {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&(this as usize)).map(f)
    }

    // --- Element IMPs ---------------------------------------------------

    unsafe extern "C" fn imp_is_accessibility_element(_this: Id, _cmd: Sel) -> Bool {
        YES
    }
    unsafe extern "C" fn imp_role(this: Id, _cmd: Sel) -> Id {
        with_record(this, |r| nsstring(r.data.role)).unwrap_or_else(|| nsstring("AXGroup"))
    }
    unsafe extern "C" fn imp_subrole(this: Id, _cmd: Sel) -> Id {
        with_record(this, |r| r.data.subrole.map(nsstring).unwrap_or(NIL)).unwrap_or(NIL)
    }
    unsafe extern "C" fn imp_label(this: Id, _cmd: Sel) -> Id {
        with_record(this, |r| nsstring(&r.data.label)).unwrap_or_else(|| nsstring(""))
    }
    unsafe extern "C" fn imp_identifier(this: Id, _cmd: Sel) -> Id {
        with_record(this, |r| {
            r.data.identifier.as_deref().map(nsstring).unwrap_or(NIL)
        })
        .unwrap_or(NIL)
    }
    unsafe extern "C" fn imp_value(this: Id, _cmd: Sel) -> Id {
        with_record(this, |r| match &r.data.value {
            NsValue::None => NIL,
            NsValue::Text(s) => nsstring(s),
            NsValue::Number(v) => nsnumber_double(*v),
            NsValue::Bool(b) => nsnumber_bool(*b),
        })
        .unwrap_or(NIL)
    }
    unsafe extern "C" fn imp_children(this: Id, _cmd: Sel) -> Id {
        with_record(this, |r| {
            let items: Vec<Id> = r.children.iter().map(|p| *p as Id).collect();
            nsarray(&items)
        })
        .unwrap_or_else(|| nsarray(&[]))
    }
    unsafe extern "C" fn imp_parent(this: Id, _cmd: Sel) -> Id {
        with_record(this, |r| r.parent as Id).unwrap_or(NIL)
    }
    unsafe extern "C" fn imp_enabled(this: Id, _cmd: Sel) -> Bool {
        if with_record(this, |r| r.data.enabled).unwrap_or(true) {
            YES
        } else {
            NO
        }
    }
    unsafe extern "C" fn imp_focused(this: Id, _cmd: Sel) -> Bool {
        if with_record(this, |r| r.data.focused).unwrap_or(false) {
            YES
        } else {
            NO
        }
    }
    unsafe extern "C" fn imp_selected(this: Id, _cmd: Sel) -> Bool {
        if with_record(this, |r| r.data.selected).unwrap_or(false) {
            YES
        } else {
            NO
        }
    }
    unsafe extern "C" fn imp_frame_in_parent(this: Id, _cmd: Sel) -> NSRect {
        with_record(this, |r| {
            let (x, y, w, h) = r.data.frame_in_parent;
            NSRect {
                origin: NSPoint { x, y },
                size: NSSize {
                    width: w,
                    height: h,
                },
            }
        })
        .unwrap_or_default()
    }
    unsafe extern "C" fn imp_perform_press(this: Id, _cmd: Sel) -> Bool {
        let queued = with_record(this, |r| {
            if r.data.pressable {
                if let Some(action_id) = &r.data.identifier {
                    r.shared.push_command(A11yCommand::Activate {
                        action_id: action_id.clone(),
                    });
                    return true;
                }
            }
            false
        })
        .unwrap_or(false);
        if queued {
            YES
        } else {
            NO
        }
    }
    unsafe extern "C" fn imp_set_focused(this: Id, _cmd: Sel, focused: Bool) {
        if focused == YES {
            with_record(this, |r| {
                if let Some(action_id) = &r.data.identifier {
                    r.shared.push_command(A11yCommand::Focus {
                        action_id: action_id.clone(),
                    });
                }
            });
        }
    }
    unsafe extern "C" fn imp_set_value(this: Id, _cmd: Sel, value: Id) {
        if value.is_null() {
            return;
        }
        // NSString -> SetText; NSNumber -> SetValue. Class check
        // via isKindOfClass: against NSString.
        let is_string: Bool = msg!(
            value,
            sel("isKindOfClass:"),
            unsafe extern "C" fn(Id, Sel, Class) -> Bool,
            cls("NSString")
        );
        if is_string == YES {
            let utf8: *const c_char = msg!(
                value,
                sel("UTF8String"),
                unsafe extern "C" fn(Id, Sel) -> *const c_char
            );
            if utf8.is_null() {
                return;
            }
            let text = std::ffi::CStr::from_ptr(utf8)
                .to_string_lossy()
                .into_owned();
            with_record(this, |r| {
                if let Some(action_id) = &r.data.identifier {
                    r.shared.push_command(A11yCommand::SetText {
                        action_id: action_id.clone(),
                        text: text.clone(),
                    });
                }
            });
        } else {
            let number: f64 = msg!(
                value,
                sel("doubleValue"),
                unsafe extern "C" fn(Id, Sel) -> f64
            );
            with_record(this, |r| {
                if let Some(action_id) = &r.data.identifier {
                    r.shared.push_command(A11yCommand::SetValue {
                        action_id: action_id.clone(),
                        value: number,
                    });
                }
            });
        }
    }

    fn register_element_class() -> Class {
        static ONCE: OnceLock<usize> = OnceLock::new();
        *ONCE.get_or_init(|| unsafe {
            let superclass = cls("NSAccessibilityElement");
            let name = CString::new("CrabbyA11yElement").unwrap();
            let mut class = objc_allocateClassPair(superclass, name.as_ptr(), 0);
            if class.is_null() {
                class = cls("CrabbyA11yElement");
                return class as usize;
            }
            macro_rules! add {
                ($sel_name:expr, $imp:expr, $types:expr) => {{
                    let types = CString::new($types).unwrap();
                    class_addMethod(class, sel($sel_name), $imp as *mut c_void, types.as_ptr());
                }};
            }
            add!(
                "isAccessibilityElement",
                imp_is_accessibility_element,
                "c@:"
            );
            add!("accessibilityRole", imp_role, "@@:");
            add!("accessibilitySubrole", imp_subrole, "@@:");
            add!("accessibilityLabel", imp_label, "@@:");
            add!("accessibilityIdentifier", imp_identifier, "@@:");
            add!("accessibilityValue", imp_value, "@@:");
            add!("accessibilityChildren", imp_children, "@@:");
            add!("accessibilityParent", imp_parent, "@@:");
            add!("accessibilityEnabled", imp_enabled, "c@:");
            add!("accessibilityFocused", imp_focused, "c@:");
            add!("accessibilitySelected", imp_selected, "c@:");
            add!(
                "accessibilityFrameInParentSpace",
                imp_frame_in_parent,
                "{CGRect={CGPoint=dd}{CGSize=dd}}@:"
            );
            add!("accessibilityPerformPress", imp_perform_press, "c@:");
            add!("setAccessibilityFocused:", imp_set_focused, "v@:c");
            add!("setAccessibilityValue:", imp_set_value, "v@:@");
            objc_registerClassPair(class);
            class as usize
        }) as Class
    }

    /// Mark the content view as an accessibility container so
    /// VoiceOver descends into our elements.
    pub fn prepare_view(view: usize) {
        unsafe {
            let view = view as Id;
            msg!(
                view,
                sel("setAccessibilityElement:"),
                unsafe extern "C" fn(Id, Sel, Bool),
                YES
            );
            msg!(
                view,
                sel("setAccessibilityRole:"),
                unsafe extern "C" fn(Id, Sel, Id),
                nsstring("AXGroup")
            );
            msg!(
                view,
                sel("setAccessibilityLabel:"),
                unsafe extern "C" fn(Id, Sel, Id),
                nsstring("CrabbyFiles")
            );
        }
    }

    fn build_element(
        node: &A11yNode,
        parent_origin: (f32, f32),
        parent: usize,
        shared: &A11yShared,
    ) -> usize {
        let element: Id = unsafe {
            let alloc: Id = msg!(
                register_element_class(),
                sel("alloc"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            msg!(alloc, sel("init"), unsafe extern "C" fn(Id, Sel) -> Id)
        };
        let origin = (node.bounds.x(), node.bounds.y());
        let children: Vec<usize> = node
            .children
            .iter()
            .map(|child| build_element(child, origin, element as usize, shared))
            .collect();
        let record = Record {
            data: element_data(node, parent_origin),
            shared: shared.clone(),
            children,
            parent,
        };
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(element as usize, record);
        element as usize
    }

    fn drop_element(element: usize) {
        if element == 0 {
            return;
        }
        let children = {
            let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
            guard
                .remove(&element)
                .map(|r| r.children)
                .unwrap_or_default()
        };
        for child in children {
            drop_element(child);
        }
        release(element as Id);
    }

    /// Replace the view's accessibility children with a fresh
    /// element tree for `root`; returns the new root element.
    pub fn rebuild(view: usize, root: &A11yNode, shared: &A11yShared, old_root: usize) -> usize {
        let new_root = build_element(root, (0.0, 0.0), view, shared);
        unsafe {
            let children = nsarray(&[new_root as Id]);
            msg!(
                view as Id,
                sel("setAccessibilityChildren:"),
                unsafe extern "C" fn(Id, Sel, Id),
                children
            );
            NSAccessibilityPostNotification(view as Id, NSAccessibilityLayoutChangedNotification);
        }
        if old_root != 0 && old_root != new_root {
            drop_element(old_root);
        }
        new_root
    }

    pub fn post_focus_changed(view: usize) {
        unsafe {
            NSAccessibilityPostNotification(
                view as Id,
                NSAccessibilityFocusedUIElementChangedNotification,
            );
        }
    }

    // Keep retain referenced: elements are retained by their
    // parent's children array once installed; the alloc/init
    // reference is ours until drop_element.
    #[allow(dead_code)]
    fn _retain_anchor(obj: Id) -> Id {
        retain(obj)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accessibility::A11yState;
    use foundation::Rect;

    #[test]
    fn role_and_subrole_mapping() {
        assert_eq!(ns_role(Role::Button), "AXButton");
        assert_eq!(ns_role(Role::Tab), "AXRadioButton");
        assert_eq!(ns_subrole(Role::Tab), Some("AXTabButton"));
        assert_eq!(ns_role(Role::TextField), "AXTextField");
        assert_eq!(ns_role(Role::Dialog), "AXWindow");
        assert_eq!(ns_subrole(Role::Dialog), Some("AXDialog"));
        assert_eq!(ns_role(Role::ListItem), "AXRow");
    }

    #[test]
    fn element_data_values_and_frames() {
        let toggle = A11yNode::new(
            1,
            Role::ToggleButton,
            "Preview",
            Rect::new(110.0, 60.0, 40.0, 30.0),
        )
        .action_id("top.preview")
        .state(A11yState {
            checked: true,
            focused: true,
            ..Default::default()
        });
        let data = element_data(&toggle, (100.0, 50.0));
        assert_eq!(data.value, NsValue::Bool(true));
        assert_eq!(data.frame_in_parent, (10.0, 10.0, 40.0, 30.0));
        assert!(data.pressable);
        assert_eq!(
            press_command(&toggle),
            Some(A11yCommand::Activate {
                action_id: "top.preview".into()
            })
        );
        let label = A11yNode::new(2, Role::Label, "Name", Rect::ZERO);
        assert!(!element_data(&label, (0.0, 0.0)).pressable);
        assert_eq!(press_command(&label), None);
        let field = A11yNode::new(3, Role::TextField, "Search", Rect::ZERO)
            .value("photo")
            .action_id("field.search");
        assert_eq!(
            element_data(&field, (0.0, 0.0)).value,
            NsValue::Text("photo".into())
        );
    }

    #[test]
    fn bridge_stub_updates_without_view() {
        let shared = A11yShared::new();
        let mut bridge = NsA11yBridge::install(0, shared.clone());
        bridge.update();
        shared.set(A11yNode::new(1, Role::Window, "W", Rect::ZERO));
        bridge.update();
        bridge.update(); // unchanged generation: no-op
    }

    #[test]
    fn proof43_element_data_sanitizes_frame_and_label() {
        let node = A11yNode::new(
            1,
            Role::Button,
            "Safe\u{202e}evil",
            foundation::Rect::new(f32::INFINITY, f32::NAN, -5.0, 10.0),
        )
        .action_id("nav\u{200b}.open");
        let data = element_data(&node, (f32::NAN, 0.0));
        assert_eq!(data.label, "Safeevil");
        assert_eq!(data.identifier, None);
        assert_eq!(data.frame_in_parent, (0.0, 0.0, 0.0, 10.0));
        assert!(!data.pressable);
    }
}
