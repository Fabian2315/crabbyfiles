//! Emmet abbreviation expansion (Leap-7).
//!
//! The editor could expand snippets (`snippets.rs`) but not
//! the other abbreviation language HTML authors type all day:
//! `ul>li.item$*3>a{Link $}`. This module is a bounded,
//! dependency-free subset of Emmet as pure logic — parse an
//! abbreviation, render indented HTML, report where the caret
//! lands (first empty attribute value, else first empty
//! element body, else the end).
//!
//! Supported, following Emmet's documented syntax:
//! - elements `div`, custom elements `my-widget`;
//! - implicit `div` for a bare `.class` / `#id` / `[attr]`;
//! - `#id`, `.class` (repeatable), `[attr]`, `[attr=value]`,
//!   `[attr="quoted value"]`, several attributes in one bracket
//!   group, boolean attributes rendered bare;
//! - `{text}` content (`\{`, `\}`, `\\` escape inside);
//! - `>` child, `+` sibling, `^` climb one level (repeatable);
//! - `(...)` grouping, including groups as siblings/children;
//! - `*n` multiplication of an element or group;
//! - `$` numbering inside tag/class/id/attribute/text, with
//!   `$$` zero-padding to the run length (`item$$` →
//!   `item01`); numbering follows the innermost enclosing
//!   multiplication, 1-based;
//! - void elements (`br`, `img`, `input`, …) render without a
//!   closing tag and may not have children or text;
//! - default attributes Emmet supplies: `a[href]`,
//!   `img[src alt]`, `link[href rel]`, `script[src]`,
//!   `input[type]` — only when not given explicitly.
//!
//! Honest limits: no CSS abbreviations, no lorem generator, no
//! `$@-` reverse numbering or `$@N` base offsets, no implicit
//! tag-name resolution by parent (`ul>.item` gives
//! `div.item`, not `li.item`), no `:` aliases (`input:text`).
//! Those are refused or simply not special, never guessed.
//!
//! Hostile-input bounds: abbreviation length, node count,
//! nesting depth, multiplication count and rendered size are
//! all capped with named errors, so `div*999999999` or a
//! megabyte of `((((…` fails fast instead of allocating.

/// Cap on abbreviation size in bytes.
pub const MAX_ABBR_BYTES: usize = 1024;
/// Cap on parsed element/group nodes.
pub const MAX_NODES: usize = 512;
/// Cap on nesting depth (`>` chains and groups).
pub const MAX_DEPTH: usize = 32;
/// Cap on one `*n` multiplication.
pub const MAX_REPEAT: usize = 1000;
/// Cap on rendered output bytes.
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// A successful expansion: rendered HTML plus the byte offset
/// the caret should land on inside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expansion {
    pub text: String,
    pub caret: usize,
}

/// Parse/render failure with the byte position in the
/// abbreviation where it was detected (0 for size caps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmmetError {
    pub pos: usize,
    pub message: String,
}

impl std::fmt::Display for EmmetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "emmet: {} (at {})", self.message, self.pos)
    }
}
impl std::error::Error for EmmetError {}

fn err(pos: usize, message: impl Into<String>) -> EmmetError {
    EmmetError {
        pos,
        message: message.into(),
    }
}

#[derive(Clone, Debug, Default)]
struct Element {
    tag: String,
    id: Option<String>,
    classes: Vec<String>,
    attrs: Vec<(String, Option<String>)>,
    text: Option<String>,
    children: Vec<Node>,
    repeat: usize,
}

#[derive(Clone, Debug)]
enum Node {
    Element(Element),
    /// A parenthesised group: renders its children in place.
    Group {
        children: Vec<Node>,
        repeat: usize,
    },
}

impl Node {
    fn repeat(&self) -> usize {
        match self {
            Node::Element(e) => e.repeat,
            Node::Group { repeat, .. } => *repeat,
        }
    }
    fn set_repeat(&mut self, n: usize) {
        match self {
            Node::Element(e) => e.repeat = n,
            Node::Group { repeat, .. } => *repeat = n,
        }
    }
    fn children_mut(&mut self) -> Option<&mut Vec<Node>> {
        match self {
            Node::Element(e) => Some(&mut e.children),
            Node::Group { children, .. } => Some(children),
        }
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }
    fn expect(&mut self, b: u8, what: &str) -> Result<(), EmmetError> {
        if self.bump() == Some(b) {
            Ok(())
        } else {
            Err(err(self.pos, format!("expected {what}")))
        }
    }

    /// Parse a sequence of nodes joined by `>`/`+`/`^` until
    /// `)` or end of input. Returns the top-level siblings.
    fn parse_sequence(&mut self, depth: usize) -> Result<Vec<Node>, EmmetError> {
        if depth > MAX_DEPTH {
            return Err(err(self.pos, "nesting too deep"));
        }
        let mut roots: Vec<Node> = Vec::new();
        // Stack of index paths is awkward in Rust; instead we
        // build with an explicit stack of open containers and
        // fold it back at the end. Each frame holds the node
        // being built and the sibling list it will join.
        // Simpler model: recursive descent on operators.
        let first = self.parse_primary(depth)?;
        roots.push(first);
        // `current` is addressed by a path of child indices
        // from `roots`; `>` descends into the last node, `+`
        // stays, `^` climbs.
        let mut path: Vec<usize> = vec![0];
        loop {
            match self.peek() {
                None | Some(b')') => break,
                Some(b'>') => {
                    self.pos += 1;
                    let node = self.parse_primary(depth + path.len())?;
                    // Descend: the new node becomes a child of
                    // the node at `path`.
                    let parent = node_at_mut(&mut roots, &path)
                        .ok_or_else(|| err(self.pos, "internal: lost parent"))?;
                    if let Node::Element(e) = parent {
                        if is_void(&e.tag) {
                            return Err(err(
                                self.pos,
                                format!("void element <{}> cannot have children", e.tag),
                            ));
                        }
                    }
                    let children = parent
                        .children_mut()
                        .ok_or_else(|| err(self.pos, "internal: no children"))?;
                    children.push(node);
                    path.push(children.len() - 1);
                    if path.len() > MAX_DEPTH {
                        return Err(err(self.pos, "nesting too deep"));
                    }
                }
                Some(b'+') => {
                    self.pos += 1;
                    let node = self.parse_primary(depth + path.len())?;
                    // Sibling of the node at `path`: same parent.
                    if path.len() == 1 {
                        roots.push(node);
                        path[0] = roots.len() - 1;
                    } else {
                        let parent_path = &path[..path.len() - 1];
                        let parent = node_at_mut(&mut roots, parent_path)
                            .ok_or_else(|| err(self.pos, "internal: lost parent"))?;
                        let children = parent
                            .children_mut()
                            .ok_or_else(|| err(self.pos, "internal: no children"))?;
                        children.push(node);
                        *path.last_mut().unwrap() = children.len() - 1;
                    }
                }
                Some(b'^') => {
                    // One or more climbs, then the next primary
                    // is a sibling at the climbed-to level.
                    while self.peek() == Some(b'^') {
                        self.pos += 1;
                        if path.len() > 1 {
                            path.pop();
                        } else {
                            // Climbing past the root was silently
                            // clamped (proof11).
                            return Err(err(self.pos, "climb '^' past the root element"));
                        }
                    }
                    // After climbing, `+` is implied; a trailing
                    // climb with nothing after it is malformed,
                    // not a successful expansion (proof11).
                    if matches!(self.peek(), None | Some(b')')) {
                        return Err(err(self.pos, "expected an element after '^'"));
                    }
                    let node = self.parse_primary(depth + path.len())?;
                    if path.len() == 1 {
                        roots.push(node);
                        path[0] = roots.len() - 1;
                    } else {
                        let parent_path = &path[..path.len() - 1];
                        let parent = node_at_mut(&mut roots, parent_path)
                            .ok_or_else(|| err(self.pos, "internal: lost parent"))?;
                        let children = parent
                            .children_mut()
                            .ok_or_else(|| err(self.pos, "internal: no children"))?;
                        children.push(node);
                        *path.last_mut().unwrap() = children.len() - 1;
                    }
                }
                Some(other) => {
                    return Err(err(
                        self.pos,
                        format!("unexpected character {:?}", other as char),
                    ));
                }
            }
        }
        Ok(roots)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Node, EmmetError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(err(self.pos, "too many elements"));
        }
        let mut node = if self.peek() == Some(b'(') {
            self.pos += 1;
            let children = self.parse_sequence(depth + 1)?;
            self.expect(b')', "')' to close group")?;
            Node::Group {
                children,
                repeat: 1,
            }
        } else {
            Node::Element(self.parse_element()?)
        };
        if self.peek() == Some(b'*') {
            self.pos += 1;
            let start = self.pos;
            let mut n: usize = 0;
            let mut any = false;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    any = true;
                    n = n.saturating_mul(10).saturating_add((b - b'0') as usize);
                    if n > MAX_REPEAT {
                        return Err(err(start, format!("repeat over {MAX_REPEAT}")));
                    }
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !any || n == 0 {
                return Err(err(start, "expected a repeat count after '*'"));
            }
            node.set_repeat(n);
        }
        Ok(node)
    }

    fn parse_element(&mut self) -> Result<Element, EmmetError> {
        let start = self.pos;
        let mut el = Element {
            repeat: 1,
            ..Default::default()
        };
        // Tag name (may contain $ numbering and - for custom
        // elements). Absent tag + .class/#id/[attr] = div.
        let tag = self.parse_name(true);
        let explicit_tag = !tag.is_empty();
        el.tag = if tag.is_empty() {
            "div".to_string()
        } else {
            tag
        };
        let mut saw_suffix = false;
        loop {
            match self.peek() {
                Some(b'#') => {
                    self.pos += 1;
                    let id = self.parse_name(false);
                    if id.is_empty() {
                        return Err(err(self.pos, "expected an id after '#'"));
                    }
                    if el.id.is_some() || el.attrs.iter().any(|(n, _)| n.eq_ignore_ascii_case("id"))
                    {
                        return Err(err(self.pos, "duplicate id"));
                    }
                    el.id = Some(id);
                    saw_suffix = true;
                }
                Some(b'.') => {
                    self.pos += 1;
                    if el
                        .attrs
                        .iter()
                        .any(|(n, _)| n.eq_ignore_ascii_case("class"))
                    {
                        return Err(err(self.pos, "duplicate class attribute"));
                    }
                    let class = self.parse_name(false);
                    if class.is_empty() {
                        return Err(err(self.pos, "expected a class after '.'"));
                    }
                    el.classes.push(class);
                    saw_suffix = true;
                }
                Some(b'[') => {
                    self.pos += 1;
                    self.parse_attrs(&mut el)?;
                    saw_suffix = true;
                }
                Some(b'{') => {
                    self.pos += 1;
                    if el.text.is_some() {
                        return Err(err(self.pos, "duplicate text"));
                    }
                    el.text = Some(self.parse_text()?);
                    saw_suffix = true;
                }
                _ => break,
            }
        }
        if !explicit_tag && !saw_suffix {
            return Err(err(start, "expected an element, .class, #id or [attr]"));
        }
        if is_void(&el.tag) && el.text.is_some() {
            return Err(err(
                start,
                format!("void element <{}> cannot have text", el.tag),
            ));
        }
        Ok(el)
    }

    /// Names: alphanumerics, `-`, `_`, `$` (numbering). A tag
    /// name must start with a letter (or `$` for numbered
    /// tags like `h$`); class/id may start with a digit in
    /// Emmet (`li.item1` is fine, `.2col` is tolerated).
    fn parse_name(&mut self, is_tag: bool) -> String {
        let start = self.pos;
        while let Some(b) = self.peek() {
            let ok = b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'$';
            if !ok {
                break;
            }
            if is_tag && self.pos == start && !(b.is_ascii_alphabetic() || b == b'$') {
                break;
            }
            self.pos += 1;
        }
        // Source is validated ASCII-ish by the byte classes
        // above; lossy is just belt-and-braces.
        String::from_utf8_lossy(&self.src[start..self.pos]).into_owned()
    }

    fn parse_attrs(&mut self, el: &mut Element) -> Result<(), EmmetError> {
        loop {
            while self.peek() == Some(b' ') {
                self.pos += 1;
            }
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                None => return Err(err(self.pos, "unterminated '[' attribute group")),
                _ => {}
            }
            let name = self.parse_name(false);
            if name.is_empty() {
                return Err(err(self.pos, "expected an attribute name"));
            }
            let value = if self.peek() == Some(b'=') {
                self.pos += 1;
                Some(match self.peek() {
                    Some(q @ (b'"' | b'\'')) => {
                        self.pos += 1;
                        let start = self.pos;
                        while let Some(b) = self.peek() {
                            if b == q {
                                break;
                            }
                            self.pos += 1;
                        }
                        if self.peek() != Some(q) {
                            return Err(err(self.pos, "unterminated quoted attribute value"));
                        }
                        let v = String::from_utf8_lossy(&self.src[start..self.pos]).into_owned();
                        self.pos += 1;
                        v
                    }
                    _ => {
                        let start = self.pos;
                        while let Some(b) = self.peek() {
                            if b == b' ' || b == b']' {
                                break;
                            }
                            self.pos += 1;
                        }
                        String::from_utf8_lossy(&self.src[start..self.pos]).into_owned()
                    }
                })
            } else {
                None
            };
            // Duplicate attributes (including id/class given
            // via #/. syntax) render invalid HTML; refuse
            // instead of emitting both (proof11).
            if el.attrs.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name))
                || (name.eq_ignore_ascii_case("id") && el.id.is_some())
                || (name.eq_ignore_ascii_case("class") && !el.classes.is_empty())
            {
                return Err(err(self.pos, format!("duplicate attribute '{name}'")));
            }
            el.attrs.push((name, value));
        }
    }

    fn parse_text(&mut self) -> Result<String, EmmetError> {
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(err(self.pos, "unterminated '{' text")),
                Some(b'}') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(b @ (b'{' | b'}' | b'\\')) => out.push(b as char),
                    Some(other) => {
                        out.push('\\');
                        // Reassemble the full char: `other` may
                        // be a UTF-8 lead byte.
                        let start = self.pos - 1;
                        let mut end = self.pos;
                        while end < self.src.len() && (self.src[end] & 0xC0) == 0x80 {
                            end += 1;
                        }
                        out.push_str(&String::from_utf8_lossy(&self.src[start..end]));
                        self.pos = end;
                        let _ = other;
                    }
                    None => return Err(err(self.pos, "unterminated '{' text")),
                },
                Some(_) => {
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.src.len() && (self.src[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    out.push_str(&String::from_utf8_lossy(&self.src[start..end]));
                    self.pos = end;
                }
            }
        }
    }
}

fn node_at_mut<'a>(roots: &'a mut [Node], path: &[usize]) -> Option<&'a mut Node> {
    let (&first, rest) = path.split_first()?;
    let mut node = roots.get_mut(first)?;
    for &idx in rest {
        node = node.children_mut()?.get_mut(idx)?;
    }
    Some(node)
}

/// HTML void elements: no closing tag, no children/text.
pub fn is_void(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn default_attrs(tag: &str) -> &'static [(&'static str, &'static str)] {
    match tag {
        "a" => &[("href", "")],
        "img" => &[("src", ""), ("alt", "")],
        "link" => &[("href", ""), ("rel", "stylesheet")],
        "script" => &[("src", "")],
        "input" => &[("type", "text")],
        "form" => &[("action", "")],
        _ => &[],
    }
}

/// Replace `$` runs with `index` (1-based), zero-padded to
/// the run length: `$` → `3`, `$$` → `03`, `$$$` → `003`.
fn substitute(s: &str, index: usize) -> String {
    if !s.contains('$') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 4);
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '$' {
            let mut run = 1usize;
            while chars.peek() == Some(&'$') {
                chars.next();
                run += 1;
            }
            out.push_str(&format!("{index:0run$}"));
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;").replace('"', "&quot;")
}

fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

struct Renderer {
    out: String,
    caret: Option<usize>,
}

impl Renderer {
    fn push(&mut self, s: &str) -> Result<(), EmmetError> {
        if self.out.len() + s.len() > MAX_OUTPUT_BYTES {
            return Err(err(0, "expansion too large"));
        }
        self.out.push_str(s);
        Ok(())
    }

    fn render_nodes(
        &mut self,
        nodes: &[Node],
        depth: usize,
        index: usize,
    ) -> Result<(), EmmetError> {
        for node in nodes {
            self.render_node(node, depth, index)?;
        }
        Ok(())
    }

    fn render_node(
        &mut self,
        node: &Node,
        depth: usize,
        outer_index: usize,
    ) -> Result<(), EmmetError> {
        let repeat = node.repeat();
        for i in 1..=repeat {
            // Numbering follows the innermost multiplication;
            // a non-repeated node inherits the outer index so
            // `li*3>a{Link $}` numbers the links.
            let index = if repeat > 1 { i } else { outer_index };
            match node {
                Node::Group { children, .. } => {
                    self.render_nodes(children, depth, index)?;
                }
                Node::Element(el) => self.render_element(el, depth, index)?,
            }
        }
        Ok(())
    }

    fn render_element(
        &mut self,
        el: &Element,
        depth: usize,
        index: usize,
    ) -> Result<(), EmmetError> {
        let indent = "  ".repeat(depth);
        let tag = substitute(&el.tag, index);
        self.push(&indent)?;
        self.push("<")?;
        self.push(&tag)?;
        if let Some(id) = &el.id {
            self.push(&format!(" id=\"{}\"", escape_attr(&substitute(id, index))))?;
        }
        if !el.classes.is_empty() {
            let classes: Vec<String> = el
                .classes
                .iter()
                .map(|c| escape_attr(&substitute(c, index)))
                .collect();
            self.push(&format!(" class=\"{}\"", classes.join(" ")))?;
        }
        let mut given: Vec<String> = Vec::new();
        for (name, value) in &el.attrs {
            let name = substitute(name, index);
            given.push(name.clone());
            match value {
                Some(v) => {
                    let v = substitute(v, index);
                    self.push(&format!(" {name}=\""))?;
                    if v.is_empty() && self.caret.is_none() {
                        self.caret = Some(self.out.len());
                    }
                    self.push(&escape_attr(&v))?;
                    self.push("\"")?;
                }
                None => self.push(&format!(" {name}"))?,
            }
        }
        for (name, value) in default_attrs(&tag.to_ascii_lowercase()) {
            if given.iter().any(|g| g.eq_ignore_ascii_case(name)) {
                continue;
            }
            self.push(&format!(" {name}=\""))?;
            if value.is_empty() && self.caret.is_none() {
                self.caret = Some(self.out.len());
            }
            self.push(value)?;
            self.push("\"")?;
        }
        self.push(">")?;
        if is_void(&tag) {
            self.push("\n")?;
            return Ok(());
        }
        if el.children.is_empty() {
            match &el.text {
                Some(text) => {
                    let text = substitute(text, index);
                    self.push(&escape_text(&text))?;
                }
                None => {
                    if self.caret.is_none() {
                        self.caret = Some(self.out.len());
                    }
                }
            }
            self.push(&format!("</{tag}>\n"))?;
            return Ok(());
        }
        self.push("\n")?;
        if let Some(text) = &el.text {
            let text = substitute(text, index);
            self.push(&"  ".repeat(depth + 1))?;
            self.push(&escape_text(&text))?;
            self.push("\n")?;
        }
        self.render_nodes(&el.children, depth + 1, index)?;
        self.push(&indent)?;
        self.push(&format!("</{tag}>\n"))?;
        Ok(())
    }
}

/// Expand an Emmet abbreviation to indented HTML. The result
/// ends with a newline; `caret` is the first empty attribute
/// value or empty element body, else the end of the text
/// (before the trailing newline when the last line is a
/// closing tag — simply `text.len()` trimmed of the final
/// newline).
pub fn expand(abbr: &str) -> Result<Expansion, EmmetError> {
    let abbr = abbr.trim();
    if abbr.is_empty() {
        return Err(err(0, "empty abbreviation"));
    }
    if abbr.len() > MAX_ABBR_BYTES {
        return Err(err(0, format!("abbreviation over {MAX_ABBR_BYTES} bytes")));
    }
    let mut parser = Parser {
        src: abbr.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    let roots = parser.parse_sequence(0)?;
    if parser.pos != abbr.len() {
        return Err(err(parser.pos, "unexpected trailing input"));
    }
    let mut renderer = Renderer {
        out: String::new(),
        caret: None,
    };
    renderer.render_nodes(&roots, 0, 1)?;
    let caret = renderer
        .caret
        .unwrap_or_else(|| renderer.out.trim_end_matches('\n').len());
    Ok(Expansion {
        text: renderer.out,
        caret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html(abbr: &str) -> String {
        expand(abbr).unwrap().text
    }

    #[test]
    fn simple_element_and_caret() {
        let e = expand("div").unwrap();
        assert_eq!(e.text, "<div></div>\n");
        assert_eq!(e.caret, 5);
    }

    #[test]
    fn id_class_and_implicit_div() {
        assert_eq!(
            html("#app.container.main"),
            "<div id=\"app\" class=\"container main\"></div>\n"
        );
        assert_eq!(html("span.badge"), "<span class=\"badge\"></span>\n");
    }

    #[test]
    fn children_and_siblings() {
        assert_eq!(
            html("div>p+span"),
            "<div>\n  <p></p>\n  <span></span>\n</div>\n"
        );
        assert_eq!(html("h1+p"), "<h1></h1>\n<p></p>\n");
    }

    #[test]
    fn climb_up() {
        assert_eq!(
            html("div>ul>li^p"),
            "<div>\n  <ul>\n    <li></li>\n  </ul>\n  <p></p>\n</div>\n"
        );
        assert_eq!(
            html("div>ul>li^^p"),
            "<div>\n  <ul>\n    <li></li>\n  </ul>\n</div>\n<p></p>\n"
        );
    }

    #[test]
    fn multiplication_and_numbering() {
        assert_eq!(
            html("ul>li.item$*3"),
            "<ul>\n  <li class=\"item1\"></li>\n  <li class=\"item2\"></li>\n  <li class=\"item3\"></li>\n</ul>\n"
        );
        assert_eq!(
            html("li*2>a{Link $}"),
            "<li>\n  <a href=\"\">Link 1</a>\n</li>\n<li>\n  <a href=\"\">Link 2</a>\n</li>\n"
        );
        // $$ zero-pads.
        assert!(html("li.item$$*2").contains("item01"));
        assert!(html("li.item$$*2").contains("item02"));
        // Numbered tag.
        assert_eq!(html("h$*2"), "<h1></h1>\n<h2></h2>\n");
    }

    #[test]
    fn groups() {
        assert_eq!(
            html("(header>h1)+main"),
            "<header>\n  <h1></h1>\n</header>\n<main></main>\n"
        );
        assert_eq!(
            html("div>(p+span)*2"),
            "<div>\n  <p></p>\n  <span></span>\n  <p></p>\n  <span></span>\n</div>\n"
        );
    }

    #[test]
    fn attributes() {
        assert_eq!(
            html("a[href=/home title=\"Go home\"]{Home}"),
            "<a href=\"/home\" title=\"Go home\">Home</a>\n"
        );
        assert_eq!(
            html("input[type=checkbox checked]"),
            "<input type=\"checkbox\" checked>\n"
        );
        assert_eq!(
            html("[data-id=$]*2"),
            "<div data-id=\"1\"></div>\n<div data-id=\"2\"></div>\n"
        );
    }

    #[test]
    fn default_attributes_and_caret() {
        let e = expand("a").unwrap();
        assert_eq!(e.text, "<a href=\"\"></a>\n");
        assert_eq!(e.caret, 9); // inside href=""
        assert_eq!(html("img"), "<img src=\"\" alt=\"\">\n");
        // Explicit attribute suppresses the default.
        assert_eq!(html("a[href=/x]"), "<a href=\"/x\"></a>\n");
        assert_eq!(html("input"), "<input type=\"text\">\n");
    }

    #[test]
    fn void_elements() {
        assert_eq!(html("br"), "<br>\n");
        assert_eq!(html("div>hr+p"), "<div>\n  <hr>\n  <p></p>\n</div>\n");
        assert!(expand("br>span").is_err());
        assert!(expand("img{alt}").is_err());
    }

    #[test]
    fn text_escaping() {
        assert_eq!(html("p{a < b & c}"), "<p>a &lt; b &amp; c</p>\n");
        assert_eq!(html("p{\\{not a tag\\}}"), "<p>{not a tag}</p>\n");
        assert_eq!(
            html("a[title=\"fish & chips\"]"),
            "<a title=\"fish &amp; chips\" href=\"\"></a>\n"
        );
    }

    #[test]
    fn custom_elements() {
        assert_eq!(
            html("my-widget.open"),
            "<my-widget class=\"open\"></my-widget>\n"
        );
    }

    #[test]
    fn errors_are_named() {
        for bad in [
            "", " ", "div>", ">div", "div+", "div**2", "div*0", "div*x", "(div", "div)", "div[",
            "div{", "div#", "div.", "1div", "div p",
        ] {
            assert!(expand(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn hostile_bounds() {
        assert!(expand(&"d".repeat(MAX_ABBR_BYTES + 1)).is_err());
        assert!(expand("div*1001").is_err());
        assert!(expand("div*99999999999999999999").is_err());
        let deep = format!("{}div", "div>".repeat(MAX_DEPTH + 5));
        assert!(expand(&deep).is_err());
        let many = vec!["p"; MAX_NODES + 5].join("+");
        assert!(expand(&many).is_err());
        // Output cap: nested repeats multiply.
        assert!(expand("(div*1000)*1000").is_err());
        // Non-ASCII text survives; non-ASCII tag is refused.
        assert_eq!(html("p{🦀 crab}"), "<p>🦀 crab</p>\n");
        assert!(expand("🦀").is_err());
    }

    #[test]
    fn nested_repeat_numbering_uses_innermost() {
        let out = html("ul*2>li.item$*2");
        assert_eq!(out.matches("item1").count(), 2);
        assert_eq!(out.matches("item2").count(), 2);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_malformed_and_duplicate_constructs_refused() {
        assert!(expand("div^").is_err(), "trailing climb silently accepted");
        assert!(
            expand("div^^span").is_err(),
            "climb past root silently clamped"
        );
        assert!(
            expand("div>span^^^p").is_err(),
            "climb past root silently clamped"
        );
        assert!(
            expand("div#a#b").is_err(),
            "second id silently overwrote first"
        );
        assert!(
            expand("div[x=1 x=2]").is_err(),
            "duplicate attribute emitted"
        );
        assert!(
            expand("div#a[id=b]").is_err(),
            "id attribute collides with #id"
        );
        assert!(
            expand("div.a[class=b]").is_err(),
            "class attribute collides with .class"
        );
        assert!(
            expand("div{one}{two}").is_err(),
            "second text silently overwrote first"
        );
        assert!(expand("div>span^p").is_ok());
        assert!(expand("div#a.b[x=1]{hi}").is_ok());
    }
}
