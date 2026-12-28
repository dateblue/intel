/// An interface's link state, addresses or routes changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkEvent {
    pub index: u32,
    pub kind: LinkEventKind,
}

// The other platforms have no event source.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEventKind {
    /// The link went up or down, or its flags changed.
    Link,
    /// An address was added or removed.
    Address,
    /// A route through the interface was added, removed or changed.
    Route,
}
