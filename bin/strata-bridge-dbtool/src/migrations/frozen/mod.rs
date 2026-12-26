//! The stored types of past schema versions, one module per version.
//!
//! A migration step reads the module of its source version. The latest step writes this build's
//! own types, which are the current version's. Before those change again, their old form is frozen
//! here, and the step that wrote them writes the frozen ones instead.
//!
//! Types that these ones hold from other crates are used as they are. The rows in `testdata` pin
//! their encoding.

pub(crate) mod v2;
