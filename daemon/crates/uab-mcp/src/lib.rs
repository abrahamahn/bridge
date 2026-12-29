pub mod external;
pub mod hub;

pub use external::{ExternalMcpPool, ExternalToolDef};
pub use hub::{
    MAX_APPROVAL_MESSAGE_CHARS, ToolExecContext, UniversalMcpHub, strip_internal_snapshot_fields,
};

#[cfg(test)]
mod tests;
