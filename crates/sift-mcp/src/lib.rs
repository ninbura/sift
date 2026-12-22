//! MCP tool catalog and server boundary for Sift.
//!
//! Full stdio JSON-RPC / MCP transport wiring lands in Step 2 once the IMAP
//! and SMTP backends in `sift-core` are in place.

use serde::{Deserialize, Serialize};

/// High-level category for an MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCategory {
    /// Read-only inspection and header aggregation.
    Read,
    /// Folder and label management.
    Folder,
    /// Message moves, trashing, flags, labels, and batch undo.
    Mutation,
    /// Outbound SMTP delivery.
    Send,
}

/// Static description of an MCP tool exposed by Sift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ToolSpec {
    /// Tool name exposed over MCP.
    pub name: &'static str,
    /// Functional group.
    pub category: ToolCategory,
    /// Whether the tool mutates mailbox state or sends mail.
    pub mutates: bool,
    /// Concise human description.
    pub summary: &'static str,
}

/// Complete planned MCP tool catalog for Sift.
pub const TOOL_CATALOG: &[ToolSpec] = &[
    ToolSpec {
        name: "list_folders",
        category: ToolCategory::Read,
        mutates: false,
        summary: "List system mailboxes, Folders/*, and Labels/* with message and unread counts",
    },
    ToolSpec {
        name: "sender_summary",
        category: ToolCategory::Read,
        mutates: false,
        summary: "Aggregate a folder by sender and domain using header-only fetches",
    },
    ToolSpec {
        name: "list_messages",
        category: ToolCategory::Read,
        mutates: false,
        summary: "List compact message headers in a folder with pagination",
    },
    ToolSpec {
        name: "search_messages",
        category: ToolCategory::Read,
        mutates: false,
        summary: "Search message headers by sender, subject, date range, flags, or attachments",
    },
    ToolSpec {
        name: "read_message",
        category: ToolCategory::Read,
        mutates: false,
        summary: "Fetch parsed message body and attachment metadata for a specific UID",
    },
    ToolSpec {
        name: "create_folder",
        category: ToolCategory::Folder,
        mutates: true,
        summary: "Create a user folder or label",
    },
    ToolSpec {
        name: "rename_folder",
        category: ToolCategory::Folder,
        mutates: true,
        summary: "Rename a user folder or label (rejects system mailboxes)",
    },
    ToolSpec {
        name: "delete_folder",
        category: ToolCategory::Folder,
        mutates: true,
        summary: "Delete a user folder or label after verifying it is empty",
    },
    ToolSpec {
        name: "consolidate_folder",
        category: ToolCategory::Folder,
        mutates: true,
        summary: "Move all messages from one folder to another (dry-run by default)",
    },
    ToolSpec {
        name: "move_messages",
        category: ToolCategory::Mutation,
        mutates: true,
        summary: "Batch-move messages between folders and record an undo batch",
    },
    ToolSpec {
        name: "trash_messages",
        category: ToolCategory::Mutation,
        mutates: true,
        summary: "Batch-move messages to Trash (soft-delete only) and record an undo batch",
    },
    ToolSpec {
        name: "bulk_trash_by_sender",
        category: ToolCategory::Mutation,
        mutates: true,
        summary: "Trash all messages from matching senders or domains (dry-run by default)",
    },
    ToolSpec {
        name: "set_flags",
        category: ToolCategory::Mutation,
        mutates: true,
        summary: "Update seen or flagged state on messages",
    },
    ToolSpec {
        name: "label_messages",
        category: ToolCategory::Mutation,
        mutates: true,
        summary: "Apply a Bridge label to messages without moving them",
    },
    ToolSpec {
        name: "unlabel_messages",
        category: ToolCategory::Mutation,
        mutates: true,
        summary: "Remove a Bridge label from messages",
    },
    ToolSpec {
        name: "undo_batch",
        category: ToolCategory::Mutation,
        mutates: true,
        summary: "Move messages from a recorded mutation batch back to their source folder",
    },
    ToolSpec {
        name: "send_email",
        category: ToolCategory::Send,
        mutates: true,
        summary: "Send an email through the configured SMTP server",
    },
];

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::TOOL_CATALOG;

    #[test]
    fn catalog_names_are_unique_snake_case() {
        let mut seen = HashSet::new();
        for tool in TOOL_CATALOG {
            assert!(
                !tool.name.is_empty()
                    && tool
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_'),
                "tool name '{}' must be lowercase snake_case",
                tool.name
            );
            assert!(
                seen.insert(tool.name),
                "duplicate tool name '{}'",
                tool.name
            );
        }
        assert!(seen.contains("list_folders"));
        assert!(seen.contains("sender_summary"));
        assert!(seen.contains("send_email"));
    }
}
