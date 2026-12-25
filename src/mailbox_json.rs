//! Strict structured fetch responses. Mail headers cannot become protocol keys.
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::mailbox_parse::{normalize_header_summary_value, validate_bounded_string};
use super::*;
use crate::message_metadata::{
    attachment_count, message_preview, message_protection, MessageMetadata, MessageVersion,
};

pub(super) const SUMMARY_FIELDS: &str = "uid flags date.received size.virtual mailbox mailbox-guid guid hdr.subject hdr.from hdr.to hdr.message-id hdr.in-reply-to hdr.references imap.bodystructure body.preview";
pub(super) const VIEW_FIELDS: &str =
    "uid flags date.received size.virtual mailbox mailbox-guid guid hdr body imap.bodystructure body.preview";
const BACKEND: &str = "message-json-parser";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchRow {
    uid: String,
    flags: String,
    #[serde(rename = "date.received")]
    date_received: String,
    #[serde(rename = "size.virtual")]
    size_virtual: String,
    mailbox: String,
    #[serde(rename = "mailbox-guid")]
    mailbox_guid: String,
    guid: String,
    #[serde(rename = "hdr.subject")]
    subject: Option<String>,
    #[serde(rename = "hdr.from")]
    from: Option<String>,
    #[serde(rename = "hdr.to")]
    to: Option<String>,
    #[serde(rename = "hdr.message-id")]
    message_id: Option<String>,
    #[serde(rename = "hdr.in-reply-to")]
    in_reply_to: Option<String>,
    #[serde(rename = "hdr.references")]
    references: Option<String>,
    hdr: Option<String>,
    body: Option<String>,
    #[serde(rename = "imap.bodystructure")]
    bodystructure: Option<String>,
    #[serde(rename = "body.preview")]
    preview: Option<String>,
}

fn error(reason: &str) -> MailboxBackendError {
    MailboxBackendError {
        backend: BACKEND,
        reason: reason.into(),
    }
}

fn rows(
    execution: &CommandExecution,
    maximum: usize,
) -> Result<Vec<FetchRow>, MailboxBackendError> {
    if execution.status_code != 0 {
        // Fetch diagnostics can contain private content. Retain only the status.
        return Err(error(&format!(
            "native fetch exited with status {}",
            execution.status_code
        )));
    }
    if execution.stdout.len() > crate::auth::DEFAULT_EXTERNAL_COMMAND_OUTPUT_MAX_BYTES {
        return Err(error("native fetch output exceeded its byte limit"));
    }
    let rows: Vec<FetchRow> = serde_json::from_str(&execution.stdout)
        .map_err(|_| error("native fetch returned invalid or inconsistent JSON fields"))?;
    if rows.len() > maximum {
        return Err(error("native fetch exceeded its result limit"));
    }
    let mut identities = BTreeSet::new();
    for row in &rows {
        if !identities.insert((&row.mailbox, &row.uid)) {
            return Err(error("native fetch returned duplicate message identities"));
        }
    }
    Ok(rows)
}

impl FetchRow {
    fn threading(&self) -> Option<crate::conversation::ThreadingMetadata> {
        if self.message_id.is_some() || self.in_reply_to.is_some() || self.references.is_some() {
            return crate::conversation::ThreadingMetadata::from_headers(
                self.message_id.as_deref(),
                self.in_reply_to.as_deref(),
                self.references.as_deref(),
            );
        }
        // Views already carry bounded original headers; do not fetch bodies again.
        let fields = crate::reply_thread::original_fields(self.hdr.as_deref()?).ok()?;
        crate::conversation::ThreadingMetadata::from_headers(
            fields.get("message-id").map(String::as_str),
            fields.get("in-reply-to").map(String::as_str),
            fields.get("references").map(String::as_str),
        )
    }

    fn common(
        &self,
        mailbox_max: usize,
        date_max: usize,
        flags_max: usize,
    ) -> Result<(u64, u64, Vec<String>, MessageMetadata), MailboxBackendError> {
        MailboxEntry::new(
            MailboxListingPolicy {
                mailbox_name_max_len: mailbox_max,
                max_mailboxes: 1,
            },
            &self.mailbox,
        )?;
        let uid = self
            .uid
            .parse::<u32>()
            .ok()
            .filter(|uid| *uid > 0)
            .ok_or_else(|| error("native message UID is invalid"))?;
        if self.uid != uid.to_string() {
            return Err(error("native message UID is not canonical"));
        }
        let size = self
            .size_virtual
            .parse::<u64>()
            .map_err(|_| error("native message size is invalid"))?;
        validate_bounded_string(
            "date.received",
            &self.date_received,
            date_max,
            BACKEND,
            false,
            false,
        )?;
        validate_bounded_string("flags", &self.flags, flags_max, BACKEND, true, false)?;
        let metadata = MessageMetadata {
            threading: self.threading(),
            attachments: crate::message_metadata::attachment_summaries(
                self.bodystructure.as_deref(),
            ),
            protection: message_protection(self.bodystructure.as_deref()),
            version: MessageVersion::new(self.mailbox_guid.clone(), self.guid.clone())?,
            attachment_count: self.bodystructure.as_deref().and_then(attachment_count),
            preview: message_preview(self.preview.as_deref(), self.bodystructure.as_deref()),
        };
        Ok((
            u64::from(uid),
            size,
            self.flags.split_whitespace().map(str::to_string).collect(),
            metadata,
        ))
    }

    fn summary(self, policy: MessageListPolicy) -> Result<MessageSummary, MailboxBackendError> {
        if self.hdr.is_some() || self.body.is_some() {
            return Err(error(
                "native summary unexpectedly contained message content",
            ));
        }
        let (uid, size_virtual, flags, metadata) = self.common(
            policy.mailbox_name_max_len,
            policy.message_date_max_len,
            policy.message_flag_string_max_len,
        )?;
        if let Some(to) = &self.to {
            validate_bounded_string(
                "hdr.to",
                to,
                policy.header_value_max_len,
                BACKEND,
                true,
                true,
            )?;
        }
        let header = |value: Option<String>| -> Result<Option<String>, MailboxBackendError> {
            let value = value
                .map(|value| normalize_header_summary_value(&value))
                .filter(|value| !value.is_empty());
            if let Some(value) = &value {
                validate_bounded_string(
                    "summary header",
                    value,
                    policy.header_value_max_len,
                    BACKEND,
                    true,
                    false,
                )?;
            }
            Ok(value)
        };
        Ok(MessageSummary {
            to: header(self.to)?,
            metadata: Some(metadata),
            mailbox_name: self.mailbox,
            uid,
            flags,
            date_received: self.date_received,
            size_virtual,
            subject: header(self.subject)?,
            from: header(self.from)?,
        })
    }
}

/// A recipient preview is optional in a folder listing. Validate the complete
/// value before dropping an overlong preview, including controls past the cap.
/// Search and mutation witnesses continue to use the strict summary parser.
pub(super) fn parse_folder_listing(
    policy: MessageListPolicy,
    execution: &CommandExecution,
) -> Result<(Vec<MessageSummary>, usize), MailboxBackendError> {
    let rows = rows(execution, policy.max_messages)?;
    let mut messages = Vec::with_capacity(rows.len());
    let mut omitted = 0;
    for mut row in rows {
        if let Some(to) = row
            .to
            .as_deref()
            .filter(|to| to.len() > policy.header_value_max_len)
        {
            validate_bounded_string(
                "hdr.to",
                to,
                DEFAULT_MESSAGE_HEADER_MAX_LEN,
                BACKEND,
                true,
                true,
            )?;
            row.to = None;
            omitted += 1;
        }
        messages.push(row.summary(policy)?);
    }
    Ok((messages, omitted))
}

pub(super) fn parse_json_summaries(
    policy: MessageListPolicy,
    execution: &CommandExecution,
) -> Result<Vec<MessageSummary>, MailboxBackendError> {
    rows(execution, policy.max_messages)?
        .into_iter()
        .map(|row| row.summary(policy))
        .collect()
}

pub(super) fn parse_json_search(
    policy: MessageSearchPolicy,
    execution: &CommandExecution,
) -> Result<Vec<MessageSearchResult>, MailboxBackendError> {
    let list_policy = MessageListPolicy {
        mailbox_name_max_len: policy.mailbox_name_max_len,
        max_messages: policy.max_results,
        message_date_max_len: policy.message_date_max_len,
        message_flag_string_max_len: policy.message_flag_string_max_len,
        header_value_max_len: policy.header_value_max_len,
    };
    parse_json_summaries(list_policy, execution).map(|rows| {
        rows.into_iter()
            .map(|row| MessageSearchResult {
                metadata: row.metadata,
                mailbox_name: row.mailbox_name,
                uid: row.uid,
                flags: row.flags,
                date_received: row.date_received,
                size_virtual: row.size_virtual,
                subject: row.subject,
                from: row.from,
            })
            .collect()
    })
}

/// Validate the entire bounded native batch before retaining the ordered prefix.
/// Resolves exact names from one account-scoped, metadata-only native listing.
/// Pattern matching is restricted to discovery; final fetch uses object GUIDs.
pub(super) fn parse_json_batch_guids(
    policy: MessageSearchPolicy,
    request: &MessageSearchBatchRequest,
    execution: &CommandExecution,
) -> Result<BTreeMap<String, String>, MailboxBackendError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GuidRow {
        mailbox: String,
        guid: String,
    }
    request.validate(policy)?;
    if execution.status_code != 0
        || execution.stdout.len() > crate::auth::DEFAULT_EXTERNAL_COMMAND_OUTPUT_MAX_BYTES
    {
        return Err(error(
            "native mailbox GUID discovery failed or exceeded its byte limit",
        ));
    }
    let rows: Vec<GuidRow> = serde_json::from_str(&execution.stdout)
        .map_err(|_| error("native mailbox GUID discovery returned invalid JSON"))?;
    if rows.len() > DEFAULT_MAX_MAILBOXES {
        return Err(error(
            "native mailbox GUID discovery exceeded its folder limit",
        ));
    }
    let mut discovered = BTreeMap::new();
    let mut identities = BTreeSet::new();
    for row in rows {
        MailboxEntry::new(
            MailboxListingPolicy {
                mailbox_name_max_len: policy.mailbox_name_max_len,
                max_mailboxes: DEFAULT_MAX_MAILBOXES,
            },
            &row.mailbox,
        )?;
        if row.guid.len() != 32
            || !row
                .guid
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || row.guid.bytes().all(|byte| byte == b'0')
            || !identities.insert(row.guid.clone())
            || discovered.insert(row.mailbox, row.guid).is_some()
        {
            return Err(error(
                "native mailbox GUID discovery returned invalid or duplicate identities",
            ));
        }
    }
    request
        .mailbox_names
        .iter()
        .map(|name| {
            discovered
                .get(name)
                .cloned()
                .map(|guid| (name.clone(), guid))
                .ok_or_else(|| error("native mailbox GUID discovery omitted a requested name"))
        })
        .collect()
}

pub(super) fn parse_json_search_batch(
    policy: MessageSearchPolicy,
    request: &MessageSearchBatchRequest,
    execution: &CommandExecution,
) -> Result<Vec<MessageSearchResult>, MailboxBackendError> {
    parse_json_search_batch_with_guids(policy, request, execution, None)
}

pub(super) fn parse_json_search_batch_with_guids(
    policy: MessageSearchPolicy,
    request: &MessageSearchBatchRequest,
    execution: &CommandExecution,
    expected_guids: Option<&BTreeMap<String, String>>,
) -> Result<Vec<MessageSearchResult>, MailboxBackendError> {
    request.validate(policy)?;
    // The executor/rows byte cap remains four MiB; result count is applied only
    // after every observed identity, metadata record and scope has been checked.
    let mut results = parse_json_search(
        MessageSearchPolicy {
            max_results: usize::MAX,
            ..policy
        },
        execution,
    )?;
    let order: std::collections::BTreeMap<&str, usize> = request
        .mailbox_names
        .iter()
        .enumerate()
        .map(|(index, name)| (name.as_str(), index))
        .collect();
    if results.iter().any(|row| {
        !order.contains_key(row.mailbox_name.as_str())
            || expected_guids.is_some_and(|guids| {
                row.metadata
                    .as_ref()
                    .map(|metadata| &metadata.version.mailbox_guid)
                    != guids.get(&row.mailbox_name)
            })
    }) {
        return Err(error("native batch returned an unrequested mailbox"));
    }
    // Stable sorting preserves native row order within each listed folder.
    results.sort_by_key(|row| order[row.mailbox_name.as_str()]);
    results.truncate(policy.max_results);
    Ok(results)
}

pub(super) fn parse_json_view(
    policy: MessageViewPolicy,
    execution: &CommandExecution,
) -> Result<MessageView, MailboxBackendError> {
    let mut rows = rows(execution, 1)?;
    let row = rows.pop().ok_or_else(|| MailboxBackendError {
        backend: "message-view-not-found",
        reason: "no message matched the request".into(),
    })?;
    let (uid, size_virtual, flags, metadata) = row.common(
        policy.mailbox_name_max_len,
        policy.message_date_max_len,
        policy.message_flag_string_max_len,
    )?;
    let header_block = row
        .hdr
        .ok_or_else(|| error("native view omitted message headers"))?;
    let body_text = row
        .body
        .ok_or_else(|| error("native view omitted message body"))?;
    validate_bounded_string(
        "headers",
        &header_block,
        policy.message_header_max_len,
        BACKEND,
        true,
        true,
    )?;
    validate_bounded_string(
        "body",
        &body_text,
        policy.message_body_max_len,
        BACKEND,
        true,
        true,
    )?;
    Ok(MessageView {
        metadata: Some(metadata),
        mailbox_name: row.mailbox,
        uid,
        flags,
        date_received: row.date_received,
        size_virtual,
        header_block,
        body_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_threading_is_optional_bounded_and_never_hides_usable_messages() {
        assert!(SUMMARY_FIELDS.contains("hdr.message-id hdr.in-reply-to hdr.references"));
        let mut fixture = row();
        fixture["hdr.message-id"] = "<child@example.test>".into();
        fixture["hdr.in-reply-to"] = "<parent@example.test>".into();
        fixture["hdr.references"] = "<root@example.test> <parent@example.test>".into();
        let rows = parse_json_summaries(MessageListPolicy::default(), &execution(fixture.clone()))
            .unwrap();
        let threading = rows[0]
            .metadata
            .as_ref()
            .unwrap()
            .threading
            .as_ref()
            .unwrap();
        assert_eq!(threading.message_id(), "<child@example.test>");
        assert_eq!(threading.in_reply_to(), Some("<parent@example.test>"));
        for invalid in [
            "bad".to_string(),
            "<child@example.test>\r\nInjected: value".into(),
            "x".repeat(4097),
        ] {
            fixture["hdr.message-id"] = invalid.into();
            let rows =
                parse_json_summaries(MessageListPolicy::default(), &execution(fixture.clone()))
                    .unwrap();
            assert_eq!(rows[0].uid, 1);
            assert!(rows[0].metadata.as_ref().unwrap().threading.is_none());
        }
        let rows = parse_json_summaries(MessageListPolicy::default(), &execution(row())).unwrap();
        assert!(rows[0].metadata.as_ref().unwrap().threading.is_none());
    }

    fn execution(row: serde_json::Value) -> CommandExecution {
        CommandExecution {
            status_code: 0,
            stdout: serde_json::to_string(&vec![row]).expect("fixture"),
            stderr: String::new(),
        }
    }

    fn row() -> serde_json::Value {
        serde_json::json!({"uid":"1", "flags":"\\Seen", "date.received":"2026-09-30 00:00:00", "size.virtual":"12",
            "mailbox":"INBOX", "mailbox-guid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "guid":"fixture.M1P2.obsd1,S=12,W=12",
            "hdr.subject":"Native fixture", "hdr.from":"fixture@example.test",
            "imap.bodystructure":"\"text\" \"plain\" NIL NIL NIL \"7bit\" 12 1 NIL NIL NIL NIL"})
    }

    fn batch_execution(rows: Vec<serde_json::Value>) -> CommandExecution {
        CommandExecution {
            status_code: 0,
            stdout: serde_json::to_string(&rows).unwrap(),
            stderr: String::new(),
        }
    }
    #[test]
    fn batch_search_validates_all_rows_before_discovery_order_prefix() {
        let request = MessageSearchBatchRequest::new(
            MessageSearchPolicy::default(),
            vec!["INBOX".into(), "INBOX.late".into()],
            "needle",
            MessageSearchField::Subject,
        )
        .unwrap();
        let mut fixtures = Vec::new();
        for name in ["INBOX.late", "INBOX"] {
            for uid in 1..=130 {
                let mut r = row();
                r["mailbox"] = name.into();
                r["uid"] = uid.to_string().into();
                fixtures.push(r);
            }
        }
        let execution = batch_execution(fixtures.clone());
        let rows =
            parse_json_search_batch(MessageSearchPolicy::default(), &request, &execution).unwrap();
        assert_eq!(rows.len(), 250);
        assert!(rows[..130].iter().all(|r| r.mailbox_name == "INBOX"));
        assert_eq!(rows[130].mailbox_name, "INBOX.late");
        assert_eq!(rows[249].uid, 120);
        assert!(
            parse_json_search(MessageSearchPolicy::default(), &execution).is_err(),
            "single-folder overlimit remains strict"
        );
        for bad in ["foreign", "duplicate", "invalid_metadata"] {
            let mut altered = fixtures.clone();
            let mut extra = row();
            extra["uid"] = "999".into();
            match bad {
                "foreign" => extra["mailbox"] = "OtherAccount/Secret".into(),
                "duplicate" => extra = altered[0].clone(),
                _ => extra["hdr.subject"] = "bad\u{0000}metadata".into(),
            }
            altered.push(extra);
            assert!(
                parse_json_search_batch(
                    MessageSearchPolicy::default(),
                    &request,
                    &batch_execution(altered)
                )
                .is_err(),
                "after-cap {bad} must refuse whole batch"
            );
        }
        let mut failed = execution;
        failed.status_code = 1;
        assert!(
            parse_json_search_batch(MessageSearchPolicy::default(), &request, &failed).is_err()
        );
        let oversized = CommandExecution {
            status_code: 0,
            stdout: " ".repeat(crate::auth::DEFAULT_EXTERNAL_COMMAND_OUTPUT_MAX_BYTES + 1),
            stderr: String::new(),
        };
        assert!(
            parse_json_search_batch(MessageSearchPolicy::default(), &request, &oversized).is_err()
        );
    }

    #[test]
    fn batch_guid_scope_rejects_missing_duplicate_and_changed_identities_before_cap() {
        let policy = MessageSearchPolicy::default();
        let request = MessageSearchBatchRequest::new(
            policy,
            vec!["INBOX.literal*folder".into()],
            "needle",
            MessageSearchField::Subject,
        )
        .unwrap();
        let guid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let valid = serde_json::json!({"mailbox":"INBOX.literal*folder","guid":guid});
        let metadata = batch_execution(vec![
            valid.clone(),
            serde_json::json!({
            "mailbox":"INBOX.literalXfolder","guid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}),
        ]);
        let guids = parse_json_batch_guids(policy, &request, &metadata).unwrap();
        assert_eq!(
            guids.len(),
            1,
            "discovery must select exact requested names only"
        );
        for invalid in [
            vec![],
            vec![valid.clone(), valid.clone()],
            vec![serde_json::json!({"mailbox":"INBOX.literalXfolder","guid":guid})],
            vec![
                valid.clone(),
                serde_json::json!({"mailbox":"INBOX.other","guid":guid}),
            ],
            vec![
                serde_json::json!({"mailbox":"INBOX.literal*folder","guid":"00000000000000000000000000000000"}),
            ],
            vec![
                serde_json::json!({"mailbox":"INBOX.literal*folder","guid":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
            ],
            vec![
                serde_json::json!({"mailbox":"INBOX.literal*folder","guid":guid,"body":"unexpected"}),
            ],
        ] {
            assert!(parse_json_batch_guids(policy, &request, &batch_execution(invalid)).is_err());
        }
        let mut fixtures = (1..=260)
            .map(|uid| {
                let mut r = row();
                r["mailbox"] = "INBOX.literal*folder".into();
                r["uid"] = uid.to_string().into();
                r
            })
            .collect::<Vec<_>>();
        assert_eq!(
            parse_json_search_batch_with_guids(
                policy,
                &request,
                &batch_execution(fixtures.clone()),
                Some(&guids)
            )
            .unwrap()
            .len(),
            250
        );
        fixtures[259]["mailbox-guid"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
        assert!(
            parse_json_search_batch_with_guids(
                policy,
                &request,
                &batch_execution(fixtures.clone()),
                Some(&guids)
            )
            .is_err(),
            "after-cap recreation or rename must reject whole result"
        );
        fixtures[259]["mailbox-guid"] = guid.into();
        fixtures[259]["mailbox"] = "INBOX.literalXfolder".into();
        assert!(parse_json_search_batch_with_guids(
            policy,
            &request,
            &batch_execution(fixtures),
            Some(&guids)
        )
        .is_err());
        let oversized = CommandExecution {
            status_code: 0,
            stdout: " ".repeat(crate::auth::DEFAULT_EXTERNAL_COMMAND_OUTPUT_MAX_BYTES + 1),
            stderr: String::new(),
        };
        assert!(parse_json_batch_guids(policy, &request, &oversized).is_err());
        let mut failed = metadata;
        failed.status_code = 1;
        assert!(parse_json_batch_guids(policy, &request, &failed).is_err());
        let too_many = (0..=DEFAULT_MAX_MAILBOXES)
            .map(|index| {
                serde_json::json!({
                    "mailbox":format!("INBOX.{index}"),"guid":format!("{:032x}",index+1)
                })
            })
            .collect();
        assert!(parse_json_batch_guids(policy, &request, &batch_execution(too_many)).is_err());
    }

    #[test]
    fn batch_search_request_scope_bounds_do_not_change_single_search() {
        let policy = MessageSearchPolicy::default();
        let names = (0..DEFAULT_MAX_MAILBOXES)
            .map(|n| format!("INBOX.folder{n}"))
            .collect::<Vec<_>>();
        assert!(MessageSearchBatchRequest::new(
            policy,
            names.clone(),
            "literal + café <OR>",
            MessageSearchField::All
        )
        .is_ok());
        for bad in [
            Vec::new(),
            vec!["INBOX".into(), "INBOX".into()],
            vec!["".into()],
            vec!["x".repeat(256)],
            vec!["INBOX\nforeign".into()],
            {
                let mut n = names;
                n.push("INBOX.extra".into());
                n
            },
        ] {
            assert!(
                MessageSearchBatchRequest::new(policy, bad, "needle", MessageSearchField::All)
                    .is_err()
            );
        }
        for bad in ["".into(), "q".repeat(257), "bad\nquery".into()] {
            assert!(MessageSearchBatchRequest::new(
                policy,
                vec!["INBOX".into()],
                bad,
                MessageSearchField::All
            )
            .is_err());
        }
    }

    #[test]
    fn long_to_omits_only_the_display_field_and_keeps_all_validation() {
        let policy = MessageListPolicy::default();
        let mut normal = row();
        normal["mailbox"] = "Sent".into();
        normal["hdr.to"] = "a".repeat(512).into();
        let mut long = normal.clone();
        long["uid"] = "2".into();
        long["guid"] = "long-to".into();
        long["hdr.to"] = format!("{}é", "a".repeat(511)).into();
        let fetch = batch_execution(vec![normal.clone(), long.clone()]);
        assert!(parse_json_summaries(policy, &fetch).is_err());
        let (messages, omitted) = parse_folder_listing(policy, &fetch).unwrap();
        assert_eq!((messages.len(), omitted), (2, 1));
        assert_eq!(messages[0].to.as_deref().unwrap().len(), 512);
        assert_eq!(messages[1].uid, 2);
        assert_eq!(messages[1].to, None);
        assert_eq!(messages[1].subject.as_deref(), Some("Native fixture"));
        assert!(messages[1].metadata.is_some());
        for invalid in [
            serde_json::json!(format!("{}\0", "a".repeat(513))),
            serde_json::json!("a".repeat(DEFAULT_MESSAGE_HEADER_MAX_LEN + 1)),
            serde_json::json!(["unexpected"]),
        ] {
            let mut bad = long.clone();
            bad["hdr.to"] = invalid;
            assert!(parse_folder_listing(policy, &execution(bad)).is_err());
        }
        assert!(
            parse_folder_listing(policy, &batch_execution(vec![long.clone(), long.clone()]))
                .is_err()
        );
        long["hdr.bcc"] = "unexpected".into();
        assert!(parse_folder_listing(policy, &execution(long)).is_err());
    }

    #[test]
    fn sent_recipient_projection_is_bounded_optional_and_never_requests_bcc() {
        assert!(SUMMARY_FIELDS.split_whitespace().any(|v| v == "hdr.to"));
        assert!(!SUMMARY_FIELDS.contains("bcc"));
        let mut fixture = row();
        fixture["hdr.to"] = "Alice <alice@example.test>,\r\n Bob <bob@example.test>".into();
        let rows = parse_json_summaries(MessageListPolicy::default(), &execution(fixture.clone()))
            .unwrap();
        assert_eq!(
            rows[0].to.as_deref(),
            Some("Alice <alice@example.test>, Bob <bob@example.test>")
        );
        assert_eq!(rows[0].from.as_deref(), Some("fixture@example.test"));
        for invalid in [
            serde_json::json!(["wrong"]),
            serde_json::json!("bad\u{0000}header"),
            serde_json::json!(" ".repeat(MessageListPolicy::default().header_value_max_len + 1)),
        ] {
            fixture["hdr.to"] = invalid;
            assert!(parse_json_summaries(
                MessageListPolicy::default(),
                &execution(fixture.clone())
            )
            .is_err());
        }
        let legacy = parse_json_summaries(MessageListPolicy::default(), &execution(row())).unwrap();
        assert_eq!(legacy[0].to, None);
        let mut unexpected = row();
        unexpected["hdr.bcc"] = "private@example.test".into();
        assert!(
            parse_json_summaries(MessageListPolicy::default(), &execution(unexpected)).is_err()
        );
    }

    #[test]
    fn structured_headers_cannot_replace_identity_and_metadata_is_real() {
        let mut fixture = row();
        fixture["hdr.subject"] =
            "A quoted \"subject\" with hdr.from=literal and a\n folded value".into();
        let parsed = parse_json_summaries(MessageListPolicy::default(), &execution(fixture))
            .expect("valid fixture");
        assert_eq!(parsed[0].uid, 1);
        assert_eq!(parsed[0].from.as_deref(), Some("fixture@example.test"));
        assert!(parsed[0]
            .subject
            .as_deref()
            .is_some_and(|value| value.contains("a folded")));
        assert_eq!(
            parsed[0]
                .metadata
                .as_ref()
                .and_then(|value| value.attachment_count),
            Some(0)
        );
    }

    #[test]
    fn native_protection_metadata_uses_structure_not_subject_and_missing_is_unknown() {
        use crate::message_metadata::MessageProtection;
        let plain = "\"text\" \"plain\" NIL NIL NIL \"7bit\" 12 1";
        let signed = format!("({plain}) (\"application\" \"pgp-signature\" NIL NIL NIL \"7bit\" 12) \"signed\" (\"protocol\" \"application/pgp-signature\" \"micalg\" \"pgp-sha256\")");
        let encrypted = "(\"application\" \"pgp-encrypted\" NIL NIL NIL \"7bit\" 12) (\"application\" \"octet-stream\" NIL NIL NIL \"7bit\" 12) \"encrypted\" (\"protocol\" \"application/pgp-encrypted\")";
        for (structure, expected) in [
            (Some(plain), MessageProtection::Plain),
            (Some(signed.as_str()), MessageProtection::Signed),
            (Some(encrypted), MessageProtection::Encrypted),
            (Some("invalid"), MessageProtection::Unknown),
            (None, MessageProtection::Unknown),
        ] {
            let mut fixture = row();
            fixture["hdr.subject"] =
                "Signed, encrypted, verified <script> deceptive public fixture".into();
            fixture["imap.bodystructure"] = structure.into();
            let parsed =
                parse_json_summaries(MessageListPolicy::default(), &execution(fixture)).unwrap();
            assert_eq!(parsed[0].metadata.as_ref().unwrap().protection, expected);
        }
        assert!(SUMMARY_FIELDS
            .split_whitespace()
            .all(|field| field != "body" && field != "hdr"));
        assert_eq!(SUMMARY_FIELDS.matches("imap.bodystructure").count(), 1);
    }

    #[test]
    fn native_preview_is_optional_bounded_and_suppressed_for_encryption() {
        for (preview, structure, expected) in [
            (
                Some("Public\n preview"),
                "\"text\" \"plain\" NIL NIL NIL \"7bit\" 12 1",
                Some("Public preview"),
            ),
            (None, "\"text\" \"plain\" NIL NIL NIL \"7bit\" 12 1", None),
            (
                Some("private"),
                "\"application\" \"pgp-encrypted\" NIL NIL NIL \"7bit\" 12",
                None,
            ),
            (Some("private"), "invalid", None),
        ] {
            let mut fixture = row();
            fixture["imap.bodystructure"] = structure.into();
            fixture["body.preview"] = preview.into();
            let parsed = parse_json_summaries(MessageListPolicy::default(), &execution(fixture))
                .expect("native response");
            assert_eq!(
                parsed[0]
                    .metadata
                    .as_ref()
                    .and_then(|metadata| metadata.preview.as_deref()),
                expected
            );
        }
    }

    #[test]
    fn malformed_duplicate_or_unknown_fields_and_duplicate_messages_fail_closed() {
        for field in [
            "uid",
            "mailbox-guid",
            "guid",
            "flags",
            "date.received",
            "size.virtual",
        ] {
            let mut fixture = row();
            fixture.as_object_mut().expect("fixture").remove(field);
            assert!(
                parse_json_summaries(MessageListPolicy::default(), &execution(fixture)).is_err()
            );
        }
        let mut output = execution(row());
        output.stdout = output.stdout.replacen("{", "{\"uid\":\"2\",", 1);
        assert!(parse_json_summaries(MessageListPolicy::default(), &output).is_err());
        let mut fixture = row();
        fixture["unexpected"] = "value".into();
        assert!(parse_json_summaries(MessageListPolicy::default(), &execution(fixture)).is_err());
        output.stdout = serde_json::to_string(&vec![row(), row()]).expect("fixture");
        assert!(parse_json_summaries(MessageListPolicy::default(), &output).is_err());
        output.status_code = 1;
        output.stdout = "private fixture body".into();
        output.stderr = "private fixture header".into();
        let error = parse_json_summaries(MessageListPolicy::default(), &output)
            .expect_err("failed native command");
        assert!(!error.reason.contains("private fixture"));
    }
}
