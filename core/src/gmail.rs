use crate::{
    store::{Attachment, Draft, FileData, Message, Store},
    Error, Result,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use regex::Regex;
use reqwest::{Client, Method};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
    time::Duration,
};
use tokio::task::JoinSet;

const BASE: &str = "https://gmail.googleapis.com/gmail/v1/users/me";
const HEADERS: [&str; 7] = [
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "References",
    "Authentication-Results",
];

#[derive(Default)]
struct OtpDelta {
    cursor: String,
    added: BTreeSet<String>,
    removed: BTreeSet<String>,
}

impl OtpDelta {
    fn parse(page: &Value) -> Result<Self> {
        let mut delta = Self {
            cursor: required(&page["historyId"])?.to_owned(),
            ..Self::default()
        };
        for event in array(&page["history"]) {
            for kind in [
                "messagesAdded",
                "labelsAdded",
                "labelsRemoved",
                "messagesDeleted",
            ] {
                for change in array(&event[kind]) {
                    let message = &change["message"];
                    let id = required(&message["id"])?;
                    let labels = array(&change["labelIds"]);
                    let inbox = labels.iter().any(|l| l == "INBOX");
                    let skip = |v: &Value| matches!(val(v), "SPAM" | "TRASH" | "SENT" | "DRAFT");
                    let added = match kind {
                        "messagesAdded" => {
                            let labels = array(&message["labelIds"]);
                            if !labels.is_empty()
                                && (!labels.iter().any(|l| l == "INBOX") || labels.iter().any(skip))
                            {
                                continue;
                            }
                            true
                        }
                        "labelsAdded" if labels.iter().any(skip) => false,
                        "labelsAdded" if inbox => true,
                        "labelsRemoved" if inbox => false,
                        "messagesDeleted" => false,
                        _ => continue,
                    };
                    if added {
                        delta.removed.remove(id);
                        delta.added.insert(id.into());
                    } else {
                        delta.added.remove(id);
                        delta.removed.insert(id.into());
                    }
                }
            }
        }
        Ok(delta)
    }
}

#[derive(Clone)]
pub struct Gmail {
    web: Client,
    token: String,
}

impl Gmail {
    pub fn new(token: String) -> Result<Self> {
        static CLIENT: LazyLock<Client> = LazyLock::new(|| {
            Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(12))
                .timeout(Duration::from_secs(35))
                .build()
                .expect("Gmail HTTPS client")
        });
        if token.is_empty() {
            return Err(Error::Auth);
        }
        Ok(Self {
            web: CLIENT.clone(),
            token,
        })
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value> {
        let mut request = self
            .web
            .request(method, format!("{BASE}/{path}"))
            .bearer_auth(&self.token)
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            return Err(Error::Http(response.status().as_u16()));
        }
        let bytes = response.bytes().await?;
        if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(serde_json::from_slice(&bytes)?)
        }
    }

    pub async fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<Value> {
        self.request(Method::GET, path, query, None).await
    }

    pub async fn message(&self, id: &str, full: bool) -> Result<Message> {
        let id = segment(id)?;
        let mut query = vec![("format", if full { "full" } else { "metadata" })];
        if !full {
            query.extend(HEADERS.iter().map(|header| ("metadataHeaders", *header)));
        }
        parse_message(&self.get(&format!("messages/{id}"), &query).await?, full)
    }

    async fn fetch(&self, ids: BTreeSet<String>, otp: bool) -> Result<(Vec<Message>, Vec<String>)> {
        let mut running = JoinSet::new();
        let mut ids = ids.into_iter();
        let mut messages = vec![];
        let mut deleted = vec![];
        loop {
            while running.len() < 5 {
                let Some(id) = ids.next() else { break };
                let gmail = self.clone();
                running.spawn(async move {
                    let result = async {
                        let message = gmail.message(&id, false).await?;
                        if otp
                            && (message.verified_sender.is_some()
                                || crate::otp::looks_like_code(&message))
                            && (message.date == 0
                                || message.date >= crate::now() - crate::otp::TTL_MS)
                            && message.labels.iter().any(|label| label == "INBOX")
                        {
                            // A body is optional for a verified code in the subject.
                            // A failed MIME load must not stall the entire inbox.
                            if let Ok(full) = gmail.message(&id, true).await {
                                return Ok(full);
                            }
                        }
                        Ok(message)
                    }
                    .await;
                    (id, result)
                });
            }
            let Some(result) = running.join_next().await else {
                break;
            };
            let (id, result) = result.map_err(|_| Error::Network)?;
            match result {
                Ok(message) => messages.push(message),
                Err(Error::Http(404)) => deleted.push(id),
                Err(error) => return Err(error),
            }
        }
        Ok((messages, deleted))
    }

    // The Autofill cursor is private to one short-lived request. The normal
    // mailbox worker still receives all events, including label-only changes.
    pub async fn otp_window(
        &self,
        email: &str,
        destination: &crate::otp::Destination,
        cursor: &str,
    ) -> Result<Value> {
        let mut reset = cursor.is_empty();
        let mut delta = OtpDelta::default();
        if !reset {
            if cursor.len() > 24 || !cursor.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Error::Input);
            }
            let page = self.get("history", &[
                ("startHistoryId",cursor), ("maxResults","100"),
                ("fields","nextPageToken,historyId,history(messagesAdded(message(id,labelIds)),messagesDeleted(message(id)),labelsAdded(message(id),labelIds),labelsRemoved(message(id),labelIds))"),
            ]).await;
            match page {
                Ok(value) if val(&value["nextPageToken"]).is_empty() => {
                    delta = OtpDelta::parse(&value)?;
                    reset = delta.added.len() > 12;
                }
                Ok(_) | Err(Error::Http(404)) => reset = true,
                Err(error) => return Err(error),
            }
        }
        if reset {
            // Take the cursor before listing so arrivals during bootstrap are replayed.
            let profile = self.get("profile", &[]).await?;
            if !required(&profile["emailAddress"])?.eq_ignore_ascii_case(email) {
                return Err(Error::Auth);
            }
            delta = OtpDelta {
                cursor: required(&profile["historyId"])?.to_owned(),
                added: self.recent_ids(90_000).await?,
                ..Default::default()
            };
        }
        let changed = !delta.added.is_empty();
        let candidate = if changed {
            self.lookup_ids(email, Some(destination), delta.added)
                .await?
        } else {
            Value::Null
        };
        Ok(
            json!({"cursor":delta.cursor, "reset":reset, "removed":delta.removed,
                  "changed":changed, "candidate":candidate}),
        )
    }

    async fn recent_ids(&self, lookback: i64) -> Result<BTreeSet<String>> {
        let since = format!("after:{}", (crate::now() - lookback) / 1000);
        let list = self
            .get(
                "messages",
                &[
                    ("labelIds", "INBOX"),
                    ("maxResults", "8"),
                    ("q", &since),
                    ("fields", "messages(id)"),
                ],
            )
            .await?;
        array(&list["messages"])
            .iter()
            .map(|item| required(&item["id"]).map(str::to_owned))
            .collect()
    }

    pub async fn fresh_code(
        &self,
        email: &str,
        destination: Option<&crate::otp::Destination>,
    ) -> Result<Value> {
        self.lookup_ids(
            email,
            destination,
            self.recent_ids(crate::otp::TTL_MS).await?,
        )
        .await
    }

    async fn lookup_ids(
        &self,
        email: &str,
        destination: Option<&crate::otp::Destination>,
        ids: BTreeSet<String>,
    ) -> Result<Value> {
        let (metadata, _) = self.fetch(ids, false).await?;
        let mut candidates: Vec<_> = metadata
            .into_iter()
            .filter(|m| {
                destination.map_or_else(|| crate::otp::looks_like_code(m), |dest| dest.candidate(m))
            })
            .collect();
        candidates.sort_by_key(|m| std::cmp::Reverse(m.date));
        // Don't guess on a flood or fetch an unbounded set of message bodies.
        if candidates.len() > 4 {
            return Ok(Value::Null);
        }
        let mut tasks = JoinSet::new();
        for candidate in candidates {
            let client = self.clone();
            tasks.spawn(async move { client.message(&candidate.id, true).await });
        }
        let mut messages = Vec::new();
        while let Some(task) = tasks.join_next().await {
            match task.map_err(|_| Error::Network)? {
                Ok(message) => messages.push(message),
                Err(Error::Http(404)) => continue,
                Err(other) => return Err(other),
            }
        }
        // A private Quick Settings action has no target app. Offer a manual
        // copy only after showing the authenticated sender. Never autofill it.
        let now = crate::now();
        let Some(destination) = destination else {
            let senders = messages
                .iter()
                .filter_map(|m| m.verified_sender.clone())
                .collect::<BTreeSet<_>>();
            let mut options = Vec::new();
            for sender in senders {
                let filter = crate::otp::Destination {
                    sender: Some(sender.clone()),
                    domains: vec![],
                };
                if let Some((message, code)) = filter.latest(&messages, email, now) {
                    options.push(
                        json!({"id":message.id,"date":message.date,"code":code,"sender":sender}),
                    );
                }
            }
            return Ok(if options.is_empty() {
                Value::Null
            } else {
                json!({"options":options})
            });
        };
        Ok(match destination.latest(&messages, email, now) {
            Some((message, code)) => json!({"id":message.id,"date":message.date,"code":code}),
            None => Value::Null,
        })
    }

    pub async fn search(&self, query: &str, page: &str) -> Result<(Vec<Message>, String)> {
        let result = self
            .get(
                "messages",
                &[("maxResults", "40"), ("q", query), ("pageToken", page)]
                    .iter()
                    .copied()
                    .filter(|(_, value)| !value.is_empty())
                    .collect::<Vec<_>>(),
            )
            .await?;
        let ids = array(&result["messages"])
            .iter()
            .map(|message| required(&message["id"]).map(str::to_owned))
            .collect::<Result<BTreeSet<_>>>()?;
        let (mut messages, _) = self.fetch(ids, false).await?;
        messages.sort_by_key(|message| std::cmp::Reverse(message.date));
        Ok((messages, val(&result["nextPageToken"]).into()))
    }

    async fn initial(&self) -> Result<(String, BTreeSet<String>)> {
        let profile = self.get("profile", &[]).await?;
        let cursor = required(&profile["historyId"])?.to_owned();
        let results = self
            .get(
                "messages",
                &[("maxResults", "200"), ("includeSpamTrash", "false")],
            )
            .await?;
        let ids = array(&results["messages"])
            .iter()
            .map(|item| required(&item["id"]).map(str::to_owned))
            .collect::<Result<BTreeSet<_>>>()?;
        Ok((cursor, ids))
    }

    async fn history(&self, cursor: &str) -> Result<(String, BTreeSet<String>)> {
        let mut page = String::new();
        let mut ids = BTreeSet::new();
        let mut seen = BTreeSet::new();
        loop {
            let mut query = vec![("startHistoryId", cursor), ("maxResults", "500")];
            if !page.is_empty() {
                query.push(("pageToken", &page));
            }
            let changes = self.get("history", &query).await?;
            for event in array(&changes["history"]) {
                for kind in [
                    "messagesAdded",
                    "messagesDeleted",
                    "labelsAdded",
                    "labelsRemoved",
                ] {
                    for change in array(&event[kind]) {
                        ids.insert(required(&change["message"]["id"])?.to_owned());
                    }
                }
            }
            page = val(&changes["nextPageToken"]).to_owned();
            if page.is_empty() {
                return Ok((required(&changes["historyId"])?.to_owned(), ids));
            }
            if !seen.insert(page.clone()) {
                return Err(Error::Protocol);
            }
        }
    }

    pub async fn sync(&self, store: &mut Store, account: &str, otp: bool) -> Result<Value> {
        let previous = store.history(account)?;
        let (reset, baseline, mut ids) = if let Some(cursor) = &previous {
            match self.history(cursor).await {
                Ok((next, ids)) => (false, next, ids),
                Err(Error::Http(404)) => {
                    let (next, ids) = self.initial().await?;
                    (true, next, ids)
                }
                Err(error) => return Err(error),
            }
        } else {
            let (next, ids) = self.initial().await?;
            (true, next, ids)
        };
        // Replay changes after taking a bootstrap snapshot before committing its cursor.
        let next = if reset {
            let (next, pending) = self.history(&baseline).await?;
            ids.extend(pending);
            next
        } else {
            baseline
        };
        let (mut messages, deleted) = self.fetch(ids, otp).await?;
        // Concurrent fetches finish out of order. Always notify newest first.
        messages.sort_by_key(|m| std::cmp::Reverse(m.date));
        store.apply_sync(
            account,
            previous.as_deref(),
            &next,
            reset,
            &messages,
            &deleted,
        )?;
        let changed = messages
            .iter()
            .filter(|m| {
                m.labels
                    .iter()
                    .any(|l| l == "INBOX" && m.labels.iter().any(|l| l == "UNREAD"))
            })
            .map(|m| &m.id)
            .collect::<Vec<_>>();
        Ok(json!({"changed":changed,"initial":previous.is_none(),"cursor":next}))
    }

    pub async fn attachment(&self, id: &str, attachment: &Attachment) -> Result<FileData> {
        const LIMIT: u64 = 20 * 1024 * 1024;
        if attachment.size > LIMIT {
            return Err(Error::TooLarge);
        }
        let id = segment(id)?;
        let body = if let Some(remote) = &attachment.remote {
            self.get(
                &format!("messages/{id}/attachments/{}", segment(remote)?),
                &[],
            )
            .await?
        } else {
            let message = self
                .get(&format!("messages/{id}"), &[("format", "full")])
                .await?;
            find_part(&message["payload"], &attachment.part).ok_or(Error::Input)?["body"].clone()
        };
        let encoded = required(&body["data"])?;
        if encoded.len() > (LIMIT as usize).div_ceil(3) * 4 {
            return Err(Error::TooLarge);
        }
        let data = decode(encoded)?;
        Ok(FileData {
            filename: attachment.filename.clone(),
            mime: attachment.mime.clone(),
            data: STANDARD.encode(data),
        })
    }

    pub async fn flush(&self, store: &Store, account: &str, email: &str) -> Result<()> {
        for (id, state, data) in store.jobs(account)? {
            if state == "failed" {
                continue;
            }
            if data["type"] == "send" && state == "sending" {
                let query = format!("in:sent rfc822msgid:rustmail.{id}@rustmail.invalid");
                let found = self
                    .get("messages", &[("q", &query), ("maxResults", "1")])
                    .await?;
                if !array(&found["messages"]).is_empty() {
                    store.complete(account, &id)?;
                }
                continue;
            }
            let response = match val(&data["type"]) {
                "send" => {
                    let draft: Draft = serde_json::from_value(data["draft"].clone())?;
                    let mime = mime(&draft, email)?;
                    let mut body = json!({"raw": URL_SAFE_NO_PAD.encode(mime)});
                    if let Some(reply) = draft.reply {
                        body["threadId"] = json!(reply.thread_id);
                    }
                    if !store.job_state(account, &id, "sending")? {
                        continue;
                    }
                    self.request(Method::POST, "messages/send", &[], Some(body))
                        .await
                }
                "modify" => {
                    self.request(
                        Method::POST,
                        &format!("messages/{}/modify", segment(required(&data["message"])?)?),
                        &[],
                        Some(json!({"addLabelIds":data["add"], "removeLabelIds":data["remove"]})),
                    )
                    .await
                }
                "trash" | "untrash" => {
                    self.request(
                        Method::POST,
                        &format!(
                            "messages/{}/{}",
                            segment(required(&data["message"])?)?,
                            val(&data["type"])
                        ),
                        &[],
                        None,
                    )
                    .await
                }
                _ => return Err(Error::Input),
            };
            match response {
                Ok(_) => store.complete(account, &id)?,
                Err(Error::Http(401 | 403 | 429)) if data["type"] == "send" => {
                    store.job_state(account, &id, "queued")?;
                    return response.map(|_| ());
                }
                Err(Error::Http(400 | 404 | 413)) => {
                    if data["type"] != "send" && matches!(response, Err(Error::Http(404))) {
                        store.complete(account, &id)?;
                    } else {
                        store.job_state(account, &id, "failed")?;
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

fn segment(value: &str) -> Result<&str> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(Error::Input);
    }
    Ok(value)
}

pub fn array(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

pub fn val(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

pub fn required(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(Error::Protocol)
}

fn decode(encoded: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| URL_SAFE.decode(encoded))
        .map_err(|_| Error::Protocol)
}

fn find_part<'a>(part: &'a Value, id: &str) -> Option<&'a Value> {
    if val(&part["partId"]) == id {
        return Some(part);
    }
    array(&part["parts"])
        .iter()
        .find_map(|part| find_part(part, id))
}

#[derive(Default)]
struct Parts {
    plain: Vec<String>,
    html: Vec<String>,
    attachments: Vec<Attachment>,
}

fn collect_parts(part: &Value, collector: &mut Parts) -> Result<()> {
    let filename = val(&part["filename"]);
    let mime = val(&part["mimeType"]);
    let body = &part["body"];
    if !filename.is_empty() {
        collector.attachments.push(Attachment {
            part: val(&part["partId"]).to_owned(),
            filename: filename.to_owned(),
            mime: mime.to_owned(),
            size: body["size"].as_u64().unwrap_or_default(),
            remote: body["attachmentId"].as_str().map(str::to_owned),
        });
        return Ok(());
    }
    let encoded = val(&body["data"]);
    if encoded.len() <= 1_000_000
        && !encoded.is_empty()
        && matches!(mime, "text/plain" | "text/html")
    {
        let decoded = decode(encoded)?;
        let text = String::from_utf8_lossy(&decoded).into_owned();
        if mime == "text/plain" {
            collector.plain.push(text);
        } else {
            collector.html.push(html_text(&text));
        }
    }
    for child in array(&part["parts"]) {
        collect_parts(child, collector)?;
    }
    Ok(())
}

fn html_text(html: &str) -> String {
    static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<[^>]+>").unwrap());
    static BREAK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)<(?:br\b[^>]*|/(?:p|div|li|tr|h[1-6]))>").unwrap());
    let cleaned = ammonia::clean(html);
    let spaced = BREAK.replace_all(&cleaned, "\n");
    html_escape::decode_html_entities(&TAG.replace_all(&spaced, "")).into_owned()
}

fn parse_message(json: &Value, full: bool) -> Result<Message> {
    let payload = &json["payload"];
    let mut headers: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for header in array(&payload["headers"]) {
        headers
            .entry(val(&header["name"]).to_ascii_lowercase())
            .or_default()
            .push(val(&header["value"]));
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|values| values.first())
            .copied()
            .unwrap_or_default()
            .to_owned()
    };
    let mut parts = Parts::default();
    if full {
        collect_parts(payload, &mut parts)?;
    }
    let from = header("from");
    // Never use a sender-supplied Date header to establish OTP freshness.
    let verified_sender = if val(&json["internalDate"]).parse::<i64>().is_ok()
        && headers.get("from").is_some_and(|values| values.len() == 1)
    {
        crate::otp::verified_sender(
            &from,
            headers
                .get("authentication-results")
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        )
    } else {
        None
    };
    let date = match val(&json["internalDate"]).parse() {
        Ok(value) => value,
        Err(_) if full => return Err(Error::Protocol),
        Err(_) => mailparse::dateparse(&header("date"))
            .unwrap_or_default()
            .saturating_mul(1000),
    };
    Ok(Message {
        id: required(&json["id"])?.to_owned(),
        thread_id: json["threadId"].as_str().unwrap_or_default().to_owned(),
        date,
        labels: array(&json["labelIds"])
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        subject: header("subject"),
        from,
        to: header("to"),
        verified_sender,
        message_id: header("message-id"),
        references: header("references"),
        snippet: html_escape::decode_html_entities(val(&json["snippet"])).into_owned(),
        body: full.then(|| {
            if parts.plain.is_empty() {
                parts.html.join("\n\n")
            } else {
                parts.plain.join("\n\n")
            }
        }),
        parts: parts.attachments,
    })
}

fn encoded_words(text: &str) -> String {
    let mut words = vec![];
    let mut chunk = String::new();
    for character in text.chars().filter(|c| !c.is_control()) {
        if chunk.len() + character.len_utf8() > 42 {
            words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(character);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(chunk)));
    }
    words.join("\r\n ")
}

fn encoded_lines(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    encoded
        .as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n")
}

pub fn mime(draft: &Draft, email: &str) -> Result<String> {
    if uuid::Uuid::parse_str(&draft.id).is_err()
        || draft.to.is_empty()
        || draft.to.len() > 800
        || draft.subject.len() > 1000
        || draft.body.len() > 1_000_000
        || draft.attachments.len() > 12
    {
        return Err(Error::Input);
    }
    static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}$").unwrap()
    });
    let to = draft.to.split(',').map(str::trim).collect::<Vec<_>>();
    if !EMAIL.is_match(email)
        || to.iter().any(|address| !EMAIL.is_match(address))
        || draft.to.chars().any(char::is_control)
    {
        return Err(Error::Input);
    }
    let mut headers = format!("From: {email}\r\nTo: {}\r\nSubject: {}\r\nMessage-ID: <rustmail.{}@rustmail.invalid>\r\nMIME-Version: 1.0\r\n",
        to.join(", "),encoded_words(&draft.subject),draft.id);
    if let Some(reply) = &draft.reply {
        static ID: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^<[^<>\s@]+@[^<>\s@]+>$").unwrap());
        if !ID.is_match(&reply.message_id)
            || reply.message_id.contains(['\r', '\n'])
            || reply.message_id.len() > 220
        {
            return Err(Error::Input);
        }
        let mut references = reply
            .references
            .split_ascii_whitespace()
            .filter(|id| id.len() <= 220 && ID.is_match(id))
            .rev()
            .take(2)
            .collect::<Vec<_>>();
        references.reverse();
        references.push(&reply.message_id);
        headers.push_str(&format!(
            "In-Reply-To: {}\r\nReferences: {}\r\n",
            reply.message_id,
            references.join(" ")
        ));
    }
    let plain = format!("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        encoded_lines(draft.body.replace("\r\n","\n").replace('\n',"\r\n").as_bytes()));
    if draft.attachments.is_empty() {
        return Ok(headers + &plain);
    }
    let boundary = format!("rustmail-{}", draft.id);
    let mut content = format!("{headers}Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{plain}");
    let mut total = 0;
    for file in &draft.attachments {
        let bytes = STANDARD.decode(&file.data).map_err(|_| Error::Input)?;
        total += bytes.len();
        if total > 16 * 1024 * 1024 {
            return Err(Error::TooLarge);
        }
        let safe = file.filename.chars().take(155).collect::<String>();
        let name = safe
            .as_bytes()
            .iter()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || b"-_.".contains(byte) {
                    char::from(*byte).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect::<String>();
        content.push_str(&format!("--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment;\r\n filename*=UTF-8''{name}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n", encoded_lines(&bytes)));
    }
    content.push_str(&format!("--{boundary}--\r\n"));
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_delta_only_fetches_new_inbox_ids_and_tracks_removals() {
        let data = json!({"historyId":"115","history":[
          {"messagesAdded":[{"message":{"id":"a","labelIds":["INBOX"]}},
               {"message":{"id":"sent","labelIds":["SENT"]}},{"message":{"id":"b"}}]},
          {"labelsAdded":[{"message":{"id":"a"},"labelIds":["INBOX"]},
                {"message":{"id":"old"},"labelIds":["STARRED"]}]},
          {"labelsRemoved":[{"message":{"id":"b"},"labelIds":["INBOX"]}]},
          {"messagesDeleted":[{"message":{"id":"gone"}}]}
        ]});
        let batch = OtpDelta::parse(&data).unwrap();
        assert_eq!(batch.cursor, "115");
        assert_eq!(batch.added, BTreeSet::from(["a".to_string()]));
        assert_eq!(
            batch.removed,
            BTreeSet::from(["gone".to_string(), "b".to_string()])
        );
        let idle = OtpDelta::parse(&json!({"historyId":"116"})).unwrap();
        assert!(idle.added.is_empty() && idle.removed.is_empty());
        assert!(
            OtpDelta::parse(&json!({"historyId":"117","history":[{"messagesAdded":[{}]}]}))
                .is_err()
        );
    }

    #[test]
    fn html_renders_without_remote_resources_or_script() {
        assert_eq!(html_text("<p>Hello &amp; hi<script>steal()</script><img src='https://example.com/pixel'></p>").trim(), "Hello & hi");
    }

    #[test]
    fn subject_codes_require_gmail_internal_delivery_time() {
        let mut mail = json!({"id":"a","labelIds":["INBOX","UNREAD"],"payload":{"headers":[
            {"name":"Date","value":"Thu, 1 Jan 1970 00:01:00 +0000"},
            {"name":"Subject","value":"Your Canva code is 483920"},
            {"name":"From","value":"no-reply@canva.com"},
            {"name":"To","value":"me@example.org"},
            {"name":"Authentication-Results","value":"mx.google.com; dmarc=pass header.from=canva.com"}
        ]}});
        let extract = |mail: &Value| {
            crate::otp::extract(
                &parse_message(mail, false).unwrap(),
                "me@example.org",
                None,
                61_000,
            )
        };
        assert!(extract(&mail).is_none());
        mail["internalDate"] = json!("60000");
        assert_eq!(extract(&mail).as_deref(), Some("483920"));
    }

    #[test]
    fn parses_a_metadata_response_without_internal_date() {
        let result = json!({"id":"a","labelIds":["INBOX"],"payload":{"headers":[
            {"name":"Date","value":"Thu, 1 Jan 1970 00:01:00 +0000"}
        ]}});
        assert_eq!(parse_message(&result, false).unwrap().date, 60_000);
        assert!(parse_message(&result, true).is_err());
    }

    #[test]
    fn rejects_header_injection_and_preserves_unicode() {
        let mut draft = Draft {
            id: uuid::Uuid::new_v4().to_string(),
            to: "you@example.com".into(),
            body: "مرحبا".into(),
            subject: "عربي".into(),
            reply: None,
            attachments: vec![],
        };
        let raw = mime(&draft, "me@example.org").unwrap();
        assert!(raw.contains("Subject: =?UTF-8?B?"));
        assert!(raw.contains(&STANDARD.encode("مرحبا")));
        draft.to = "you@example.com\r\nBcc: other@example.org".into();
        assert!(mime(&draft, "me@example.org").is_err());
    }
}
