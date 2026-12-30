use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub id: String,
    pub thread_id: String,
    pub date: i64,
    pub labels: Vec<String>,
    pub subject: String,
    pub from: String,
    pub to: String,
    pub snippet: String,
    pub message_id: String,
    pub references: String,
    pub body: Option<String>,
    pub parts: Vec<Attachment>,
    pub verified_sender: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub part: String,
    pub filename: String,
    pub mime: String,
    pub size: u64,
    pub remote: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Draft {
    pub id: String,
    pub to: String,
    pub subject: String,
    pub body: String,
    pub reply: Option<Reply>,
    #[serde(default)]
    pub attachments: Vec<FileData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub thread_id: String,
    pub message_id: String,
    pub references: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileData {
    pub filename: String,
    pub mime: String,
    pub data: String,
}

pub struct Store {
    pub db: Connection,
    cipher: Aes256Gcm,
}

impl Store {
    pub fn open(path: &str, key: &[u8]) -> Result<Self> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Storage)?;
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(8))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA secure_delete=ON;
             CREATE TABLE IF NOT EXISTS accounts (
               id TEXT PRIMARY KEY, secret BLOB NOT NULL, history TEXT, labels BLOB
             );
             CREATE TABLE IF NOT EXISTS mail (
               account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
               id TEXT NOT NULL, date INTEGER NOT NULL, flags INTEGER NOT NULL,
               meta BLOB NOT NULL, body BLOB,
               PRIMARY KEY(account,id)
             );
             CREATE INDEX IF NOT EXISTS mail_date ON mail(date DESC,account,id);
             CREATE TABLE IF NOT EXISTS drafts (
               account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
               id TEXT NOT NULL, data BLOB NOT NULL, modified INTEGER NOT NULL,
               PRIMARY KEY(account,id)
             );
             CREATE TABLE IF NOT EXISTS jobs (
               account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
               id TEXT NOT NULL, data BLOB NOT NULL, state TEXT NOT NULL DEFAULT 'queued',
               created INTEGER NOT NULL, PRIMARY KEY(account,id)
             );",
        )?;
        Ok(Self { db, cipher })
    }

    fn encode<T: Serialize>(&self, aad: &str, value: &T) -> Result<Vec<u8>> {
        let nonce: [u8; 12] = rand_bytes()?;
        let data = zeroize::Zeroizing::new(serde_json::to_vec(value)?);
        let encrypted = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &data,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::Storage)?;
        Ok([nonce.as_slice(), &encrypted].concat())
    }

    fn decode<T: for<'a> Deserialize<'a>>(&self, aad: &str, value: &[u8]) -> Result<T> {
        if value.len() < 28 {
            return Err(Error::Storage);
        }
        let (nonce, data) = value.split_at(12);
        let bytes = zeroize::Zeroizing::new(
            self.cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: data,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| Error::Storage)?,
        );
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn add_account(&self, email: &str) -> Result<String> {
        for (id, stored) in self.accounts()? {
            if stored.eq_ignore_ascii_case(email) {
                return Ok(id);
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let value = self.encode(&format!("account:{id}"), &email)?;
        self.db.execute(
            "INSERT INTO accounts(id,secret) VALUES (?1,?2)",
            params![id, value],
        )?;
        Ok(id)
    }

    pub fn accounts(&self) -> Result<Vec<(String, String)>> {
        let mut query = self
            .db
            .prepare("SELECT id,secret FROM accounts ORDER BY rowid")?;
        let mut cursor = query.query([])?;
        let mut accounts = vec![];
        while let Some(row) = cursor.next()? {
            let id: String = row.get(0)?;
            let email = self.decode(&format!("account:{id}"), &row.get::<_, Vec<u8>>(1)?)?;
            accounts.push((id, email));
        }
        Ok(accounts)
    }

    pub fn history(&self, account: &str) -> Result<Option<String>> {
        Ok(self.db.query_row(
            "SELECT history FROM accounts WHERE id=?1",
            [account],
            |row| row.get(0),
        )?)
    }

    pub fn apply_sync(
        &mut self,
        account: &str,
        previous: Option<&str>,
        next: &str,
        reset: bool,
        messages: &[Message],
        deleted: &[String],
    ) -> Result<()> {
        let changes = messages
            .iter()
            .map(|message| self.mail_data(account, message))
            .collect::<Result<Vec<_>>>()?;
        let transaction = self.db.transaction()?;
        let updated = transaction.execute(
            "UPDATE accounts SET history=?3 WHERE id=?1 AND history IS ?2",
            params![account, previous, next],
        )?;
        if updated != 1 {
            return Err(Error::Concurrent);
        }
        if reset {
            transaction.execute("DELETE FROM mail WHERE account=?1", [account])?;
        }
        for (message, (flags, meta, body)) in messages.iter().zip(changes) {
            upsert(
                &transaction,
                account,
                message,
                flags,
                &meta,
                body.as_deref(),
            )?;
        }
        for id in deleted {
            transaction.execute(
                "DELETE FROM mail WHERE account=?1 AND id=?2",
                params![account, id],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn mail_data(
        &self,
        account: &str,
        message: &Message,
    ) -> Result<(u8, Vec<u8>, Option<Vec<u8>>)> {
        let id = &message.id;
        let mut basic = message.clone();
        let body = basic
            .body
            .take()
            .map(|body| {
                self.encode(
                    &format!("body:{account}:{id}"),
                    &(body, std::mem::take(&mut basic.parts)),
                )
            })
            .transpose()?;
        let meta = self.encode(&format!("mail:{account}:{id}"), &basic)?;
        let flags = (message.labels.iter().any(|s| s == "INBOX") as u8)
            | ((message.labels.iter().any(|s| s == "TRASH") as u8) << 1)
            | ((message.labels.iter().any(|s| s == "SPAM") as u8) << 2)
            | ((message.labels.iter().any(|s| s == "DRAFT") as u8) << 3);
        Ok((flags, meta, body))
    }

    pub fn put(&self, account: &str, message: &Message) -> Result<()> {
        let (flags, meta, body) = self.mail_data(account, message)?;
        upsert(&self.db, account, message, flags, &meta, body.as_deref())
    }

    pub fn message(&self, account: &str, id: &str) -> Result<Option<Message>> {
        let row = self
            .db
            .query_row(
                "SELECT meta,body,date FROM mail WHERE account=?1 AND id=?2",
                params![account, id],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(meta, body, date)| {
            let mut message: Message = self.decode(&format!("mail:{account}:{id}"), &meta)?;
            message.date = date;
            if let Some(body) = body {
                let (text, parts) = self.decode(&format!("body:{account}:{id}"), &body)?;
                message.body = Some(text);
                message.parts = parts;
            }
            Ok(message)
        })
        .transpose()
    }

    pub fn list(
        &self,
        account: Option<&str>,
        folder: &str,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let sql_page = query.is_empty() && matches!(folder, "INBOX" | "TRASH" | "ALL");
        let mut stmt = self.db.prepare(
            "SELECT account,id,meta,date FROM mail WHERE (?1 IS NULL OR account=?1)
             AND CASE ?2 WHEN 'INBOX' THEN (flags & 15)=1 WHEN 'TRASH' THEN (flags & 2)=2
             ELSE (flags & 14)=0 END ORDER BY date DESC, account, id LIMIT ?3 OFFSET ?4",
        )?;
        let window = if sql_page {
            (limit as i64, offset as i64)
        } else {
            (-1, 0)
        };
        let mut rows = stmt.query(params![account, folder, window.0, window.1])?;
        let mut result = vec![];
        let term = query.to_lowercase();
        let mut remaining = if sql_page { 0 } else { offset };
        while let Some(row) = rows.next()? {
            let account: String = row.get(0)?;
            let id: String = row.get(1)?;
            let mut message: Message =
                self.decode(&format!("mail:{account}:{id}"), &row.get::<_, Vec<u8>>(2)?)?;
            message.date = row.get(3)?;
            if !matches!(folder, "INBOX" | "TRASH" | "ALL")
                && !message.labels.iter().any(|label| label == folder)
            {
                continue;
            }
            if !term.is_empty()
                && ![&message.subject, &message.from, &message.snippet]
                    .iter()
                    .any(|text| text.to_lowercase().contains(&term))
                && !self
                    .message(&account, &id)?
                    .and_then(|m| m.body)
                    .is_some_and(|body| body.to_lowercase().contains(&term))
            {
                continue;
            }
            if remaining > 0 {
                remaining -= 1;
                continue;
            }
            result.push(serde_json::json!({"account": account, "message": message}));
            if result.len() >= limit {
                break;
            }
        }
        Ok(result)
    }

    pub fn recent(&self, cutoff: i64, account: &str) -> Result<Vec<Message>> {
        let mut stmt = self.db.prepare(
            "SELECT id FROM mail WHERE account=?1 AND date>=?2
            AND (flags & 14)=0 AND body IS NOT NULL ORDER BY date DESC LIMIT 64",
        )?;
        let ids = stmt
            .query_map(params![account, cutoff], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ids.iter()
            .map(|id| self.message(account, id))
            .filter_map(|m| m.transpose())
            .collect()
    }

    pub fn labels(&self, account: &str, new: Option<&Value>) -> Result<Value> {
        let aad = format!("labels:{account}");
        if let Some(value) = new {
            self.db.execute(
                "UPDATE accounts SET labels=?2 WHERE id=?1",
                params![account, self.encode(&aad, value)?],
            )?;
            return Ok(value.clone());
        }
        let bytes: Option<Vec<u8>> = self.db.query_row(
            "SELECT labels FROM accounts WHERE id=?1",
            [account],
            |row| row.get(0),
        )?;
        bytes
            .map(|bytes| self.decode(&aad, &bytes))
            .transpose()
            .map(|v| v.unwrap_or_else(|| serde_json::json!([])))
    }

    pub fn drafts(&self, account: &str) -> Result<Vec<Draft>> {
        let mut stmt = self
            .db
            .prepare("SELECT id,data FROM drafts WHERE account=?1 ORDER BY modified DESC")?;
        let mut rows = stmt.query([account])?;
        let mut drafts = vec![];
        while let Some(row) = rows.next()? {
            drafts.push(self.decode(
                &format!("draft:{account}:{}", row.get::<_, String>(0)?),
                &row.get::<_, Vec<u8>>(1)?,
            )?);
        }
        Ok(drafts)
    }

    pub fn save_draft(&self, account: &str, draft: &Draft) -> Result<()> {
        self.db.execute(
            "INSERT INTO drafts(account,id,data,modified) SELECT ?1,?2,?3,?4
            WHERE NOT EXISTS(SELECT 1 FROM jobs WHERE account=?1 AND id=?2)
            ON CONFLICT(account,id) DO UPDATE SET data=excluded.data,modified=excluded.modified",
            params![
                account,
                draft.id,
                self.encode(&format!("draft:{account}:{}", draft.id), draft)?,
                crate::now()
            ],
        )?;
        Ok(())
    }

    pub fn enqueue(&mut self, account: &str, id: &str, data: &Value) -> Result<()> {
        let encoded = self.encode(&format!("job:{account}:{id}"), data)?;
        let transaction = self.db.transaction()?;
        transaction.execute(
            "INSERT OR IGNORE INTO jobs(account,id,data,created) VALUES (?1,?2,?3,?4)",
            params![account, id, encoded, crate::now()],
        )?;
        if data["type"] == "send" {
            transaction.execute(
                "DELETE FROM drafts WHERE account=?1 AND id=?2",
                params![account, id],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn jobs(&self, account: &str) -> Result<Vec<(String, String, Value)>> {
        let mut stmt = self
            .db
            .prepare("SELECT id,state,data FROM jobs WHERE account=?1 ORDER BY created,rowid")?;
        let mut rows = stmt.query([account])?;
        let mut jobs = vec![];
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let data = self.decode(&format!("job:{account}:{id}"), &row.get::<_, Vec<u8>>(2)?)?;
            jobs.push((id, row.get(1)?, data));
        }
        Ok(jobs)
    }

    pub fn job_state(&self, account: &str, id: &str, state: &str) -> Result<bool> {
        Ok(self.db.execute(
            "UPDATE jobs SET state=?3 WHERE account=?1 AND id=?2
            AND (?3!='sending' OR state='queued')",
            params![account, id, state],
        )? == 1)
    }

    pub fn complete(&self, account: &str, id: &str) -> Result<()> {
        self.db.execute(
            "DELETE FROM jobs WHERE account=?1 AND id=?2",
            params![account, id],
        )?;
        Ok(())
    }
}

fn upsert(
    db: &Connection,
    account: &str,
    message: &Message,
    flags: u8,
    meta: &[u8],
    body: Option<&[u8]>,
) -> Result<()> {
    db.execute(
        "INSERT INTO mail(account,id,date,flags,meta,body) VALUES (?1,?2,?3,?4,?5,?6)
        ON CONFLICT(account,id) DO UPDATE SET
        date=CASE WHEN excluded.body IS NULL AND mail.body IS NOT NULL THEN mail.date ELSE excluded.date END,
        flags=excluded.flags,meta=excluded.meta,body=COALESCE(excluded.body,mail.body)",
        params![account, message.id, message.date, flags, meta, body],
    )?;
    Ok(())
}

pub fn rand_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Storage)?;
    Ok(bytes)
}
