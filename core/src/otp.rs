use mailparse::{addrparse, MailAddr};
use regex::Regex;
use std::sync::LazyLock;

use crate::store::Message;

pub const TTL_MS: i64 = 5 * 60 * 1000;

static CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)(?:verification code|security code|login code|sign[ -]?in code|one[ -]?time (?:pass(?:word|code)|code)|\botp\b|رمز\s+(?:التحقق|الأمان|الدخول|التأكيد)|كود\s+(?:التحقق|الأمان)|code de (?:vérification|sécurité|connexion)|código de (?:verificación|seguridad|acceso)|bestätigungscode|sicherheitscode|認証コード|验证码|驗證碼|認証番号|verificatiecode|código de (?:verificação|segurança)|인증\s*코드)"
).expect("OTP phrase regex")
});
static CODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9]{4,8}\b").expect("OTP value regex"));

pub fn sender(address: &str) -> Option<String> {
    let parsed = addrparse(address).ok()?;
    if let [MailAddr::Single(single)] = parsed.as_slice() {
        let address = single.addr.to_ascii_lowercase();
        if address
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        {
            return Some(address);
        }
    }
    None
}

pub fn verified_sender(from: &str, headers: &[&str]) -> Option<String> {
    let address = sender(from)?;
    let (_, domain) = address.rsplit_once('@')?;
    let mut google_results = headers.iter().filter_map(|header| {
        let (service, detail) = header.trim().split_once(';')?;
        service
            .trim()
            .eq_ignore_ascii_case("mx.google.com")
            .then_some(detail)
    });
    let result = google_results.next()?;
    if google_results.next().is_some() {
        return None;
    }
    let passed = result.split(';').any(|clause| {
        let mut fields = clause.split_whitespace();
        fields.next() == Some("dmarc=pass")
            && fields.any(|field| {
                field
                    .strip_prefix("header.from=")
                    .is_some_and(|value| value.trim_matches('"').eq_ignore_ascii_case(domain))
            })
    });
    passed.then_some(address)
}

fn normalize(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '٠'..='٩' => (b'0' + (character as u32 - '٠' as u32) as u8) as char,
            '۰'..='۹' => (b'0' + (character as u32 - '۰' as u32) as u8) as char,
            '０'..='９' => (b'0' + (character as u32 - '０' as u32) as u8) as char,
            _ => character,
        })
        .collect()
}

pub fn extract(
    message: &Message,
    account_email: &str,
    from: Option<&str>,
    now: i64,
) -> Option<String> {
    if message.date < now - TTL_MS || message.date > now + 15_000 ||
        !message.labels.iter().any(|label| label == "INBOX") ||
        message.labels.iter().any(|label| matches!(label.as_str(), "SPAM" | "TRASH" | "SENT")) ||
        !addrparse(&message.to).ok()?.iter().any(|entry| matches!(
            entry, MailAddr::Single(recipient) if recipient.addr.eq_ignore_ascii_case(account_email)
        ))
    {
        return None;
    }
    let authenticated = message.verified_sender.as_deref()?;
    if from.is_some_and(|wanted| !wanted.eq_ignore_ascii_case(authenticated)) {
        return None;
    }
    let text = normalize(&format!(
        "{}\n{}\n{}",
        message.subject,
        message.snippet,
        message
            .body
            .as_deref()?
            .chars()
            .take(6000)
            .collect::<String>()
    ));
    let mut matches = std::collections::BTreeSet::new();
    for phrase in CONTEXT.find_iter(&text) {
        let after: String = text[phrase.end()..].chars().take(65).collect();
        for code in CODE.find_iter(&after) {
            let prefix = &after[..code.start()];
            if !prefix.contains("://") && !prefix.contains('@') && !prefix.contains('\n') {
                matches.insert(code.as_str().to_owned());
            }
        }
        let before: String = text[..phrase.start()]
            .chars()
            .rev()
            .take(32)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if let Some(code) = CODE.find_iter(&before).last() {
            let suffix = &before[code.end()..];
            if !suffix.contains('\n') && !suffix.contains('@') && suffix.len() < 25 {
                matches.insert(code.as_str().to_owned());
            }
        }
    }
    if matches.len() == 1 {
        matches.pop_first()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> Message {
        Message {
            id: "msg".into(),
            thread_id: "thread".into(),
            date: 500_000,
            labels: vec!["INBOX".into()],
            subject: "رمز التحقق: ٨١٤٩٢٧".into(),
            from: "Example <auth@example.com>".into(),
            to: "me@example.org".into(),
            snippet: String::new(),
            body: Some(String::new()),
            parts: vec![],
            message_id: String::new(),
            references: String::new(),
            verified_sender: Some("auth@example.com".into()),
        }
    }

    #[test]
    fn rejects_other_accounts_senders_stale_and_ambiguous_codes() {
        let mut message = message();
        assert_eq!(
            extract(
                &message,
                "me@example.org",
                Some("auth@example.com"),
                501_000
            )
            .as_deref(),
            Some("814927")
        );
        assert!(extract(&message, "other@example.org", None, 501_000).is_none());
        assert!(extract(
            &message,
            "me@example.org",
            Some("other@example.com"),
            501_000
        )
        .is_none());
        assert!(extract(&message, "me@example.org", None, 900_000).is_none());
        message.body = Some("Verification code: 299501.".into());
        assert!(extract(&message, "me@example.org", None, 501_000).is_none());
    }

    #[test]
    fn requires_unambiguous_aligned_dmarc() {
        let pass = "mx.google.com; dkim=pass; dmarc=pass (p=REJECT) header.from=example.com";
        assert_eq!(
            verified_sender("Example <auth@example.com>", &[pass]).as_deref(),
            Some("auth@example.com")
        );
        assert!(verified_sender("auth@example.net", &[pass]).is_none());
        assert!(verified_sender("auth@example.com", &[pass, pass]).is_none());
        assert!(verified_sender(
            "auth@example.com",
            &["other.example; dmarc=pass header.from=example.com"]
        )
        .is_none());
    }
}
