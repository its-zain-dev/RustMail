use mailparse::{addrparse, MailAddr};
use regex::Regex;
use std::sync::LazyLock;

use crate::store::Message;

pub const TTL_MS: i64 = 5 * 60 * 1000;

static CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)(?:verification (?:code|pin)|security code|login code|sign[ -]?in code|(?:your |the )?(?:canva|openai|chatgpt|notion|discord|github|microsoft) (?:login |verification )?code|temporary code|passcode|one[ -]?time (?:pass(?:word|code)|code)|\botp\b|رمز\s+(?:التحقق|الأمان|الدخول|التأكيد|تسجيل الدخول|الدخول المؤقت)|كود\s+(?:التحقق|الأمان)|code de (?:vérification|sécurité|connexion)|código de (?:verificación|seguridad|acceso)|bestätigungscode|sicherheitscode|認証コード|验证码|驗證碼|認証番号|verificatiecode|código de (?:verificação|segurança)|인증\s*코드)"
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
        fields
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("dmarc=pass"))
            && fields.any(|field| {
                field.split_once('=').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("header.from")
                        && value.trim_matches('"').eq_ignore_ascii_case(domain)
                })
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

pub fn looks_like_code(message: &Message) -> bool {
    CONTEXT.is_match(&message.subject) || CONTEXT.is_match(&message.snippet)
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
    // Keep subject, snippet and body separate, but allow layout line breaks
    // between an OTP label and the digits inside each MIME part.
    let compact = |part: &str| part.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = normalize(&format!(
        "{}\n{}\n{}",
        compact(&message.subject),
        compact(&message.snippet),
        compact(
            &message
                .body
                .as_deref()
                .unwrap_or_default()
                .chars()
                .take(6000)
                .collect::<String>()
        )
    ));
    let mut matches = std::collections::BTreeSet::new();
    for phrase in CONTEXT.find_iter(&text) {
        let after: String = text[phrase.end()..].chars().take(65).collect();
        for code in CODE.find_iter(&after) {
            let prefix = &after[..code.start()];
            if !prefix.contains("://")
                && !prefix.contains('@')
                && !prefix.contains('\n')
                && !prefix.contains('/')
            {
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
            if !suffix.contains('\n')
                && !suffix.contains('@')
                && suffix.chars().count() < 25
                && !before[..code.start()]
                    .split_whitespace()
                    .last()
                    .is_some_and(|v| v.contains("://"))
            {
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

// Both automatic and explicit matches are local. Never send a website, app
// package or custom sender rule in a Gmail search query.
pub struct Destination {
    pub sender: Option<String>,
    pub domains: Vec<String>,
}

impl Destination {
    // Headers are only a prefilter for fetching a candidate. Never authorize a
    // fill from From alone. latest() still requires Gmail authentication results.
    pub fn candidate(&self, message: &Message) -> bool {
        sender(&message.from).is_some_and(|address| self.matches(&address))
    }

    pub fn accepts(&self, message: &Message) -> bool {
        message
            .verified_sender
            .as_deref()
            .is_some_and(|address| self.matches(address))
    }

    fn matches(&self, address: &str) -> bool {
        if let Some(expected) = self.sender.as_deref() {
            return !expected.is_empty() && expected.eq_ignore_ascii_case(address);
        }
        let Some((_, domain)) = address.rsplit_once('@') else {
            return false;
        };
        self.domains
            .iter()
            .any(|d| !d.is_empty() && domain.eq_ignore_ascii_case(d))
    }

    // Prefer the newest delivery from one sender. Never let two simultaneous
    // issuers, a date tie or an expired message decide a login.
    pub fn latest<'a>(
        &self,
        messages: &'a [Message],
        account: &str,
        now: i64,
    ) -> Option<(&'a Message, String)> {
        let mut found: Option<(&Message, String)> = None;
        let mut tied = false;
        for message in messages.iter().filter(|m| self.accepts(m)) {
            let Some(code) = extract(message, account, self.sender.as_deref(), now) else {
                continue;
            };
            if let Some((previous, old_code)) = &found {
                if previous.verified_sender != message.verified_sender {
                    return None;
                }
                if previous.date > message.date {
                    continue;
                }
                if previous.date == message.date {
                    tied |= old_code != &code;
                    continue;
                }
            }
            tied = false;
            found = Some((message, code));
        }
        if tied {
            None
        } else {
            found
        }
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
    fn metadata_can_offer_copy_but_cannot_authorize_an_unverified_sender() {
        let mut m = message();
        m.from = "Canva <no-reply@canva.com>".into();
        m.subject = "Your Canva code is 483920".into();
        m.body = None;
        m.verified_sender = None;
        let dest = Destination {
            sender: None,
            domains: vec!["canva.com".into()],
        };
        assert!(looks_like_code(&m));
        assert!(dest.candidate(&m));
        assert!(dest
            .latest(&[m.clone()], "me@example.org", 501_000)
            .is_none());
        assert!(extract(&m, "me@example.org", None, 501_000).is_none());
        m.verified_sender = verified_sender(
            &m.from,
            &["mx.google.com; dkim=pass;\r\n DMARC=pass (p=reject) header.from=canva.com"],
        );
        assert_eq!(
            extract(&m, "me@example.org", None, 501_000).as_deref(),
            Some("483920")
        );
        m.snippet = "Login code 567891".into();
        assert!(extract(&m, "me@example.org", None, 501_000).is_none());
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

    #[test]
    fn handles_line_breaks_and_brand_codes_without_url_numbers() {
        let mut m = message();
        m.subject.clear();
        for text in [
            "Verification code:\r\n\r\n 485920",
            "485920 is your Canva code",
            "رمز تسجيل الدخول\n٤٨٥٩٢٠",
            "Your one-time password is 485920",
        ] {
            m.body = Some(text.into());
            assert_eq!(
                extract(&m, "me@example.org", None, 501_000).as_deref(),
                Some("485920")
            );
        }
        m.body = Some("Verification code https://example.org/485920".into());
        assert!(extract(&m, "me@example.org", None, 501_000).is_none());
    }

    #[test]
    fn exact_origin_and_optional_pin_never_fall_back() {
        let site = Destination {
            sender: None,
            domains: vec!["example.com".into()],
        };
        let mut m = message();
        assert!(site.accepts(&m));
        for from in [
            "code@notexample.com",
            "code@example.com.attacker.net",
            "code@other.example.com",
        ] {
            m.verified_sender = Some(from.into());
            assert!(!site.accepts(&m));
        }
        m.verified_sender = None;
        assert!(!site.accepts(&m));
        let pin = Destination {
            sender: Some("other@example.com".into()),
            ..site
        };
        assert!(!pin.accepts(&message()));
    }

    #[test]
    fn recent_delivery_wins_only_with_unambiguous_sender_and_recipient() {
        let dest = Destination {
            sender: None,
            domains: vec!["example.com".into()],
        };
        let m = message();
        let mut newer = m.clone();
        newer.date += 100;
        newer.subject = "Login code: 275319".into();
        let lookup =
            |msgs: &[Message]| dest.latest(msgs, "me@example.org", 501_000).map(|(_, c)| c);
        assert_eq!(
            lookup(&[newer.clone(), m.clone()]).as_deref(),
            Some("275319")
        );
        newer.date = m.date;
        assert!(lookup(&[newer.clone(), m.clone()]).is_none());
        newer.date += 100;
        newer.verified_sender = Some("different@example.com".into());
        assert!(lookup(&[m.clone(), newer.clone()]).is_none());
        newer.to = "someone@example.org".into();
        assert!(lookup(&[newer]).is_none());
        let mut spam = m;
        spam.labels.push("SPAM".into());
        assert!(lookup(&[spam]).is_none());
    }
}
