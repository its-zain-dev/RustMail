package dev.rustmail

import java.util.Locale

// These are explicit first-party login hosts, never suffix or brand-name matches.
// A host such as site.example.com.attacker.net cannot claim example.com mail.
internal val canvaHosts = setOf("canva.com", "www.canva.com", "auth.canva.com", "login.canva.com")
private val issuers = buildMap<String, Set<String>> {
    fun service(hosts: List<String>, vararg senders: String) {
        hosts.forEach { put(it, senders.toSet()) }
    }
    service(canvaHosts.toList(),
        "canva.com", "mail.canva.com", "email.canva.com", "send.canva.com", "e.canva.com")
    service(listOf("auth.openai.com", "chatgpt.com", "auth0.openai.com"),
        "openai.com", "tm.openai.com", "tm1.openai.com")
    service(listOf("github.com"), "github.com", "mail.github.com")
    service(listOf("accounts.google.com"), "accounts.google.com", "google.com")
    service(listOf("login.live.com", "login.microsoftonline.com"), "accountprotection.microsoft.com")
}

internal fun issuerDomains(domain: String): Set<String> {
    issuers[domain]?.let { return it }
    // Never reduce an arbitrary subdomain to its parent. For a conventional www
    // host accept the exact bare host too, but never other sibling subdomains.
    val bare = domain.removePrefix("www.")
    return if (bare.contains('.')) setOf(domain, bare) else setOf(domain)
}

internal data class OtpDestination(
    val pkg: String, val cert: String, val domain: String?, val issuers: Set<String>,
    val pin: OtpRule?
) {
    val display: String get() = domain ?: pkg
    fun allows(accountId: String) = pin == null || accountId == pin.account
}

internal fun destination(
    rules: List<OtpRule>, pkg: String, cert: String, domain: String?, scheme: String?,
    verifiedAppLinks: Set<String> = emptySet()
): OtpDestination? {
    if (pkg == CHROME) {
        if (domain == null || scheme != "https" || cert != CHROME_CERT) return null
    } else if (domain != null || scheme != null) return null
    val pins = rules.filter { it.packageName == pkg && it.domain == domain.orEmpty() }
    if (pins.isNotEmpty()) {
        // A manual restriction takes precedence even if it can no longer be used.
        val pin = pins.singleOrNull()?.takeIf { it.signature == cert } ?: return null
        return OtpDestination(pkg, cert, domain, emptySet(), pin)
    }
    val hosts = if (domain != null) setOf(domain) else verifiedAppLinks
    val allowed = hosts.flatMapTo(mutableSetOf(), ::issuerDomains)
    if (allowed.isEmpty() || allowed.size > 64) return null
    return OtpDestination(pkg, cert, domain, allowed, null)
}

private val explicit = setOf("smsotpcode", "emailotpcode", "one-time-code", "onetimecode", "otp")
private val otpName = Regex("""(?:^|[^a-z0-9])(?:otp|(?:two.factor|2fa|mfa|verification|verify|auth|email|login|one.time|one.?time.?password)[ _-]?(?:code|otp)|رمز (?:التحقق|التأكيد|الدخول)|كود التحقق)(?:$|[^a-z0-9])""")
private val unsafeName = Regex("""(?:password|credit.card|cc-csc|cvv|cvc|postal|zip.?code|promo|coupon|discount|voucher|gift.?card|billing|بطاقة|كلمة المرور)""")

internal fun isCodeField(hints: List<String>, names: List<String>, maxLength: Int,
                         canvaNumeric: Boolean = false): Boolean {
    if (maxLength in 1..3) return false // never put a whole code into a single-digit box
    val tokens = hints.flatMap { it.lowercase(Locale.ROOT).split(' ') }
    val label = names.joinToString(" ").lowercase(Locale.ROOT)
    if (tokens.any { it.startsWith("cc-") || unsafeName.containsMatchIn(it) } ||
        unsafeName.containsMatchIn(label)) return false
    if (tokens.any { it in explicit }) return true
    if (names.any { otpName.containsMatchIn(it.lowercase(Locale.ROOT)) }) return true
    return canvaNumeric && tokens.all { it.isBlank() || it == "off" || it == "on" || it == "code" } &&
        (maxLength <= 0 || maxLength == 6) &&
        names.any { it.trim().trimEnd(':').lowercase(Locale.ROOT) in setOf("code", "الرمز", "رمز", "الكود") }
}

internal const val OTP_TTL = 300_000L

// No code values are retained. Reject concurrent or repeated redemption of
// a delivery within this process, even if the same field opens again.
internal class Redemptions {
    private val used = mutableMapOf<Pair<String, String>, Long>()
    @Synchronized fun used(account: String, id: String) = id.isEmpty() || (account to id) in used
    @Synchronized
    fun claim(account: String, id: String, date: Long, now: Long): Boolean {
        if (id.isEmpty() || date !in (now - OTP_TTL)..(now + 15_000L)) return false
        used.entries.removeAll { it.value < now - OTP_TTL }
        val key = account to id
        if (key in used) return false
        used[key] = date
        return true
    }
}

// Only fill a group if every sibling is explicitly identified as a code digit
// or Android supplies the complete ordered set of character-position hints.
internal data class OtpInput(val hints: List<String>, val labels: List<String>, val maxLength: Int,
                             val numeric: Boolean = false) {
    private val positionHint = Regex("(?i)(?:sms|email)OTPCode([1-8])")
    val position = hints.firstNotNullOfOrNull { positionHint.matchEntire(it)?.groupValues?.get(1)?.toInt() }
    fun isCodeFor(target: OtpDestination): Boolean {
        val canva = target.pkg == CHROME && target.cert == CHROME_CERT &&
            target.domain in canvaHosts && (numeric || maxLength == 6)
        return isCodeField(hints, labels, maxLength, canva)
    }
    fun isDigit(index: Int): Boolean {
        if (position != null) return position == index + 1 && maxLength <= 1 &&
            isCodeField(hints + "otp", labels, 0)
        return maxLength == 1 && isCodeField(hints, labels, 0)
    }
}

internal fun isDigitGroup(fields: List<OtpInput>): Boolean =
    fields.size in 4..8 && fields.withIndex().all { (index, field) -> field.isDigit(index) }
