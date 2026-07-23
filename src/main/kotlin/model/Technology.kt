package model

/**
 * Evidence types present in technologies.json.
 *
 * NOTE: the build spec claims only HEADER/COOKIE/BODY appear in the ruleset, but the
 * shipped technologies.json actually contains one ERROR_PAGE entry (go-net-http, matching
 * a Go stdlib "404 page not found" body). Montoya has no distinct "error page" body
 * location — a 404 response body is just a response body — so ERROR_PAGE is matched
 * identically to BODY (see Matcher.kt). It's kept as its own enum value rather than
 * silently remapped at load time so the distinction is visible if the ruleset grows more
 * ERROR_PAGE entries later with different intended semantics.
 */
enum class EvidenceType {
    HEADER, COOKIE, BODY, ERROR_PAGE
}

enum class TechCategory {
    SERVER, LANGUAGE, FRAMEWORK, CLOUD_PLATFORM
}

enum class DetectionState {
    TENTATIVE, CONFIRMED
}

data class Evidence(
    val type: EvidenceType,
    val name: String?,
    val pattern: Regex,
    val weight: Double,
    // A literal substring that MUST appear (case-insensitively) in the text for
    // `pattern` to ever match it -- e.g. "django" for a regex like
    // `Django/(\d+\.\d+)`. Computed once at load time (see
    // RulesetLoader.extractRequiredLiteral) so Matcher can cheaply reject the vast
    // majority of non-matching BODY responses with a String.contains() before ever
    // invoking the regex engine. Null when no such literal could be safely derived
    // (e.g. the pattern contains top-level alternation) -- in that case Matcher
    // always falls back to running the regex directly, so this is purely a
    // performance hint and never changes matching behavior.
    val literalHint: String? = null
)

data class Technology(
    val id: String,
    val name: String,
    val category: TechCategory,
    val impliesLanguage: List<String>,
    val evidence: List<Evidence>
)
