package engine

import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.responses.HttpResponse

/**
 * Cheapest-first pre-scan checklist (spec section 3). Everything here is a fast reject —
 * no regex, no hashing — so obviously-irrelevant traffic never reaches dedupe (section 4)
 * or matching (section 5).
 */
object ScanFilter {

    // Binary / non-text mime types we never scan, checked against BOTH statedMimeType()
    // and inferredMimeType() since a server can lie about Content-Type and Burp's
    // inferred value catches e.g. an image served as text/plain. IMAGE_SVG_XML is
    // deliberately NOT in this set — it's XML text and can carry real evidence (inline
    // scripts, comments).
    private val SKIP_MIME_TYPES = setOf(
        MimeType.IMAGE_UNKNOWN,
        MimeType.IMAGE_JPEG,
        MimeType.IMAGE_GIF,
        MimeType.IMAGE_PNG,
        MimeType.IMAGE_BMP,
        MimeType.IMAGE_TIFF,
        MimeType.SOUND,
        MimeType.VIDEO,
        MimeType.APPLICATION_FLASH,
        MimeType.FONT_WOFF,
        MimeType.FONT_WOFF2,
        MimeType.LEGACY_SER_AMF
    )

    // Mime types we always scan in full (subject to the body size cap applied uniformly
    // in Matcher for BODY/ERROR_PAGE evidence) — this is exactly where backend evidence
    // lives: stack traces in JSON error bodies, framework comments in HTML, and large
    // webpack/JS bundle chunk files served as SCRIPT.
    private val ALWAYS_SCAN_MIME_TYPES = setOf(
        MimeType.SCRIPT,
        MimeType.JSON,
        MimeType.CSS,
        MimeType.HTML,
        MimeType.XML,
        MimeType.IMAGE_SVG_XML,
        MimeType.PLAIN_TEXT,
        MimeType.YAML,
        MimeType.SSE
    )

    private const val APPLICATION_UNKNOWN_SIZE_THRESHOLD_BYTES = 256 * 1024

    // Headers that alone don't make a 204/304-style response worth scanning; if a
    // response has an empty body and every header it carries is in this boilerplate
    // set, it's a cheap early-exit. This is a performance heuristic, not a correctness
    // requirement — worst case we scan a couple of extra trivial responses.
    private val BOILERPLATE_HEADER_NAMES = setOf(
        "date", "server", "connection", "content-length", "content-type",
        "cache-control", "vary", "keep-alive", "expires", "pragma"
    )

    /**
     * Returns true if this response should be skipped entirely (never reaches dedupe or
     * matching).
     */
    fun shouldSkip(response: HttpResponse): Boolean {
        val stated = response.statedMimeType()
        val inferred = response.inferredMimeType()

        if (stated in SKIP_MIME_TYPES || inferred in SKIP_MIME_TYPES) {
            return true
        }

        val isApplicationUnknown = stated == MimeType.APPLICATION_UNKNOWN || inferred == MimeType.APPLICATION_UNKNOWN
        if (isApplicationUnknown && response.body().length() > APPLICATION_UNKNOWN_SIZE_THRESHOLD_BYTES) {
            return true
        }

        if (response.body().length() == 0) {
            val headers = response.headers()
            val hasInterestingHeader = headers.any { it.name().lowercase() !in BOILERPLATE_HEADER_NAMES }
            if (!hasInterestingHeader) {
                return true
            }
        }

        return false
    }
}
