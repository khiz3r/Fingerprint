package engine

import burp.api.montoya.http.message.HttpRequestResponse
import model.Detection
import model.Evidence
import model.EvidenceType
import model.Technology

/**
 * Runs one technology's evidence rules against one response (spec section 5). Caller
 * (Extension.kt) is responsible for only invoking this for technologies not yet
 * CONFIRMED for the host (section 6), and only after ScanFilter + DedupeCache have
 * already let the response through.
 */
object Matcher {

    // First N bytes of the body checked for BODY/ERROR_PAGE evidence — applies uniformly
    // to everything that reaches this stage, including large webpack/JS bundle chunk
    // files (which are legitimate SCRIPT-mime text and can carry framework fingerprints
    // in bundled error-handling code, so they're capped rather than excluded outright).
    private const val BODY_CHECK_CAP_BYTES = 200 * 1024

    /**
     * Returns a Detection if any evidence rule for this technology matches this
     * response, or null if none match. Only the first matching evidence rule is used
     * (one Detection per technology per response is all section 6 needs — it counts
     * distinct responses, not distinct evidence hits within a response).
     */
    fun match(technology: Technology, host: String, requestResponse: HttpRequestResponse): Detection? {
        for (evidence in technology.evidence) {
            val result: MatchResult = try {
                when (evidence.type) {
                    EvidenceType.HEADER -> matchHeader(requestResponse, evidence) ?: continue
                    EvidenceType.COOKIE -> matchCookie(requestResponse, evidence) ?: continue
                    EvidenceType.BODY, EvidenceType.ERROR_PAGE -> matchBody(requestResponse, evidence) ?: continue
                }
            } catch (t: Throwable) {
                // A malformed/truncated response can make Burp's own ByteArray
                // operations (subArray, indexOf, ...) throw even when our own bounds
                // checks looked safe on paper -- e.g. a streaming/long-polling endpoint
                // whose connection was cut mid-body, where the reported body length()
                // doesn't match what was actually received. Without this catch, that
                // exception propagated out of match() entirely, which aborted the
                // caller's for-loop over ALL technologies (Extension.
                // processInScopeResponse) partway through -- silently skipping every
                // technology after this one for this response, with no retry (dedupe
                // already marked the response as seen before the loop ran). Treat it as
                // "this evidence rule can't be evaluated for this response" instead:
                // skip just this rule and keep checking the rest.
                continue
            }

            return Detection(
                host = host,
                techId = technology.id,
                requestResponse = requestResponse,
                matchedEvidence = evidence,
                matchStart = result.start,
                matchEnd = result.end
            )
        }

        return null
    }

    private data class MatchResult(val start: Int, val end: Int)

    private fun matchHeader(requestResponse: HttpRequestResponse, evidence: Evidence): MatchResult? {
        val response = requestResponse.response() ?: return null
        val evidenceName = evidence.name ?: return null

        val headers = response.headers()
        val lineRanges = headerLineRanges(response)

        // Check EVERY header matching this name (not just the first) so evidence on a
        // repeated header isn't missed, and restrict the raw-response search for each
        // one to that specific header's own line range — never the whole response —
        // so an earlier header that happens to contain the same substring (e.g. a
        // "Via: 1.1 nginx-proxy" header ahead of the real "Server: nginx" evidence
        // header) can't steal the marker.
        for (i in headers.indices) {
            val header = headers[i]
            if (!header.name().equals(evidenceName, ignoreCase = true)) continue

            val found = evidence.pattern.find(header.value()) ?: continue
            val range = lineRanges.getOrNull(i) ?: continue
            val result = locateInRawResponse(requestResponse, found.value, fromIndex = range.first, toIndex = range.last + 1)
            if (result != null) return result
        }
        return null
    }

    private fun matchCookie(requestResponse: HttpRequestResponse, evidence: Evidence): MatchResult? {
        val response = requestResponse.response() ?: return null

        val headers = response.headers()
        val lineRanges = headerLineRanges(response)
        // Set-Cookie headers, in raw appearance order — response.cookies() is assumed to
        // parse one Cookie per Set-Cookie header in that same order, so pairing them by
        // position gives each Cookie its own header's exact byte range.
        val setCookieHeaderIndices = headers.indices.filter { headers[it].name().equals("Set-Cookie", ignoreCase = true) }

        val allCookies = response.cookies()
        val candidateCookies = allCookies.withIndex().filter { (_, cookie) ->
            evidence.name == null || cookie.name().equals(evidence.name, ignoreCase = true)
        }

        for ((cookieIndex, cookie) in candidateCookies) {
            val found = evidence.pattern.find(cookie.value()) ?: continue
            val headerIndex = setCookieHeaderIndices.getOrNull(cookieIndex) ?: continue
            val range = lineRanges.getOrNull(headerIndex) ?: continue
            val result = locateInRawResponse(requestResponse, found.value, fromIndex = range.first, toIndex = range.last + 1)
            if (result != null) return result
        }
        return null
    }

    private fun matchBody(requestResponse: HttpRequestResponse, evidence: Evidence): MatchResult? {
        val response = requestResponse.response() ?: return null
        val bodyBytes = response.body()
        val bodyLen = bodyBytes.length()

        // Guard: an empty body has nothing to match, and subArray(0, 0) throws on some
        // Burp builds (the IndexOutOfBoundsException seen in the error log originates
        // here when the body length is 0 or the cap coincidentally equals 0).
        if (bodyLen <= 0) return null

        val capLength = minOf(bodyLen, BODY_CHECK_CAP_BYTES)
        val cappedBodyText = bodyBytes.subArray(0, capLength).toString()

        // Fast pre-check: if the evidence rule has a required literal substring,
        // verify it's present (case-insensitively) before ever invoking the regex
        // engine. For large bodies (JS bundles etc.) this eliminates the regex
        // overhead for the vast majority of non-matching technologies with a single
        // String.contains() call, which is ~10-50x cheaper than Regex.find() on
        // 200KB of text. The hint is conservative (see RulesetLoader.extractRequiredLiteral):
        // it is only set when the literal is unconditionally required by the pattern,
        // so a contains() miss here is a genuine non-match, not a false negative.
        if (evidence.literalHint != null && !cappedBodyText.contains(evidence.literalHint, ignoreCase = true)) {
            return null
        }

        val found = evidence.pattern.find(cappedBodyText) ?: return null

        val raw = response.toByteArray()
        val rawLen = raw.length()
        val bodyOffset = response.bodyOffset()

        // Guard: a truncated/malformed response can report a bodyOffset that is
        // negative or beyond what was actually received. Either case makes
        // locateInRawResponse call raw.indexOf(..., fromIndex=bodyOffset, toIndex=rawLen)
        // with an invalid range, which causes Burp's own indexOf/subArray to throw
        // another IndexOutOfBoundsException. Treat as "can't locate evidence" instead.
        if (bodyOffset < 0 || bodyOffset > rawLen) return null

        return locateInRawResponse(requestResponse, found.value, fromIndex = bodyOffset, toIndex = rawLen)
    }

    /**
     * Computes the exact [start, end) byte range of every header line (in
     * response.headers() order, which matches raw appearance order) within the raw
     * response bytes, by walking CRLF boundaries sequentially from the end of the
     * status line. Returned list is index-aligned with response.headers() — element i
     * is header i's own line range. A short/missing entry (malformed or folded header
     * we didn't anticipate) just means that header's rules are skipped (same fail-soft
     * behavior as the rest of the matcher), not a crash.
     */
    private fun headerLineRanges(response: burp.api.montoya.http.message.responses.HttpResponse): List<IntRange> {
        val raw = response.toByteArray()
        val bodyOffset = response.bodyOffset()
        val ranges = mutableListOf<IntRange>()

        val statusLine = findLineBreak(raw, 0, bodyOffset) ?: return emptyList()

        var cursor = statusLine.second
        val headerCount = response.headers().size
        repeat(headerCount) {
            val line = findLineBreak(raw, cursor, bodyOffset) ?: return ranges
            ranges.add(cursor until line.first)
            cursor = line.second
        }
        return ranges
    }

    /**
     * Locates the next line break at or after [from] (bounded by [to]), accepting either
     * a CRLF or a bare LF terminator. Responses reconstructed by Burp behind an
     * HTTP/2-terminating CDN (Fastly/Varnish and similar) frequently come through with
     * bare "\n" line endings rather than "\r\n" -- searching for "\r\n" alone made
     * headerLineRanges() return an empty list for such responses (statusLineEnd < 0),
     * which silently dropped every HEADER/COOKIE evidence marker while leaving BODY
     * evidence (which doesn't depend on this scan) unaffected.
     *
     * Returns (contentEnd, nextCursor): contentEnd is the offset just past the line's
     * content, excluding whichever line-break bytes were found; nextCursor is the offset
     * right after those bytes, ready to scan the next line. Null if no "\n" is found.
     */
    private fun findLineBreak(raw: burp.api.montoya.core.ByteArray, from: Int, to: Int): Pair<Int, Int>? {
        val lf = raw.indexOf("\n", false, from, to)
        if (lf < 0) return null
        val hasCr = lf > from && raw.getByte(lf - 1) == '\r'.code.toByte()
        val contentEnd = if (hasCr) lf - 1 else lf
        return contentEnd to (lf + 1)
    }

    /**
     * Finds the exact byte offset of matchedText within the raw response bytes, bounded
     * to [fromIndex, toIndex) — a specific header/cookie line's range for HEADER/COOKIE
     * evidence, or [bodyOffset, end-of-response) for BODY/ERROR_PAGE evidence — so a
     * match can never resolve to an identical-looking string in an unrelated part of the
     * response (an earlier header, or the header block from a body match). Uses
     * ByteArray.indexOf, which operates on raw bytes directly, so this is exact even when
     * the body contains multi-byte characters before the match (unlike computing an
     * offset from a decoded-String character index). matchEnd is likewise measured by
     * re-encoding the matched text through Burp's own String->ByteArray conversion (see
     * below), not assumed to be UTF-8.
     *
     * Returns null if the matched text can't be located in that bound (should be rare —
     * only possible if decoding the header value/body text back into raw bytes doesn't
     * round-trip, e.g. an unusual charset). Caller treats null as "no detection" for this
     * rule.
     */
    private fun locateInRawResponse(requestResponse: HttpRequestResponse, matchedText: String, fromIndex: Int, toIndex: Int): MatchResult? {
        val response = requestResponse.response() ?: return null
        val raw = response.toByteArray()
        val start = raw.indexOf(matchedText, false, fromIndex, toIndex)
        if (start < 0) return null

        // Bug fix: matchEnd was previously computed as
        // `start + matchedText.toByteArray(Charsets.UTF_8).size`, but `raw` is Burp's
        // own ByteArray, whose indexOf/toString round-trip through Burp's *own*
        // configured response encoding (frequently ISO-8859-1/Latin-1, not UTF-8 --
        // see ByteArray's javadoc: it works "in a way that is similar to ...
        // String.indexOf(String)"). For any matchedText containing a non-ASCII
        // character, UTF-8 and Burp's own encoding disagree on byte length, so `end`
        // landed in the wrong place -- splitting a multi-byte character or drifting
        // into unrelated bytes, which silently produced a wrong/garbage marker (or an
        // out-of-range one) instead of a correctly highlighted match.
        //
        // Fix: re-encode matchedText using Burp's own String->ByteArray conversion
        // (ByteArray.byteArray(String), same encoding ByteArray.indexOf(String, ...)
        // used to find `start` in the first place) so the byte length is measured in
        // the same encoding as the raw response bytes it's being located in.
        val matchedByteLength = burp.api.montoya.core.ByteArray.byteArray(matchedText).length()
        val end = start + matchedByteLength

        // Defensive: never return a range that runs off the end of the response --
        // an out-of-bounds Marker.marker(start, end) can throw when the response is
        // later displayed (see DetectionViewerPanel.show()), which would otherwise
        // silently kill that repaint on the EDT with no visible error.
        if (end > raw.length()) return null

        return MatchResult(start, end)
    }
}