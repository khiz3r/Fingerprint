package engine

import burp.api.montoya.http.message.HttpRequestResponse
import java.util.concurrent.ConcurrentHashMap

/**
 * Max distinct (method, path-without-query) keys retained per host. Bounds memory even
 * against a host with an effectively unlimited number of distinct endpoints (deep/dynamic
 * URL spaces, session-scoped path segments, or a malicious/misbehaving server manufacturing
 * endless distinct paths). Once a host hits this many keys, the least-recently-used one is
 * evicted to make room -- worst case that just means a stale endpoint gets re-scanned and
 * (if it doesn't match anything new) re-added, which costs a little extra CPU, not
 * unbounded memory.
 */
private const val MAX_KEYS_PER_HOST = 20_000

/**
 * In-memory-only host -> Set<dedupeKey> cache (spec section 4). Never persisted — a
 * fresh Burp session re-scans from empty, which is fine since CONFIRMED/TENTATIVE state
 * and detection counts are reloaded from the persisted project data independently
 * (DetectionStore), not derived from this cache.
 *
 * Key is `METHOD path` with the query string stripped entirely (everything from "?"
 * onward is dropped) — NOT a byte-for-byte hash of the request/response. That means
 * repeated hits on the same endpoint are treated as the same request even when the
 * query string differs (cache-busting params, etc.) or the response bytes differ
 * slightly (timestamps, per-request headers) — which is also what the section 6
 * distinctness/CONFIRMED count keys off of, since this same key doubles as that check.
 * So a technology reaches CONFIRMED once 5 genuinely different endpoints have confirmed
 * it, not after 5 hits on the one endpoint (e.g. one JS file loaded on every page).
 */
class DedupeCache {

    /**
     * Per-host LRU key set, capped at MAX_KEYS_PER_HOST. LinkedHashMap in access-order
     * mode (the `true` third constructor arg) plus removeEldestEntry() is the standard
     * JDK idiom for a bounded LRU cache; the boolean value is unused (only key presence
     * matters), a Set-shaped structure that also evicts isn't available directly in the
     * JDK. Not thread-safe on its own -- every access is wrapped in `synchronized(this)`
     * by the caller below.
     */
    private class BoundedKeySet : LinkedHashMap<String, Boolean>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>?): Boolean {
            return size > MAX_KEYS_PER_HOST
        }
    }

    private val seenByHost = ConcurrentHashMap<String, BoundedKeySet>()

    /**
     * Returns true if this (method, path-without-query) was already seen for this host
     * (i.e. it should be skipped / not counted again). If not seen before, records it
     * and returns false. If the request can't be read at all, fails open (treated as
     * not-seen, so the response still gets processed normally) rather than silently
     * dropping traffic.
     */
    fun checkAndRecord(host: String, requestResponse: HttpRequestResponse): Boolean {
        val key = dedupeKey(requestResponse) ?: return false
        val hostSet = seenByHost.computeIfAbsent(host) { BoundedKeySet() }
        synchronized(hostSet) {
            val wasNew = hostSet.put(key, true) == null
            return !wasNew
        }
    }

    fun clear() {
        seenByHost.clear()
    }

    fun clearHost(host: String) {
        seenByHost.remove(host)
    }

    private fun dedupeKey(requestResponse: HttpRequestResponse): String? {
        val request = requestResponse.request() ?: return null
        return try {
            // pathWithoutQuery() already strips everything from "?" onward for us
            // (same accessor HostTreeModel uses to label request rows), so no manual
            // substring/query-stripping logic is needed here.
            "${request.method()} ${request.pathWithoutQuery()}"
        } catch (e: Exception) {
            null
        }
    }
}
