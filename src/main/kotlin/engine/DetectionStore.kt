package engine

import burp.api.montoya.MontoyaApi
import burp.api.montoya.persistence.PersistedList
import burp.api.montoya.persistence.PersistedObject
import model.Detection
import model.DetectionState
import model.Evidence
import model.EvidenceType
import model.Technology
import java.util.concurrent.ConcurrentHashMap

/**
 * Hard ceiling on how many Detections (i.e. full request/response pairs) the store will
 * hold in memory across ALL hosts and technologies combined. settingsStore.confirmedThreshold
 * only bounds one (host, techId) pair -- with 294 shipped technologies and no bound on host
 * count, that pair-level cap alone does not bound total memory use on a large scope. This
 * is a backstop: once the global count exceeds this, the oldest retained detections are
 * evicted first (see insertionOrder / enforceGlobalCap()), regardless of which host or
 * technology they belong to.
 */
const val MAX_TOTAL_DETECTIONS = 5_000

/**
 * One (host, technology) pair's accumulated state. Holds at most
 * settingsStore.confirmedThreshold Detections — once state flips to CONFIRMED, the caller
 * (Extension.kt's dispatch loop) stops calling Matcher for this pair entirely, so that
 * count is a natural ceiling, not a truncation of a longer list. The threshold is a live
 * user preference (see SettingsStore), not a fixed constant, so this ceiling can move up
 * or down across the lifetime of the entry -- see DetectionStore.reconcileWithThreshold().
 */
class TechEntry(val technology: Technology) {
    @Volatile
    var state: DetectionState = DetectionState.TENTATIVE

    // CopyOnWriteArrayList: writes are rare (capped at settingsStore.confirmedThreshold
    // total, per entry) but reads happen constantly from the Swing EDT while worker
    // threads may still be writing — this avoids ConcurrentModificationException without
    // a lock on every UI repaint.
    val detections: MutableList<Detection> = java.util.concurrent.CopyOnWriteArrayList()
}

/**
 * host -> techId -> TechEntry, backed by Montoya's project-scoped persistence
 * (spec section 7). Thread-safe: HttpHandler callbacks may arrive from multiple
 * Burp worker threads even though we additionally hop onto our own executor.
 */
class DetectionStore(private val api: MontoyaApi, private val settingsStore: SettingsStore) {

    // LinkedHashMap preserves "first seen" host order for the UI tree, guarded by the
    // per-host lock objects below rather than a single global lock, so unrelated hosts
    // don't contend with each other on the hot path.
    private val hostOrder = java.util.Collections.synchronizedList(mutableListOf<String>())
    private val hostMaps = ConcurrentHashMap<String, ConcurrentHashMap<String, TechEntry>>()
    private val hostLocks = ConcurrentHashMap<String, Any>()

    // Guards against clearAll() racing with an in-flight recordWithTechnology() write:
    // every write takes the read lock (so unrelated hosts' writes still don't contend
    // with each other — that's what the per-host hostLocks are for), while clearAll()
    // takes the write lock, which blocks until every in-flight write has finished and
    // prevents new ones from starting until the wipe itself is done. Without this, a
    // write that was already past the isConfirmed/CONFIRMED check but hadn't yet reached
    // persistEntry() could complete after clearAll() wiped everything, silently
    // resurrecting one entry right after "Clear results".
    private val globalLock = java.util.concurrent.locks.ReentrantReadWriteLock()

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<() -> Unit>()

    // ---- Global memory bookkeeping (fixes: unbounded retention + O(n) size recompute) ----
    //
    // insertionOrder is a best-effort oldest-first FIFO of every Detection currently
    // retained anywhere in the store, used only to pick eviction victims once
    // MAX_TOTAL_DETECTIONS is exceeded. It does not need to be perfectly linearizable
    // with concurrent inserts across different hosts -- it only needs to converge on
    // "roughly oldest first" well enough to keep memory bounded, which a
    // ConcurrentLinkedDeque achieves without adding a second global lock on the hot
    // insert path (recordWithTechnology already holds the read side of globalLock plus a
    // per-host lock).
    private val insertionOrder = java.util.concurrent.ConcurrentLinkedDeque<Detection>()
    private val totalDetections = java.util.concurrent.atomic.AtomicInteger(0)

    // Running estimate of retained request/response bytes, maintained incrementally on
    // insert/evict/clear so the toolbar's "Project data" label (estimatedMemoryBytes())
    // is O(1) instead of re-walking and re-serialising every stored detection on every
    // UI refresh.
    private val totalBytesEstimate = java.util.concurrent.atomic.AtomicLong(0)

    fun addChangeListener(listener: () -> Unit) {
        listeners.add(listener)
    }

    private fun notifyListeners() {
        listeners.forEach { it() }
    }

    fun isConfirmed(host: String, techId: String): Boolean {
        return hostMaps[host]?.get(techId)?.state == DetectionState.CONFIRMED
    }

    /**
     * O(1) running estimate (in bytes) of how much of the persisted project file this
     * extension's data accounts for, maintained incrementally as detections are added,
     * evicted, or cleared -- see totalBytesEstimate.
     */
    fun estimatedMemoryBytes(): Long = totalBytesEstimate.get()

    private fun detectionByteSize(detection: Detection): Long {
        val rr = detection.requestResponse
        var size = 0L
        size += rr.request()?.toByteArray()?.length()?.toLong() ?: 0L
        size += rr.response()?.toByteArray()?.length()?.toLong() ?: 0L
        size += detectionMetadataByteSize(detection)
        return size
    }

    /**
     * Best-effort size of the small per-detection metadata persistEntry() writes
     * alongside the request/response ("tech:$techId:det:$index:*" keys): the evidence
     * type/name strings and the two match-offset ints. Cheap to compute -- just reading
     * .length on strings the Detection already holds, no new allocation -- so folding it
     * into the same running AtomicLong as detectionByteSize() adds no measurable RAM or
     * CPU overhead over what was already being tracked. Dominant cost is still the
     * request/response bytes above; this just stops silently dropping the rest.
     *
     * Does NOT include the once-per-(host,techId) entry fields (state/name/category
     * strings) written by the same persistEntry() call -- those are overwritten in place
     * rather than growing with detection count, and are negligible next to thousands of
     * detections, so they're left out to keep this tied 1:1 to insert/evict of a single
     * Detection rather than needing a separate per-entry bucket.
     */
    private fun detectionMetadataByteSize(detection: Detection): Long {
        var size = 0L
        size += detection.matchedEvidence.type.name.length.toLong()
        size += (detection.matchedEvidence.name?.length ?: 0).toLong()
        size += 8L // matchStart + matchEnd, two ints
        return size
    }

    /**
     * Records a new detection for (host, techId), creating the entry (and attaching the
     * Technology object for display purposes) on first sight. No-op if already
     * CONFIRMED. Persists the updated entry immediately. Returns true if this call is
     * what flipped the pair to CONFIRMED (useful for logging), false otherwise.
     */
    fun recordWithTechnology(detection: Detection, technology: Technology): Boolean {
        globalLock.readLock().lock()
        var justConfirmed = false
        try {
            val lock = hostLocks.computeIfAbsent(detection.host) { Any() }

            synchronized(lock) {
                val techMap = hostMaps.computeIfAbsent(detection.host) {
                    hostOrder.add(detection.host)
                    ConcurrentHashMap()
                }
                val entry = techMap.getOrPut(detection.techId) { TechEntry(technology) }

                if (entry.state == DetectionState.CONFIRMED) return false
                if (entry.detections.size >= settingsStore.confirmedThreshold) return false

                // Deduplicate by (method, path-without-query) against already-stored
                // detections. DedupeCache handles this within a single Burp session, but
                // it is in-memory only and starts empty on every restart. DetectionStore
                // IS persisted, so after a restart rehydrate() restores old detections
                // while DedupeCache is blank — the same URL then passes DedupeCache's
                // check again and gets appended a second time, producing the duplicate
                // "POST /services/klaviyo-graph × 5" rows seen in the tree.
                // Checking here, inside the per-host lock, closes that gap permanently:
                // a URL already in entry.detections is rejected regardless of whether
                // this is a fresh session or a restarted one.
                val incomingKey = detectionUrlKey(detection)
                if (incomingKey != null && entry.detections.any { detectionUrlKey(it) == incomingKey }) {
                    return false
                }

                // Offload the retained copy's request/response bytes off the Java heap
                // (e.g. to a temp file) rather than keeping the live in-memory object
                // referenced indefinitely. Matching itself already happened against the
                // live object before we got here, so this only affects what we hang onto
                // afterwards. Falls back to the in-memory object if the copy fails, so a
                // transient I/O error degrades to "kept in memory" (the old behavior)
                // rather than losing the detection entirely.
                val storedRequestResponse = try {
                    detection.requestResponse.copyToTempFile()
                } catch (t: Throwable) {
                    api.logging().logToError(
                        "Fingerprint: failed to offload request/response to temp file for " +
                            "${detection.host}/${detection.techId}: ${t.message} — retaining in-memory copy"
                    )
                    detection.requestResponse
                }
                val storedDetection = detection.copy(requestResponse = storedRequestResponse)

                entry.detections.add(storedDetection)
                if (entry.detections.size >= settingsStore.confirmedThreshold) {
                    entry.state = DetectionState.CONFIRMED
                    justConfirmed = true
                }

                insertionOrder.addLast(storedDetection)
                totalDetections.incrementAndGet()
                totalBytesEstimate.addAndGet(detectionByteSize(storedDetection))

                persistEntry(detection.host, detection.techId, entry)
            }
        } finally {
            globalLock.readLock().unlock()
        }

        enforceGlobalCap()
        notifyListeners()
        return justConfirmed
    }

    /**
     * Evicts the oldest retained detections (regardless of host/technology) until the
     * store is back at or under MAX_TOTAL_DETECTIONS. This is the backstop for the
     * per-(host,tech) cap not bounding the store as a whole -- see MAX_TOTAL_DETECTIONS
     * doc comment. Best-effort: if a victim was concurrently removed by clearAll() or
     * already evicted, it's simply skipped.
     */
    private fun enforceGlobalCap() {
        while (totalDetections.get() > MAX_TOTAL_DETECTIONS) {
            val victim = insertionOrder.pollFirst() ?: break

            val lock = hostLocks[victim.host] ?: continue
            synchronized(lock) {
                val techMap = hostMaps[victim.host] ?: return@synchronized
                val entry = techMap[victim.techId] ?: return@synchronized

                if (entry.detections.remove(victim)) {
                    totalDetections.decrementAndGet()
                    totalBytesEstimate.addAndGet(-detectionByteSize(victim))

                    // A pair that was CONFIRMED can drop back below the threshold once
                    // an eviction removes one of its detections. That's an intentional
                    // trade-off (favors bounded memory over never "un-confirming" a
                    // technology) -- Extension.kt will simply resume matching this pair
                    // on future responses, same as any other TENTATIVE pair.
                    if (entry.detections.size < settingsStore.confirmedThreshold) {
                        entry.state = DetectionState.TENTATIVE
                    }

                    persistEntry(victim.host, victim.techId, entry)
                }
            }
        }
    }

    /**
     * Stable dedup key for a detection: "METHOD path-without-query", matching the key
     * DedupeCache uses for in-session dedup. Null if the request can't be read (treated
     * as "unknown" — not deduped, so we fail open rather than silently dropping a valid
     * new URL).
     */
    private fun detectionUrlKey(detection: Detection): String? {
        return try {
            val req = detection.requestResponse.request() ?: return null
            "${req.method()} ${req.pathWithoutQuery()}"
        } catch (e: Exception) {
            null
        }
    }

    /** Immutable snapshot for the UI thread: host (in first-seen order) -> techId -> TechEntry. */
    fun snapshot(): LinkedHashMap<String, Map<String, TechEntry>> {
        val result = LinkedHashMap<String, Map<String, TechEntry>>()
        val hostsCopy = synchronized(hostOrder) { hostOrder.toList() }
        for (host in hostsCopy) {
            val techMap = hostMaps[host] ?: continue
            result[host] = HashMap(techMap)
        }
        return result
    }

    fun clearAll() {
        globalLock.writeLock().lock()
        try {
            hostOrder.clear()
            hostMaps.clear()
            // Also trims the per-host lock objects themselves, which previously grew
            // unbounded across every host ever seen and were never reclaimed even by
            // Clear results.
            hostLocks.clear()
            insertionOrder.clear()
            totalDetections.set(0)
            totalBytesEstimate.set(0)
            val root = api.persistence().extensionData()
            for (hostKey in root.childObjectKeys().toList()) {
                root.deleteChildObject(hostKey)
            }
        } finally {
            globalLock.writeLock().unlock()
        }
        notifyListeners()
    }

    /**
     * Re-evaluates every entry's CONFIRMED/TENTATIVE state against the current
     * settingsStore.confirmedThreshold. Wired as a SettingsStore change listener (see
     * Extension.kt) so moving the "Confirm after" setting takes effect immediately on
     * already-scanned hosts, not just on future ones -- and called once after
     * rehydrate() in case the project was last scanned under a different threshold.
     *
     * - Raising the threshold drops entries with too few stored detections back to
     *   TENTATIVE, so Extension.kt resumes calling Matcher for that (host, techId) pair
     *   on future responses -- same mechanism the eviction path above already uses.
     * - Lowering the threshold flips already-sufficient entries straight to CONFIRMED
     *   without waiting for another response to arrive.
     */
    fun reconcileWithThreshold() {
        globalLock.readLock().lock()
        try {
            for (host in hostMaps.keys.toList()) {
                val lock = hostLocks[host] ?: continue
                synchronized(lock) {
                    val techMap = hostMaps[host] ?: return@synchronized
                    for ((techId, entry) in techMap) {
                        val shouldBeConfirmed = entry.detections.size >= settingsStore.confirmedThreshold
                        val newState = if (shouldBeConfirmed) DetectionState.CONFIRMED else DetectionState.TENTATIVE
                        if (entry.state != newState) {
                            entry.state = newState
                            persistEntry(host, techId, entry)
                        }
                    }
                }
            }
        } finally {
            globalLock.readLock().unlock()
        }
        notifyListeners()
    }

    // ---- Persistence (spec section 7) ----

    private fun persistEntry(host: String, techId: String, entry: TechEntry) {
        val root = api.persistence().extensionData()
        val hostObj = root.getChildObject(host) ?: PersistedObject.persistedObject().also {
            root.setChildObject(host, it)
        }

        // Snapshot the CopyOnWriteArrayList once so both loops below see a consistent
        // view and we only pay the copy cost once per persistEntry call.
        val detections = entry.detections.toList()

        val rrList = PersistedList.persistedHttpRequestResponseList()
        detections.forEach { rrList.add(it.requestResponse) }
        hostObj.setHttpRequestResponseList("tech:$techId", rrList)

        hostObj.setString("tech:$techId:state", entry.state.name)
        // NOTE: "tech:$techId:count" was previously persisted here but is never read
        // back by rehydrate() — the count is derived from the rrList size on reload.
        // It is intentionally omitted to avoid storing redundant data.
        hostObj.setString("tech:$techId:name", entry.technology.name)
        hostObj.setString("tech:$techId:category", entry.technology.category.name)

        // Flatten the matched-evidence/offset metadata for each detection.
        // (Montoya doesn't persist arbitrary structs; we flatten to scalar keys.)
        detections.forEachIndexed { index, detection ->
            val prefix = "tech:$techId:det:$index"
            hostObj.setString("$prefix:evidenceType", detection.matchedEvidence.type.name)
            hostObj.setString("$prefix:evidenceName", detection.matchedEvidence.name ?: "")
            hostObj.setInteger("$prefix:matchStart", detection.matchStart)
            hostObj.setInteger("$prefix:matchEnd", detection.matchEnd)
        }
    }

    /**
     * Rehydrates the in-memory model from persisted project data on extension load, so
     * results survive a Burp restart on the same project. Must be called with the fully
     * loaded ruleset (technologies keyed by id) so TechEntry can reattach display
     * metadata (name/category) to a real Technology object where possible.
     */
    fun rehydrate(technologiesById: Map<String, Technology>) {
        val root = api.persistence().extensionData()

        for (host in root.childObjectKeys()) {
            val hostObj = root.getChildObject(host) ?: continue
            hostOrder.add(host)
            val techMap = ConcurrentHashMap<String, TechEntry>()

            // Every "tech:<id>:state" key marks a technology entry for this host.
            val techIds = hostObj.stringKeys()
                .filter { it.startsWith("tech:") && it.endsWith(":state") }
                .map { it.removePrefix("tech:").removeSuffix(":state") }

            for (techId in techIds) {
                // Technology was removed from the ruleset since this project was last
                // scanned. Skip loading it into memory, AND delete its persisted keys
                // so the project file doesn't accumulate orphan data across ruleset
                // updates indefinitely.
                if (!technologiesById.containsKey(techId)) {
                    val prefix = "tech:$techId"
                    hostObj.stringKeys()
                        .filter { it.startsWith(prefix) }
                        .forEach { hostObj.deleteString(it) }
                    hostObj.deleteHttpRequestResponseList("tech:$techId")
                    api.logging().logToOutput("Fingerprint: pruned orphan technology '$techId' from persisted data for host '$host'")
                    continue
                }
                val technology = technologiesById[techId]!!
                val entry = TechEntry(technology)

                // getString() returns String? — an explicit null check is clearer and
                // avoids relying on NPE being caught by the Exception handler below.
                val stateStr = hostObj.getString("tech:$techId:state")
                entry.state = if (stateStr != null) {
                    try {
                        DetectionState.valueOf(stateStr)
                    } catch (e: IllegalArgumentException) {
                        api.logging().logToError("Fingerprint: unrecognised state '$stateStr' for $host/$techId — treating as TENTATIVE")
                        DetectionState.TENTATIVE
                    }
                } else {
                    DetectionState.TENTATIVE
                }

                val rrList = hostObj.getHttpRequestResponseList("tech:$techId") ?: PersistedList.persistedHttpRequestResponseList()

                for ((index, requestResponse) in rrList.withIndex()) {
                    val prefix = "tech:$techId:det:$index"
                    val evidenceTypeStr = hostObj.getString("$prefix:evidenceType") ?: continue
                    val evidenceType = try {
                        EvidenceType.valueOf(evidenceTypeStr)
                    } catch (e: Exception) {
                        continue
                    }
                    val evidenceName = hostObj.getString("$prefix:evidenceName")?.takeIf { it.isNotEmpty() }
                    val matchStart = hostObj.getInteger("$prefix:matchStart") ?: -1
                    val matchEnd = hostObj.getInteger("$prefix:matchEnd") ?: -1

                    // Reconstruct a placeholder Evidence for display; the original
                    // pattern/weight aren't needed post-hoc (matching already happened),
                    // so a best-effort match-all pattern is used here purely so the
                    // Evidence type is non-null for the UI.
                    val evidence = Evidence(evidenceType, evidenceName, Regex(".*"), 0.0)
                    val rehydratedDetection = Detection(
                        host = host,
                        techId = techId,
                        requestResponse = requestResponse,
                        matchedEvidence = evidence,
                        matchStart = matchStart,
                        matchEnd = matchEnd
                    )
                    entry.detections.add(rehydratedDetection)

                    // Rehydrated detections are already disk-backed by Montoya's own
                    // persisted-project storage (that's what rrList came from), so there
                    // is no live in-memory object to offload here -- just fold them into
                    // the same global bookkeeping used by recordWithTechnology() so the
                    // MAX_TOTAL_DETECTIONS cap and the "Project data" size label both
                    // account for data restored from a previous session, not just new
                    // detections made in this one.
                    insertionOrder.addLast(rehydratedDetection)
                    totalDetections.incrementAndGet()
                    totalBytesEstimate.addAndGet(detectionByteSize(rehydratedDetection))
                }

                techMap[techId] = entry
            }

            hostMaps[host] = techMap
        }

        // In case a previous session (or a lowered MAX_TOTAL_DETECTIONS across an
        // extension update) left more detections persisted than the current cap allows.
        enforceGlobalCap()

        // In case the project was last scanned under a different "Confirm after" value
        // than the one currently configured -- see reconcileWithThreshold() doc comment.
        reconcileWithThreshold()

        api.logging().logToOutput("Fingerprint: rehydrated ${hostMaps.size} host(s) from persisted project data")
    }
}