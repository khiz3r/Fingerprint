package engine

import burp.api.montoya.MontoyaApi

/**
 * Tracks which technologies the user has switched off entirely ("Manage checks" UI).
 * A disabled technology is skipped before Matcher ever runs for it -- this is the
 * mechanism for cutting per-response regex cost by trimming the active ruleset without
 * editing technologies.json (see Extension.processInScopeResponse).
 *
 * Persisted via Burp's global preferences (api.persistence().preferences()), not the
 * per-project extensionData() that DetectionStore uses -- which checks you care about
 * is a personal tooling preference that should follow you across projects, not get
 * reset (or duplicated) every time you switch project files.
 */
class TechToggleStore(private val api: MontoyaApi) {

    private companion object {
        const val PREF_KEY = "fingerprint.disabledTechIds"
    }

    // In-memory mirror so the hot per-response path (isEnabled(), called once per
    // not-yet-confirmed technology per response) never round-trips through the
    // preferences API or re-parses a string -- only writes do that.
    @Volatile
    private var disabled: Set<String> = loadFromPrefs()

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<() -> Unit>()

    fun addChangeListener(listener: () -> Unit) {
        listeners.add(listener)
    }

    fun isEnabled(techId: String): Boolean = techId !in disabled

    fun disabledIds(): Set<String> = disabled

    fun setEnabled(techId: String, enabled: Boolean) {
        setEnabledBulk(listOf(techId), enabled)
    }

    fun setEnabledBulk(techIds: Collection<String>, enabled: Boolean) {
        if (techIds.isEmpty()) return
        disabled = if (enabled) disabled - techIds.toSet() else disabled + techIds
        persist(disabled)
        listeners.forEach { it() }
    }

    private fun loadFromPrefs(): Set<String> {
        val raw = try {
            api.persistence().preferences().getString(PREF_KEY)
        } catch (t: Throwable) {
            // Defense-in-depth, same rationale as RulesetLoader: a preferences read
            // failing (e.g. corrupted value from an older extension version) should
            // degrade to "nothing disabled", not take the whole extension down.
            api.logging().logToError("Fingerprint: failed to read disabled-tech preferences (${t.message}) — starting with all checks enabled")
            null
        }
        if (raw.isNullOrEmpty()) return emptySet()
        return raw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
    }

    private fun persist(ids: Set<String>) {
        try {
            api.persistence().preferences().setString(PREF_KEY, ids.joinToString(","))
        } catch (t: Throwable) {
            api.logging().logToError("Fingerprint: failed to persist disabled-tech preferences (${t.message}) — toggle will not survive a restart")
        }
    }
}
