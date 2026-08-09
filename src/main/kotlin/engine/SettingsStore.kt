package engine

import burp.api.montoya.MontoyaApi

/**
 * User-configurable detection settings for the extension. Currently holds a single
 * setting -- how many distinct-URL detections are required to flip a technology to
 * CONFIRMED for a given host (formerly the hardcoded CONFIRMED_THRESHOLD in
 * DetectionStore) -- but is its own class so future settings have somewhere to live
 * without growing DetectionStore's constructor further.
 *
 * Persisted via Burp's global preferences (api.persistence().preferences()), not the
 * per-project extensionData() that DetectionStore uses -- same rationale as
 * TechToggleStore: this is a personal tooling preference that should follow the user
 * across projects, not reset every time they switch project files.
 */
class SettingsStore(private val api: MontoyaApi) {

    companion object {
        private const val PREF_KEY_THRESHOLD = "fingerprint.confirmedThreshold"
        private const val PREF_KEY_SCANNING_ENABLED = "fingerprint.scanningEnabled"

        // Lowered from the extension's original hardcoded value of 5 -- fewer
        // corroborating requests needed before a technology is treated as confirmed
        // and stops being matched against further traffic for that host.
        const val DEFAULT_THRESHOLD = 2

        // Keeps the UI spinner and any persisted/preference value sane: at least one
        // detection must always be required (0 would confirm a technology with no
        // evidence at all), and an upper bound avoids an accidental huge value pinning
        // a technology in TENTATIVE (and therefore still being matched) indefinitely.
        const val MIN_THRESHOLD = 1
        const val MAX_THRESHOLD = 50
    }

    // In-memory mirror so the hot per-response path (DetectionStore.recordWithTechnology,
    // called once per not-yet-confirmed technology per response) never round-trips
    // through the preferences API -- only reads on load and writes on change do that.
    @Volatile
    var confirmedThreshold: Int = loadFromPrefs()
        private set

    // Master on/off switch. When false, Extension.dispatch() bails out before doing any
    // work at all for every response received (before the scope check, before the
    // dedupe cache, before touching a single technology) -- so flipping this off is the
    // "stop everything, keep the tab and existing findings" control the UI exposes.
    // Defaults to true (on) so a fresh install/reload behaves exactly as before this
    // setting existed.
    @Volatile
    var scanningEnabled: Boolean = loadEnabledFromPrefs()
        private set

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<() -> Unit>()

    fun addChangeListener(listener: () -> Unit) {
        listeners.add(listener)
    }

    /**
     * Updates the threshold, clamped to [MIN_THRESHOLD, MAX_THRESHOLD]. No-ops (and does
     * not notify listeners) if the clamped value is unchanged, so wiring this directly to
     * a JSpinner's change listener doesn't cause spurious reconcile passes over every
     * host on every spinner repaint.
     */
    fun setConfirmedThreshold(value: Int) {
        val clamped = value.coerceIn(MIN_THRESHOLD, MAX_THRESHOLD)
        if (clamped == confirmedThreshold) return
        confirmedThreshold = clamped
        persist(clamped)
        listeners.forEach { it() }
    }

    /** Flips the master scanning switch. No-ops if unchanged, same rationale as above. */
    fun setScanningEnabled(value: Boolean) {
        if (value == scanningEnabled) return
        scanningEnabled = value
        persistEnabled(value)
        listeners.forEach { it() }
    }

    private fun loadFromPrefs(): Int {
        val raw = try {
            api.persistence().preferences().getInteger(PREF_KEY_THRESHOLD)
        } catch (t: Throwable) {
            // Defense-in-depth, same rationale as TechToggleStore/RulesetLoader: a
            // preferences read failing (e.g. corrupted value from an older extension
            // version) should degrade to the default threshold, not take the whole
            // extension down.
            api.logging().logToError(
                "Fingerprint: failed to read confirmed-threshold preference (${t.message}) — " +
                    "defaulting to $DEFAULT_THRESHOLD"
            )
            null
        }
        return raw?.coerceIn(MIN_THRESHOLD, MAX_THRESHOLD) ?: DEFAULT_THRESHOLD
    }

    private fun persist(value: Int) {
        try {
            api.persistence().preferences().setInteger(PREF_KEY_THRESHOLD, value)
        } catch (t: Throwable) {
            api.logging().logToError(
                "Fingerprint: failed to persist confirmed-threshold preference (${t.message}) — " +
                    "will reset to default next restart"
            )
        }
    }

    private fun loadEnabledFromPrefs(): Boolean {
        val raw = try {
            api.persistence().preferences().getBoolean(PREF_KEY_SCANNING_ENABLED)
        } catch (t: Throwable) {
            api.logging().logToError(
                "Fingerprint: failed to read scanning-enabled preference (${t.message}) — defaulting to enabled"
            )
            null
        }
        return raw ?: true
    }

    private fun persistEnabled(value: Boolean) {
        try {
            api.persistence().preferences().setBoolean(PREF_KEY_SCANNING_ENABLED, value)
        } catch (t: Throwable) {
            api.logging().logToError(
                "Fingerprint: failed to persist scanning-enabled preference (${t.message}) — " +
                    "will reset to enabled next restart"
            )
        }
    }
}