package engine

import burp.api.montoya.MontoyaApi
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import model.Evidence
import model.EvidenceType
import model.TechCategory
import model.Technology
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets

/**
 * Loads and parses the bundled signatures/technologies.json resource exactly once at
 * extension startup, pre-compiling every regex. A rule whose pattern fails to compile is
 * logged and skipped (that single evidence rule is dropped, not the whole technology,
 * unless it was the technology's only evidence rule).
 */
object RulesetLoader {

    private const val RESOURCE_PATH = "/signatures/technologies.json"

    fun load(api: MontoyaApi): List<Technology> {
        val stream = RulesetLoader::class.java.getResourceAsStream(RESOURCE_PATH)
            ?: run {
                api.logging().logToError("Fingerprint: could not find $RESOURCE_PATH on classpath — ruleset not loaded")
                return emptyList()
            }

        val root = InputStreamReader(stream, StandardCharsets.UTF_8).use { reader ->
            JsonParser.parseReader(reader).asJsonObject
        }

        val techArray = root.getAsJsonArray("technologies")
        val technologies = mutableListOf<Technology>()

        for (element in techArray) {
            val obj = element.asJsonObject
            val id = requiredString(api, obj, "id", "technology entry") ?: continue
            val name = requiredString(api, obj, "name", "technology '$id'") ?: continue
            val categoryRaw = requiredString(api, obj, "category", "technology '$id'") ?: continue

            val category = try {
                TechCategory.valueOf(categoryRaw)
            } catch (e: IllegalArgumentException) {
                api.logging().logToError("Fingerprint: unknown category '$categoryRaw' for technology '$id' — skipping technology")
                continue
            }

            val impliesLanguage = obj.getAsJsonArray("impliesLanguage")
                ?.map { it.asString }
                ?: emptyList()

            val evidenceArray = obj.getAsJsonArray("evidence")
            val evidenceList = mutableListOf<Evidence>()

            if (evidenceArray != null) {
                for (evidenceElement in evidenceArray) {
                    val evidenceObj = evidenceElement.asJsonObject
                    val evidence = parseEvidence(api, id, evidenceObj)
                    if (evidence != null) evidenceList.add(evidence)
                }
            }

            if (evidenceList.isEmpty()) {
                api.logging().logToError("Fingerprint: technology '$id' has no usable evidence rules after parsing — skipping technology")
                continue
            }

            technologies.add(
                Technology(
                    id = id,
                    name = name,
                    category = category,
                    impliesLanguage = impliesLanguage,
                    evidence = evidenceList
                )
            )
        }

        api.logging().logToOutput("Fingerprint: loaded ${technologies.size} technologies (" +
            "SERVER=${technologies.count { it.category == TechCategory.SERVER }}, " +
            "FRAMEWORK=${technologies.count { it.category == TechCategory.FRAMEWORK }}, " +
            "CLOUD_PLATFORM=${technologies.count { it.category == TechCategory.CLOUD_PLATFORM }}, " +
            "LANGUAGE=${technologies.count { it.category == TechCategory.LANGUAGE }})")

        return technologies
    }

    /**
     * Reads a required string field, logging and returning null (so the caller can
     * `?: continue` past just this one entry) instead of throwing when the field is
     * missing, JSON null, or not actually a string. This is what closes the gap where a
     * single malformed technology entry (missing id/name/category) used to throw an
     * unhandled exception straight out of load() and take the whole ruleset — and
     * therefore the whole extension — down with it.
     */
    private fun requiredString(api: MontoyaApi, obj: JsonObject, field: String, context: String): String? {
        val element = obj.get(field)
        if (element == null || element.isJsonNull) {
            api.logging().logToError("Fingerprint: $context missing required field '$field' — skipping entry")
            return null
        }
        return try {
            element.asString
        } catch (e: Exception) {
            api.logging().logToError("Fingerprint: $context field '$field' is not a string — skipping entry")
            null
        }
    }

    private fun parseEvidence(api: MontoyaApi, techId: String, obj: JsonObject): Evidence? {
        val typeRaw = obj.get("type")?.asString ?: return null
        val type = try {
            EvidenceType.valueOf(typeRaw)
        } catch (e: IllegalArgumentException) {
            api.logging().logToError("Fingerprint: technology '$techId' has unknown evidence type '$typeRaw' — skipping this rule")
            return null
        }

        val name = obj.get("name")?.takeUnless { it.isJsonNull }?.asString
        val patternRaw = obj.get("pattern")?.asString ?: run {
            api.logging().logToError("Fingerprint: technology '$techId' evidence rule missing 'pattern' — skipping this rule")
            return null
        }
        val weight = obj.get("weight")?.asDouble ?: 0.0

        val pattern = try {
            // IGNORE_CASE: header/cookie names are already matched case-insensitively
            // separately (see Matcher), but body/value patterns in this ruleset assume
            // case-insensitive matching too (mixed-case server banners etc.).
            Regex(patternRaw, setOf(RegexOption.IGNORE_CASE))
        } catch (e: Exception) {
            api.logging().logToError("Fingerprint: technology '$techId' evidence pattern failed to compile ('$patternRaw'): ${e.message} — skipping this rule")
            return null
        }

        val literalHint = extractRequiredLiteral(patternRaw)

        return Evidence(type = type, name = name, pattern = pattern, weight = weight, literalHint = literalHint)
    }

    // Minimum length before a literal is worth gating on -- shorter substrings show up
    // in enough unrelated text that the contains() check stops being a useful filter.
    private const val MIN_LITERAL_LENGTH = 4

    /**
     * Best-effort extraction of a substring that is GUARANTEED to appear literally
     * (case-insensitively) in any text `patternRaw` can match -- used only as a fast
     * pre-check before the real regex runs (see Matcher.matchBody), never as a
     * replacement for it. Deliberately conservative: every branch that isn't certain
     * the literal is unconditionally required returns null for that portion rather
     * than guessing, because a wrong "required" literal would cause Matcher to skip
     * responses that actually should have matched.
     *
     * - Any top-level `|` alternation makes the whole pattern's required content
     *   ambiguous without a much fuller regex parse -- bail out entirely rather than
     *   attribute a literal that might belong to only one branch.
     * - `(...)` groups and `[...]` character classes are treated as opaque "unknown"
     *   atoms: they end the current literal run without contributing to it, since
     *   what's inside them may be optional, alternated, or a single-char class.
     * - A quantifier (`*`, `?`, or `{0,n}`) directly after a plain literal character
     *   makes that one preceding character optional, so it's dropped from the run
     *   before the run is considered.
     * - Escaped sequences (`\d`, `\.`, etc.) end the run without contributing anything,
     *   rather than risk misclassifying a character class escape as a literal char.
     *
     * Returns the longest literal run found (if >= MIN_LITERAL_LENGTH), or null.
     */
    internal fun extractRequiredLiteral(patternRaw: String): String? {
        if ('|' in patternRaw) return null

        var best = ""
        val current = StringBuilder()
        fun flush() {
            if (current.length > best.length) best = current.toString()
            current.clear()
        }

        var i = 0
        val n = patternRaw.length
        while (i < n) {
            when (val c = patternRaw[i]) {
                '\\' -> {
                    flush()
                    i += 2 // skip the escape and whatever it escapes
                }
                '(', '[' -> {
                    flush()
                    i = skipGroup(patternRaw, i)
                }
                '*', '?' -> {
                    // The atom directly before this quantifier is optional. If that
                    // atom was a plain literal char (not a group/class, which already
                    // called flush() and cleared `current`), drop it from the run.
                    if (current.isNotEmpty()) current.deleteCharAt(current.length - 1)
                    flush()
                    i += 1
                }
                '+' -> {
                    // Preceding atom is guaranteed at least once -- keep the run as-is.
                    flush()
                    i += 1
                }
                '{' -> {
                    val close = patternRaw.indexOf('}', i)
                    if (close < 0) {
                        current.append(c)
                        i += 1
                    } else {
                        val quant = patternRaw.substring(i + 1, close)
                        val minRep = quant.substringBefore(',').toIntOrNull() ?: 1
                        if (minRep == 0 && current.isNotEmpty()) current.deleteCharAt(current.length - 1)
                        flush()
                        i = close + 1
                    }
                }
                '^', '$', '.' -> {
                    flush()
                    i += 1
                }
                else -> {
                    current.append(c)
                    i += 1
                }
            }
        }
        flush()

        return best.takeIf { it.length >= MIN_LITERAL_LENGTH }
    }

    /**
     * Returns the index just past the group/class starting at `start` (which must be
     * '(' or '['), handling nested parens and an escaped/leading ']' inside a
     * character class. Best-effort: an unterminated group just skips to end-of-string,
     * which only means we miss a potential literal after it -- never a correctness
     * problem, since extractRequiredLiteral only ever adds text, never removes a
     * legitimate check.
     */
    private fun skipGroup(s: String, start: Int): Int {
        if (s[start] == '[') {
            var i = start + 1
            if (i < s.length && s[i] == '^') i++
            if (i < s.length && s[i] == ']') i++ // leading ']' is a literal, not the close
            while (i < s.length && s[i] != ']') {
                if (s[i] == '\\') i++
                i++
            }
            return if (i < s.length) i + 1 else s.length
        }

        var depth = 1
        var i = start + 1
        while (i < s.length && depth > 0) {
            when (s[i]) {
                '\\' -> i++
                '(' -> depth++
                ')' -> depth--
            }
            i++
        }
        return i
    }
}
