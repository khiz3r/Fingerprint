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

        return Evidence(type = type, name = name, pattern = pattern, weight = weight)
    }
}
