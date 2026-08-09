import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.handler.HttpHandler
import burp.api.montoya.http.handler.HttpRequestToBeSent
import burp.api.montoya.http.handler.HttpResponseReceived
import burp.api.montoya.http.handler.RequestToBeSentAction
import burp.api.montoya.http.handler.ResponseReceivedAction
import engine.DedupeCache
import engine.DetectionStore
import engine.Matcher
import engine.RulesetLoader
import engine.ScanFilter
import engine.SettingsStore
import engine.TechToggleStore
import model.Technology
import ui.FingerprintTab
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class Extension : BurpExtension {

    private lateinit var api: MontoyaApi
    private lateinit var technologies: List<Technology>
    private lateinit var technologiesById: Map<String, Technology>
    private lateinit var detectionStore: DetectionStore
    private lateinit var techToggleStore: TechToggleStore
    private lateinit var settingsStore: SettingsStore
    private val dedupeCache = DedupeCache()
    private lateinit var executor: ExecutorService

    override fun initialize(api: MontoyaApi) {
        this.api = api
        api.extension().setName("Backend Fingerprint")

        // RulesetLoader itself already skips individual malformed entries and logs them
        // (see RulesetLoader.kt) rather than throwing — this outer try/catch is
        // defense-in-depth so a genuinely unanticipated parse failure degrades to "no
        // ruleset loaded" instead of failing extension load entirely.
        technologies = try {
            RulesetLoader.load(api)
        } catch (t: Throwable) {
            api.logging().logToError("Fingerprint: ruleset failed to load unexpectedly (${t.message}) — extension will load with an empty ruleset")
            emptyList()
        }
        technologiesById = technologies.associateBy { it.id }

        settingsStore = SettingsStore(api)

        detectionStore = DetectionStore(api, settingsStore)
        detectionStore.rehydrate(technologiesById)

        // Live-apply a "Confirm after" change (see FingerprintTab's spinner) to hosts
        // already scanned in this session/project, not just future ones.
        settingsStore.addChangeListener { detectionStore.reconcileWithThreshold() }

        techToggleStore = TechToggleStore(api)

        // SynchronousQueue + caller-runs-on-overflow: a bounded LinkedBlockingQueue looks
        // elastic (2-4 threads) but isn't — the JDK only grows past corePoolSize once the
        // queue is completely full, so with a capacity-1000 queue this would in practice
        // run as a fixed 2-thread pool for any workload under 1000 queued responses,
        // never touching 3 or 4 threads. SynchronousQueue has no capacity to fill: every
        // submitted task either hands off to an idle thread or immediately triggers a new
        // one (up to maxPoolSize), giving the real "2-4 threads under load" elasticity the
        // pool is meant to have. CallerRunsPolicy still applies once all 4 threads are
        // busy: the response-handling thread itself does the work (slower, but never
        // drops a response and never OOMs).
        executor = ThreadPoolExecutor(
            2, 4, 60L, TimeUnit.SECONDS,
            SynchronousQueue(),
            Executors.defaultThreadFactory(),
            ThreadPoolExecutor.CallerRunsPolicy()
        )

        api.http().registerHttpHandler(object : HttpHandler {
            override fun handleHttpRequestToBeSent(requestToBeSent: HttpRequestToBeSent): RequestToBeSentAction {
                return RequestToBeSentAction.continueWith(requestToBeSent)
            }

            override fun handleHttpResponseReceived(responseReceived: HttpResponseReceived): ResponseReceivedAction {
                dispatch(responseReceived)
                return ResponseReceivedAction.continueWith(responseReceived)
            }
        })

        val tab = FingerprintTab(api, detectionStore, technologies, techToggleStore, settingsStore) {
            dedupeCache.clear()
        }
        api.userInterface().registerSuiteTab("Fingerprint", tab.component)

        api.extension().registerUnloadingHandler {
            executor.shutdown()
        }

        api.logging().logToOutput("Backend Fingerprint extension loaded.")
    }

    private fun dispatch(responseReceived: HttpResponseReceived) {
        // Master on/off switch (toolbar button in FingerprintTab). Checked first, before
        // anything else in this method -- including the scope check and dedupe cache --
        // so flipping scanning off costs a single volatile read per response and does
        // zero further work: no scope lookup, no executor submission, no matcher calls.
        // The HTTP handler itself stays registered (Burp has no per-response "detach"),
        // but functionally nothing happens downstream of this line while it's off. The
        // tab, its tree, and all previously recorded findings are untouched.
        if (!settingsStore.scanningEnabled) return

        // HttpResponseReceived extends HttpResponse and additionally exposes
        // initiatingRequest(); build the HttpRequestResponse pair Matcher/DetectionStore
        // expect from that.
        val request = responseReceived.initiatingRequest() ?: return
        val url = try {
            request.url()
        } catch (e: Exception) {
            return
        }

        if (!api.scope().isInScope(url)) {
            return
        }

        val pair = burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request, responseReceived)

        executor.submit {
            try {
                processInScopeResponse(pair)
            } catch (t: Throwable) {
                api.logging().logToError("Fingerprint: error processing response for ${request.url()}: ${t.message}")
            }
        }
    }

    private fun processInScopeResponse(requestResponse: burp.api.montoya.http.message.HttpRequestResponse) {
        val response = requestResponse.response() ?: return

        // Section 3: cheapest checks first.
        if (ScanFilter.shouldSkip(response)) return

        val host = requestResponse.httpService()?.host() ?: return

        // Section 4: in-memory dedupe of identical (request, response) pairs per host.
        val alreadySeen = dedupeCache.checkAndRecord(host, requestResponse)
        if (alreadySeen) return

        // Section 5/6: run every technology not yet CONFIRMED for this host.
        for (technology in technologies) {
            // Checked first (cheapest -- a Set.contains() against an in-memory mirror,
            // see TechToggleStore) so a user-disabled technology never even reaches the
            // isConfirmed() lookup, let alone Matcher.match().
            if (!techToggleStore.isEnabled(technology.id)) continue
            if (detectionStore.isConfirmed(host, technology.id)) continue

            // Matcher.match() already contains per-evidence-rule failures internally,
            // but this second layer of containment means that even an unanticipated
            // failure mode elsewhere in match() only costs this one technology for this
            // one response -- not every technology after it. Without this, one bad
            // technology/response pairing throwing here would abort this for-loop
            // entirely, silently skipping the remaining technologies for a response that
            // dedupe has already marked as seen and will therefore never retry.
            val detection = try {
                Matcher.match(technology, host, requestResponse)
            } catch (t: Throwable) {
                api.logging().logToError(
                    "Fingerprint: matcher threw for technology '${technology.id}' on " +
                        "$host: ${t.message}"
                )
                null
            } ?: continue

            val justConfirmed = detectionStore.recordWithTechnology(detection, technology)

            // impliesLanguage: when a framework/server is confirmed, automatically
            // record the same detection against every language technology it implies
            // (e.g. confirming Express implies Node.js, confirming Django implies Python).
            // This saves the user from needing explicit language evidence in every ruleset
            // entry. We only act on justConfirmed to avoid re-firing on every TENTATIVE
            // hit, and only for technologies that are not already confirmed for this host.
            if (justConfirmed) {
                for (langId in technology.impliesLanguage) {
                    val langTech = technologiesById[langId] ?: continue
                    if (detectionStore.isConfirmed(host, langId)) continue
                    detectionStore.recordWithTechnology(detection, langTech)
                }
            }
        }
    }
}