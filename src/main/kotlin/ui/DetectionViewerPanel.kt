package ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Marker
import model.Detection
import java.awt.BorderLayout
import java.awt.CardLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSplitPane

/**
 * Shows the selected detection's request/response pair using Montoya's built-in editors,
 * with the matched evidence red-highlighted in the response -- the same mechanism Burp's
 * own Scanner uses to highlight matched evidence in its issue viewer.
 *
 * The request/response split defaults to side-by-side (left/right) to match Burp's own
 * native request/response viewer. A small toggle button flips it to a stacked (top/bottom)
 * layout and back on each click.
 */
class DetectionViewerPanel(private val api: MontoyaApi) {

    private val cardLayout = CardLayout()
    val component: JPanel = JPanel(cardLayout)

    private val requestEditor = api.userInterface().createHttpRequestEditor(burp.api.montoya.ui.editor.EditorOptions.READ_ONLY)
    private val responseEditor = api.userInterface().createHttpResponseEditor(burp.api.montoya.ui.editor.EditorOptions.READ_ONLY)

    // HORIZONTAL_SPLIT = side-by-side (left/right) in Swing's naming; this is the default.
    // VERTICAL_SPLIT = stacked (top/bottom) -- what the toggle button switches to.
    private val split = JSplitPane(
        JSplitPane.HORIZONTAL_SPLIT,
        requestEditor.uiComponent(),
        responseEditor.uiComponent()
    )

    private val layoutToggleButton = JButton()

    companion object {
        private const val CARD_PLACEHOLDER = "placeholder"
        private const val CARD_EDITORS = "editors"
    }

    init {
        val placeholder = JLabel("Select a request in the tree to view it here.", JLabel.CENTER)

        split.resizeWeight = 0.5

        // The toggle button's action is wired here, but the button itself is
        // intentionally NOT added to a local toolbar — it has been moved up into
        // FingerprintTab's shared toolbar row (alongside Clear / Filter) so the Stack
        // control sits in one consistent place and the viewer panel uses its full
        // vertical space for request/response content.
        layoutToggleButton.addActionListener { toggleLayout() }
        updateToggleButtonLabel()

        val editorsPanel = JPanel(BorderLayout())
        editorsPanel.add(split, BorderLayout.CENTER)

        component.add(placeholder, CARD_PLACEHOLDER)
        component.add(editorsPanel, CARD_EDITORS)
        cardLayout.show(component, CARD_PLACEHOLDER)
    }

    /**
     * Returns the layout-toggle button so that FingerprintTab can place it in the
     * shared toolbar row rather than inside this panel's own header.
     */
    fun layoutToggleButton(): JButton = layoutToggleButton

    fun toggleLayout() {
        split.orientation = if (split.orientation == JSplitPane.HORIZONTAL_SPLIT) {
            JSplitPane.VERTICAL_SPLIT
        } else {
            JSplitPane.HORIZONTAL_SPLIT
        }
        split.resizeWeight = 0.5
        updateToggleButtonLabel()
    }

    private fun updateToggleButtonLabel() {
        if (split.orientation == JSplitPane.HORIZONTAL_SPLIT) {
            layoutToggleButton.text = "\u21C5 Stack"
            layoutToggleButton.toolTipText = "Switch to a stacked (top/bottom) request/response layout"
        } else {
            layoutToggleButton.text = "\u21C4 Side by side"
            layoutToggleButton.toolTipText = "Switch to a side-by-side (left/right) request/response layout"
        }
    }

    /** Resets the panel back to its empty placeholder, e.g. after "Clear results". */
    fun clear() {
        cardLayout.show(component, CARD_PLACEHOLDER)
    }

    fun show(detection: Detection) {
        val request = detection.requestResponse.request()
        val response = detection.requestResponse.response()

        if (request == null || response == null) {
            cardLayout.show(component, CARD_PLACEHOLDER)
            return
        }

        requestEditor.setRequest(request)

        // Cache toByteArray() — response bodies can be large and Montoya may not cache
        // the result internally, so calling it separately for length() and subArray()
        // below would deserialise the bytes twice.
        val responseBytes = response.toByteArray()
        val responseLength = responseBytes.length()
        val hasValidRange = detection.matchStart >= 0 &&
            detection.matchEnd > detection.matchStart &&
            detection.matchEnd <= responseLength

        val markedResponse = if (hasValidRange) {
            try {
                response.withMarkers(Marker.marker(detection.matchStart, detection.matchEnd))
            } catch (t: Throwable) {
                // Defensive fallback: an offset that looked valid (0 <= start < end <=
                // responseLength) can still be rejected by Marker/withMarkers in edge
                // cases (e.g. a stale offset from a persisted detection whose response
                // bytes no longer match what was originally scanned). Log it and fall
                // back to showing the response unmarked rather than letting the
                // exception abort this repaint on the EDT, which previously made the
                // highlight silently vanish with no visible error.
                api.logging().logToError(
                    "Fingerprint: failed to apply response marker " +
                        "[${detection.matchStart}, ${detection.matchEnd}) " +
                        "for ${detection.techId} on ${detection.host} " +
                        "(responseLength=$responseLength): ${t.message}"
                )
                response
            }
        } else {
            if (detection.matchStart >= 0 || detection.matchEnd >= 0) {
                // matchStart/matchEnd were set but out of range for this response --
                // worth knowing about rather than silently showing no highlight.
                api.logging().logToOutput(
                    "Fingerprint: skipping out-of-range marker " +
                        "[${detection.matchStart}, ${detection.matchEnd}) " +
                        "for ${detection.techId} on ${detection.host} " +
                        "(responseLength=$responseLength)"
                )
            }
            response
        }
        responseEditor.setResponse(markedResponse)

        // Scroll the marked evidence into view. Without this, a match deep inside a
        // large response body is correctly highlighted but sits off-screen below the
        // fold until the user manually scrolls down to find it -- indistinguishable, at
        // a glance, from the highlight not working at all.
        if (hasValidRange) {
            try {
                responseEditor.setCaretPosition(detection.matchStart)
            } catch (t: Throwable) {
                // Never let a caret-positioning failure take down the repaint that
                // already succeeded above.
                api.logging().logToError(
                    "Fingerprint: failed to move caret to matched evidence at " +
                        "offset ${detection.matchStart}: ${t.message}"
                )
            }

            // Known Montoya/Burp limitation (PortSwigger/burp-extensions-montoya-api
            // issue #118): offset-based response markers only render aligned with the
            // visible content when the editor's own view mode is "Display as raw
            // bytes". In the default "Recognize automatically" (Pretty) view, Burp
            // reformats the content for display and the marker's raw byte offsets no
            // longer line up with what's drawn -- so the red highlight above can
            // silently fail to appear, with no error on our side, purely depending on
            // which view mode the user's editor happens to be in. There's no
            // EditorOptions flag to force raw view by default, so as a second,
            // view-mode-independent highlight, also run Burp's own live text search on
            // the exact matched substring -- this is unaffected by Pretty-view
            // reformatting since it re-searches the rendered text directly rather than
            // relying on a byte offset computed against the raw response.
            try {
                val matchedText = responseBytes
                    .subArray(detection.matchStart, detection.matchEnd)
                    .toString()
                if (matchedText.isNotBlank()) {
                    responseEditor.setSearchExpression(matchedText)
                }
            } catch (t: Throwable) {
                api.logging().logToError(
                    "Fingerprint: failed to set search-highlight expression for " +
                        "${detection.techId} on ${detection.host}: ${t.message}"
                )
            }
        }

        cardLayout.show(component, CARD_EDITORS)
    }
}
