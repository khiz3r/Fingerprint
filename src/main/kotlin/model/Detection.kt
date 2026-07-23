package model

import burp.api.montoya.http.message.HttpRequestResponse

/**
 * A single confirming/tentative match of one Technology's evidence rule against one
 * in-scope response, for one host.
 *
 * matchStart/matchEnd are absolute byte offsets into requestResponse.response()!!.toByteArray(),
 * suitable for handing straight to HttpResponse.withMarkers(Marker.marker(start, end)).
 */
data class Detection(
    val host: String,
    val techId: String,
    val requestResponse: HttpRequestResponse,
    val matchedEvidence: Evidence,
    val matchStart: Int,
    val matchEnd: Int
)
