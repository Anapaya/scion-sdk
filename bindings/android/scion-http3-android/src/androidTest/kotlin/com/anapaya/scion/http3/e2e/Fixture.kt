// Copyright 2026 Anapaya Systems

package com.anapaya.scion.http3.e2e

import android.content.Context
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import com.anapaya.scion.http3.ScionAddress
import com.anapaya.scion.http3.ScionHttp3Authority
import com.anapaya.scion.http3.ScionHttp3Client
import com.anapaya.scion.http3.ScionHttp3Request
import com.anapaya.scion.http3.ScionHttp3Response
import com.anapaya.scion.http3.SnapConfig
import com.anapaya.scion.http3.TrustAnchors
import com.anapaya.scion.http3.uniffi.LogLevel
import com.anapaya.scion.http3.uniffi.LogSink
import com.anapaya.scion.http3.uniffi.initLogging
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import kotlinx.coroutines.delay
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URI
import java.net.URL
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

internal const val TEST_TIMEOUT_MILLIS = 180_000L

/** The logs of the Rust library that go to logcat, overridable with the `rustLog` argument. */
private const val DEFAULT_RUST_LOG = "info,scion_http3=debug,scion_stack=debug,snap_tun=debug"

/**
 * The `scion-h3-test-server` used in the e2e tests.
 */
object Fixture {
    init {
        val filter = InstrumentationRegistry.getArguments().getString("rustLog") ?: DEFAULT_RUST_LOG
        check(initLogging(filter, Logcat)) { "rustLog '$filter' is not a valid RUST_LOG filter." }
    }

    /** The `CONNECT` host the server answers with HTTP/1.1 inside the tunnel. */
    const val HTTP1_HOST = "http.invalid"

    /** The `CONNECT` host the server answers with HTTPS inside the tunnel. */
    const val TLS_HOST = "https.invalid"

    /** A host the server's certificate does not name. */
    const val UNNAMED_HOST = "gateway.invalid"

    /** A port where nothing listens. */
    const val CLOSED_PORT = 1

    /** What `GET /info` says. The fields are the test server's, named as it names them. */
    data class Info(
        val endhostApiUrl: String,
        val authToken: String,
        val baseUrl: String,
        /** The server's SCION address, without a port: the port comes from [baseUrl]. */
        val target: String,
        val caPem: String,
        /** An authority that signed nothing here, for a client that has to fail to verify. */
        val wrongCaPem: String,
        val underlay: String,
    )

    /** The context these tests build clients with: the test application's own. */
    val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    /**
     * Where the control API is, as this side was told to reach it.
     */
    private val controlUrl: String by lazy {
        val arguments = InstrumentationRegistry.getArguments()
        val host = arguments.getString("fixtureHost") ?: "10.0.2.2"
        val port = arguments.getString("fixtureControlPort") ?: "7443"
        "http://$host:$port"
    }

    /** Read once per process: it does not change while the server runs. */
    val info: Info by lazy { fetchInfo() }

    /** The server's SCION address, for addressing it without a resolver. */
    val target: ScionAddress by lazy { ScionAddress.parse(info.target) }

    /** The server's host, as it appears in [url]. */
    val host: String by lazy { URI(info.baseUrl).host }

    /** The server's port, as it appears in [url]. */
    val port: Int by lazy { URI(info.baseUrl).port }

    /** The `CONNECT` authority the server echoes on. */
    fun tunnelAuthority(host: String = this.host): ScionHttp3Authority =
        ScionHttp3Authority(host, port)

    /** [tunnelAuthority] as the endpoint a socket connects to. */
    fun tunnelEndpoint(host: String = this.host): InetSocketAddress =
        InetSocketAddress.createUnresolved(host, port)

    /** A URL on the server. */
    fun url(path: String): String = info.baseUrl + path

    /**
     * A client that can reach the server, with everything but the trust anchors already set.
     *
     * The topology has no TSAR records, so the server's host is resolved through a DNS override.
     * What resolution does with real records is not this tier's question.
     */
    fun clientBuilder(): ScionHttp3Client.Builder =
        ScionHttp3Client
            .Builder(context)
            .endhostApi(info.endhostApiUrl)
            .authToken(info.authToken)
            .trust(TrustAnchors.pinned(info.caPem.toByteArray()))
            .snap(SnapConfig.Builder().staticIdentity(SNAP_IDENTITY).build())
            .dnsOverride(host, target)
            .connectTimeoutMillis(30_000)
            .requestTimeoutMillis(60_000)

    /** A client trusting the certificate the server presents. */
    fun client(): ScionHttp3Client = clientBuilder().build()

    /** A client trusting the server's certificate which resolves [hosts] to the server as well. */
    fun clientFor(vararg hosts: String): ScionHttp3Client =
        clientBuilder()
            .apply { hosts.forEach { dnsOverride(it, target) } }
            .build()

    /** A client for the `.invalid` hosts the server refuses or resets a `CONNECT` on. */
    fun insecureClientFor(vararg hosts: String): ScionHttp3Client =
        clientBuilder()
            .trust(TrustAnchors.insecureNoVerify())
            .apply { hosts.forEach { dnsOverride(it, target) } }
            .build()

    /** A request to [path] on the server. */
    fun request(path: String): ScionHttp3Request.Builder =
        ScionHttp3Request
            .Builder()
            .url(url(path))

    /** Requests for [path] that reached a handler, whether or not they finished. */
    fun requestsStarted(path: String): Long = counter("started", path)

    /** Requests for [path] that ran to completion. */
    fun requestsCompleted(path: String): Long = counter("requests", path)

    /** How many times the HTTP/3 server has been stood up again. */
    fun restarts(): Long = stats().get("restarts").asLong

    /** `CONNECT` requests the server accepted. */
    fun tunnelsStarted(): Long = stats().get("tunnels_started").asLong

    /** Bytes the server echoed through tunnels. */
    fun tunnelBytes(): Long = stats().get("tunnel_bytes").asLong

    /** The authority of the last `CONNECT` request the server got. */
    fun lastTunnelAuthority(): String? =
        stats().get("last_tunnel_authority")?.takeUnless { it.isJsonNull }?.asString

    /** Tunnels that ended in a reset rather than a clean end of stream. */
    fun tunnelsReset(): Long = stats().get("tunnels_reset").asLong

    /** Waits until [tunnelsReset] reaches [atLeast]. */
    suspend fun awaitTunnelsReset(atLeast: Long) {
        val deadline = System.nanoTime() + RESET_DEADLINE.inWholeNanoseconds
        while (System.nanoTime() < deadline) {
            if (tunnelsReset() >= atLeast) return
            delay(RESET_POLL)
        }
        throw AssertionError("tunnels_reset did not reach $atLeast within $RESET_DEADLINE")
    }

    private fun stats(): JsonObject = JsonParser.parseString(control("/stats")).asJsonObject

    private fun counter(
        group: String,
        key: String,
    ): Long = stats().getAsJsonObject(group)?.get(key)?.asLong ?: 0

    /**
     * Throws every connection away and serves again at the same address.
     */
    fun restartServer() {
        control("/restart-server", "POST")
    }

    private fun fetchInfo(): Info {
        val json = JsonParser.parseString(control("/info")).asJsonObject
        return Info(
            endhostApiUrl = json.get("endhost_api_url").asString,
            authToken = json.get("auth_token").asString,
            baseUrl = json.get("base_url").asString,
            target = json.get("target").asString,
            caPem = json.get("ca_pem").asString,
            wrongCaPem = json.get("wrong_ca_pem").asString,
            underlay = json.get("underlay").asString,
        ).also {
            check(it.underlay == "snap") {
                "the test server is on the ${it.underlay} underlay, and this tier needs snap. " +
                    "Start it with --underlay snap; see ../../tools/e2e.sh."
            }
        }
    }

    /**
     * A call on the control API.
     *
     * A GET is retried while the device cannot reach the host at all. A POST is sent once.
     */
    private fun control(
        path: String,
        method: String = "GET",
    ): String {
        val expiry = System.nanoTime() + CONTROL_RETRY_WINDOW_MILLIS * 1_000_000L
        while (true) {
            try {
                return send(path, method)
            } catch (e: IOException) {
                if (method != "GET" || System.nanoTime() >= expiry) {
                    throw AssertionError(unreachable(path), e)
                }
                Thread.sleep(CONTROL_RETRY_DELAY_MILLIS)
            }
        }
    }

    private fun unreachable(path: String): String =
        "$controlUrl$path could not be reached, and stayed unreachable for " +
            "${CONTROL_RETRY_WINDOW_MILLIS / 1000} seconds."

    /**
     * @throws IOException if the server could not be reached at all.
     * @throws AssertionError if it answered, with something other than success.
     */
    private fun send(
        path: String,
        method: String,
    ): String {
        val connection = URL(controlUrl + path).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = method
            connection.connectTimeout = CONTROL_TIMEOUT_MILLIS
            // Generous, because a restart takes as long as standing a QUIC endpoint up again takes,
            // which on an emulator is not instant.
            connection.readTimeout = CONTROL_TIMEOUT_MILLIS
            if (method == "POST") connection.doOutput = true

            // Reading the status is what performs the request, so anything that stops the two sides
            // from talking is thrown from here as the IOException the caller turns into its own
            // message. Past this line the server has answered, whatever it said.
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                throw AssertionError("$method $controlUrl$path answered $code: $body")
            }
            return body
        } finally {
            connection.disconnect()
        }
    }

    private const val CONTROL_TIMEOUT_MILLIS = 60_000

    /**
     * The SNAP identity of every client in these tests.
     *
     * The SNAP data plane binds a source address to the identity that opened a tunnel from it. The
     * binding stays for minutes after the client stops. The emulator can give a new client the
     * source address of an earlier client. On that address, the data plane drops the handshake of
     * a different identity, and the connection times out. The same identity gets a new tunnel at
     * once.
     */
    private val SNAP_IDENTITY = ByteArray(32) { 7 }

    private val RESET_DEADLINE: Duration = 60.seconds
    private val RESET_POLL: Duration = 250.milliseconds

    // Long enough for the emulator's networking to come back by itself, which takes well under a
    // second, and short enough that a server nobody started still says so promptly.
    private const val CONTROL_RETRY_WINDOW_MILLIS = 10_000
    private const val CONTROL_RETRY_DELAY_MILLIS = 500L

    /** Writes the log lines of the Rust library to logcat. */
    private object Logcat : LogSink {
        override fun log(
            level: LogLevel,
            line: String,
        ) {
            val priority =
                when (level) {
                    LogLevel.TRACE -> Log.VERBOSE
                    LogLevel.DEBUG -> Log.DEBUG
                    LogLevel.INFO -> Log.INFO
                    LogLevel.WARN -> Log.WARN
                    LogLevel.ERROR -> Log.ERROR
                }
            Log.println(priority, "scion_http3", line)
        }
    }
}

/** `GET [path]` on the test server. */
internal suspend fun ScionHttp3Client.getFromFixture(path: String): ScionHttp3Response =
    newCall(Fixture.request(path).build()).execute()
