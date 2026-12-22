package io.libp2p.transport.quic

import io.libp2p.core.crypto.KeyType
import io.libp2p.core.dsl.HostBuilder
import io.libp2p.core.multiformats.Multiaddr
import io.libp2p.core.mux.StreamMuxerProtocol
import io.libp2p.protocol.Ping
import io.libp2p.protocol.PingController
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.Random
import java.util.concurrent.TimeUnit

/**
 * On Java 21+ agent15-pqc is on the test class path (see libp2p/build.gradle.kts), so both ends offer X25519MLKEM768, and kwik's server takes the client's
 * first key share it implements: the hybrid.
 */
class QuicHybridKeyExchangeTest {

    @BeforeEach
    fun needsJava21() {
        assumeTrue(Runtime.version().feature() >= 21, "agent15-pqc needs Java 21")
    }

    @Test
    fun clientsOfferTheHybridFirst() {
        assertArrayEquals(arrayOf("X25519MLKEM768", "X25519", "P-256", "P-384"), QuicTransport.CLIENT_GROUPS)
    }

    @Test
    fun hybridHandshake() {
        val address = "/ip4/127.0.0.1/udp/${Random().nextInt(20_000) + 10_000}/quic-v1"
        val client = HostBuilder()
            .keyType(KeyType.ED25519)
            .secureTransport(QuicTransport::ECDSA)
            .muxer(StreamMuxerProtocol::getYamux)
            .build()
        val server = HostBuilder()
            .keyType(KeyType.ED25519)
            .secureTransport(QuicTransport::ECDSA)
            .muxer(StreamMuxerProtocol::getYamux)
            .protocol(Ping())
            .listen(address)
            .build()
        client.start().get(5, TimeUnit.SECONDS)
        server.start().get(5, TimeUnit.SECONDS)
        try {
            val ping = client.network.connect(server.peerId, Multiaddr(address))
                .thenApply { it.muxerSession().createStream(Ping(500)) }
                .get(5, TimeUnit.SECONDS)
            val controller: PingController = ping.controller.get(5, TimeUnit.SECONDS)
            controller.ping().get(5, TimeUnit.SECONDS)
        } finally {
            client.stop().get(5, TimeUnit.SECONDS)
            server.stop().get(5, TimeUnit.SECONDS)
        }
    }
}
