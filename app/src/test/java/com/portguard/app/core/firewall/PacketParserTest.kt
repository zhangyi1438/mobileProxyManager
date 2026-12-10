package com.portguard.app.core.firewall

import com.portguard.app.model.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PacketParserTest {

    @Test
    fun buildAndParseIpv4UdpPacket_roundTripSucceeds() {
        val src = byteArrayOf(10, 88, 0, 2)
        val dst = byteArrayOf(223.toByte(), 5, 5, 5)
        val payload = "hello-dns".toByteArray()

        val raw = PacketParser.buildIpv4UdpPacket(
            srcIp = src,
            dstIp = dst,
            srcPort = 51420,
            dstPort = 53,
            payload = payload
        )

        val parsed = PacketParser.parse(raw, raw.size)
        assertNotNull(parsed)
        parsed!!
        assertEquals(4, parsed.ipVersion)
        assertEquals(Protocol.UDP, parsed.protocol)
        assertEquals("10.88.0.2", parsed.sourceIp)
        assertEquals("223.5.5.5", parsed.destIp)
        assertEquals(51420, parsed.sourcePort)
        assertEquals(53, parsed.destPort)
        assertEquals(payload.size, parsed.payloadLength)
        assertEquals(0, PacketParser.computeOnesComplementChecksum(raw, 0, 20))
    }

    @Test
    fun buildAndParseIpv4TcpPacket_roundTripPreservesFlagsAndSeq() {
        val src = byteArrayOf(10, 88, 0, 2)
        val dst = byteArrayOf(142.toByte(), 250.toByte(), 196.toByte(), 78)
        val payload = "GET / HTTP/1.1".toByteArray()

        val raw = PacketParser.buildIpv4TcpPacket(
            srcIp = src,
            dstIp = dst,
            srcPort = 48210,
            dstPort = 443,
            seqNum = 123456L,
            ackNum = 654321L,
            flags = ParsedPacket.TCP_FLAG_PSH or ParsedPacket.TCP_FLAG_ACK,
            payload = payload
        )

        val parsed = PacketParser.parse(raw, raw.size)
        assertNotNull(parsed)
        parsed!!
        assertEquals(Protocol.TCP, parsed.protocol)
        assertEquals(48210, parsed.sourcePort)
        assertEquals(443, parsed.destPort)
        assertEquals(123456L, parsed.tcpSeqNum)
        assertEquals(654321L, parsed.tcpAckNum)
        assertTrue(parsed.isPsh)
        assertTrue(parsed.isAck)
        assertEquals(payload.size, parsed.payloadLength)
        assertEquals(0, PacketParser.computeOnesComplementChecksum(raw, 0, 20))
    }
}
