package com.portguard.app.core.scanner

import com.portguard.app.model.ConnectionState
import com.portguard.app.model.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ProcNetParserTest {

    @Test
    fun parseProcNetTcp_decodesIpv4AndMetadata() {
        val sample = """
              sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
               0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 48219 1 00000000 100 0 0 10 0
               1: 0100007F:1ED2 0100007F:C350 01 00000000:00000000 00:00000000 00000000 10248        0 91023 1 00000000 20 4 0 10 -1
        """.trimIndent()

        val inodeMap = mapOf(
            48219L to (1482 to "adbd"),
            91023L to (9104 to "proxy_core")
        )

        val parsed = ProcNetParser.parseProcNet(
            content = sample,
            protocol = Protocol.TCP,
            inodeToProcess = inodeMap
        )

        assertEquals(2, parsed.size)

        val adb = parsed[0]
        assertEquals("0.0.0.0", adb.localAddress)
        assertEquals(5555, adb.localPort)
        assertEquals(ConnectionState.LISTEN, adb.state)
        assertEquals(2000, adb.uid)
        assertEquals(1482, adb.pid)
        assertEquals("adbd", adb.processName)

        val proxy = parsed[1]
        assertEquals("127.0.0.1", proxy.localAddress)
        assertEquals(7890, proxy.localPort)
        assertEquals("127.0.0.1", proxy.remoteAddress)
        assertEquals(50000, proxy.remotePort)
        assertEquals(ConnectionState.ESTABLISHED, proxy.state)
        assertEquals(10248, proxy.uid)
        assertEquals("proxy_core", proxy.processName)
    }

    @Test
    fun decodeIpv6Hex_handlesLoopbackAnyAndIpv4Mapped() {
        assertEquals("::", ProcNetParser.decodeIpv6Hex("00000000000000000000000000000000"))
        assertEquals("::1", ProcNetParser.decodeIpv6Hex("00000000000000000000000001000000"))
        assertEquals("192.168.1.10", ProcNetParser.decodeIpv6Hex("0000000000000000FFFF00000A01A8C0"))
    }

    @Test
    fun parseSsOutput_extractsPortPidAndProcessName() {
        val ssOut = """
            Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
            tcp   LISTEN 0      128    0.0.0.0:5555        0.0.0.0:*         users:(("adbd",pid=1242,fd=14)) uid:2000
            udp   UNCONN 0      0      [::]:5353           [::]:*            users:(("mdnsd",pid=792,fd=8)) uid:1051
        """.trimIndent()

        val parsed = ProcNetParser.parseSsOutput(ssOut)
        assertEquals(2, parsed.size)

        assertEquals(5555, parsed[0].localPort)
        assertEquals(Protocol.TCP, parsed[0].protocol)
        assertEquals(ConnectionState.LISTEN, parsed[0].state)
        assertEquals("adbd", parsed[0].processName)
        assertEquals(1242, parsed[0].pid)
        assertEquals(2000, parsed[0].uid)

        assertEquals(5353, parsed[1].localPort)
        assertEquals(Protocol.UDP6, parsed[1].protocol)
        assertTrue(parsed[1].isListening)
        assertEquals("mdnsd", parsed[1].processName)
    }
}
