package com.dedective.app.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class DectCoreTest {

    @Test
    fun testDscP32AndD80Roundtrip() {
        val ck = byteArrayOf(0x2C, 0x07, 0xF6.toByte(), 0x7A, 0x91.toByte(), 0xEE.toByte(), 0xFE.toByte(), 0x22)
        val iv = DscCipher.buildIvBasic(5, 0x123456)
        val ks32 = DscCipher.keystream(ck, iv, DscCipher.P32_KEYSTREAM_BYTES)
        val plain = ByteArray(40) { (it xor 0xA5).toByte() }

        for (fmt in BFieldFormat.entries) {
            val cipher = DscCipher.decryptBfield(ks32, isD80 = false, isPp = false, format = fmt, cipherB = plain)
            val dec = DscCipher.decryptBfield(ks32, isD80 = false, isPp = false, format = fmt, cipherB = cipher)
            assertArrayEquals("P32 roundtrip failed for $fmt", plain, dec)
        }

        val ks80 = DscCipher.keystream(ck, iv, DscCipher.D80_KEYSTREAM_BYTES)
        val plain80 = ByteArray(100) { (it * 3).toByte() }
        val c80 = DscCipher.decryptBfield(ks80, isD80 = true, isPp = true, format = BFieldFormat.SINGLE_SUBFIELD, cipherB = plain80)
        assertEquals(plain80[96], c80[96])
        assertEquals(plain80[99], c80[99])
        val d80 = DscCipher.decryptBfield(ks80, isD80 = true, isPp = true, format = BFieldFormat.SINGLE_SUBFIELD, cipherB = c80)
        assertArrayEquals(plain80, d80)
    }

    @Test
    fun testDsc2AnnexMKeystream() {
        val ck11 = byteArrayOf(
            0x9D.toByte(), 0x8E.toByte(), 0xDF.toByte(), 0x88.toByte(),
            0x4E, 0xAA.toByte(), 0x83.toByte(), 0xFB.toByte(),
            0xBD.toByte(), 0xBA.toByte(), 0x83.toByte(), 0xFF.toByte(),
            0xB5.toByte(), 0x2F, 0xE8.toByte(), 0xCF.toByte()
        )
        val expected = byteArrayOf(
            0xFF.toByte(), 0xCB.toByte(), 0xB5.toByte(), 0x99.toByte(),
            0xA4.toByte(), 0xF2.toByte(), 0xE2.toByte(), 0xE6.toByte(),
            0x35, 0x1C, 0xBC.toByte(), 0x33,
            0xFF.toByte(), 0x29, 0xDE.toByte(), 0x7C
        )
        val ks = Dsc2Decryptor.keystream(ck11, Dsc2Decryptor.buildIvBasic(0, 1), 16)
        assertArrayEquals(expected, ks)

        val ksD80 = Dsc2Decryptor.keystreamD80(ck11, 2, 0x000015)
        assertEquals(DscCipher.D80_KEYSTREAM_BYTES, ksD80.size)
    }

    @Test
    fun testG722Decoder8k() {
        val dec = G722Decoder(64000, eightK = true)
        val input = ByteArray(80) { 0xFF.toByte() }
        val pcm = dec.decode(input, 80)
        assertEquals(80, pcm.size)
    }

    @Test
    fun testAuditAndPcapWriter() {
        val aud = DectAuditPartState()
        aud.sawPtAuth = true
        val ccInfo = byteArrayOf(0x03, 0x7B, 0x2C, 0x05, 0x32, 0x35, 0x37, 0x31, 0x33)
        aud.inspectCcNwk(ccInfo, isCiphered = false, rxId = 0)
        assertEquals("25713", aud.lastDialedDigits)
        assertTrue(aud.onCipherEnabled(0))
        assertEquals(2, aud.securityLevel())
        assertFalse(aud.checkIv(0x123456L, 0, 0))
        assertTrue(aud.checkIv(0x123456L, 0, 0))
        assertEquals(1, aud.ivReuseCount)

        val tmp = File.createTempFile("dect_test_", ".pcap")
        try {
            DectPcapWriter(tmp, append = false).use { w ->
                val af = byteArrayOf(0x6E, 0x01, 0x1F, 0xD5.toByte(), 0x18, 0x28, 0x00, 0x00)
                val bf = ByteArray(40)
                assertTrue(w.writePacket(false, 26, 0, 7, af, bf, 0))
            }
            val sizeAfterFirst = tmp.length()
            DectPcapWriter(tmp, append = true).use { w ->
                val af = byteArrayOf(0x6E, 0x01, 0x1F, 0xD5.toByte(), 0x18, 0x28, 0x00, 0x00)
                val bf = ByteArray(100)
                assertTrue(w.writePacket(true, 26, 12, 8, af, bf, 0))
            }
            assertTrue(tmp.length() > sizeAfterFirst)
        } finally {
            tmp.delete()
        }
    }
}
