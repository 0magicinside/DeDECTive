package com.dedective.app.core

import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Standard libpcap writer matching src/dect_pcap.c (DLT_EN10MB = 1, EtherType 0x2323)
 * for opening DECT captures directly in Wireshark.
 */
class DectPcapWriter(val file: File, append: Boolean = false) : AutoCloseable {
    private val out: BufferedOutputStream
    var packetCount: Long = 0L
        private set

    init {
        file.parentFile?.mkdirs()
        val hasExistingHeader = append && file.exists() && file.length() >= 24L
        out = BufferedOutputStream(FileOutputStream(file, hasExistingHeader))
        if (!hasExistingHeader) {
            val hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
            hdr.putInt(0xA1B2C3D4.toInt()) // magic_number
            hdr.putShort(2)                // version_major
            hdr.putShort(4)                // version_minor
            hdr.putInt(0)                  // thiszone
            hdr.putInt(0)                  // sigfigs
            hdr.putInt(65535)              // snaplen
            hdr.putInt(1)                  // DLT_EN10MB (Ethernet-encapsulated DECT)
            out.write(hdr.array())
            out.flush()
        }
    }

    @Synchronized
    fun writePacket(
        isPp: Boolean,
        channel: Int,
        slot: Int,
        frameNum: Int,
        afield: ByteArray,
        bfield: ByteArray,
        xcrc: Int
    ): Boolean {
        if (afield.size < 8 || bfield.size > 100) return false

        val pktLen = 32 + bfield.size + 1
        val buf = ByteArray(pktLen)

        // Ethernet II EtherType 0x2323
        buf[12] = 0x23
        buf[13] = 0x23

        // deDECTed / Wireshark DECT pseudo-header
        buf[14] = 0x00 // Receive mode
        buf[15] = (channel and 0xFF).toByte()
        buf[16] = (slot and 0xFF).toByte()
        buf[17] = (frameNum and 0x0F).toByte()
        buf[18] = 0x1F // Placeholder RSSI

        // Preamble (3B) + Sync word (2B): AAAAAA E98A (RFP) or 555555 1675 (PP)
        if (!isPp) {
            buf[19] = 0xAA.toByte(); buf[20] = 0xAA.toByte(); buf[21] = 0xAA.toByte()
            buf[22] = 0xE9.toByte(); buf[23] = 0x8A.toByte()
        } else {
            buf[19] = 0x55; buf[20] = 0x55; buf[21] = 0x55
            buf[22] = 0x16; buf[23] = 0x75
        }

        System.arraycopy(afield, 0, buf, 24, 8)
        System.arraycopy(bfield, 0, buf, 32, bfield.size)
        buf[32 + bfield.size] = (xcrc and 0xFF).toByte()

        val nowMs = System.currentTimeMillis()
        val tsSec = (nowMs / 1000L).toInt()
        val tsUsec = ((nowMs % 1000L) * 1000L).toInt()

        val recHdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        recHdr.putInt(tsSec)
        recHdr.putInt(tsUsec)
        recHdr.putInt(pktLen)
        recHdr.putInt(pktLen)

        out.write(recHdr.array())
        out.write(buf)
        out.flush()
        packetCount++
        return true
    }

    @Synchronized
    override fun close() {
        runCatching { out.flush() }
        runCatching { out.close() }
    }
}
