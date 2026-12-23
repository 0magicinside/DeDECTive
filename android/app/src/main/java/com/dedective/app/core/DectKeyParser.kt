package com.dedective.app.core

/**
 * Hex key parser ported from parse_hex_key_gui() in src/gui_main.cpp
 * and <<CIPHER-INFO>> octet 3 parser from src/packet_decoder.h.
 */
object DectKeyParser {
    /**
     * Parses a 16-hex (64-bit DSC) or 32-hex (128-bit DSC2) user-supplied cipher key.
     * Supports ':', '-', spaces, and tabs as separators.
     * Returns ByteArray(8) or ByteArray(16), or null if invalid.
     */
    fun parseHexKey(hexInput: String, reverseBytes64: Boolean): ByteArray? {
        val nibbles = IntArray(32)
        var count = 0
        for (c in hexInput) {
            if (c == ':' || c == '-' || c == ' ' || c == '\t') continue
            val v = when (c) {
                in '0'..'9' -> c - '0'
                in 'a'..'f' -> 10 + (c - 'a')
                in 'A'..'F' -> 10 + (c - 'A')
                else -> return null
            }
            if (count >= 32) return null
            nibbles[count++] = v
        }
        if (count != 16 && count != 32) return null
        val nbytes = count / 2
        val out = ByteArray(nbytes)
        for (i in 0 until nbytes) {
            val b = ((nibbles[2 * i] shl 4) or nibbles[2 * i + 1]).toByte()
            val idx = if (reverseBytes64 && nbytes == 8) 7 - i else i
            out[idx] = b
        }
        return out
    }

    /**
     * ETSI EN 300 175-5 Clause 7.7.10 <<CIPHER-INFO>> octet 3 helper.
     */
    data class CipherInfo(val enabled: Boolean, val algoId: Int, val algoName: String)

    fun parseCipherInfoOctet3(octet3: Int): CipherInfo {
        val enabled = (octet3 and 0x80) != 0
        val algoId = octet3 and 0x7F
        val name = when (algoId) {
            0x01 -> "DSC"
            0x02 -> "DSC2"
            0x7F -> "Proprietary"
            else -> "Unknown (0x%02X)".format(algoId)
        }
        return CipherInfo(enabled, algoId, name)
    }
}
