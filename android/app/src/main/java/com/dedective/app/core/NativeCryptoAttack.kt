package com.dedective.app.core

object NativeCryptoAttack {
    val isLoaded: Boolean
    val loadError: String?

    init {
        var loaded = false
        var err: String? = null
        try {
            System.loadLibrary("dedective_native")
            loaded = true
        } catch (t: UnsatisfiedLinkError) {
            err = t.message ?: "Failed to load libdedective_native.so"
        }
        isLoaded = loaded
        loadError = err
    }

    external fun nativeSolveKs(ksPath: String): String?

    external fun nativeCheckWordlist(ksPath: String, wordlistPath: String): String?

    external fun nativePinSweep(
        rsPairHex: String,
        rsAuthHex: String,
        randFHex: String,
        res1Hex: String
    ): String?

    external fun nativePrngSweep(
        pinOrAc: String,
        rsAuthHex: String,
        randFHex: String,
        res1Hex: String
    ): String?

    external fun nativeComboSweep(
        rsAuthHex: String,
        randFHex: String,
        res1Hex: String,
        pinStart: Int,
        pinEnd: Int
    ): String?

    external fun nativeExtractSilenceKsFromPcap(
        pcapPath: String,
        outKsPath: String
    ): Int

    external fun nativeAppendSilenceSample(
        outKsPath: String,
        iv: Long,
        isPp: Boolean,
        bCipher: ByteArray
    ): Boolean

    external fun nativeBenchmark(log2Keys: Int): String

    external fun nativeRequestCancel()

    external fun nativeResetCancel()
}
