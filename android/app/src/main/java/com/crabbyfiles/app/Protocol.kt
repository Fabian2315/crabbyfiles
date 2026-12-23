package com.crabbyfiles.app

import java.io.DataInputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/**
 * Wire constants and codecs mirroring `crates/core/src/nearby.rs`
 * (protocol v3). Keep this file in lockstep with the Rust core:
 * any change there must land here in the same commit.
 *
 * Frame: [version: u8][kind: u8][payload_len: u32 BE][payload].
 * The SPAKE2-style PAKE runs first (kinds 0x0e/0x0f, via
 * [NativePake] — the Rust state machines, not a Kotlin port);
 * then Noise handshake payloads; after the handshake every payload
 * is ChaCha20-Poly1305 ciphertext||tag with the 6-byte frame header
 * (carrying the ciphertext length) as AAD. v1/v2 peers are rejected:
 * v2 mixed the stretched PIN directly as the Noise PSK, which a
 * passive capture could guess offline.
 */
object Protocol {
    const val SERVICE_TYPE = "_crabby-share._tcp" // NSD form (no .local)
    const val PROTOCOL_VERSION: Byte = 3
    val MAGIC = "CRABY3".toByteArray(Charsets.US_ASCII)
    const val CHUNK_SIZE = 64 * 1024
    const val MAX_FRAME = 64 * 1024 * 1024

    const val FRAME_HEADER: Byte = 1
    const val FRAME_CHUNK: Byte = 2
    const val FRAME_DONE: Byte = 3
    const val FRAME_ACCEPT: Byte = 4
    const val FRAME_REJECT: Byte = 5
    const val FRAME_ACK: Byte = 6
    const val FRAME_PAKE_1: Byte = 0x0e
    const val FRAME_PAKE_2: Byte = 0x0f
    const val FRAME_HANDSHAKE_1: Byte = 0x10
    const val FRAME_HANDSHAKE_2: Byte = 0x11
    const val FRAME_HANDSHAKE_3: Byte = 0x12

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    /** Core `has_control_or_format`: spoofing chars in names. */
    fun hasControlOrFormat(s: String): Boolean = s.any { c ->
        c.isISOControl() || c == '\u00ad' || c in '\u200b'..'\u200f' ||
            c in '\u202a'..'\u202e' || c in '\u2060'..'\u2064' || c == '\ufeff'
    }

    fun validDisplayField(s: String, maxBytes: Int): Boolean =
        s.isNotEmpty() && s.toByteArray(Charsets.UTF_8).size <= maxBytes &&
            s.trim() == s && !hasControlOrFormat(s)

    fun validFingerprint(s: String): Boolean =
        s.split('-').let { parts ->
            parts.size == 4 && parts.all { part ->
                part.length == 4 && part.all { it.isDigit() || it in 'a'..'f' }
            }
        }

    /** Strict UTF-8: String(bytes) silently substitutes U+FFFD,
     *  renaming a peer/file instead of refusing it (core get_str). */
    fun strictUtf8(bytes: ByteArray): String =
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes)).toString()

    /** Core `safe_file_name`: exact basename or refusal, never
     *  stripped/renamed (stripping launders ../../x into x). */
    fun isSafeFileName(name: String): Boolean {
        val stem = name.substringBefore('.').uppercase()
        val reserved = stem in setOf(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        )
        return name.isNotEmpty() &&
            name.toByteArray(Charsets.UTF_8).size <= 255 &&
            name.trim() == name && !name.endsWith('.') && !name.endsWith(' ') &&
            name.none { it in "/\\<>:"|?*" } && !hasControlOrFormat(name) && !reserved
    }

    /** Core `validate_pairing_secret`: a short ct1_ string must
     *  never skip PIN stretching as if high-entropy. */
    fun validatePairingSecret(secret: String) {
        if (secretKind(secret).toInt() == 1) {
            val hex = secret.substring(4)
            require(hex.length == 32 && hex.all { it.isDigit() || it in 'a'..'f' }) {
                "malformed pairing token"
            }
        } else {
            require(
                secret.isNotEmpty() && secret.length <= 64 &&
                    secret.trim() == secret && !hasControlOrFormat(secret)
            ) { "malformed pairing PIN" }
        }
    }

    /** UI credential: exactly a 6-digit PIN or canonical token. */
    fun isValidPinOrToken(secret: String): Boolean =
        (secret.length == 6 && secret.all { it.isDigit() }) ||
            (secret.startsWith("ct1_") &&
                runCatching { validatePairingSecret(secret) }.isSuccess)

    /** Union per-kind payload cap (core transport_frame_cap +
     *  handshake/PAKE caps); null = unknown kind, refused unread
     *  so a peer cannot force a 64 MiB allocation with a frame
     *  that is 33 bytes by design. Call sites with a tighter
     *  context cap (plaintext REJECT = 0) pass their own. */
    fun frameCap(kind: Byte): Int? = when (kind) {
        FRAME_HEADER -> 32 * 1024 * 1024 + 16
        FRAME_CHUNK -> 12 + CHUNK_SIZE + 16
        FRAME_DONE, FRAME_ACCEPT, FRAME_REJECT, FRAME_ACK -> 16
        FRAME_PAKE_1 -> 33
        FRAME_PAKE_2 -> 64
        FRAME_HANDSHAKE_1 -> 32 + 16 + 32
        FRAME_HANDSHAKE_2, FRAME_HANDSHAKE_3 -> 1024
        else -> null
    }

    /** "3f9a-c41d-77e0-1b2c": first 8 bytes of SHA-256(public key). */
    fun fingerprintOf(publicKey: ByteArray): String {
        require(publicKey.size == 32) { "bad public key" }
        val digest = sha256(publicKey)
        return (0 until 4).joinToString("-") { i ->
            "%02x%02x".format(digest[i * 2], digest[i * 2 + 1])
        }
    }

    fun generatePin(): String {
        val bytes = ByteArray(4)
        SecureRandom().nextBytes(bytes)
        val value = ((bytes[0].toInt() and 0xff) shl 24) or
            ((bytes[1].toInt() and 0xff) shl 16) or
            ((bytes[2].toInt() and 0xff) shl 8) or
            (bytes[3].toInt() and 0xff)
        return "%06d".format((value.toLong() and 0xffffffffL) % 1_000_000)
    }

    fun writeRawFrame(out: OutputStream, kind: Byte, payload: ByteArray) {
        val cap = frameCap(kind)
        require(cap != null && payload.size <= cap) { "frame too large" }
        out.write(byteArrayOf(PROTOCOL_VERSION, kind))
        out.write(
            byteArrayOf(
                (payload.size ushr 24).toByte(),
                (payload.size ushr 16).toByte(),
                (payload.size ushr 8).toByte(),
                payload.size.toByte(),
            )
        )
        out.write(payload)
        out.flush()
    }

    /** Pairing-secret kind byte declared in the first PAKE frame. */
    fun secretKind(secret: String): Byte = if (secret.startsWith("ct1_")) 1 else 0

    /** High-entropy QR pairing token: `ct1_` + 128 bits hex (core
     *  `generate_pairing_token`). Runs through the same PAKE. */
    fun generatePairingToken(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return "ct1_" + bytes.joinToString("") { "%02x".format(it) }
    }

    /** Returns (kind, payload). Rejects v1/v2 peers (no downgrade). */
    fun readRawFrame(
        input: DataInputStream,
        capForKind: (Byte) -> Int? = ::frameCap,
    ): Pair<Byte, ByteArray> {
        val head = ByteArray(6)
        input.readFully(head)
        require(head[0] == PROTOCOL_VERSION) {
            "unsupported protocol version (v1/v2 peers are rejected)"
        }
        val len = ((head[2].toInt() and 0xff) shl 24) or
            ((head[3].toInt() and 0xff) shl 16) or
            ((head[4].toInt() and 0xff) shl 8) or
            (head[5].toInt() and 0xff)
        val cap = capForKind(head[1])
        require(cap != null && len in 0..minOf(cap, MAX_FRAME)) { "frame too large" }
        val payload = ByteArray(len)
        input.readFully(payload)
        return head[1] to payload
    }
}

/**
 * Public device identity, as announced in mDNS TXT records and
 * authenticated inside the handshake. [id] is the first 16 bytes of
 * SHA-256(public key), so discovery, handshake and fingerprint all
 * name the same device across restarts (core: `DeviceIdentity::new`).
 */
data class DeviceIdentity(
    val id: ByteArray,
    val name: String,
    val platform: String,
    val publicKey: ByteArray,
) {
    val fingerprint: String get() = Protocol.fingerprintOf(publicKey)
    val idHex: String get() = id.joinToString("") { "%02x".format(it) }

    /** id[16] || public_key[32] || u16be len + name || u16be len + platform */
    fun encode(): ByteArray {
        require(id.size == 16 && publicKey.size == 32) { "bad device identity" }
        require(!publicKey.all { it.toInt() == 0 }) { "bad device identity" }
        require(id.contentEquals(Protocol.sha256(publicKey).copyOfRange(0, 16))) {
            "bad device identity"
        }
        require(Protocol.validDisplayField(name, 128)) { "bad device identity" }
        require(Protocol.validDisplayField(platform, 64)) { "bad device identity" }
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        val platformBytes = platform.toByteArray(Charsets.UTF_8)
        val out = ByteArray(16 + 32 + 2 + nameBytes.size + 2 + platformBytes.size)
        var pos = 0
        id.copyInto(out, pos); pos += 16
        publicKey.copyInto(out, pos); pos += 32
        pos = putStr(out, pos, nameBytes)
        putStr(out, pos, platformBytes)
        return out
    }

    companion object {
        fun of(name: String, publicKey: ByteArray): DeviceIdentity {
            val digest = Protocol.sha256(publicKey)
            return DeviceIdentity(
                id = digest.copyOfRange(0, 16),
                name = name,
                platform = "android",
                publicKey = publicKey,
            )
        }

        fun decode(data: ByteArray, offset: Int = 0): Pair<DeviceIdentity, Int> {
            require(offset in 0..data.size) { "identity truncated" }
            var pos = offset
            fun take(n: Int): ByteArray {
                require(pos + n <= data.size) { "identity truncated" }
                val slice = data.copyOfRange(pos, pos + n)
                pos += n
                return slice
            }
            fun getStr(): String {
                val lenBytes = take(2)
                val len = ((lenBytes[0].toInt() and 0xff) shl 8) or (lenBytes[1].toInt() and 0xff)
                return Protocol.strictUtf8(take(len))
            }
            val id = take(16)
            val publicKey = take(32)
            val name = getStr()
            val platform = getStr()
            // id is derived from the static key (core
            // decode_identity): a presented identity naming a
            // different key, or spoofing name/platform, refuses.
            require(!publicKey.all { it.toInt() == 0 }) { "bad device identity" }
            require(id.contentEquals(Protocol.sha256(publicKey).copyOfRange(0, 16))) {
                "bad device identity"
            }
            require(Protocol.validDisplayField(name, 128)) { "bad device identity" }
            require(Protocol.validDisplayField(platform, 64)) { "bad device identity" }
            return DeviceIdentity(id, name, platform, publicKey) to pos
        }

        private fun putStr(out: ByteArray, pos: Int, bytes: ByteArray): Int {
            require(bytes.size <= 0xffff) { "string too long" }
            out[pos] = (bytes.size ushr 8).toByte()
            out[pos + 1] = bytes.size.toByte()
            bytes.copyInto(out, pos + 2)
            return pos + 2 + bytes.size
        }
    }
}

data class FileMeta(val name: String, val size: Long, val sha256: ByteArray)

data class TransferHeader(val sender: DeviceIdentity, val files: List<FileMeta>) {
    /** MAGIC || identity || u32be count || per file: str name, u64be size, sha256[32] */
    fun encode(): ByteArray {
        require(files.size in 1..100_000) { "bad file count" }
        var total = 0L
        for (file in files) {
            require(Protocol.isSafeFileName(file.name)) { "unsafe file name" }
            require(file.size >= 0 && file.sha256.size == 32) { "bad file meta" }
            total = Math.addExact(total, file.size)
        }
        val parts = mutableListOf<ByteArray>()
        parts += Protocol.MAGIC
        parts += sender.encode()
        parts += be32(files.size)
        for (file in files) {
            val nameBytes = file.name.toByteArray(Charsets.UTF_8)
            parts += byteArrayOf((nameBytes.size ushr 8).toByte(), nameBytes.size.toByte())
            parts += nameBytes
            parts += be64(file.size)
            parts += file.sha256
        }
        return parts.fold(ByteArray(0)) { acc, part -> acc + part }
    }

    companion object {
        fun decode(data: ByteArray): TransferHeader {
            require(data.size >= 6 && data.copyOfRange(0, 6).contentEquals(Protocol.MAGIC)) {
                "bad transfer magic"
            }
            val (sender, afterIdentity) = DeviceIdentity.decode(data, 6)
            var pos = afterIdentity
            fun take(n: Int): ByteArray {
                require(pos + n <= data.size) { "header truncated" }
                val slice = data.copyOfRange(pos, pos + n)
                pos += n
                return slice
            }
            val count = be32Value(take(4))
            require(count in 1..100_000) { "bad file count" }
            // Capacity bounded by bytes present, not claimed count.
            val files = ArrayList<FileMeta>(minOf(count, (data.size - pos) / 43 + 1))
            var total = 0L
            repeat(count) {
                val lenBytes = take(2)
                val nameLen = ((lenBytes[0].toInt() and 0xff) shl 8) or (lenBytes[1].toInt() and 0xff)
                val name = Protocol.strictUtf8(take(nameLen))
                val size = be64Value(take(8))
                val hash = take(32)
                require(Protocol.isSafeFileName(name)) { "unsafe file name" }
                require(size >= 0) { "bad file size" }
                total = Math.addExact(total, size)
                files += FileMeta(name, size, hash)
            }
            require(pos == data.size) { "header trailing bytes" }
            return TransferHeader(sender, files)
        }

        private fun be32(value: Int) = byteArrayOf(
            (value ushr 24).toByte(), (value ushr 16).toByte(),
            (value ushr 8).toByte(), value.toByte(),
        )

        private fun be64(value: Long) =
            ByteArray(8) { i -> (value ushr (56 - 8 * i)).toByte() }

        private fun be32Value(bytes: ByteArray): Int =
            bytes.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xff) }

        private fun be64Value(bytes: ByteArray): Long =
            bytes.fold(0L) { acc, b -> (acc shl 8) or (b.toInt() and 0xff).toLong() }
    }
}

/** Chunk payload: u32be file index || u64be offset || data. */
fun encodeChunk(fileIndex: Int, offset: Long, data: ByteArray, length: Int): ByteArray {
    require(fileIndex >= 0 && offset >= 0) { "bad chunk" }
    require(length in 0..Protocol.CHUNK_SIZE && length <= data.size) { "bad chunk size" }
    val out = ByteArray(12 + length)
    for (i in 0 until 4) out[i] = (fileIndex ushr (24 - 8 * i)).toByte()
    for (i in 0 until 8) out[4 + i] = (offset ushr (56 - 8 * i)).toByte()
    data.copyInto(out, 12, 0, length)
    return out
}

fun decodeChunk(payload: ByteArray): Triple<Int, Long, ByteArray> {
    require(payload.size in 12..12 + Protocol.CHUNK_SIZE) { "bad chunk size" }
    var index = 0
    for (i in 0 until 4) index = (index shl 8) or (payload[i].toInt() and 0xff)
    var offset = 0L
    for (i in 0 until 8) offset = (offset shl 8) or (payload[4 + i].toInt() and 0xff).toLong()
    require(index >= 0 && offset >= 0) { "bad chunk" }
    return Triple(index, offset, payload.copyOfRange(12, payload.size))
}
