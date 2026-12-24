package com.crabbyfiles.app

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.nio.file.Files
import java.nio.file.StandardOpenOption

/**
 * Send/receive flows mirroring core `send_files` / `receive_once`:
 * handshake -> HEADER frame -> ACCEPT/REJECT -> CHUNK frames
 * (64 KiB) -> DONE -> ACK after per-file SHA-256 verification.
 * Partial outputs are deleted on any failure.
 *
 * All functions block; call from a background thread / coroutine.
 * STATUS: skeleton, never compiled or run against a desktop peer.
 */
object Transfer {

    data class OutgoingFile(val uri: Uri, val name: String, val size: Long, val sha256: ByteArray)

    /** Hash SAF-picked files (streaming; never load whole files). */
    fun prepareOutgoing(resolver: ContentResolver, uris: List<Uri>): List<OutgoingFile> {
        require(uris.isNotEmpty() && uris.size <= 100_000) { "bad file count" }
        return uris.map { uri ->
            var name = "file"
            var size = -1L
            resolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0) name = cursor.getString(nameIdx) ?: name
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
                }
            }
            val digest = MessageDigest.getInstance("SHA-256")
            var counted = 0L
            val buffer = ByteArray(Protocol.CHUNK_SIZE)
            resolver.openInputStream(uri)?.use { input ->
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                    counted = Math.addExact(counted, n.toLong())
                }
            } ?: throw IllegalStateException("cannot open $uri")
            // Declared size must be the counted size: a cursor
            // size disagreeing with the hashed bytes would put
            // a false size in the header (receiver size check).
            require(size < 0 || size == counted) { "file changed during prepare" }
            require(Protocol.isSafeFileName(name)) { "unsafe file name" }
            OutgoingFile(uri, name, counted, digest.digest())
        }
    }

    fun sendFiles(
        resolver: ContentResolver,
        host: String,
        port: Int,
        local: LocalIdentity,
        secret: String,
        files: List<OutgoingFile>,
        onProgress: (sentBytes: Long, totalBytes: Long) -> Unit = { _, _ -> },
    ) {
        require(files.isNotEmpty() && files.size <= 100_000) { "bad file count" }
        Protocol.validatePairingSecret(secret)
        val header = TransferHeader(
            sender = local.device,
            files = files.map { FileMeta(it.name, it.size, it.sha256) },
        )
        val socket = Socket()
        socket.connect(InetSocketAddress(host, port), 10_000)
        socket.soTimeout = 120_000
        socket.use {
            val channel = initiatorHandshake(socket, local, secret)
            channel.sendFrame(Protocol.FRAME_HEADER, header.encode())
            val (kind, _) = channel.recvFrame()
            if (kind == Protocol.FRAME_REJECT) throw NearbyRejected()
            require(kind == Protocol.FRAME_ACCEPT) { "expected accept" }
            // A user may pause for a long time on the desktop side;
            // don't let the socket timeout kill a healthy session.
            socket.soTimeout = 3_600_000
            var total = 0L
            for (file in files) total = Math.addExact(total, file.size)
            var sent = 0L
            val buffer = ByteArray(Protocol.CHUNK_SIZE)
            files.forEachIndexed { index, file ->
                var offset = 0L
                resolver.openInputStream(file.uri)?.use { input ->
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        require(n > 0) { "file read made no progress" }
                        require(offset + n <= file.size) { "file changed during send" }
                        channel.sendFrame(
                            Protocol.FRAME_CHUNK,
                            encodeChunk(index, offset, buffer, n),
                        )
                        offset += n
                        sent += n
                        onProgress(sent, total)
                    }
                } ?: throw IllegalStateException("cannot open ${file.uri}")
                require(offset == file.size) { "file changed during send" }
            }
            channel.sendFrame(Protocol.FRAME_DONE, ByteArray(0))
            val (ackKind, _) = channel.recvFrame()
            require(ackKind == Protocol.FRAME_ACK) { "expected ack" }
        }
    }

    /**
     * Accept one incoming transfer on [listener]. [confirm] is shown
     * the authenticated sender + file list and returns accept/decline
     * (desktop: PIN accept prompt, trusted-device auto-accept).
     * Files land in [destDir]; TODO move to MediaStore Downloads /
     * a user-picked SAF tree so they are visible outside the app.
     */
    fun receiveOnce(
        listener: ServerSocket,
        destDir: File,
        local: LocalIdentity,
        secrets: List<String>,
        confirm: (sender: DeviceIdentity, files: List<FileMeta>) -> Boolean,
        onProgress: (receivedBytes: Long, totalBytes: Long) -> Unit = { _, _ -> },
    ): List<File> {
        require(secrets.isNotEmpty()) { "no pairing secret" }
        secrets.forEach { Protocol.validatePairingSecret(it) }
        val socket = listener.accept()
        socket.soTimeout = 120_000
        socket.use {
            val channel = responderHandshake(socket, local, secrets)
            val (kind, payload) = channel.recvFrame()
            require(kind == Protocol.FRAME_HEADER) { "expected header" }
            val header = TransferHeader.decode(payload)
            require(header.sender.publicKey.contentEquals(channel.remoteStatic)) {
                "header sender is not the handshake peer"
            }
            if (!confirm(header.sender, header.files)) {
                channel.sendFrame(Protocol.FRAME_REJECT, ByteArray(0))
                throw NearbyRejected()
            }
            socket.soTimeout = 3_600_000
            require(destDir.mkdirs() || destDir.isDirectory) { "cannot create destination" }
            require(!Files.isSymbolicLink(destDir.toPath())) { "destination is a symlink" }
            // Prepare outputs: exact names (decode already
            // refused unsafe ones), unique-ified against both
            // existing files and later header names, created
            // CREATE_NEW so a planted file/symlink is never
            // truncated through.
            val reservedNames = header.files.map { it.name }.toMutableSet()
            val outputs = header.files.map { meta ->
                val base = safeFileName(meta.name)
                var candidate = base
                var n = 1
                while (File(destDir, candidate).exists() ||
                    (candidate != base && candidate in reservedNames)
                ) {
                    candidate = "$base (${n++})"
                    require(candidate.toByteArray(Charsets.UTF_8).size <= 255) {
                        "unsafe file name"
                    }
                }
                reservedNames += candidate
                val file = File(destDir, candidate)
                val stream = Files.newOutputStream(
                    file.toPath(),
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE,
                )
                Output(file, stream, MessageDigest.getInstance("SHA-256"), 0L)
            }
            var total = 0L
            for (meta in header.files) total = Math.addExact(total, meta.size)
            var received = 0L
            try {
                channel.sendFrame(Protocol.FRAME_ACCEPT, ByteArray(0))
                while (true) {
                    val (frameKind, framePayload) = channel.recvFrame()
                    when (frameKind) {
                        Protocol.FRAME_CHUNK -> {
                            val (index, offset, data) = decodeChunk(framePayload)
                            require(index in outputs.indices) { "chunk file index out of range" }
                            val out = outputs[index]
                            require(offset == out.written) { "chunk out of order" }
                            require(data.isNotEmpty()) { "empty chunk" }
                            require(out.written + data.size <= header.files[index].size) {
                                "chunk exceeds declared file size"
                            }
                            out.stream.write(data)
                            out.digest.update(data)
                            out.written += data.size
                            received += data.size
                            onProgress(received, total)
                        }
                        Protocol.FRAME_DONE -> {
                            require(outputs.indices.all {
                                outputs[it].written == header.files[it].size
                            }) { "transfer incomplete" }
                            break
                        }
                        else -> throw IllegalStateException("unexpected frame kind $frameKind")
                    }
                }
                outputs.forEachIndexed { index, out ->
                    out.stream.close()
                    val meta = header.files[index]
                    require(out.written == meta.size) { "size mismatch for ${meta.name}" }
                    require(out.digest.digest().contentEquals(meta.sha256)) {
                        "sha-256 mismatch for ${meta.name}"
                    }
                }
            } catch (e: Exception) {
                // Partial outputs are removed on any failure.
                outputs.forEach { out ->
                    runCatching { out.stream.close() }
                    runCatching { out.file.delete() }
                }
                throw e
            }
            channel.sendFrame(Protocol.FRAME_ACK, ByteArray(0))
            return outputs.map { it.file }
        }
    }

    private class Output(
        val file: File,
        val stream: java.io.OutputStream,
        val digest: MessageDigest,
        var written: Long,
    )

    /** Exact basename or refusal (core `safe_file_name`):
     *  stripping ../../x to x silently renames the file. */
    fun safeFileName(name: String): String {
        require(Protocol.isSafeFileName(name)) { "unsafe file name" }
        return name
    }
}
