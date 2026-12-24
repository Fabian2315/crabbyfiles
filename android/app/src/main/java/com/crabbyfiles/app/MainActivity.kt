package com.crabbyfiles.app

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.net.ServerSocket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Skeleton UI (framework views only, no Compose/AndroidX yet):
 * discovered-device list, SAF multi-file pick, PIN entry, send;
 * receive toggle that advertises via NSD and shows the PIN.
 *
 * STATUS: never compiled or run — no Android SDK in the dev VM.
 * See docs/ANDROID.md for the honest status and TODO list.
 */
class MainActivity : Activity() {

    private val executor = Executors.newCachedThreadPool()
    private lateinit var discovery: Discovery
    private lateinit var identity: LocalIdentity
    private val devices = mutableListOf<DiscoveredDevice>()
    private lateinit var deviceAdapter: ArrayAdapter<String>
    private var selectedDevice: DiscoveredDevice? = null
    private var pickedFiles: List<Uri> = emptyList()
    private val receiving = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null

    private lateinit var statusView: TextView
    private lateinit var pinInput: EditText
    private lateinit var receiveButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        discovery = Discovery(this)
        // TODO: persisted identity (Keystore-wrapped secret) so the
        // fingerprint is stable across restarts; see Noise.kt.
        val deviceName = Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME)
            ?: Build.MODEL ?: "Android"
        identity = LocalIdentity.generate(deviceName)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }
        root.addView(TextView(this).apply {
            text = "Crabby Nearby\n${identity.device.name} · key ${identity.device.fingerprint}"
            textSize = 20f
        })

        val deviceList = ListView(this)
        deviceAdapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, mutableListOf())
        deviceList.adapter = deviceAdapter
        deviceList.setOnItemClickListener { _, _, position, _ ->
            selectedDevice = devices.getOrNull(position)
            status("Selected ${selectedDevice?.name}")
        }
        root.addView(
            deviceList,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 600),
        )

        root.addView(Button(this).apply {
            text = "Pick files to send"
            setOnClickListener { pickFiles() }
        })
        pinInput = EditText(this).apply {
            hint = "6-digit PIN shown on the receiver"
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        root.addView(pinInput)
        root.addView(Button(this).apply {
            text = "Send"
            setOnClickListener { sendPicked() }
        })
        receiveButton = Button(this).apply {
            text = "Receive: off"
            setOnClickListener { toggleReceive() }
        }
        root.addView(receiveButton)

        statusView = TextView(this)
        root.addView(ScrollView(this).apply { addView(statusView) })
        setContentView(root)

        handleIncomingIntent(intent)
        discovery.startBrowsing(
            onFound = { device ->
                runOnUiThread {
                    devices.removeAll { it.fingerprint == device.fingerprint }
                    devices += device
                    refreshDeviceList()
                }
            },
            onLost = { name ->
                runOnUiThread {
                    devices.removeAll { it.name == name }
                    refreshDeviceList()
                }
            },
        )
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onDestroy() {
        receiving.set(false)
        runCatching { serverSocket?.close() }
        discovery.shutdown()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun refreshDeviceList() {
        deviceAdapter.clear()
        deviceAdapter.addAll(devices.map {
            "${it.name} (${it.platform}) · ${it.fingerprint}"
        })
        deviceAdapter.notifyDataSetChanged()
    }

    private fun status(message: String) {
        runOnUiThread { statusView.append("$message\n") }
    }

    /** SAF multi-pick; grants are taken persistable where offered. */
    private fun pickFiles() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQUEST_PICK_FILES)
    }

    @Deprecated("Skeleton uses the classic API to stay AndroidX-free; migrate to ActivityResultContracts")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_PICK_FILES || resultCode != RESULT_OK || data == null) return
        val uris = mutableListOf<Uri>()
        data.clipData?.let { clip ->
            for (i in 0 until clip.itemCount) uris += clip.getItemAt(i).uri
        }
        data.data?.let { uris += it }
        for (uri in uris) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    uri, Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            }
        }
        pickedFiles = uris
        status("Picked ${uris.size} file(s)")
    }

    private fun sendPicked() {
        val device = selectedDevice
        val pin = pinInput.text.toString().trim()
        when {
            device == null -> status("Pick a device first")
            pickedFiles.isEmpty() -> status("Pick files first")
            !Protocol.isValidPinOrToken(pin) ->
                status("Enter the receiver's 6-digit PIN or pairing token")
            else -> executor.execute {
                try {
                    val files = Transfer.prepareOutgoing(contentResolver, pickedFiles)
                    Transfer.sendFiles(
                        contentResolver,
                        device.host.hostAddress ?: error("no host"),
                        device.port,
                        identity,
                        pin,
                        files,
                    ) { sent, total -> status("Sent $sent / $total bytes") }
                    status("Transfer complete")
                } catch (e: Exception) {
                    status("Send failed: ${e.message}")
                }
            }
        }
    }

    private fun toggleReceive() {
        if (receiving.get()) {
            receiving.set(false)
            runCatching { serverSocket?.close() }
            discovery.stopAdvertising()
            receiveButton.text = "Receive: off"
            return
        }
        val pin = Protocol.generatePin()
        val token = Protocol.generatePairingToken()
        receiving.set(true)
        receiveButton.text = "Receive: on · PIN $pin (tap to stop)"
        executor.execute {
            try {
                val listener = ServerSocket(0) // ephemeral port, advertised via NSD
                serverSocket = listener
                discovery.startAdvertising(identity.device, listener.localPort)
                status("Receiving on port ${listener.localPort}, PIN $pin")
                while (receiving.get()) {
                    val destDir = File(getExternalFilesDir(null), "received")
                    val written = Transfer.receiveOnce(
                        listener, destDir, identity, listOf(pin, token),
                        confirm = { sender, files -> confirmIncoming(sender, files) },
                    ) { received, total -> status("Received $received / $total bytes") }
                    status("Received ${written.size} file(s) into ${destDir.path}")
                }
            } catch (e: Exception) {
                if (receiving.get()) status("Receive failed: ${e.message}")
            } finally {
                discovery.stopAdvertising()
            }
        }
    }

    /** Accept prompt; blocks the transfer thread until answered. */
    private fun confirmIncoming(sender: DeviceIdentity, files: List<FileMeta>): Boolean {
        // TODO: trusted-device TOFU store (core TrustStore parity):
        // pin sender key on accept, warn on key mismatch, optional
        // per-device auto-accept.
        val latch = java.util.concurrent.CountDownLatch(1)
        var accepted = false
        runOnUiThread {
            // Bounded prompt: 100k names must not bury Accept.
            val shown = files.take(20).joinToString("\n") { "${it.name} (${it.size} bytes)" }
            val summary = if (files.size > 20) {
                "$shown\n… and ${files.size - 20} more file(s)"
            } else shown
            AlertDialog.Builder(this)
                .setTitle("Receive from ${sender.name}?")
                .setMessage("Key ${sender.fingerprint} · PIN verified · encrypted\n\n$summary")
                .setPositiveButton("Accept") { _, _ -> accepted = true; latch.countDown() }
                .setNegativeButton("Decline") { _, _ -> latch.countDown() }
                .setOnCancelListener { latch.countDown() }
                .show()
        }
        latch.await()
        return accepted
    }

    /** Share-sheet SEND / SEND_MULTIPLE and crabby-share://pair links. */
    private fun handleIncomingIntent(intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_SEND -> {
                @Suppress("DEPRECATION")
                (intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))?.let {
                    pickedFiles = listOf(it)
                    status("Shared 1 file — pick a device and enter its PIN")
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                @Suppress("DEPRECATION")
                val uris = intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
                if (!uris.isNullOrEmpty()) {
                    pickedFiles = uris
                    status("Shared ${uris.size} files — pick a device and enter its PIN")
                }
            }
            Intent.ACTION_VIEW -> {
                // crabby-share://pair?v=3&name=..&fp=..&tok=ct1_..&addr=host:port (legacy pin= still parses)
                val uri = intent.data ?: return
                // Exact v3 link, exactly one credential, canonical
                // secret: a v2/ambiguous/malformed link must not
                // pre-fill a downgraded or weakened pairing.
                val tok = uri.getQueryParameter("tok")
                val legacyPin = uri.getQueryParameter("pin")
                val credential = tok ?: legacyPin
                val valid = uri.scheme == "crabby-share" && uri.host == "pair" &&
                    uri.getQueryParameter("v") == Protocol.PROTOCOL_VERSION.toString() &&
                    (tok == null) != (legacyPin == null) && credential != null &&
                    runCatching { Protocol.validatePairingSecret(credential) }.isSuccess &&
                    (legacyPin == null ||
                        (legacyPin.length == 6 && legacyPin.all { it.isDigit() }))
                if (!valid) {
                    status("Invalid or outdated pairing link")
                    return
                }
                pinInput.setText(credential)
                val name = uri.getQueryParameter("name")
                    ?.takeIf { Protocol.validDisplayField(it, 128) }
                status("Pairing link${name?.let { " for $it" } ?: ""} — pick the device to send")
            }
        }
    }

    companion object {
        private const val REQUEST_PICK_FILES = 1
    }
}
