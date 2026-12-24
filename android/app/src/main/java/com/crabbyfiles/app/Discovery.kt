package com.crabbyfiles.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import java.net.InetAddress

/**
 * mDNS/DNS-SD discovery via Android NSD, matching the desktop
 * announcement in `crates/core/src/nearby.rs::encode_announcement`:
 * service type `_crabby-share._tcp`, instance name = device name
 * (dots replaced with dashes), TXT records id/name/platform/fp/v.
 *
 * Desktop peers browse with raw UDP multicast to 224.0.0.251:5353;
 * NSD speaks the same wire protocol, so the two should interoperate
 * — TODO(verify) on a real LAN (the dev VM blocks UDP multicast).
 */
data class DiscoveredDevice(
    val name: String,
    val platform: String,
    val fingerprint: String,
    val host: InetAddress,
    val port: Int,
)

class Discovery(context: Context) {
    private val nsd = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val wifi = context.applicationContext
        .getSystemService(Context.WIFI_SERVICE) as WifiManager
    private var multicastLock: WifiManager.MulticastLock? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var registrationListener: NsdManager.RegistrationListener? = null

    /** Browse for nearby devices; [onFound] fires on NSD's thread. */
    fun startBrowsing(onFound: (DiscoveredDevice) -> Unit, onLost: (String) -> Unit) {
        acquireMulticastLock()
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                onLost(serviceInfo.serviceName)
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                // Resolve to get host/port/TXT. resolveService is
                // deprecated on API 34+ in favor of
                // registerServiceInfoCallback; TODO migrate.
                @Suppress("DEPRECATION")
                nsd.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(info: NsdServiceInfo) {
                        val txt = info.attributes
                        fun attr(key: String): String? =
                            txt[key]?.let { runCatching { Protocol.strictUtf8(it) }.getOrNull() }
                        if (attr("v") != Protocol.PROTOCOL_VERSION.toString()) return
                        // TXT is unauthenticated display data: spoofing
                        // names/fingerprints and bogus ports refuse
                        // instead of reaching the pairing UI.
                        val name = attr("name")?.takeIf { it.isNotEmpty() } ?: info.serviceName
                        val platform = attr("platform") ?: return
                        val fingerprint = attr("fp") ?: return
                        if (!Protocol.validDisplayField(name, 128)) return
                        if (!Protocol.validDisplayField(platform, 64)) return
                        if (!Protocol.validFingerprint(fingerprint)) return
                        if (info.port !in 1..65535) return
                        @Suppress("DEPRECATION")
                        val host = info.host ?: return
                        onFound(
                            DiscoveredDevice(
                                name = name,
                                platform = platform,
                                fingerprint = fingerprint,
                                host = host,
                                port = info.port,
                            )
                        )
                    }
                })
            }
        }
        discoveryListener = listener
        nsd.discoverServices(Protocol.SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    fun stopBrowsing() {
        discoveryListener?.let { runCatching { nsd.stopServiceDiscovery(it) } }
        discoveryListener = null
    }

    /** Announce this device while receiving (visibility permitting). */
    fun startAdvertising(identity: DeviceIdentity, port: Int) {
        require(port in 1..65535) { "bad port" }
        identity.encode() // refuse advertising a spoofing identity
        acquireMulticastLock()
        val info = NsdServiceInfo().apply {
            serviceName = identity.name.replace('.', '-')
            serviceType = Protocol.SERVICE_TYPE
            setPort(port)
            setAttribute("id", identity.idHex)
            setAttribute("name", identity.name)
            setAttribute("platform", identity.platform)
            setAttribute("fp", identity.fingerprint)
            setAttribute("v", Protocol.PROTOCOL_VERSION.toString())
        }
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) {}
            override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {}
            override fun onServiceUnregistered(info: NsdServiceInfo) {}
            override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) {}
        }
        registrationListener = listener
        nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    fun stopAdvertising() {
        registrationListener?.let { runCatching { nsd.unregisterService(it) } }
        registrationListener = null
    }

    fun shutdown() {
        stopBrowsing()
        stopAdvertising()
        multicastLock?.let { if (it.isHeld) it.release() }
        multicastLock = null
    }

    private fun acquireMulticastLock() {
        if (multicastLock == null) {
            multicastLock = wifi.createMulticastLock("crabby-nearby").apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }
}
