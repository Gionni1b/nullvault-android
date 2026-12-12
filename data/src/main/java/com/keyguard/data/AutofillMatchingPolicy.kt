package com.keyguard.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Enforces strict Autofill package/domain matching:
 * - Native Android apps are matched strictly by exact case-insensitive packageName equality
 *   (no substring/contains checks, eliminating package spoofing).
 * - Web domains are trusted ONLY when the requesting package belongs to a verified allowlist
 *   of known mobile browsers (and when verified on-device, is installed, non-debuggable,
 *   not signed by Android Debug key, and for legacy AOSP browser holds FLAG_SYSTEM).
 * - Subdomain matching is strictly unidirectional (`requestDomain` is a subdomain of
 *   a non-public-suffix `entryDomain`, never vice versa).
 */
object AutofillMatchingPolicy {

  const val LEGACY_AOSP_BROWSER_PACKAGE = "com.android.browser"

  val VERIFIED_BROWSER_PACKAGES: Set<String> =
    setOf(
      "com.android.chrome",
      "com.chrome.beta",
      "com.chrome.dev",
      "com.chrome.canary",
      "com.brave.browser",
      "com.brave.browser_beta",
      "com.brave.browser_nightly",
      "org.mozilla.firefox",
      "org.mozilla.firefox_beta",
      "org.mozilla.fenix",
      "org.mozilla.focus",
      "org.mozilla.klar",
      "com.microsoft.emmx",
      "com.microsoft.emmx.beta",
      "com.microsoft.emmx.dev",
      "com.microsoft.emmx.canary",
      "com.sec.android.app.sbrowser",
      "com.sec.android.app.sbrowser.beta",
      "com.opera.browser",
      "com.opera.mini.native",
      "com.opera.touch",
      "com.opera.gx",
      "com.vivaldi.browser",
      "com.duckduckgo.mobile.android",
      "org.torproject.torbrowser",
      "net.mullvad.mullvadbrowser",
      "com.kiwibrowser.browser",
      "com.ecosia.android",
      "com.qwant.liberty",
      "org.cromite.cromite",
    )

  /**
   * Common eTLD+1 and multi-tenant hosting suffixes where different subdomains are controlled
   * by unrelated third parties. Saving an entry at these exact roots must never match child subdomains.
   */
  val SHARED_PUBLIC_SUFFIXES: Set<String> =
    setOf(
      "github.io",
      "gitlab.io",
      "bitbucket.io",
      "herokuapp.com",
      "herokudns.com",
      "pages.dev",
      "workers.dev",
      "netlify.app",
      "vercel.app",
      "web.app",
      "firebaseapp.com",
      "appspot.com",
      "blogspot.com",
      "wordpress.com",
      "tumblr.com",
      "medium.com",
      "substack.com",
      "azurewebsites.net",
      "cloudfront.net",
      "s3.amazonaws.com",
      "amazonaws.com",
      "fly.dev",
      "railway.app",
      "render.com",
      "onrender.com",
      "glitch.me",
      "replit.app",
      "repl.co",
      "ngrok.io",
      "ngrok-free.app",
      "co.uk",
      "org.uk",
      "ac.uk",
      "gov.uk",
      "com.au",
      "net.au",
      "org.au",
      "co.jp",
      "ne.jp",
      "or.jp",
      "com.br",
      "com.mx",
      "co.in",
      "co.kr",
      "com.tw",
      "com.hk",
      "com.sg",
      "co.nz",
      "co.za",
    )

  fun isVerifiedBrowserPackage(
    packageName: String?,
    browserTrustOverride: ((String) -> Boolean)? = null,
  ): Boolean {
    val cleanPkg = packageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
    if (browserTrustOverride != null) {
      return browserTrustOverride(cleanPkg)
    }
    return cleanPkg in VERIFIED_BROWSER_PACKAGES
  }

  /**
   * Verifies on an actual Android device via PackageManager that [packageName]:
   * 1. Is in [VERIFIED_BROWSER_PACKAGES] or is the system-installed [LEGACY_AOSP_BROWSER_PACKAGE].
   * 2. Is currently installed on the device.
   * 3. Is not debuggable (`FLAG_DEBUGGABLE == 0`) and has valid non-debug X.509 signing certificates.
   * 4. For [LEGACY_AOSP_BROWSER_PACKAGE], holds `FLAG_SYSTEM` or `FLAG_UPDATED_SYSTEM_APP`.
   */
  fun isVerifiedBrowserOnDevice(context: Context, packageName: String?): Boolean {
    val cleanPkg = packageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
    val isKnownVerified = cleanPkg in VERIFIED_BROWSER_PACKAGES
    val isLegacyAosp = cleanPkg == LEGACY_AOSP_BROWSER_PACKAGE
    if (!isKnownVerified && !isLegacyAosp) return false

    val pm = context.packageManager
    val flags =
      PackageManager.GET_SIGNING_CERTIFICATES
    val pkgInfo: PackageInfo =
      try {
        @Suppress("DEPRECATION")
        val legacyFlags = PackageManager.GET_SIGNATURES
        pm.getPackageInfo(
          cleanPkg,
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) flags else legacyFlags,
        )
      } catch (_: PackageManager.NameNotFoundException) {
        return false
      } catch (_: Exception) {
        return false
      }

    val appInfo = pkgInfo.applicationInfo ?: return false
    if ((appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
      return false
    }
    if (isLegacyAosp) {
      val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
      if ((appInfo.flags and systemFlags) == 0) {
        return false
      }
    }

    val sigBytesList = extractSignatureBytes(pkgInfo)
    if (sigBytesList.isEmpty()) return false

    val certFactory = runCatching { CertificateFactory.getInstance("X.509") }.getOrNull() ?: return false
    val sha256 = MessageDigest.getInstance("SHA-256")
    for (rawCert in sigBytesList) {
      val cert =
        runCatching { certFactory.generateCertificate(ByteArrayInputStream(rawCert)) as? X509Certificate }
          .getOrNull() ?: return false
      val subjectDn = cert.subjectX500Principal?.name.orEmpty()
      val issuerDn = cert.issuerX500Principal?.name.orEmpty()
      if (subjectDn.contains("CN=Android Debug", ignoreCase = true) ||
        issuerDn.contains("CN=Android Debug", ignoreCase = true)
      ) {
        return false
      }
      // Ensure digest computation succeeds cleanly.
      val digest = sha256.digest(cert.encoded)
      if (digest.size != 32) return false
    }
    return true
  }

  private fun extractSignatureBytes(pkgInfo: PackageInfo): List<ByteArray> {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      val signingInfo = pkgInfo.signingInfo ?: return emptyList()
      val sigs =
        if (signingInfo.hasMultipleSigners()) {
          signingInfo.apkContentsSigners
        } else {
          signingInfo.signingCertificateHistory
        }
      sigs?.map { it.toByteArray() } ?: emptyList()
    } else {
      @Suppress("DEPRECATION")
      pkgInfo.signatures?.map { it.toByteArray() } ?: emptyList()
    }
  }

  fun trustedWebDomain(
    packageName: String?,
    webDomain: String?,
    browserTrustOverride: ((String) -> Boolean)? = null,
  ): String? {
    if (!isVerifiedBrowserPackage(packageName, browserTrustOverride)) return null
    return normalizeDomain(webDomain)
  }

  /**
   * Resolves the canonical identifier to persist on Autofill save requests.
   * Only trusts webDomain when the host package is a verified browser.
   */
  fun resolveTargetIdentifier(
    packageName: String?,
    webDomain: String?,
    browserTrustOverride: ((String) -> Boolean)? = null,
  ): String {
    return trustedWebDomain(packageName, webDomain, browserTrustOverride)
      ?: packageName?.trim()?.takeIf { it.isNotEmpty() }
      ?: ""
  }

  fun isSubdomainMatch(entryDomain: String?, requestDomain: String?): Boolean {
    val normEntry = normalizeDomain(entryDomain) ?: return false
    val normReq = normalizeDomain(requestDomain) ?: return false
    if (normEntry == normReq) return false
    if (!normEntry.contains('.') || normEntry in SHARED_PUBLIC_SUFFIXES) return false
    return normReq.endsWith(".$normEntry")
  }

  fun filterMatchingEntries(
    entries: List<VaultEntry>,
    packageName: String?,
    webDomain: String?,
    browserTrustOverride: ((String) -> Boolean)? = null,
  ): List<VaultEntry> {
    val cleanPkg = packageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
    val trustedDomain = trustedWebDomain(packageName, webDomain, browserTrustOverride)
    if (cleanPkg == null && trustedDomain == null) return emptyList()

    return entries.filter { entry ->
      val target = entry.packageOrDomain.trim().lowercase()
      if (target.isEmpty()) return@filter false

      val targetAsPackage =
        target.takeUnless { it.contains("://") || it.contains('/') || it.contains(':') }
      val pkgHit = cleanPkg != null && targetAsPackage == cleanPkg

      val targetDomain = normalizeDomain(target)
      val domainHit =
        trustedDomain != null &&
          targetDomain != null &&
          (targetDomain == trustedDomain || isSubdomainMatch(targetDomain, trustedDomain))

      domainHit || pkgHit
    }
  }

  fun identifiersMatch(a: String, b: String): Boolean {
    val normA = normalizeDomain(a) ?: a.trim().lowercase()
    val normB = normalizeDomain(b) ?: b.trim().lowercase()
    return normA == normB
  }

  fun normalizeDomain(raw: String?): String? {
    val trimmed = raw?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return null
    val withoutScheme =
      trimmed
        .removePrefix("https://")
        .removePrefix("http://")
        .substringBefore('/')
        .substringBefore('?')
        .substringBefore('#')
        .substringBefore(':')
        .removePrefix("www.")
        .trimEnd('.')
    return withoutScheme.takeIf { it.isNotEmpty() && !it.contains(' ') }
  }
}
