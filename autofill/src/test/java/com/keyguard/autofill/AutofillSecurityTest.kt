package com.keyguard.autofill

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import com.keyguard.data.AutofillMatchingPolicy
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AutofillSecurityTest {

  @Test
  fun `on device browser verification rejects uninstalled, debuggable, debug-signed, and non-system aosp browser`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val shadowPm = Shadows.shadowOf(context.packageManager)

    // Uninstalled browser package fails closed.
    assertFalse(AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, "com.android.browser"))
    assertFalse(AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, "com.android.chrome"))

    val releaseCert = Signature(Base64.decode(RELEASE_CERT_DER_B64, Base64.DEFAULT))
    val androidDebugCert = Signature(Base64.decode(DEBUG_CERT_DER_B64, Base64.DEFAULT))

    // Non-system sideloaded com.android.browser -> rejected.
    shadowPm.installPackage(
      buildBrowserPkgInfo(
        pkg = "com.android.browser",
        flags = 0,
        sig = releaseCert,
      ),
    )
    assertFalse(AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, "com.android.browser"))

    // System com.android.browser with valid non-debug cert -> accepted.
    shadowPm.installPackage(
      buildBrowserPkgInfo(
        pkg = "com.android.browser",
        flags = ApplicationInfo.FLAG_SYSTEM,
        sig = releaseCert,
      ),
    )
    assertTrue(AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, "com.android.browser"))

    // Verified Chrome with FLAG_DEBUGGABLE -> rejected.
    shadowPm.installPackage(
      buildBrowserPkgInfo(
        pkg = "com.android.chrome",
        flags = ApplicationInfo.FLAG_DEBUGGABLE,
        sig = releaseCert,
      ),
    )
    assertFalse(AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, "com.android.chrome"))

    // Verified Chrome signed with CN=Android Debug -> rejected.
    shadowPm.installPackage(
      buildBrowserPkgInfo(
        pkg = "com.android.chrome",
        flags = 0,
        sig = androidDebugCert,
      ),
    )
    assertFalse(AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, "com.android.chrome"))

    // Clean installed release Chrome with valid non-debug cert -> accepted.
    shadowPm.installPackage(
      buildBrowserPkgInfo(
        pkg = "com.android.chrome",
        flags = 0,
        sig = releaseCert,
      ),
    )
    assertTrue(AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, "com.android.chrome"))
  }

  private fun buildBrowserPkgInfo(
    pkg: String,
    flags: Int,
    sig: Signature,
  ): PackageInfo {
    val appInfo =
      ApplicationInfo().apply {
        packageName = pkg
        this.flags = flags
      }
    val signingInfoObj = SigningInfo()
    Shadows.shadowOf(signingInfoObj).setSignatures(arrayOf(sig))
    return PackageInfo().apply {
      packageName = pkg
      applicationInfo = appInfo
      @Suppress("DEPRECATION")
      signatures = arrayOf(sig)
      signingInfo = signingInfoObj
    }
  }

  companion object {
    // Self-signed X.509 certificate with CN=NullVaultBrowserRelease, O=Test
    private const val RELEASE_CERT_DER_B64 =
      "MIIDQzCCAiugAwIBAgIUdJb67sOaImu5r++yhXr8HC2AbrEwDQYJKoZIhvcNAQEL" +
        "BQAwMTEgMB4GA1UEAwwXTnVsbFZhdWx0QnJvd3NlclJlbGVhc2UxDTALBgNVBAoM" +
        "BFRlc3QwHhcNMjYxMjExMTY0NzM4WhcNMzYxMjA4MTY0NzM4WjAxMSAwHgYDVQQD" +
        "DBdOdWxsVmF1bHRCcm93c2VyUmVsZWFzZTENMAsGA1UECgwEVGVzdDCCASIwDQYJ" +
        "KoZIhvcNAQEBBQADggEPADCCAQoCggEBANrsSFJH0mUdqg177PRDtIVMUMC7mb8J" +
        "okUle/6UVzzjADKD5IXOXXEzMKd1zIpVEIQt3lBXZvyw7Ob0WCobZHd37Na4jZhn" +
        "Ppp2Ysqf0CJ/441CdHn3ZTyxLIJkhr3tR0wPmwrtJzpEOmZI9yaoJeEK8PDOyQwb" +
        "wd0IV6yV29DLmxR4jFlpkfnamhc7wRxOM5zzIkDzKy2mMGPzWnBjpMQw9Fmrr/UC" +
        "tTzrZuuqva6VYPeDM/Y63gZmgf7Ak5+CyBa5dVaBEvPBRPnNwIP/VvwJxfmHgIPe" +
        "PLhAOcpz98kZz+TfPpBGxMqAVXSBNNboGBgvZ/ijFg80Y8tQElXiD3sCAwEAAaNT" +
        "MFEwHQYDVR0OBBYEFHWD6JAUoTDhuAv2SoMdGPhzPPUrMB8GA1UdIwQYMBaAFHWD" +
        "6JAUoTDhuAv2SoMdGPhzPPUrMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL" +
        "BQADggEBAA2DXm6oMWoO4LS1KuPp5kpwvippai68jjUWMZTJ9LVSpAHrq2kB/cJm" +
        "NugCgoAwTZS1DPwIWL05qRyK6FpWXcIO+ctJ1xE+QJ38Jsx90YT4A6eppnVXTBl9" +
        "HsRa3kljOsj8tTWghp9+QTbMTE1Sw9zTOTgyfqoiU9g1Et/57xgumGBAwZb4PYdE" +
        "CECeJ4dgwfNAQoh87N7EHnICSajnUGWrCoG3rU47c4EMTLfzKa8wZ0KNAyLb9qva" +
        "xhUyeHvDkw6J4Y6nN7EAPsP9lNM7xyG4ln9wCHbZsyLCEfEGiXbvo5NdnuSC6V2t" +
        "F2ypzjvfpliNh670ywwRas3oaTwG4Vw="

    // Self-signed X.509 certificate with CN=Android Debug, O=Android
    private const val DEBUG_CERT_DER_B64 =
      "MIIDNTCCAh2gAwIBAgIUVm6SzezPm2zGO7SUxT5h9WOr9nwwDQYJKoZIhvcNAQEL" +
        "BQAwKjEWMBQGA1UEAwwNQW5kcm9pZCBEZWJ1ZzEQMA4GA1UECgwHQW5kcm9pZDAe" +
        "Fw0yNjEyMTExNjQ3MzhaFw0zNjEyMDgxNjQ3MzhaMCoxFjAUBgNVBAMMDUFuZHJv" +
        "aWQgRGVidWcxEDAOBgNVBAoMB0FuZHJvaWQwggEiMA0GCSqGSIb3DQEBAQUAA4IB" +
        "DwAwggEKAoIBAQDGrWJoYf9H5lo1M8L/ITK4qPpvuj+VV3XNVM4q9GZ4mMd0CubR" +
        "leNqOHGMWNwio0dZ0LG5n/3eGJH4P6b5E3uIl7UXw2BO5SUCytiLbFcsCTeNQfnM" +
        "VBS7zyetUuILWdpf3wptsqaSzco98h7zizUq+704rwibHxbrOFmf8yy42AUItjjO" +
        "WMUgLdQ3bxO1WqDpBPxVEPS6deqfkjVU9AlR0NiwiEsBYbYFi4MxPA4WzwjfpNd2" +
        "pJCZOztmgOn8z5eKQmo144A6aaIMAvqKnmsAsJH97r0wGgQciVtAK3c/fcY98LLJ" +
        "yFGY2VcLS2N4HNnTGfnt3eoTjrKBUytzXpdnAgMBAAGjUzBRMB0GA1UdDgQWBBRQ" +
        "OjvCGOWC6pCkRpX6EFsU7bHQCjAfBgNVHSMEGDAWgBRQOjvCGOWC6pCkRpX6EFsU" +
        "7bHQCjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAOH2wBOQab" +
        "g8AuU8rNjLfWwD20hbH16WHvQ2uo5et83Bhx3wAHDikp1VsvRezLgwjl/oTry2fS" +
        "kPUldKc7dtPqVSc4N8rw4vrOLlr7mBVIomlPQqXaX0aoHZagMemCn4u9P0GFYpDC" +
        "s93UmNffKAaG3toUwz26D8TqoJcgIQvSB5jmVtKXUsHc1jvcT9c3LchokCRo5JGk" +
        "vJB0vqT9BR5RBLGd1UMVQRXwnpMBJFiVSEIzaxEBgP7vgF45XkX0Dinh4JfTS3o2" +
        "USh25lPpbd1nL0+ycfNdIWx+qkDbYC5PcE0YglvAA7XFy2eCDWHbHvvfW3mL01mT" +
        "CoUz81IEwaO9"
  }
}
