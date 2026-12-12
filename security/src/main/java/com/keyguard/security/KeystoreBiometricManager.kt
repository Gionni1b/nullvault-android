package com.keyguard.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

enum class HardwareSecurityLevel {
  STRONGBOX,
  TEE,
  SOFTWARE,
  UNKNOWN,
}

data class KeystoreStatus(
  val hardwareLevel: HardwareSecurityLevel,
  val biometricAvailable: Boolean,
  val keyExists: Boolean,
  val keyInvalidated: Boolean,
  val detailMessage: String,
)

class BiometricKeyInvalidatedException(
  message: String = "Biometric credentials changed on this device. Unlock with your Master Password to re-enable fingerprint unlock.",
  cause: Throwable? = null,
) : Exception(message, cause)

class KeystoreBiometricManager {

  companion object {
    const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    const val KEYSTORE_ALIAS = "keyguard_biometric_vault_key_v1"
    private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
  }

  fun isStrongBiometricAvailable(context: Context): Boolean {
    val biometricManager = BiometricManager.from(context)
    return biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
      BiometricManager.BIOMETRIC_SUCCESS
  }

  fun inspectKeystoreStatus(context: Context): KeystoreStatus {
    val biometricReady = isStrongBiometricAvailable(context)
    return try {
      val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      val key = keyStore.getKey(KEYSTORE_ALIAS, null) as? SecretKey
      if (key == null) {
        return KeystoreStatus(
          hardwareLevel = HardwareSecurityLevel.UNKNOWN,
          biometricAvailable = biometricReady,
          keyExists = false,
          keyInvalidated = false,
          detailMessage = "Biometric key not yet provisioned. Enable Biometric Unlock to generate a hardware-bound AES-256 key.",
        )
      }

      val level = readHardwareSecurityLevel(key)
      val invalidated = isKeyInvalidated(key)
      val detail =
        when {
          invalidated ->
            "Key permanently invalidated because device biometrics changed. Master Password required to re-enroll."
          level == HardwareSecurityLevel.STRONGBOX ->
            "Hardware-backed inside StrongBox Secure Element (AES-256-GCM)."
          level == HardwareSecurityLevel.TEE ->
            "Hardware-backed inside Trusted Execution Environment (TEE)."
          level == HardwareSecurityLevel.SOFTWARE ->
            "Software-backed keystore (no dedicated secure hardware reported)."
          else ->
            "Keystore hardware backing could not be determined."
        }

      KeystoreStatus(
        hardwareLevel = level,
        biometricAvailable = biometricReady,
        keyExists = true,
        keyInvalidated = invalidated,
        detailMessage = detail,
      )
    } catch (e: Exception) {
      KeystoreStatus(
        hardwareLevel = HardwareSecurityLevel.UNKNOWN,
        biometricAvailable = biometricReady,
        keyExists = false,
        keyInvalidated = false,
        detailMessage = "Unable to inspect Keystore hardware status: ${e.message ?: "unknown error"}",
      )
    }
  }

  fun generateOrReplaceBiometricKey(): SecretKey {
    deleteBiometricKey()
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try {
        generateKeyInternal(useStrongBox = true)
      } catch (e: Exception) {
        if (isStrongBoxUnavailable(e)) {
          generateKeyInternal(useStrongBox = false)
        } else {
          throw e
        }
      }
    } else {
      generateKeyInternal(useStrongBox = false)
    }
  }

  fun deleteBiometricKey() {
    runCatching {
      val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
      if (keyStore.containsAlias(KEYSTORE_ALIAS)) {
        keyStore.deleteEntry(KEYSTORE_ALIAS)
      }
    }
  }

  fun prepareEncryptCipher(): Cipher {
    val secretKey = generateOrReplaceBiometricKey()
    val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, secretKey)
    return cipher
  }

  fun prepareDecryptCipher(iv: ByteArray): Cipher {
    val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    val secretKey =
      (keyStore.getKey(KEYSTORE_ALIAS, null) as? SecretKey)
        ?: throw BiometricKeyInvalidatedException("Biometric Keystore key is missing. Please re-enable biometric unlock.")

    val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
    return try {
      cipher.init(
        Cipher.DECRYPT_MODE,
        secretKey,
        GCMParameterSpec(AesGcmCipher.GCM_TAG_BITS, iv),
      )
      cipher
    } catch (e: KeyPermanentlyInvalidatedException) {
      deleteBiometricKey()
      throw BiometricKeyInvalidatedException(cause = e)
    }
  }

  fun authenticate(
    activity: FragmentActivity,
    title: String,
    subtitle: String,
    negativeButtonText: String,
    cipher: Cipher,
    onSuccess: (Cipher) -> Unit,
    onInvalidated: () -> Unit,
    onError: (String) -> Unit,
    onCancelled: () -> Unit,
  ) {
    val executor = ContextCompat.getMainExecutor(activity)
    val callback =
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val authedCipher = result.cryptoObject?.cipher
          if (authedCipher != null) {
            onSuccess(authedCipher)
          } else {
            onError("Biometric authentication completed without a valid cryptographic cipher.")
          }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          when (errorCode) {
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_CANCELED -> onCancelled()
            else -> onError(errString.toString())
          }
        }

        override fun onAuthenticationFailed() {
          // BiometricPrompt stays open for retry until max attempts or user cancels.
        }
      }

    val prompt = BiometricPrompt(activity, executor, callback)
    val promptInfo =
      BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setNegativeButtonText(negativeButtonText)
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .build()

    try {
      prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    } catch (_: KeyPermanentlyInvalidatedException) {
      deleteBiometricKey()
      onInvalidated()
    }
  }

  private fun generateKeyInternal(useStrongBox: Boolean): SecretKey {
    val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
    val builder =
      KeyGenParameterSpec.Builder(
          KEYSTORE_ALIAS,
          KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .setUserAuthenticationRequired(true)
        .setInvalidatedByBiometricEnrollment(true)

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    }
    if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      builder.setIsStrongBoxBacked(true)
    }

    keyGenerator.init(builder.build())
    return keyGenerator.generateKey()
  }

  private fun isStrongBoxUnavailable(e: Throwable): Boolean {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) {
      return true
    }
    if (e is ProviderException && e.cause != null) {
      return isStrongBoxUnavailable(e.cause!!)
    }
    return e.message?.contains("StrongBox", ignoreCase = true) == true
  }

  private fun readHardwareSecurityLevel(key: SecretKey): HardwareSecurityLevel {
    return try {
      val factory = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE_PROVIDER)
      val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        when (keyInfo.securityLevel) {
          KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.STRONGBOX
          KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TEE
          KeyProperties.SECURITY_LEVEL_SOFTWARE -> HardwareSecurityLevel.SOFTWARE
          else -> HardwareSecurityLevel.UNKNOWN
        }
      } else {
        @Suppress("DEPRECATION")
        if (keyInfo.isInsideSecureHardware) {
          HardwareSecurityLevel.TEE
        } else {
          HardwareSecurityLevel.SOFTWARE
        }
      }
    } catch (_: Exception) {
      HardwareSecurityLevel.UNKNOWN
    }
  }

  private fun isKeyInvalidated(key: SecretKey): Boolean {
    return try {
      Cipher.getInstance(CIPHER_TRANSFORMATION).init(Cipher.ENCRYPT_MODE, key)
      false
    } catch (_: KeyPermanentlyInvalidatedException) {
      true
    } catch (_: Exception) {
      false
    }
  }
}
