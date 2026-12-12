package com.visepass.data

import com.visepass.security.AesGcmCipher
import com.visepass.security.SecretChars
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonPrimitive

/**
 * Serializes CharArray passwords as JSON arrays of UTF-16 integer codepoints rather than
 * constructing a monolithic JVM String in memory during serialization/deserialization,
 * while remaining backward-compatible with legacy JSON String password payloads.
 */
internal object CharArrayAsCodepointsSerializer : KSerializer<CharArray> {
  override val descriptor: SerialDescriptor = buildClassSerialDescriptor("SecretCharArray")

  override fun serialize(encoder: Encoder, value: CharArray) {
    val jsonEncoder = encoder as? JsonEncoder
    if (jsonEncoder != null) {
      val array = JsonArray(value.map { JsonPrimitive(it.code) })
      jsonEncoder.encodeJsonElement(array)
    } else {
      encoder.encodeString(String(value))
    }
  }

  override fun deserialize(decoder: Decoder): CharArray {
    val jsonDecoder = decoder as? JsonDecoder
    if (jsonDecoder != null) {
      val element = jsonDecoder.decodeJsonElement()
      return when (element) {
        is JsonArray ->
          CharArray(element.size) { index ->
            val prim = element[index].jsonPrimitive
            if (prim.isString) {
              prim.content.firstOrNull() ?: '\u0000'
            } else {
              prim.int.toChar()
            }
          }
        is JsonPrimitive -> element.content.toCharArray()
        else -> CharArray(0)
      }
    }
    return decoder.decodeString().toCharArray()
  }
}

class VaultEntry(
  val id: String,
  val title: String,
  val packageOrDomain: String,
  val username: String,
  passwordSecret: SecretChars,
  val notes: String,
  val updatedAtEpochMs: Long,
) {
  private val secret: SecretChars = passwordSecret

  constructor(
    id: String,
    title: String,
    packageOrDomain: String,
    username: String,
    passwordChars: CharArray,
    notes: String,
    updatedAtEpochMs: Long,
  ) : this(
    id = id,
    title = title,
    packageOrDomain = packageOrDomain,
    username = username,
    passwordSecret = SecretChars.wrap(passwordChars),
    notes = notes,
    updatedAtEpochMs = updatedAtEpochMs,
  )

  fun passwordLength(): Int = secret.length

  fun <T> usePasswordChars(block: (CharArray) -> T): T = secret.useChars(block)

  fun copyPasswordChars(): CharArray = secret.copyChars()

  fun copyPasswordSecret(): SecretChars = secret.copy()

  fun wipePassword() {
    secret.wipe()
  }

  fun copy(
    id: String = this.id,
    title: String = this.title,
    packageOrDomain: String = this.packageOrDomain,
    username: String = this.username,
    passwordChars: CharArray = this.copyPasswordChars(),
    notes: String = this.notes,
    updatedAtEpochMs: Long = this.updatedAtEpochMs,
  ): VaultEntry {
    return try {
      VaultEntry(
        id = id,
        title = title,
        packageOrDomain = packageOrDomain,
        username = username,
        passwordChars = passwordChars,
        notes = notes,
        updatedAtEpochMs = updatedAtEpochMs,
      )
    } finally {
      AesGcmCipher.wipe(passwordChars)
    }
  }

  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is VaultEntry) return false
    return id == other.id &&
      title == other.title &&
      packageOrDomain == other.packageOrDomain &&
      username == other.username &&
      notes == other.notes &&
      updatedAtEpochMs == other.updatedAtEpochMs &&
      passwordLength() == other.passwordLength()
  }

  override fun hashCode(): Int {
    var result = id.hashCode()
    result = 31 * result + title.hashCode()
    result = 31 * result + packageOrDomain.hashCode()
    result = 31 * result + username.hashCode()
    result = 31 * result + notes.hashCode()
    result = 31 * result + updatedAtEpochMs.hashCode()
    return result
  }
}

@Serializable
internal data class VaultEntryPayload(
  val title: String,
  val packageOrDomain: String,
  val username: String,
  @Serializable(with = CharArrayAsCodepointsSerializer::class)
  val password: CharArray,
  val notes: String = "",
  val updatedAtEpochMs: Long = 0L,
) {
  fun wipe() {
    AesGcmCipher.wipe(password)
  }
}
