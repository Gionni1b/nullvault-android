package com.visepass.data

import com.visepass.security.AesGcmCipher
import com.visepass.security.SecretChars
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.io.OutputStreamWriter
import java.util.UUID

enum class CsvDuplicateStrategy {
  SKIP,
  OVERWRITE,
}

class CsvImportCandidate(
  val title: String,
  val packageOrDomain: String,
  val username: String,
  val passwordSecret: SecretChars,
  val notes: String,
  val isDuplicate: Boolean = false,
  val isIntraCsvDuplicate: Boolean = false,
  val existingEntryId: String? = null,
) {
  fun wipe() {
    passwordSecret.wipe()
  }

  fun copyWithMatch(
    isDuplicate: Boolean,
    isIntraCsvDuplicate: Boolean = false,
    existingEntryId: String? = null,
  ): CsvImportCandidate {
    return CsvImportCandidate(
      title = title,
      packageOrDomain = packageOrDomain,
      username = username,
      passwordSecret = passwordSecret.copy(),
      notes = notes,
      isDuplicate = isDuplicate,
      isIntraCsvDuplicate = isIntraCsvDuplicate,
      existingEntryId = existingEntryId,
    )
  }
}

class CsvImportPreview(
  val candidates: List<CsvImportCandidate>,
  val newCount: Int,
  val duplicateCount: Int,
  val skippedInvalidCount: Int,
  val vaultDuplicateCount: Int = duplicateCount,
  val intraCsvDuplicateCount: Int = 0,
) {
  val totalValidCount: Int
    get() = candidates.size

  fun wipe() {
    candidates.forEach { it.wipe() }
  }
}

data class CsvImportSummary(
  val importedNewCount: Int,
  val overwrittenCount: Int,
  val skippedDuplicatesCount: Int,
  val skippedInvalidCount: Int,
  val mergedDuplicatesCount: Int = 0,
)

class CsvFormatException(message: String) : IllegalArgumentException(message)

/**
 * Streaming RFC-4180 CSV parser and writer compatible with Google Chrome and Brave Browser
 * password exports (`name,url,username,password,note`).
 *
 * Uses bounded field/row limits and wipeable SecretChars buffers for password values.
 */
object ChromeCsvCodec {
  const val MAX_ENTRIES = 10_000
  const val MAX_FIELD_CHARS = 16_384
  const val MAX_IMPORT_BYTES = 16L * 1024L * 1024L
  private const val READ_BUFFER_CHARS = 8_192

  private val TITLE_ALIASES = setOf("name", "title", "service")
  private val URL_ALIASES = setOf("url", "website", "origin", "domain", "package", "packageordomain")
  private val USERNAME_ALIASES = setOf("username", "user", "login", "email")
  private val PASSWORD_ALIASES = setOf("password", "pass")
  private val NOTE_ALIASES = setOf("note", "notes", "comment", "comments")

  fun parse(
    inputStream: InputStream,
    existingEntries: List<VaultEntry>,
    maxBytes: Long = MAX_IMPORT_BYTES,
  ): CsvImportPreview {
    val existingKeys = LinkedHashMap<Pair<String, String>, String>(existingEntries.size)
    for (entry in existingEntries) {
      val key = duplicateKey(entry.packageOrDomain, entry.username)
      existingKeys.putIfAbsent(key, entry.id)
    }

    val candidates = mutableListOf<CsvImportCandidate>()
    var skippedInvalid = 0
    var newCount = 0
    var vaultDuplicateCount = 0
    var intraCsvDuplicateCount = 0

    try {
      val boundedStream = BoundedInputStream(inputStream, maxBytes)
      BufferedReader(InputStreamReader(boundedStream, Charsets.UTF_8), READ_BUFFER_CHARS).use { reader ->
        val headerRow = readCsvRow(reader, stripBom = true)
          ?: throw CsvFormatException("The selected CSV file is empty.")

        val colMap = mapColumns(headerRow.map { it.asStringAndWipe() })
        if (colMap.passwordIndex < 0) {
          throw CsvFormatException("Unsupported CSV format: missing required 'password' column.")
        }

        val seenInCsv = HashSet<Pair<String, String>>()

        while (true) {
          val row = readCsvRow(reader, stripBom = false) ?: break
          if (row.size == 1 && row[0].length == 0) {
            row.forEach { it.wipe() }
            continue
          }

          if (candidates.size >= MAX_ENTRIES) {
            row.forEach { it.wipe() }
            throw CsvFormatException("CSV exceeds maximum supported limit of $MAX_ENTRIES entries.")
          }

          val rawTitle = row.getOrNull(colMap.titleIndex)?.asStringAndWipe().orEmpty().trim()
          val rawUrl = row.getOrNull(colMap.urlIndex)?.asStringAndWipe().orEmpty().trim()
          val rawUsername = row.getOrNull(colMap.usernameIndex)?.asStringAndWipe().orEmpty().trim()
          val passwordBuffer = row.getOrNull(colMap.passwordIndex)
          // Note column is optional (4-column name,url,username,password or 5-column with note).
          val rawNotes =
            if (colMap.noteIndex >= 0) {
              row.getOrNull(colMap.noteIndex)?.asStringAndWipe().orEmpty().trim()
            } else {
              ""
            }

          // Wipe any unused extra columns immediately.
          row.forEachIndexed { idx, buf ->
            if (idx != colMap.passwordIndex) buf.wipe()
          }

          val passwordSecret = passwordBuffer?.toSecretCharsAndWipe()
          if (passwordSecret == null || passwordSecret.isEmpty()) {
            passwordSecret?.wipe()
            skippedInvalid++
            continue
          }

          val normalizedTarget = normalizeImportedTarget(rawUrl)
          if (rawTitle.isBlank() && normalizedTarget.isBlank()) {
            passwordSecret.wipe()
            skippedInvalid++
            continue
          }

          val finalTarget = normalizedTarget.ifBlank { rawTitle }
          val finalTitle = rawTitle.ifBlank { deriveTitleFromTarget(finalTarget) }
          // Empty username is supported and deduplicates as (target, "") against the same target.
          val key = duplicateKey(finalTarget, rawUsername)
          val existingId = existingKeys[key]
          val alreadySeenInCsv = !seenInCsv.add(key)
          val isVaultDup = existingId != null
          val isDup = isVaultDup || alreadySeenInCsv

          when {
            alreadySeenInCsv -> intraCsvDuplicateCount++
            isVaultDup -> vaultDuplicateCount++
            else -> newCount++
          }

          candidates.add(
            CsvImportCandidate(
              title = finalTitle,
              packageOrDomain = finalTarget,
              username = rawUsername,
              passwordSecret = passwordSecret,
              notes = rawNotes,
              isDuplicate = isDup,
              isIntraCsvDuplicate = alreadySeenInCsv,
              existingEntryId = existingId,
            ),
          )
        }
      }
      return CsvImportPreview(
        candidates = candidates,
        newCount = newCount,
        duplicateCount = vaultDuplicateCount + intraCsvDuplicateCount,
        skippedInvalidCount = skippedInvalid,
        vaultDuplicateCount = vaultDuplicateCount,
        intraCsvDuplicateCount = intraCsvDuplicateCount,
      )
    } catch (e: Throwable) {
      candidates.forEach { it.wipe() }
      throw e
    }
  }

  fun write(
    outputStream: OutputStream,
    entries: List<VaultEntry>,
  ): Int {
    var writtenCount = 0
    BufferedWriter(OutputStreamWriter(outputStream, Charsets.UTF_8), READ_BUFFER_CHARS).use { writer ->
      writer.write("name,url,username,password,note\n")
      for (entry in entries) {
        val title = sanitizeControlChars(entry.title.ifBlank { entry.packageOrDomain })
        val exportUrl = formatExportUrl(sanitizeControlChars(entry.packageOrDomain))
        val username = sanitizeControlChars(entry.username)
        val notes = sanitizeControlChars(entry.notes)

        writeQuotedText(writer, title)
        writer.write(','.code)
        writeQuotedText(writer, exportUrl)
        writer.write(','.code)
        writeQuotedText(writer, username)
        writer.write(','.code)
        entry.usePasswordChars { passwordChars ->
          writeQuotedChars(writer, passwordChars)
        }
        writer.write(','.code)
        writeQuotedText(writer, notes)
        writer.write('\n'.code)
        writtenCount++
      }
      writer.flush()
    }
    return writtenCount
  }

  fun duplicateKey(packageOrDomain: String, username: String): Pair<String, String> {
    return normalizeKeyTarget(packageOrDomain) to username.trim().lowercase()
  }

  /**
   * Preserves scheme, host (lowercased), non-default ports, and URL paths/queries without truncation,
   * while converting Chrome `android://hash@pkg/` URIs to clean Android package IDs.
   */
  internal fun normalizeImportedTarget(rawUrl: String): String {
    val trimmed = sanitizeControlChars(rawUrl).trim()
    if (trimmed.isEmpty()) return ""
    if (trimmed.startsWith("android://", ignoreCase = true)) {
      val afterAt = trimmed.substringAfter('@', "")
      val pkg = afterAt.substringBefore('/').substringBefore('?').trim()
      if (pkg.isNotEmpty()) return pkg
    }
    val schemeSep = trimmed.indexOf("://")
    if (schemeSep > 0) {
      val scheme = trimmed.substring(0, schemeSep).lowercase()
      val rest = trimmed.substring(schemeSep + 3)
      val slashIdx = rest.indexOf('/')
      val queryIdx = rest.indexOf('?')
      val hashIdx = rest.indexOf('#')
      val pathStart = listOf(slashIdx, queryIdx, hashIdx).filter { it >= 0 }.minOrNull()
      val authority = (if (pathStart != null) rest.substring(0, pathStart) else rest).lowercase()
      val tail = if (pathStart != null) rest.substring(pathStart) else ""
      val cleanTail = if (tail == "/") "" else tail
      return "$scheme://$authority$cleanTail"
    }
    val slashIdx = trimmed.indexOf('/')
    return if (slashIdx >= 0) {
      val authority = trimmed.substring(0, slashIdx).lowercase()
      val tail = trimmed.substring(slashIdx)
      if (tail == "/") authority else "$authority$tail"
    } else {
      trimmed.lowercase()
    }
  }

  private fun normalizeKeyTarget(raw: String): String {
    val imported = normalizeImportedTarget(raw)
    if (imported.isEmpty()) return ""
    val withoutScheme =
      imported
        .removePrefix("https://")
        .removePrefix("http://")
        .removePrefix("www.")
    return if (withoutScheme.endsWith('/') && withoutScheme.indexOf('/') == withoutScheme.lastIndex) {
      withoutScheme.dropLast(1)
    } else {
      withoutScheme
    }.lowercase()
  }

  private fun formatExportUrl(rawTarget: String): String {
    val trimmed = rawTarget.trim()
    if (trimmed.isEmpty()) return ""
    return if (trimmed.contains("://")) trimmed else "https://$trimmed"
  }

  private fun deriveTitleFromTarget(target: String): String {
    val hostPart =
      target
        .removePrefix("https://")
        .removePrefix("http://")
        .removePrefix("www.")
        .substringBefore('/')
        .substringBefore(':')
    val head = hostPart.substringBefore('.').ifBlank { hostPart.ifBlank { target } }
    return head.replaceFirstChar { it.uppercase() }
  }

  private fun sanitizeControlChars(text: String): String {
    if (text.indexOf('\u0000') < 0) return text
    return text.replace("\u0000", "")
  }

  private fun writeQuotedText(writer: BufferedWriter, value: String) {
    val needsQuotes = value.any { it == ',' || it == '"' || it == '\n' || it == '\r' }
    if (!needsQuotes) {
      writer.write(value)
      return
    }
    writer.write('"'.code)
    for (ch in value) {
      if (ch == '"') {
        writer.write("\"\"")
      } else {
        writer.write(ch.code)
      }
    }
    writer.write('"'.code)
  }

  private fun writeQuotedChars(writer: BufferedWriter, chars: CharArray) {
    val needsQuotes = chars.any { it == ',' || it == '"' || it == '\n' || it == '\r' }
    if (!needsQuotes) {
      for (ch in chars) {
        if (ch != '\u0000') writer.write(ch.code)
      }
      return
    }
    writer.write('"'.code)
    for (ch in chars) {
      if (ch == '\u0000') continue
      if (ch == '"') {
        writer.write("\"\"")
      } else {
        writer.write(ch.code)
      }
    }
    writer.write('"'.code)
  }

  private data class ColumnMapping(
    val titleIndex: Int,
    val urlIndex: Int,
    val usernameIndex: Int,
    val passwordIndex: Int,
    val noteIndex: Int,
  )

  private fun mapColumns(headers: List<String>): ColumnMapping {
    var titleIdx = -1
    var urlIdx = -1
    var usernameIdx = -1
    var passwordIdx = -1
    var noteIdx = -1

    headers.forEachIndexed { idx, rawHeader ->
      val normalized = rawHeader.trim().lowercase().removePrefix("\uFEFF")
      when {
        titleIdx < 0 && normalized in TITLE_ALIASES -> titleIdx = idx
        urlIdx < 0 && normalized in URL_ALIASES -> urlIdx = idx
        usernameIdx < 0 && normalized in USERNAME_ALIASES -> usernameIdx = idx
        passwordIdx < 0 && normalized in PASSWORD_ALIASES -> passwordIdx = idx
        noteIdx < 0 && normalized in NOTE_ALIASES -> noteIdx = idx
      }
    }

    return ColumnMapping(
      titleIndex = titleIdx,
      urlIndex = urlIdx,
      usernameIndex = usernameIdx,
      passwordIndex = passwordIdx,
      noteIndex = noteIdx,
    )
  }

  private class MutableCharBuffer(initialCapacity: Int = 64) {
    private var data = CharArray(initialCapacity)
    var length: Int = 0
      private set

    fun append(ch: Char) {
      if (ch == '\u0000') return
      if (length >= MAX_FIELD_CHARS) {
        throw CsvFormatException("CSV field exceeds maximum allowed length ($MAX_FIELD_CHARS chars).")
      }
      if (length == data.size) {
        val grown = CharArray(data.size * 2)
        data.copyInto(grown, endIndex = length)
        AesGcmCipher.wipe(data)
        data = grown
      }
      data[length++] = ch
    }

    fun asStringAndWipe(): String {
      val s = String(data, 0, length)
      wipe()
      return s
    }

    fun toSecretCharsAndWipe(): SecretChars {
      val exact = data.copyOf(length)
      wipe()
      return try {
        SecretChars.wrap(exact)
      } finally {
        AesGcmCipher.wipe(exact)
      }
    }

    fun wipe() {
      AesGcmCipher.wipe(data)
      length = 0
    }
  }

  private fun readCsvRow(
    reader: BufferedReader,
    stripBom: Boolean,
  ): List<MutableCharBuffer>? {
    var firstInt = reader.read()
    if (firstInt == -1) return null
    if (stripBom && firstInt == '\uFEFF'.code) {
      firstInt = reader.read()
      if (firstInt == -1) return null
    }

    val fields = mutableListOf<MutableCharBuffer>()
    var current = MutableCharBuffer()
    var inQuotes = false
    var atFieldStart = true
    var cInt = firstInt

    try {
      while (cInt != -1) {
        val ch = cInt.toChar()
        if (inQuotes) {
          if (ch == '"') {
            reader.mark(1)
            val next = reader.read()
            if (next == '"'.code) {
              current.append('"')
            } else {
              inQuotes = false
              if (next != -1) {
                reader.reset()
              }
            }
          } else {
            current.append(ch)
          }
        } else {
          when (ch) {
            '"' -> {
              if (atFieldStart) {
                inQuotes = true
              } else {
                current.append(ch)
              }
            }
            ',' -> {
              fields.add(current)
              current = MutableCharBuffer()
              atFieldStart = true
              cInt = reader.read()
              continue
            }
            '\r' -> {
              reader.mark(1)
              val next = reader.read()
              if (next != '\n'.code && next != -1) {
                reader.reset()
              }
              fields.add(current)
              return fields
            }
            '\n' -> {
              fields.add(current)
              return fields
            }
            else -> current.append(ch)
          }
          atFieldStart = false
        }
        cInt = reader.read()
      }

      if (inQuotes) {
        throw CsvFormatException("Malformed CSV: unclosed quoted field.")
      }
      fields.add(current)
      return fields
    } catch (e: Throwable) {
      current.wipe()
      fields.forEach { it.wipe() }
      throw e
    }
  }

  private class BoundedInputStream(
    private val delegate: InputStream,
    private val maxBytes: Long,
  ) : InputStream() {
    private var bytesRead: Long = 0L

    override fun read(): Int {
      val next = delegate.read()
      if (next < 0) return -1
      if (bytesRead >= maxBytes) {
        throw exceedsLimit()
      }
      bytesRead++
      return next
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
      if (len <= 0) return 0
      val remaining = maxBytes - bytesRead
      if (remaining <= 0L) {
        val next = delegate.read()
        if (next < 0) return -1
        throw exceedsLimit()
      }
      val allowed = minOf(len.toLong(), remaining).toInt()
      val count = delegate.read(b, off, allowed)
      if (count > 0) {
        bytesRead += count
      }
      return count
    }

    private fun exceedsLimit(): CsvFormatException =
      CsvFormatException(
        if (maxBytes >= 1024L * 1024L) {
          "CSV file exceeds maximum supported size (${maxBytes / (1024 * 1024)} MiB)."
        } else {
          "CSV file exceeds maximum supported size ($maxBytes bytes)."
        },
      )

    override fun close() {
      delegate.close()
    }
  }
}

fun buildEntryFromCsvCandidate(
  candidate: CsvImportCandidate,
  id: String = UUID.randomUUID().toString(),
  updatedAtEpochMs: Long = System.currentTimeMillis(),
): VaultEntry {
  return VaultEntry(
    id = id,
    title = candidate.title,
    packageOrDomain = candidate.packageOrDomain,
    username = candidate.username,
    passwordSecret = candidate.passwordSecret.copy(),
    notes = candidate.notes,
    updatedAtEpochMs = updatedAtEpochMs,
  )
}
