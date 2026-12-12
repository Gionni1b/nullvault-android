package com.keyguard.data

import com.keyguard.security.Argon2idKeyDerivationEngine
import com.keyguard.security.AesGcmCipher
import com.keyguard.security.EncryptedPayload
import com.keyguard.security.KdfSpec
import com.keyguard.security.KeystoreBiometricManager
import com.keyguard.security.SessionKeyHolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class VaultRepositoryTest {

  private lateinit var fakeDao: FakeVaultDao
  private lateinit var fakeHeader: FakeVaultHeaderGateway
  private lateinit var sessionKeyHolder: SessionKeyHolder
  private lateinit var repository: VaultRepository
  private var fakeNowMillis: Long = 1_000_000L
  private var fakeElapsedMillis: Long = 10_000L
  private var fakeBootCount: Int = 5

  @Before
  fun setUp() {
    fakeDao = FakeVaultDao()
    fakeHeader = FakeVaultHeaderGateway()
    sessionKeyHolder = SessionKeyHolder()
    fakeNowMillis = 1_000_000L
    fakeElapsedMillis = 10_000L
    fakeBootCount = 5
    repository =
      VaultRepository(
        vaultDao = fakeDao,
        headerStore = fakeHeader,
        kdfEngine = Argon2idKeyDerivationEngine(),
        sessionKeyHolder = sessionKeyHolder,
        biometricManager = KeystoreBiometricManager(),
        clockMillis = { fakeNowMillis },
        elapsedClockMillis = { fakeElapsedMillis },
        bootCountProvider = { fakeBootCount },
      )
  }

  @After
  fun tearDown() {
    repository.lockVault()
  }

  @Test
  fun `vault lifecycle, master password change, lock state clearing, and ephemeral autofill`() =
    runTest {
      val createResult = repository.createVault("MasterPass#2026!".toCharArray())
      assertTrue(createResult.isSuccess)
      assertTrue(repository.isUnlocked.value)

      val entry =
        VaultEntry(
          id = "entry-1",
          title = "GitHub",
          packageOrDomain = "github.com",
          username = "dev@example.com",
          passwordChars = "GitHubSecret!99".toCharArray(),
          notes = "Work account",
          updatedAtEpochMs = 1000L,
        )
      assertTrue(repository.upsertEntry(entry).isSuccess)
      assertEquals(1, fakeDao.getAllEntries().size)

      // Lock must zero SessionKeyHolder AND clear decryptedEntries immediately.
      repository.lockVault()
      assertFalse(repository.isUnlocked.value)
      assertTrue(repository.decryptedEntries.value.isEmpty())

      // Wrong password must fail GCM integrity verification.
      val badResult = repository.unlockWithMasterPassword("WrongPassword".toCharArray())
      assertTrue(badResult is UnlockResult.InvalidCredentials)
      assertFalse(repository.isUnlocked.value)

      // Ephemeral Autofill unlock via a verified browser must return matches WITHOUT unlocking background session.
      val ephemeralFill =
        repository.withEphemeralVaultKeyFromMasterPassword("MasterPass#2026!".toCharArray()) {
          session ->
          session.listMatchingEntries(
            packageName = "com.brave.browser",
            webDomain = "app.github.com",
          )
        }
      assertTrue(ephemeralFill is EphemeralResult.Success)
      val filledEntries = (ephemeralFill as EphemeralResult.Success).value
      assertEquals(1, filledEntries.size)
      filledEntries.forEach { it.wipePassword() }
      assertFalse(repository.isUnlocked.value)
      assertFalse(sessionKeyHolder.hasKey())
      assertTrue(repository.decryptedEntries.value.isEmpty())

      // Change Master Password re-wraps VaultKey without re-encrypting entries.
      val changeRes =
        repository.changeMasterPassword(
          currentPassword = "MasterPass#2026!".toCharArray(),
          newPassword = "NewMasterPass#99!".toCharArray(),
        )
      assertEquals(UnlockResult.Success, changeRes)

      // Old password now fails, new password unlocks and reads original entry.
      assertTrue(
        repository.unlockWithMasterPassword("MasterPass#2026!".toCharArray()) is UnlockResult.InvalidCredentials,
      )
      assertEquals(
        UnlockResult.Success,
        repository.unlockWithMasterPassword("NewMasterPass#99!".toCharArray()),
      )
      val matched =
        repository.findMatchingEntries(
          packageName = "com.android.chrome",
          webDomain = "github.com",
        )
      matched.single().usePasswordChars { pw ->
        assertEquals("GitHubSecret!99", String(pw))
      }
    }

  @Test
  fun `autofill matching enforces exact package name and verified browser allowlist`() {
    val entries =
      listOf(
        VaultEntry("1", "GitHub", "github.com", "alice", "pw1".toCharArray(), "", 1L),
        VaultEntry("2", "GitHub App", "com.github.android", "alice", "pw2".toCharArray(), "", 2L),
      )

    // Spoofing app claiming webDomain="github.com" MUST NOT match web credentials.
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(
        entries = entries,
        packageName = "com.evil.spoof",
        webDomain = "github.com",
      ).isEmpty(),
    )

    // Unknown/null package with webDomain MUST NOT match.
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(
        entries = entries,
        packageName = null,
        webDomain = "github.com",
      ).isEmpty(),
    )

    // Substring package name MUST NOT match native app credentials.
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(
        entries = entries,
        packageName = "com.fake.com.github.android",
        webDomain = null,
      ).isEmpty(),
    )
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(
        entries = entries,
        packageName = "com.github",
        webDomain = null,
      ).isEmpty(),
    )

    // Exact native package name matches only the native app entry.
    val exactNative =
      AutofillMatchingPolicy.filterMatchingEntries(
        entries = entries,
        packageName = "com.github.android",
        webDomain = null,
      )
    assertEquals(listOf("2"), exactNative.map { it.id })

    // Verified browsers (Chrome / Brave) trust webDomain matching.
    val chromeMatch =
      AutofillMatchingPolicy.filterMatchingEntries(
        entries = entries,
        packageName = "com.android.chrome",
        webDomain = "gist.github.com",
      )
    assertEquals(listOf("1"), chromeMatch.map { it.id })

    // Non-browser save request strips spoofed webDomain and resolves to packageName.
    assertEquals(
      "com.evil.spoof",
      AutofillMatchingPolicy.resolveTargetIdentifier("com.evil.spoof", "accounts.google.com"),
    )
    assertEquals(
      "accounts.google.com",
      AutofillMatchingPolicy.resolveTargetIdentifier("com.brave.browser", "https://accounts.google.com/login"),
    )
  }

  @Test
  fun `master password rate limiter is shared across unlock, export reauth, and password change`() =
    runTest {
      repository.createVault("CorrectPass#2026".toCharArray()).getOrThrow()
      repository.lockVault()

      // Error 1 & 2 on Lock screen: no cooldown yet.
      val err1 = repository.unlockWithMasterPassword("bad1".toCharArray())
      assertEquals(UnlockResult.InvalidCredentials(failedAttempts = 1, cooldownSeconds = 0), err1)

      val err2 = repository.unlockWithMasterPassword("bad2".toCharArray())
      assertEquals(UnlockResult.InvalidCredentials(failedAttempts = 2, cooldownSeconds = 0), err2)

      // Error 3: triggers 5s cooldown.
      val err3 = repository.unlockWithMasterPassword("bad3".toCharArray())
      assertEquals(UnlockResult.LockedOut(5), err3)

      // Even valid password is blocked during active cooldown window (across unlock & reauth).
      fakeNowMillis += 3_000L
      fakeElapsedMillis += 3_000L
      assertEquals(
        UnlockResult.LockedOut(2),
        repository.unlockWithMasterPassword("CorrectPass#2026".toCharArray()),
      )
      assertEquals(
        UnlockResult.LockedOut(2),
        repository.verifyMasterPasswordForReauth("CorrectPass#2026".toCharArray()),
      )

      // After 5s passes, error 4 triggers 15s, error 5 -> 30s, error 6 -> 60s.
      fakeNowMillis += 2_000L
      fakeElapsedMillis += 2_000L
      assertEquals(UnlockResult.LockedOut(15), repository.unlockWithMasterPassword("bad4".toCharArray()))
      fakeNowMillis += 15_000L
      fakeElapsedMillis += 15_000L
      assertEquals(UnlockResult.LockedOut(30), repository.unlockWithMasterPassword("bad5".toCharArray()))
      fakeNowMillis += 30_000L
      fakeElapsedMillis += 30_000L
      assertEquals(UnlockResult.LockedOut(60), repository.unlockWithMasterPassword("bad6".toCharArray()))

      // After 60s passes, valid password unlocks and resets counter.
      fakeNowMillis += 60_000L
      fakeElapsedMillis += 60_000L
      assertEquals(
        UnlockResult.Success,
        repository.unlockWithMasterPassword("CorrectPass#2026".toCharArray()),
      )
      assertEquals(0, fakeHeader.getHeader().failedUnlockAttempts)

      // Verify export reauth and changeMasterPassword share the exact same 3-failure -> 5s lockout policy.
      assertTrue(repository.verifyMasterPasswordForReauth("wrong1".toCharArray()) is UnlockResult.InvalidCredentials)
      assertTrue(
        repository.changeMasterPassword("wrong2".toCharArray(), "AnotherPass#99".toCharArray()) is UnlockResult.InvalidCredentials,
      )
      assertEquals(
        UnlockResult.LockedOut(5),
        repository.changeMasterPassword("wrong3".toCharArray(), "AnotherPass#99".toCharArray()),
      )
      // Even export reauth is blocked while changeMasterPassword lockout is active.
      assertEquals(
        UnlockResult.LockedOut(5),
        repository.verifyMasterPasswordForReauth("CorrectPass#2026".toCharArray()),
      )

      // Wall-clock forward jump alone cannot bypass lockout while monotonic elapsedClockMillis stays frozen.
      fakeNowMillis += 3_600_000L
      assertEquals(
        UnlockResult.LockedOut(5),
        repository.unlockWithMasterPassword("CorrectPass#2026".toCharArray()),
      )
      fakeElapsedMillis += 5_000L
      assertEquals(
        UnlockResult.Success,
        repository.unlockWithMasterPassword("CorrectPass#2026".toCharArray()),
      )
    }

  @Test
  fun `chrome and brave csv handles missing note, preserves ports and paths, and supports skip vs overwrite`() =
    runTest {
      repository.createVault("CsvVaultPass#2026".toCharArray()).getOrThrow()

      // Seed an existing GitHub entry matching URL path "https://github.com/login".
      repository.upsertEntry(
        VaultEntry(
          id = "existing-github",
          title = "GitHub Original",
          packageOrDomain = "https://github.com/login",
          username = "alice@dev.io",
          passwordChars = "OldPass#1".toCharArray(),
          notes = "Existing note",
          updatedAtEpochMs = 500L,
        ),
      ).getOrThrow()

      // 5-column Chrome/Brave CSV with UTF-8 BOM, quoted commas, escaped quotes, multiline note,
      // port+path URLs, android:// URL, and 1 blank-password invalid row.
      val csvContent =
        "\uFEFFname,url,username,password,note\r\n" +
          "\"GitHub, Work\",https://github.com/login,alice@dev.io,\"New\"\"Pass,123\",\"Line 1\nLine 2\"\r\n" +
          "Intranet Admin,https://nas.local:8443/admin/login?tab=2,admin,NasPass!8443,Port preserved\r\n" +
          "Spotify,android://abc123@com.spotify.music/,music@user.io,Spotify!456,\r\n" +
          "BrokenRow,https://broken.example,no-pw,,\r\n"

      val previewSkip =
        repository.previewChromeCsvImport(ByteArrayInputStream(csvContent.toByteArray())).getOrThrow()
      assertEquals(2, previewSkip.newCount)
      assertEquals(1, previewSkip.vaultDuplicateCount)
      assertEquals(0, previewSkip.intraCsvDuplicateCount)
      assertEquals(1, previewSkip.duplicateCount)
      assertEquals(1, previewSkip.skippedInvalidCount)

      val skipSummary = repository.commitChromeCsvImport(previewSkip, CsvDuplicateStrategy.SKIP).getOrThrow()
      assertEquals(2, skipSummary.importedNewCount)
      assertEquals(0, skipSummary.overwrittenCount)
      assertEquals(1, skipSummary.skippedDuplicatesCount)
      assertEquals(1, skipSummary.skippedInvalidCount)

      // Existing GitHub kept old password; Intranet preserved :8443/admin/login?tab=2; Spotify matches Android pkg.
      val afterSkip = repository.findMatchingEntries("com.android.chrome", "github.com").single()
      afterSkip.usePasswordChars { assertEquals("OldPass#1", String(it)) }
      val intranet = repository.findMatchingEntries("com.brave.browser", "nas.local").single()
      assertEquals("https://nas.local:8443/admin/login?tab=2", intranet.packageOrDomain)
      val spotify = repository.findMatchingEntries("com.spotify.music", null).single()
      spotify.usePasswordChars { assertEquals("Spotify!456", String(it)) }

      // Now re-import with OVERWRITE strategy.
      val previewOverwrite =
        repository.previewChromeCsvImport(ByteArrayInputStream(csvContent.toByteArray())).getOrThrow()
      val overwriteSummary =
        repository.commitChromeCsvImport(previewOverwrite, CsvDuplicateStrategy.OVERWRITE).getOrThrow()
      assertEquals(0, overwriteSummary.importedNewCount)
      assertEquals(3, overwriteSummary.overwrittenCount)

      val afterOverwrite = repository.findMatchingEntries("com.android.chrome", "github.com").single()
      assertEquals("existing-github", afterOverwrite.id)
      afterOverwrite.usePasswordChars { assertEquals("New\"Pass,123", String(it)) }
      assertEquals("Line 1\nLine 2", afterOverwrite.notes)

      // Export back to CSV and verify lossless RFC-4180 serialization preserving ports/paths.
      val outStream = ByteArrayOutputStream()
      val exportedCount = repository.exportChromeCsv(outStream).getOrThrow()
      assertEquals(3, exportedCount)

      val reParsed =
        ChromeCsvCodec.parse(ByteArrayInputStream(outStream.toByteArray()), emptyList())
      assertEquals(3, reParsed.newCount)
      val nasCandidate = reParsed.candidates.first { it.packageOrDomain.contains("8443") }
      assertEquals("https://nas.local:8443/admin/login?tab=2", nasCandidate.packageOrDomain)
      val githubCandidate = reParsed.candidates.first { it.packageOrDomain == "https://github.com/login" }
      githubCandidate.passwordSecret.useChars { assertEquals("New\"Pass,123", String(it)) }
      assertEquals("Line 1\nLine 2", githubCandidate.notes)
      reParsed.wipe()

      // Also verify 4-column CSV WITHOUT 'note' column parses cleanly without errors.
      val fourColumnCsv =
        "name,url,username,password\n" +
          "Router,http://192.168.1.1:8080/ui,,RouterPass#1\n"
      val fourColPreview =
        repository.previewChromeCsvImport(ByteArrayInputStream(fourColumnCsv.toByteArray())).getOrThrow()
      assertEquals(1, fourColPreview.newCount)
      assertEquals("", fourColPreview.candidates.single().notes)
      assertEquals("", fourColPreview.candidates.single().username)
      assertEquals("http://192.168.1.1:8080/ui", fourColPreview.candidates.single().packageOrDomain)
      fourColPreview.wipe()
    }

  @Test
  fun `chrome csv handles intra-csv duplicates and empty usernames explicitly under skip and overwrite`() =
    runTest {
      repository.createVault("CsvDupPass#2026".toCharArray()).getOrThrow()

      val csvWithIntraDuplicates =
        "name,url,username,password,note\n" +
          "Router Primary,http://192.168.1.1:8080/admin,,FirstEmptyUserPw,First\n" +
          "Router Duplicate,http://192.168.1.1:8080/admin,,UpdatedEmptyUserPw,Second\n" +
          "Different Port,http://192.168.1.1:9090/admin,,DifferentPortPw,\n"

      // SKIP keeps the first occurrence for empty-username duplicate, skips the 2nd, and keeps different port separate.
      val previewSkip =
        repository.previewChromeCsvImport(ByteArrayInputStream(csvWithIntraDuplicates.toByteArray())).getOrThrow()
      assertEquals(2, previewSkip.newCount)
      assertEquals(0, previewSkip.vaultDuplicateCount)
      assertEquals(1, previewSkip.intraCsvDuplicateCount)
      val skipSummary = repository.commitChromeCsvImport(previewSkip, CsvDuplicateStrategy.SKIP).getOrThrow()
      assertEquals(2, skipSummary.importedNewCount)
      assertEquals(1, skipSummary.skippedDuplicatesCount)
      assertEquals(0, skipSummary.mergedDuplicatesCount)

      val afterSkipMatches = repository.findMatchingEntries("com.android.chrome", "192.168.1.1")
      assertEquals(2, afterSkipMatches.size)
      val port8080AfterSkip = afterSkipMatches.first { it.packageOrDomain.contains(":8080") }
      port8080AfterSkip.usePasswordChars { assertEquals("FirstEmptyUserPw", String(it)) }

      // OVERWRITE collapses duplicates cleanly with last-row-wins and zero duplicate primary keys.
      val previewOverwrite =
        repository.previewChromeCsvImport(ByteArrayInputStream(csvWithIntraDuplicates.toByteArray())).getOrThrow()
      assertEquals(2, previewOverwrite.vaultDuplicateCount)
      assertEquals(1, previewOverwrite.intraCsvDuplicateCount)
      val overwriteSummary =
        repository.commitChromeCsvImport(previewOverwrite, CsvDuplicateStrategy.OVERWRITE).getOrThrow()
      assertEquals(0, overwriteSummary.importedNewCount)
      assertEquals(2, overwriteSummary.overwrittenCount)
      assertEquals(1, overwriteSummary.mergedDuplicatesCount)

      val port8080AfterOverwrite =
        repository.findMatchingEntries("com.android.chrome", "192.168.1.1")
          .first { it.packageOrDomain.contains(":8080") }
      port8080AfterOverwrite.usePasswordChars { assertEquals("UpdatedEmptyUserPw", String(it)) }
      assertEquals("Second", port8080AfterOverwrite.notes)
    }

  @Test
  fun `autofill blocks reverse subdomain leak, multi-tenant suffixes, and unverified com android browser`() {
    val entries =
      listOf(
        VaultEntry("1", "Subdomain Only", "admin.example.com", "admin", "pw1".toCharArray(), "", 1L),
        VaultEntry("2", "Github Pages Root", "github.io", "tenantA", "pw2".toCharArray(), "", 2L),
        VaultEntry("3", "Specific Tenant", "alice.github.io", "alice", "pw3".toCharArray(), "", 3L),
        VaultEntry("4", "Co Uk", "co.uk", "bad", "pw4".toCharArray(), "", 4L),
      )

    // Visiting parent example.com MUST NOT match admin.example.com (reverse subdomain removed).
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(entries, "com.android.chrome", "example.com").isEmpty(),
    )

    // Exact match on admin.example.com still matches and is NOT marked as a subdomain match.
    val exactAdmin = AutofillMatchingPolicy.filterMatchingEntries(entries, "com.android.chrome", "admin.example.com")
    assertEquals(listOf("1"), exactAdmin.map { it.id })
    assertFalse(AutofillMatchingPolicy.isSubdomainMatch("admin.example.com", "admin.example.com"))

    // Multi-tenant shared suffix github.io or co.uk MUST NOT match unrelated attacker subdomains.
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(entries, "com.android.chrome", "attacker.github.io").isEmpty(),
    )
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(entries, "com.android.chrome", "bank.co.uk").isEmpty(),
    )

    // Specific tenant subdomain matches its own child subdomain only.
    val tenantSub = AutofillMatchingPolicy.filterMatchingEntries(entries, "com.android.chrome", "docs.alice.github.io")
    assertEquals(listOf("3"), tenantSub.map { it.id })
    assertTrue(AutofillMatchingPolicy.isSubdomainMatch("alice.github.io", "docs.alice.github.io"))

    // Legacy unverified com.android.browser is excluded from blind allowlist.
    assertFalse(AutofillMatchingPolicy.isVerifiedBrowserPackage("com.android.browser"))
    assertTrue(
      AutofillMatchingPolicy.filterMatchingEntries(entries, "com.android.browser", "admin.example.com").isEmpty(),
    )

    entries.forEach { it.wipePassword() }
  }

  @Test
  fun `concurrent failed master password attempts serialize cleanly through authMutex`() = runTest {
    repository.createVault("MutexPass#2026".toCharArray()).getOrThrow()
    repository.lockVault()

    val results =
      listOf(
        async { repository.unlockWithMasterPassword("bad1".toCharArray()) },
        async { repository.verifyMasterPasswordForReauth("bad2".toCharArray()) },
        async { repository.changeMasterPassword("bad3".toCharArray(), "NewPass#99".toCharArray()) },
      ).awaitAll()

    assertEquals(3, fakeHeader.getHeader().failedUnlockAttempts)
    assertTrue(results.any { it is UnlockResult.LockedOut && it.remainingSeconds == 5 })
  }

  @Test
  fun `vault key wrap enforces v2 AAD and preserves v1 legacy decrypt compatibility`() = runTest {
    val kdf = Argon2idKeyDerivationEngine()
    val derived = kdf.deriveNewKey("LegacyMaster#2026".toCharArray())
    val rawVaultKey = AesGcmCipher.generateVaultKey()
    // Simulate a legacy v1 header wrapped without AAD (wrapVersion = 1)
    val legacyV1Wrapped = AesGcmCipher.encrypt(derived.keyBytes, rawVaultKey, aad = null)
    fakeHeader.saveInitialHeader(derived.spec, legacyV1Wrapped, wrapVersion = VaultRepository.VAULT_KEY_WRAP_VERSION_V1)
    AesGcmCipher.wipe(derived.keyBytes, rawVaultKey)

    // Unlocks legacy v1 header cleanly
    assertEquals(UnlockResult.Success, repository.unlockWithMasterPassword("LegacyMaster#2026".toCharArray()))

    // Changing Master Password upgrades wrapper to v2 with AAD and rejects AAD-stripped v1 ciphertext if version=2
    assertEquals(
      UnlockResult.Success,
      repository.changeMasterPassword("LegacyMaster#2026".toCharArray(), "UpgradedV2#2026".toCharArray()),
    )
    assertEquals(VaultRepository.VAULT_KEY_WRAP_VERSION_V2, fakeHeader.getHeader().masterWrapVersion)

    // Simulate corrupting wrapper back to aad=null while wrapVersion stays 2 -> decrypt must fail
    val headerNow = fakeHeader.getHeader()
    val wrongAadKey = kdf.deriveKey("UpgradedV2#2026".toCharArray(), headerNow.kdfSpec!!)
    val unwrapped = AesGcmCipher.decrypt(wrongAadKey, headerNow.masterWrappedVaultKey!!, aad = VaultRepository.MASTER_KEY_WRAP_AAD_V2)
    val strippedAadPayload = AesGcmCipher.encrypt(wrongAadKey, unwrapped, aad = null)
    AesGcmCipher.wipe(wrongAadKey, unwrapped)
    fakeHeader.updateMasterWrapper(headerNow.kdfSpec, strippedAadPayload, wrapVersion = 2)
    repository.lockVault()
    assertTrue(repository.unlockWithMasterPassword("UpgradedV2#2026".toCharArray()) is UnlockResult.InvalidCredentials)
  }

  @Test
  fun `csv parser rejects streams exceeding max byte limit`() {
    val oversizedCsv =
      "name,url,username,password\n" +
        "Test,https://example.com,user,SecretPass123\n" +
        "Second,https://two.example.com,user2,SecretPass456\n"
    assertThrows(CsvFormatException::class.java) {
      ChromeCsvCodec.parse(
        inputStream = ByteArrayInputStream(oversizedCsv.toByteArray(Charsets.UTF_8)),
        existingEntries = emptyList(),
        maxBytes = 48L,
      )
    }
  }

  private class FakeVaultDao : VaultDao {
    private val map = linkedMapOf<String, EncryptedEntryEntity>()
    private val flow = MutableStateFlow<List<EncryptedEntryEntity>>(emptyList())

    override fun observeAllEntries(): Flow<List<EncryptedEntryEntity>> = flow.asStateFlow()

    override suspend fun getAllEntries(): List<EncryptedEntryEntity> =
      map.values.sortedByDescending { it.updatedAtEpochMs }

    override suspend fun getEntryById(id: String): EncryptedEntryEntity? = map[id]

    override suspend fun upsertEntry(entity: EncryptedEntryEntity) {
      map[entity.id] = entity
      flow.value = getAllEntries()
    }

    override suspend fun upsertEntries(entities: List<EncryptedEntryEntity>) {
      for (entity in entities) {
        map[entity.id] = entity
      }
      flow.value = getAllEntries()
    }

    override suspend fun deleteEntryById(id: String) {
      map.remove(id)
      flow.value = getAllEntries()
    }
  }

  private class FakeVaultHeaderGateway : VaultHeaderGateway {
    private val state = MutableStateFlow(VaultHeaderState())
    override val headerFlow: Flow<VaultHeaderState> = state.asStateFlow()

    override suspend fun getHeader(): VaultHeaderState = state.value

    override suspend fun saveInitialHeader(
      kdfSpec: KdfSpec,
      masterWrappedVaultKey: EncryptedPayload,
      wrapVersion: Int,
    ) {
      state.value =
        state.value.copy(
          isInitialized = true,
          kdfSpec = kdfSpec,
          masterWrappedVaultKey = masterWrappedVaultKey,
          masterWrapVersion = wrapVersion,
          failedUnlockAttempts = 0,
          lockoutUntilEpochMillis = 0L,
          lockoutUntilElapsedMillis = 0L,
          lockoutBootCount = 0,
          isIntegrityTampered = false,
        )
    }

    override suspend fun updateMasterWrapper(
      kdfSpec: KdfSpec,
      masterWrappedVaultKey: EncryptedPayload,
      wrapVersion: Int,
    ) {
      state.value =
        state.value.copy(
          kdfSpec = kdfSpec,
          masterWrappedVaultKey = masterWrappedVaultKey,
          masterWrapVersion = wrapVersion,
        )
    }

    override suspend fun saveBiometricWrapper(
      biometricWrappedVaultKey: EncryptedPayload,
      wrapVersion: Int,
    ) {
      state.value =
        state.value.copy(
          biometricEnabled = true,
          biometricWrappedVaultKey = biometricWrappedVaultKey,
          bioWrapVersion = wrapVersion,
        )
    }

    override suspend fun clearBiometricWrapper() {
      state.value =
        state.value.copy(
          biometricEnabled = false,
          biometricWrappedVaultKey = null,
          bioWrapVersion = 1,
        )
    }

    override suspend fun setAutoLockTimeoutSeconds(seconds: Int) {
      state.value = state.value.copy(autoLockTimeoutSeconds = seconds)
    }

    override suspend fun setClipboardTimeoutSeconds(seconds: Int) {
      state.value = state.value.copy(clipboardTimeoutSeconds = seconds)
    }

    override suspend fun setDynamicColorEnabled(enabled: Boolean) {
      state.value = state.value.copy(dynamicColorEnabled = enabled)
    }

    override suspend fun recordUnlockFailure(
      failedAttempts: Int,
      lockoutUntilEpochMillis: Long,
      lockoutUntilElapsedMillis: Long,
      lockoutBootCount: Int,
    ) {
      state.value =
        state.value.copy(
          failedUnlockAttempts = failedAttempts,
          lockoutUntilEpochMillis = lockoutUntilEpochMillis,
          lockoutUntilElapsedMillis = lockoutUntilElapsedMillis,
          lockoutBootCount = lockoutBootCount,
        )
    }

    override suspend fun resetUnlockFailures(clearTamperAndSafeLock: Boolean) {
      state.value =
        state.value.copy(
          failedUnlockAttempts = 0,
          lockoutUntilEpochMillis = 0L,
          lockoutUntilElapsedMillis = 0L,
          lockoutBootCount = 0,
          isIntegrityTampered = if (clearTamperAndSafeLock) false else state.value.isIntegrityTampered,
          autoLockTimeoutSeconds = if (clearTamperAndSafeLock) 0 else state.value.autoLockTimeoutSeconds,
        )
    }
  }
}
