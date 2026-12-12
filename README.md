# NullVault

**NullVault** è un gestore password open-source per Android progettato per funzionare **100% offline**, senza alcun permesso di rete (`INTERNET` assente dal manifest finale), senza telemetria e con cifratura autenticata locale.

---

## Principi di Isolamento e Sicurezza

- **Zero permessi di rete e storage esteso:** Nessun permesso `INTERNET`, `ACCESS_NETWORK_STATE`, `READ_EXTERNAL_STORAGE` o `MANAGE_EXTERNAL_STORAGE`.
- **Zero backup cloud o trasferimento automatico:** `android:allowBackup="false"`, abbinato a regole esclusive in `backup_rules.xml` e `data_extraction_rules.xml`, per impedire l'estrazione involontaria di database Room e preferenze DataStore.
- **Protezione superfici UI:** `FLAG_SECURE` (blocco screenshot e anteprime Recents) e `filterTouchesWhenObscured = true` (difesa da tapjacking/overlay) su tutte le Activity, dialoghi di conferma e bottom sheet sensibili.
- **Auto-lock e pulizia memoria:** Blocco immediato su spegnimento schermo (`ACTION_SCREEN_OFF`), timeout configurabile (predefinito `0s` in background, con finestra di grazia one-shot limitata ai soli selettori di sistema SAF), azzeramento di `SessionKeyHolder`, cache decifrata in RAM, `generatedPassword`, query di ricerca e stato `PendingAutofillSaveStore` al blocco.

---

## Architettura Multi-Modulo

| Modulo | Responsabilità |
| :--- | :--- |
| `:app` | UI Jetpack Compose (Material 3, *Deep Slate & Precision Emerald*), `VaultViewModel`, ciclo di vita e `MainActivity`. |
| `:security` | `Argon2idKeyDerivationEngine`, `AesGcmCipher`, `SessionKeyHolder`, `KeystoreBiometricManager`, `AndroidKeystoreHeaderIntegritySigner`, `UnlockRateLimiter`, `SecureClipboardManager`, `PasswordGenerator`. |
| `:data` | `VaultRepository`, `VaultDatabase` (Room SQLite), `VaultHeaderStore` (Preferences DataStore firmato HMAC), `AutofillMatchingPolicy`, `ChromeCsvCodec`, `KeyGuardContainer`. |
| `:autofill` | `KeyGuardAutofillService`, `AutofillUnlockActivity`, `AutofillResponseFactory`, `PendingAutofillSaveStore`. |

---

## Modello Crittografico

1. **Gerarchia delle chiavi (`VaultKey`):**
   - Alla creazione del vault viene generata una chiave simmetrica aleatoria a **256 bit** (`VaultKey`).
   - Le credenziali (`VaultEntryPayload`) vengono cifrate singolarmente con **AES-256-GCM** (IV aleatorio 96 bit, tag 128 bit) legando l'`id` univoco dell'entry come **AAD** (*Additional Authenticated Data*). Le password in JSON sono serializzate come array di codepoint UTF-16 (`CharArrayAsCodepointsSerializer`) per limitare l'allocazione di `String` immutabili in memoria.
2. **Derivazione chiave da Master Password (KDF):**
   - Utilizza **Argon2id** (`argon2kt`: `64 MiB` RAM, `3` iterazioni, parallelismo `1`, salt `16` byte).
   - Fallback automatico a **PBKDF2-HMAC-SHA256** (`600.000` iterazioni) confinato al solo caso di `LinkageError` (libreria JNI assente sull'ambiente/ABI). Errori di memoria insufficiente (`OutOfMemoryError`) vengono segnalati in modo esplicito senza indebolire silenziosamente la KDF.
   - `VaultKey` viene incapsulata dalla KEK con `AES-256-GCM` e AAD dedicata v2 (`nullvault:vault-key:master:v2`).
3. **Sblocco Biometrico Hardware (`StrongBox` / `TEE`):**
   - Usa una chiave AES-256 in `AndroidKeyStore` vincolata a `BIOMETRIC_STRONG`, con fallback `StrongBox` → `TEE` e `setInvalidatedByBiometricEnrollment(true)`.
   - Il wrapper biometrico lega l'AAD v2 (`nullvault:vault-key:bio:v2`).
4. **Integrità metadati e Rate Limiting:**
   - Le preferenze critiche di sicurezza (`VaultHeaderStore`) sono protette da tag **HMAC-SHA256** firmato da una chiave hardware in `AndroidKeyStore` (`keyguard_header_hmac_v1`, utilizzabile prima dello sblocco).
   - Eventuali manomissioni forzano impostazioni sicure (`autoLock = 0s`, `clipboard = 15s`, biometria disabilitata) e non possono essere "ripulite" tramite tentativi di sblocco falliti; è richiesta la decifratura AEAD valida della Master Password.
   - I tentativi errati di Master Password sono serializzati tramite `Mutex` su sblocco, re-auth export e cambio password, applicando un backoff progressivo dopo 3 errori (`5s`, `15s`, `30s`, `60s`) ancorato a clock monotono (`elapsedRealtime`) e `BOOT_COUNT`.

---

## AutofillService Sicuro

- **App native:** Matching **esclusivamente esatto** sul `packageName` (case-insensitive), eliminando spoofing per sottostringa.
- **Browser web:** Il `webDomain` viene accettato solo per browser noti e verificati on-device tramite `PackageManager` (app installata, `FLAG_DEBUGGABLE == 0`, certificato X.509 valido e non firmato `"CN=Android Debug"`, e `FLAG_SYSTEM` richiesto per il browser AOSP legacy `com.android.browser`).
- **Sottodomini e suffissi condivisi:** Il matching è unidirezionale (una voce su `example.com` può suggerire `login.example.com` con badge UI dedicato, ma non viceversa) ed esclude suffissi multi-tenant / pubblici (`SHARED_PUBLIC_SUFFIXES`, es. `github.io`, `pages.dev`, `co.uk`).
- **Decifratura lazy:** Durante l'autenticazione da `AutofillUnlockActivity`, il vault decifra in sessione effimera solo le voci corrispondenti al contesto richiesto; la visualizzazione dell'intero elenco avviene solo su azione esplicita dell'utente.

---

## Import / Export CSV (Chrome & Brave) via SAF

NullVault supporta l'importazione e l'esportazione in formato CSV compatibile con Google Chrome e Brave Browser attraverso **Android Storage Access Framework** (`OpenDocument` / `CreateDocument`), senza richiedere permessi di lettura/scrittura su disco:

- **Importazione:** Parser RFC-4180 in streaming con limite massimo **16 MiB** (`MAX_IMPORT_BYTES`), supporto BOM UTF-8, colonne a 4 (`name,url,username,password`) o 5 campi (`note`), preservazione di porte e path negli URL e anteprima interattiva per gestire duplicati nel vault o all'interno dello stesso CSV (*Salta* o *Sovrascrivi*).
- **Esportazione (`nullvault-passwords.csv`):** Richiede esplicitamente la lettura di un **avviso sui rischi CSV in chiaro** seguito da **ri-autenticazione** (Master Password o Biometria forte).

> **Avvertenza importante sui file CSV in chiaro:** I file CSV esportati non sono cifrati. Salvali solo in posizioni fidate, eliminali in modo sicuro subito dopo la migrazione ed **evita di aprirli in fogli di calcolo** (es. Excel, Calc, Fogli) su valori provenienti da fonti non attendibili per prevenire rischi di **CSV / Formula Injection**.

---

## Retrocompatibilità tra Versioni

NullVault mantiene compatibilità in lettura e aggiornamento progressivo senza perdita di dati:
- **Database Room (`VaultDatabase`, v1):** Schema esportato in `data/schemas/` (`exportSchema = true`) e array esplicito `VaultDatabase.MIGRATIONS`; **`fallbackToDestructiveMigration()` non è abilitato**.
- **Header DataStore (`VaultHeaderStore`):** Supporto retroattivo alla verifica HMAC dei header v1 creati prima dell'allineamento `dynamicColorEnabled = false`, e conservazione dei parametri KDF/wrapper durante l'upgrade al formato v2.
- **Wrapper Crittografici & Payload:** Decifratura compatibile con wrapper Master/Biometrici **v1** (senza AAD) e **v2** (con AAD separata per dominio), e deserializzazione compatibile sia con password serializzate come array di codepoint sia con legacy JSON string.

---

## Build, Test e Firma Locale

### Requisiti
- Android Gradle Plugin 9.1.1 / Gradle 9.3.1 / JDK 17–21
- Android SDK `compileSdk 36` (`minSdk 26`, `targetSdk 36`)

### Comandi utili

```bash
# Esegue tutti i test unitari e Robolectric nei 4 moduli
./gradlew testDebugUnitTest

# Build di debug
./gradlew :app:assembleDebug

# Build di release con R8 / ProGuard e verifica manifest
KEYSTORE_PATH=/percorso/sicuro/upload.jks \
STORE_PASSWORD=*** \
KEY_PASSWORD=*** \
./gradlew :app:assembleRelease
```

> Non committare mai file `.jks`, `.keystore` privati, `.env` con segreti o esportazioni `.csv`: sono esclusi dal `.gitignore`.

---

## Limitazioni Note

- **Nessuna sincronizzazione cloud:** Poiché l'app non dichiara permessi di rete e imposta `allowBackup="false"`, l'utente è responsabile dei propri backup cifrati/esportazioni prima di disinstallare l'app o cambiare dispositivo. La perdita della Master Password rende i dati irrecuperabili.
- **Superficie di runtime Android:** Su dispositivi con permessi `root` o debugger di sistema collegati a vault sbloccato, il contenuto in RAM durante la sessione attiva può restare esposto alla memoria del processo finché il vault non viene bloccato.

---

## Licenza

Distribuito sotto licenza **Apache License 2.0**. Vedi il file [`LICENSE`](LICENSE) per i dettagli e [`SECURITY.md`](SECURITY.md) per la policy di sicurezza.
