# Security Policy — NullVault

## Architettura e Garanzie Principali

NullVault adotta un modello **100% offline-first** verificabile direttamente dal manifest finale e dai sorgenti:
- **Zero rete e zero telemetria:** Nessun permesso `INTERNET` o SDK analitico/cloud.
- **Crittografia locale autenticata:** `VaultKey` a 256 bit protetta da `Argon2id` (`64 MiB`, `t=3`, `p=1`) e `AES-256-GCM` con AAD separata per contesto (`master:v2`, `bio:v2`, entry `id`).
- **Keystore hardware e anti-manomissione:** Protezione biometrica `BIOMETRIC_STRONG` (`StrongBox` / `TEE`) con invalidazione automatica al cambio impronte e verifica HMAC-SHA256 dei metadati su chiave hardware in `AndroidKeyStore`.
- **Protezione UI & Tapjacking:** `FLAG_SECURE` e `filterTouchesWhenObscured = true` attivi su `MainActivity`, `AutofillUnlockActivity`, finestre di dialogo e fogli informativi.

---

## Modello di Minaccia e Limitazioni Note

1. **Dispositivi compromessi / Root:** Su dispositivi con bootloader sbloccato, privilegi `root` attivi o strumenti di introspezione di sistema, nessun password manager locale può proteggere i segreti presenti in memoria durante il periodo in cui il vault è sbloccato. Usa il timeout di auto-lock predefinito (`0s`) e disabilita la biometria se operi in contesti ad alto rischio.
2. **Esportazione CSV in chiaro:** La funzione di esportazione compatibile Chrome/Brave genera un file `.csv` **non cifrato** tramite Android SAF. Dopo l'importazione nel servizio di destinazione, elimina permanentemente il file CSV dal dispositivo e dal cestino di sistema. Non aprire i file CSV con software di fogli di calcolo (rischio esecuzione formule / CSV injection).
3. **Nessun recupero password o backup cloud:** `allowBackup="false"` protegge dai dump cloud/ADB ma implica che la perdita della Master Password comporta la perdita irreversibile dei dati.

---

## Buone Pratiche per Contributor e Build Open-Source

- **Mai committare keystore o segreti:** Verifica sempre `git status` prima di un commit affinché file `.jks`, `.keystore` privati, `.env` locali o file `.csv` non vengano tracciati.
- **Verifica del manifest `release`:** Prima di pubblicare una release, ispeziona il manifest unito (`app/build/intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml`) per confermare l'assenza di permessi `INTERNET` o broad storage e la presenza di `android:allowBackup="false"`.
- **Nessuna migrazione distruttiva:** Ogni futura modifica allo schema `VaultDatabase` deve incrementare la `version` e fornire una `Migration` esplicita registrata in `VaultDatabase.MIGRATIONS`.

---

## Segnalazione Responsabile di Vulnerabilità

Se individui una vulnerabilità crittografica, di bypass Autofill, di persistenza o di sicurezza Android in NullVault:

1. **Non aprire una Issue pubblica** contenente exploit o dettagli riproducibili prima che la correzione sia disponibile.
2. Segnala il problema in modo privato utilizzando **GitHub Security Advisories** (*Repository → Security → Advisories → Report a vulnerability*).
3. Includi, se possibile:
   - Versione dell'app / commit SHA e livello API Android.
   - Moduli/classi coinvolte e descrizione dell'impatto.
   - Passi minimi riproducibili o test di verifica (unit/Robolectric).

I maintainer confermeranno la ricezione della segnalazione, valuteranno la severità e coordineranno una patch e un avviso di sicurezza prima della divulgazione pubblica.
