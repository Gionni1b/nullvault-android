package com.visepass.data

import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "vault_entries")
data class EncryptedEntryEntity(
  @PrimaryKey val id: String,
  val iv: ByteArray,
  val encryptedPayload: ByteArray,
  val updatedAtEpochMs: Long,
) {
  override fun equals(other: Any?): Boolean {
    if (this === other) return true
    if (other !is EncryptedEntryEntity) return false
    return id == other.id &&
      iv.contentEquals(other.iv) &&
      encryptedPayload.contentEquals(other.encryptedPayload) &&
      updatedAtEpochMs == other.updatedAtEpochMs
  }

  override fun hashCode(): Int {
    var result = id.hashCode()
    result = 31 * result + iv.contentHashCode()
    result = 31 * result + encryptedPayload.contentHashCode()
    result = 31 * result + updatedAtEpochMs.hashCode()
    return result
  }
}

@Dao
interface VaultDao {
  @Query("SELECT * FROM vault_entries ORDER BY updatedAtEpochMs DESC")
  fun observeAllEntries(): Flow<List<EncryptedEntryEntity>>

  @Query("SELECT * FROM vault_entries ORDER BY updatedAtEpochMs DESC")
  suspend fun getAllEntries(): List<EncryptedEntryEntity>

  @Query("SELECT * FROM vault_entries WHERE id = :id LIMIT 1")
  suspend fun getEntryById(id: String): EncryptedEntryEntity?

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun upsertEntry(entity: EncryptedEntryEntity)

  @Transaction
  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun upsertEntries(entities: List<EncryptedEntryEntity>)

  @Query("DELETE FROM vault_entries WHERE id = :id")
  suspend fun deleteEntryById(id: String)
}

@Database(entities = [EncryptedEntryEntity::class], version = 1, exportSchema = true)
abstract class VaultDatabase : RoomDatabase() {
  abstract fun vaultDao(): VaultDao

  companion object {
    /**
     * Explicit, non-destructive Room migrations.
     * Never attach fallbackToDestructiveMigration() — losing this database would destroy user credentials.
     */
    val MIGRATIONS: Array<androidx.room.migration.Migration> = emptyArray()
  }
}
