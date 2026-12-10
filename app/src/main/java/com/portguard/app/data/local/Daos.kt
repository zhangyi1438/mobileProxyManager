package com.portguard.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface PortRuleDao {
    @Query("SELECT * FROM port_rules ORDER BY portStart ASC, updatedAt DESC")
    fun observeAll(): Flow<List<PortRuleEntity>>

    @Query("SELECT * FROM port_rules ORDER BY portStart ASC, updatedAt DESC")
    suspend fun getAll(): List<PortRuleEntity>

    @Query("SELECT * FROM port_rules WHERE portStart <= :port AND portEnd >= :port LIMIT 1")
    suspend fun findByPort(port: Int): PortRuleEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(rule: PortRuleEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(rules: List<PortRuleEntity>)

    @Update
    suspend fun update(rule: PortRuleEntity)

    @Query("UPDATE port_rules SET enabled = :enabled, updatedAt = :updatedAt WHERE id = :id")
    suspend fun setEnabled(id: Long, enabled: Boolean, updatedAt: Long = System.currentTimeMillis())

    @Query("DELETE FROM port_rules WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM port_rules")
    suspend fun deleteAll()
}

@Dao
interface TrafficLogDao {
    @Query("SELECT * FROM traffic_logs ORDER BY timestamp DESC LIMIT :limit")
    fun observeRecent(limit: Int = 300): Flow<List<TrafficLogEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entry: TrafficLogEntity): Long

    @Query("DELETE FROM traffic_logs WHERE id NOT IN (SELECT id FROM traffic_logs ORDER BY timestamp DESC LIMIT :keepCount)")
    suspend fun pruneOld(keepCount: Int = 500)

    @Query("DELETE FROM traffic_logs")
    suspend fun clearAll()
}
