package com.jingchuang.core.storage

import com.jingchuang.core.model.ProxyCredentials
import java.util.concurrent.ConcurrentHashMap

/**
 * 代理敏感凭据存储抽象（Android 端使用 Android Keystore + AES-256-GCM 硬件加密实现，JVM 单元测试使用内存实现）。
 */
interface CredentialStore {
    fun save(profileId: String, credentials: ProxyCredentials)
    fun load(profileId: String): ProxyCredentials?
    fun delete(profileId: String)
}

/**
 * 仅用于 JVM 单元测试的内存凭据存储实现。
 */
class InMemoryCredentialStore : CredentialStore {
    private val map = ConcurrentHashMap<String, ProxyCredentials>()

    override fun save(profileId: String, credentials: ProxyCredentials) {
        map[profileId] = credentials
    }

    override fun load(profileId: String): ProxyCredentials? = map[profileId]

    override fun delete(profileId: String) {
        map.remove(profileId)
    }
}
