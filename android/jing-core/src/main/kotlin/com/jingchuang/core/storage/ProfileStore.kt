package com.jingchuang.core.storage

import com.jingchuang.core.model.AppSettings
import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.ProxyCredentials
import com.jingchuang.core.model.ProxyKind
import com.jingchuang.core.model.ProxyProfile
import com.jingchuang.core.model.TunnelRuntimeState
import com.jingchuang.core.model.UdpPolicyMode
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID

/**
 * 持久化档案文件结构（仅存元数据与设置，凭据全部隔离在加密存储中）。
 */
@Serializable
data class StoredWorkspace(
    val profiles: List<ProxyProfile> = emptyList(),
    val selectedProfileId: String? = null,
    val settings: AppSettings = AppSettings()
)

/**
 * 管理多组代理路线、运行态快照与加密凭据协调（1:1 复刻桌面版防旧密码误发规则）。
 */
class ProfileStore(
    private val directory: File,
    val credentials: CredentialStore
) {
    private val lock = Any()
    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    val workspaceFile: File
        get() = File(directory, "profiles.v1.json")

    val runtimeStateFile: File
        get() = File(directory, "tunnel_state.v1.json")

    fun loadWorkspace(): StoredWorkspace = synchronized(lock) {
        if (!workspaceFile.exists()) return StoredWorkspace()
        return try {
            json.decodeFromString<StoredWorkspace>(workspaceFile.readText(Charsets.UTF_8))
        } catch (_: Exception) {
            backupCorruptWorkspaceLocked()
            StoredWorkspace()
        }
    }

    private fun backupCorruptWorkspaceLocked() {
        runCatching {
            if (!workspaceFile.exists()) return
            val backupFile = File(directory, "${workspaceFile.name}.corrupt.${System.currentTimeMillis()}.bak")
            try {
                Files.move(workspaceFile.toPath(), backupFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
            } catch (_: Exception) {
                Files.copy(workspaceFile.toPath(), backupFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
                workspaceFile.delete()
            }
        }
    }

    fun saveWorkspace(workspace: StoredWorkspace) = synchronized(lock) {
        try {
            if (!directory.exists()) directory.mkdirs()
            val text = json.encodeToString(workspace)
            writeAtomically(workspaceFile, text.toByteArray(Charsets.UTF_8))
        } catch (e: Exception) {
            throw JingError.StorageFailed("保存代理路线配置失败：${e.message}")
        }
    }

    /**
     * 新增或更新一条代理路线，复刻桌面版 `Residential.Updated` 规则：
     * 更换网关地址、端口、协议类型或用户名时必须重新填写密码，防止把旧密码误发往新网关。
     */
    fun upsertProfile(
        existingId: String? = null,
        name: String,
        kind: ProxyKind,
        host: String,
        port: Int,
        username: String,
        passwordInput: String,
        udpMode: UdpPolicyMode
    ): ProxyProfile = synchronized(lock) {
        val workspace = loadWorkspace()
        val trimmedHost = host.trim()
        val trimmedName = name.trim()
        val trimmedUser = username.trim()

        val existing = existingId?.let { id -> workspace.profiles.firstOrNull { it.id == id } }
        val profileId = existing?.id ?: UUID.randomUUID().toString()

        val finalCredentials: ProxyCredentials? = if (existing != null) {
            val endpointChanged = !existing.host.equals(trimmedHost, ignoreCase = true) ||
                existing.port != port ||
                existing.kind != kind
            when {
                endpointChanged -> {
                    if (kind.requiresAuth && passwordInput.isEmpty()) {
                        throw JingError.InvalidProfile("更换网关、端口或协议类型时，请重新填写账号与密码。")
                    }
                    if (trimmedUser.isNotEmpty() && passwordInput.isEmpty()) {
                        throw JingError.InvalidProfile("更换网关或端口时，若启用认证请重新填写密码。")
                    }
                    if (trimmedUser.isNotEmpty() || passwordInput.isNotEmpty()) {
                        ProxyCredentials(trimmedUser, passwordInput)
                    } else {
                        null
                    }
                }
                passwordInput.isEmpty() -> {
                    if (trimmedUser.isEmpty()) {
                        if (kind.requiresAuth) {
                            throw JingError.InvalidProfile("住宅专线必须填写用户名和密码。")
                        }
                        null
                    } else if (trimmedUser == existing.username) {
                        credentials.load(existing.id)
                            ?: throw JingError.InvalidProfile("无法读取原加密密码，请重新填写密码。")
                    } else {
                        throw JingError.InvalidProfile("更换账号时，请同时填写新密码。")
                    }
                }
                else -> ProxyCredentials(trimmedUser, passwordInput)
            }
        } else {
            if (trimmedUser.isEmpty() && passwordInput.isEmpty()) {
                if (kind.requiresAuth) {
                    throw JingError.InvalidProfile("住宅专线必须填写用户名和密码。")
                }
                null
            } else {
                ProxyCredentials(trimmedUser, passwordInput)
            }
        }

        finalCredentials?.validate(kind)

        val now = System.currentTimeMillis()
        val profile = ProxyProfile(
            id = profileId,
            name = trimmedName,
            kind = kind,
            host = trimmedHost,
            port = port,
            username = finalCredentials?.username ?: "",
            hasPassword = finalCredentials != null,
            udpMode = if (kind.supportsControlledStunUdp) udpMode else UdpPolicyMode.BLOCK_ALL,
            createdAtEpochMs = existing?.createdAtEpochMs ?: now,
            updatedAtEpochMs = now
        )
        profile.validateMetadata()

        // 先安全写入/清理加密凭据，再原子落盘元数据 JSON
        if (finalCredentials != null) {
            credentials.save(profileId, finalCredentials)
        } else {
            credentials.delete(profileId)
        }

        val updatedList = workspace.profiles.toMutableList()
        val idx = updatedList.indexOfFirst { it.id == profileId }
        if (idx >= 0) {
            updatedList[idx] = profile
        } else {
            updatedList.add(profile)
        }
        val selectedId = workspace.selectedProfileId ?: profileId
        saveWorkspace(workspace.copy(profiles = updatedList, selectedProfileId = selectedId))
        return profile
    }

    fun deleteProfile(id: String) = synchronized(lock) {
        val workspace = loadWorkspace()
        val remaining = workspace.profiles.filterNot { it.id == id }
        val nextSelected = if (workspace.selectedProfileId == id) remaining.firstOrNull()?.id else workspace.selectedProfileId
        runCatching { credentials.delete(id) }
        saveWorkspace(workspace.copy(profiles = remaining, selectedProfileId = nextSelected))
    }

    fun selectProfile(id: String) = synchronized(lock) {
        val workspace = loadWorkspace()
        if (workspace.profiles.none { it.id == id }) {
            throw JingError.InvalidProfile("所选代理路线不存在。")
        }
        saveWorkspace(workspace.copy(selectedProfileId = id))
    }

    fun updateSettings(settings: AppSettings) = synchronized(lock) {
        val workspace = loadWorkspace()
        saveWorkspace(workspace.copy(settings = settings))
    }

    fun loadCredentials(profileId: String): ProxyCredentials? = credentials.load(profileId)

    fun loadSelectedProfile(): ProxyProfile? {
        val ws = loadWorkspace()
        return ws.selectedProfileId?.let { id -> ws.profiles.firstOrNull { it.id == id } }
            ?: ws.profiles.firstOrNull()
    }

    fun saveRuntimeState(state: TunnelRuntimeState) = synchronized(lock) {
        runCatching {
            if (!directory.exists()) directory.mkdirs()
            val text = json.encodeToString(state)
            writeAtomically(runtimeStateFile, text.toByteArray(Charsets.UTF_8))
        }
    }

    fun loadRuntimeState(): TunnelRuntimeState = synchronized(lock) {
        if (!runtimeStateFile.exists()) return TunnelRuntimeState()
        return runCatching {
            json.decodeFromString<TunnelRuntimeState>(runtimeStateFile.readText(Charsets.UTF_8))
        }.getOrDefault(TunnelRuntimeState())
    }

    private fun writeAtomically(target: File, data: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.${UUID.randomUUID()}.tmp")
        tmp.writeBytes(data)
        try {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: Exception) {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }
}
