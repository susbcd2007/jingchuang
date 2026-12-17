package com.jingchuang.android.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.ProxyCredentials
import com.jingchuang.core.storage.CredentialStore
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 基于 Android Keystore（硬件 TEE / StrongBox 支持）+ AES-256-GCM 的敏感凭据存储：
 * - 密钥由系统 Keystore 托管且永不导出；
 * - 密文使用随机 12 字节 IV + 128 位 GCM 认证标签，并以 `profileId` 作为 AAD 绑定防密文替换；
 * - 存储在 `noBackupFilesDir`，配合清单禁用云备份，杜绝凭据明文落盘或被同步外泄。
 */
class AndroidKeystoreCredentialStore(context: Context) : CredentialStore {

    @Serializable
    private data class StoredCredentialPayload(
        val u: String,
        val p: String
    )

    private val credsDir = File(context.noBackupFilesDir, "jing_creds").apply { mkdirs() }
    private val lock = Any()
    private val json = Json { ignoreUnknownKeys = false }

    override fun save(profileId: String, credentials: ProxyCredentials) = synchronized(lock) {
        try {
            if (!credsDir.exists()) credsDir.mkdirs()
            val secretKey = getOrCreateSecretKey()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            cipher.updateAAD(profileId.toByteArray(Charsets.UTF_8))

            val iv = cipher.iv
            if (iv == null || iv.size != GCM_IV_LENGTH) {
                throw JingError.StorageFailed("系统加密引擎生成的随机数长度异常。")
            }
            val plaintext = json.encodeToString(
                StoredCredentialPayload(u = credentials.username, p = credentials.password)
            ).toByteArray(Charsets.UTF_8)
            val ciphertext = cipher.doFinal(plaintext)
            plaintext.fill(0)

            val combined = ByteArray(1 + iv.size + ciphertext.size)
            combined[0] = FORMAT_VERSION
            System.arraycopy(iv, 0, combined, 1, iv.size)
            System.arraycopy(ciphertext, 0, combined, 1 + iv.size, ciphertext.size)

            val target = fileFor(profileId)
            val tmp = File(credsDir, "${target.name}.tmp")
            tmp.writeBytes(combined)
            if (!tmp.renameTo(target)) {
                target.writeBytes(combined)
                tmp.delete()
            }
        } catch (e: JingError) {
            throw e
        } catch (e: Exception) {
            throw JingError.StorageFailed("加密保存代理凭据失败：${e.message}")
        }
    }

    override fun load(profileId: String): ProxyCredentials? = synchronized(lock) {
        val target = fileFor(profileId)
        if (!target.exists()) return null
        return try {
            val raw = target.readBytes()
            if (raw.size < 1 + GCM_IV_LENGTH + 16 || raw[0] != FORMAT_VERSION) {
                throw JingError.CredentialsUnreadable
            }
            val iv = raw.copyOfRange(1, 1 + GCM_IV_LENGTH)
            val ciphertext = raw.copyOfRange(1 + GCM_IV_LENGTH, raw.size)

            val secretKey = getExistingSecretKey() ?: throw JingError.CredentialsUnreadable
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(profileId.toByteArray(Charsets.UTF_8))
            val plainBytes = cipher.doFinal(ciphertext)
            val text = String(plainBytes, Charsets.UTF_8)
            plainBytes.fill(0)

            val payload = json.decodeFromString<StoredCredentialPayload>(text)
            ProxyCredentials(username = payload.u, password = payload.p)
        } catch (e: JingError) {
            throw e
        } catch (_: Exception) {
            throw JingError.CredentialsUnreadable
        }
    }

    override fun delete(profileId: String) = synchronized(lock) {
        val target = fileFor(profileId)
        if (target.exists()) {
            // 删除前覆写零字节降低闪存残留风险
            runCatching {
                val len = target.length().coerceIn(0L, 4096L).toInt()
                if (len > 0) target.writeBytes(ByteArray(len))
            }
            target.delete()
        }
    }

    private fun fileFor(profileId: String): File {
        val digest = MessageDigest.getInstance("SHA-256").digest(profileId.toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { String.format(Locale.US, "%02x", it) }
        return File(credsDir, "$hex.enc")
    }

    private fun getExistingSecretKey(): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return (ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
    }

    private fun getOrCreateSecretKey(): SecretKey {
        getExistingSecretKey()?.let { return it }
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "com.jingchuang.android.keystore.creds.v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_BITS = 128
        private const val FORMAT_VERSION: Byte = 0x01
    }
}
