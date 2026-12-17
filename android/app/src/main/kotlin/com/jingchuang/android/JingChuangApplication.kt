package com.jingchuang.android

import android.app.Application
import com.jingchuang.android.storage.AndroidKeystoreCredentialStore
import com.jingchuang.core.storage.ProfileStore
import java.io.File

/**
 * 净窗 Android 应用入口：初始化基于 `noBackupFilesDir` 与 Android Keystore 的安全配置仓库。
 */
class JingChuangApplication : Application() {

    lateinit var credentialStore: AndroidKeystoreCredentialStore
        private set

    lateinit var profileStore: ProfileStore
        private set

    override fun onCreate() {
        super.onCreate()
        credentialStore = AndroidKeystoreCredentialStore(this)
        val storeDir = File(noBackupFilesDir, "jing_store").apply { mkdirs() }
        profileStore = ProfileStore(storeDir, credentialStore)
    }
}
