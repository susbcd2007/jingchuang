package com.jingchuang.android

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import com.jingchuang.android.ui.JingChuangApp
import com.jingchuang.android.ui.state.AppViewModel
import com.jingchuang.android.ui.theme.JingChuangTheme

class MainActivity : ComponentActivity() {

    private val viewModel: AppViewModel by viewModels()

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        viewModel.onVpnPermissionResult(result.resultCode == RESULT_OK)
    }

    private val notificationPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* 即使拒绝通知权限，前台 VPN 服务仍可正常运行 */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) {
            requestNotificationPermissionIfNeeded()
        }

        setContent {
            JingChuangTheme {
                JingChuangApp(
                    viewModel = viewModel,
                    onRequestStartVpn = {
                        val consent = viewModel.prepareAndStartTunnel()
                        if (consent != null) {
                            vpnConsentLauncher.launch(consent)
                        }
                    },
                    onOpenSystemVpnSettings = {
                        runCatching { startActivity(viewModel.createSystemVpnSettingsIntent()) }
                    }
                )
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
