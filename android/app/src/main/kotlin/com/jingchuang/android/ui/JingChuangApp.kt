package com.jingchuang.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.jingchuang.android.ui.components.AuditSheetDialog
import com.jingchuang.android.ui.components.HelpSheetDialog
import com.jingchuang.android.ui.screens.AppIsolationScreen
import com.jingchuang.android.ui.screens.DashboardScreen
import com.jingchuang.android.ui.screens.IsolatedBrowserScreen
import com.jingchuang.android.ui.screens.ProxyProfilesScreen
import com.jingchuang.android.ui.state.AppViewModel
import com.jingchuang.android.ui.state.JingTab

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun JingChuangApp(
    viewModel: AppViewModel,
    onRequestStartVpn: () -> Unit,
    onOpenSystemVpnSettings: () -> Unit
) {
    val selectedTab by viewModel.selectedTab.collectAsStateWithLifecycle()
    val auditDialog by viewModel.auditDialog.collectAsStateWithLifecycle()
    val showHelp by viewModel.showHelpDialog.collectAsStateWithLifecycle()

    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = {
                    Text(
                        text = when (selectedTab) {
                            JingTab.DASHBOARD -> "净窗"
                            JingTab.BROWSER -> "隔离浏览器"
                            JingTab.APP_SPLIT -> "应用分流"
                            JingTab.PROFILES -> "代理路线"
                        },
                        fontWeight = FontWeight.Bold
                    )
                },
                actions = {
                    IconButton(onClick = { viewModel.setShowHelp(true) }) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.HelpOutline,
                            contentDescription = "使用说明"
                        )
                    }
                },
                colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                JingTab.entries.forEach { tab ->
                    val selected = tab == selectedTab
                    val icon = when (tab) {
                        JingTab.DASHBOARD -> if (selected) Icons.Filled.Shield else Icons.Outlined.Shield
                        JingTab.BROWSER -> if (selected) Icons.Filled.Language else Icons.Outlined.Language
                        JingTab.APP_SPLIT -> if (selected) Icons.Filled.Apps else Icons.Outlined.Apps
                        JingTab.PROFILES -> if (selected) Icons.Filled.Router else Icons.Outlined.Router
                    }
                    NavigationBarItem(
                        selected = selected,
                        onClick = { viewModel.selectTab(tab) },
                        icon = { Icon(icon, contentDescription = tab.label) },
                        label = { Text(tab.label, maxLines = 1) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (selectedTab) {
                JingTab.DASHBOARD -> DashboardScreen(
                    viewModel = viewModel,
                    onRequestStartVpn = onRequestStartVpn,
                    onOpenSystemVpnSettings = onOpenSystemVpnSettings
                )
                JingTab.BROWSER -> IsolatedBrowserScreen(viewModel = viewModel)
                JingTab.APP_SPLIT -> AppIsolationScreen(
                    viewModel = viewModel,
                    onOpenSystemVpnSettings = onOpenSystemVpnSettings
                )
                JingTab.PROFILES -> ProxyProfilesScreen(viewModel = viewModel)
            }
        }
    }

    if (auditDialog.isVisible) {
        AuditSheetDialog(
            state = auditDialog,
            onDismiss = { viewModel.dismissAuditDialog() }
        )
    }

    if (showHelp) {
        HelpSheetDialog(
            onDismiss = { viewModel.setShowHelp(false) },
            onOpenSystemVpnSettings = onOpenSystemVpnSettings
        )
    }
}
