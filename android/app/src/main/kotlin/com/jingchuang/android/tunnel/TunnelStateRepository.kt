package com.jingchuang.android.tunnel

import com.jingchuang.core.model.TunnelRuntimeState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.updateAndGet

/**
 * 进程内 VPN 运行态实时同步仓库（由 JingVpnService 写入，供 Compose 界面即时观察）。
 */
object TunnelStateRepository {
    private val _state = MutableStateFlow(TunnelRuntimeState())
    val state: StateFlow<TunnelRuntimeState> = _state.asStateFlow()

    fun update(newState: TunnelRuntimeState) {
        _state.value = newState
    }

    fun mutate(block: (TunnelRuntimeState) -> TunnelRuntimeState): TunnelRuntimeState =
        _state.updateAndGet(block)
}
