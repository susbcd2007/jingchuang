import Foundation

/// Chromium `--remote-debugging-pipe` 匿名管道协议编解码（1:1 复刻 Windows 桌面版 Browser.cs）：
/// - 每帧以单字节 `0x00` 结尾，零开放调试端口；
/// - 提供 BCP-47 区域候选回退表、根/子目标 `Target.setAutoAttach` 配置及帧缓冲区拆分器。
public enum CdpProtocolCodec {
    public static let maxFrameBytes = 4 * 1024 * 1024

    /// 按 Windows `Browser.cs` 规则生成区域格式候选表（优先标准 BCP-47 短横线，再回退显式字形与 ICU 下划线）。
    public static func localeCandidates(for languageTag: String) -> [String] {
        var list: [String] = []
        if languageTag == "zh-TW" || languageTag == "zh-HK" || languageTag == "zh-MO" {
            let region = String(languageTag.dropFirst(3))
            list.append("zh-Hant-\(region)")
            list.append(languageTag)
            list.append("zh_Hant_\(region)")
        } else if languageTag == "zh-CN" || languageTag == "zh-SG" {
            let region = String(languageTag.dropFirst(3))
            list.append("zh-Hans-\(region)")
            list.append(languageTag)
            list.append("zh_Hans_\(region)")
        } else {
            list.append(languageTag)
            list.append(languageTag.replacingOccurrences(of: "-", with: "_"))
        }
        return list
    }

    /// 构造带结尾 `0x00` 分隔符的 CDP JSON 命令帧。
    public static func encodeCommand(
        id: Int,
        method: String,
        params: [String: Any] = [:],
        sessionId: String? = nil
    ) throws -> Data {
        var payload: [String: Any] = [
            "id": id,
            "method": method,
            "params": params
        ]
        if let sid = sessionId, !sid.isEmpty {
            payload["sessionId"] = sid
        }
        var data = try JSONSerialization.data(withJSONObject: payload, options: [])
        data.append(0x00)
        return data
    }

    /// 根级目标挂载策略（仅挂载网页与跨进程子帧，避免阻塞浏览器内置后台 service_worker）。
    public static func rootAutoAttachParams() -> [String: Any] {
        [
            "autoAttach": true,
            "waitForDebuggerOnStart": true,
            "flatten": true,
            "filter": [
                ["type": "page"],
                ["type": "iframe"]
            ]
        ]
    }

    /// 页面内部子目标挂载策略（同步覆盖子 iframe、Web Worker 与 SharedWorker 时区语言）。
    public static func childAutoAttachParams() -> [String: Any] {
        [
            "autoAttach": true,
            "waitForDebuggerOnStart": true,
            "flatten": true,
            "filter": [
                ["type": "page"],
                ["type": "iframe"],
                ["type": "worker"],
                ["type": "shared_worker"]
            ]
        ]
    }

    public static func isWorkerKind(_ kind: String) -> Bool {
        kind == "worker" || kind == "service_worker" || kind == "shared_worker"
    }

    /// 流式读取 `\0` 分隔的 CDP JSON 帧（带 4 MB 单帧防爆内存保护）。
    public struct FrameAccumulator: Sendable {
        private var buffer = Data()

        public init() {}

        public mutating func append(_ chunk: Data) throws -> [Data] {
            guard !chunk.isEmpty else { return [] }
            var frames: [Data] = []
            var sliceStart = chunk.startIndex
            for idx in chunk.indices {
                if chunk[idx] == 0x00 {
                    if idx > sliceStart {
                        buffer.append(chunk[sliceStart..<idx])
                    }
                    if !buffer.isEmpty {
                        frames.append(buffer)
                        buffer.removeAll(keepingCapacity: true)
                    }
                    sliceStart = chunk.index(after: idx)
                }
            }
            if sliceStart < chunk.endIndex {
                buffer.append(chunk[sliceStart..<chunk.endIndex])
            }
            if buffer.count > CdpProtocolCodec.maxFrameBytes {
                buffer.removeAll(keepingCapacity: false)
                throw JingError.appIsolationFailed("CDP 匿名管道单帧消息超过 4MB 上限。")
            }
            return frames
        }
    }
}
