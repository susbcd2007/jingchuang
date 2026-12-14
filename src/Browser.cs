using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Jing {
    using Map = Dictionary<string, object>;

    // Chromium 原生调试管道。仅向新建的浏览器副本传递匿名句柄，不监听调试端口。
    // 覆盖主页面、跨进程 iframe 以及 Web Worker / ServiceWorker / SharedWorker 的时区与区域设置。
    internal sealed class BrowserControl : IDisposable {
        readonly AnonymousPipeServerStream toBrowser = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
        readonly AnonymousPipeServerStream fromBrowser = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        readonly ConcurrentDictionary<int, TaskCompletionSource<Map>> pending = new ConcurrentDictionary<int, TaskCompletionSource<Map>>();
        readonly ConcurrentDictionary<string, bool> active = new ConcurrentDictionary<string, bool>();
        readonly TaskCompletionSource<string> first = new TaskCompletionSource<string>();
        readonly object wire = new object();
        readonly string zone;
        readonly string language;
        int number;
        int receivedPackets;
        internal bool BeforeFirstReply { get { return Volatile.Read(ref receivedPackets) == 0 && phase == "附加空白页"; } }
        internal bool BeforeTrafficAllowed { get { return phase == "等待首包" || phase == "附加空白页" || phase == "校验空白页时区语言"; } }
        volatile bool closing;
        volatile string phase = "等待首包";
        internal volatile string Fault;
        internal volatile bool FormattingWarning;
        internal IntPtr Input { get { return toBrowser.ClientSafePipeHandle.DangerousGetHandle(); } }
        internal IntPtr Output { get { return fromBrowser.ClientSafePipeHandle.DangerousGetHandle(); } }
        internal BrowserControl(BrowserRegion region) { zone = region.Zone; language = region.Language; }
        internal void ReleaseClientHandles() { toBrowser.DisposeLocalCopyOfClientHandle(); fromBrowser.DisposeLocalCopyOfClientHandle(); }
        internal string MainPage { get; private set; }

        void Fail(string message) {
            if (closing) return;
            Fault = message;
            first.TrySetException(new Exception(message));
            foreach (var p in pending.Values) p.TrySetException(new Exception(message));
        }

        void Reader() {
            string reason = "浏览器进程已关闭控制管道";
            try {
                byte[] buffer = new byte[16384];
                using (var message = new MemoryStream()) {
                    while (!closing) {
                        int len = fromBrowser.Read(buffer, 0, buffer.Length);
                        if (len == 0) break;
                        int start = 0;
                        for (int i = 0; i < len; i++) {
                            if (buffer[i] != 0) continue;
                            message.Write(buffer, start, i - start);
                            string json = Encoding.UTF8.GetString(message.GetBuffer(), 0, (int)message.Length);
                            message.SetLength(0); start = i + 1;
                            if (json.Length > 0) {
                                Interlocked.Increment(ref receivedPackets);
                                Receive(JsonMap.Read(json));
                            }
                        }
                        message.Write(buffer, start, len - start);
                        if (message.Length > 4194304) throw new IOException("CDP 消息超过 4MB");
                    }
                }
            } catch (Exception e) {
                reason = e.GetType().Name + ": " + e.Message;
#if CHECKS
                if (!closing) Console.Error.WriteLine("Pipe: " + e.ToString());
#endif
                if (e is OutOfMemoryException) throw;
            }
            Fail("浏览器时区控制通道已中断（" + reason + "，阶段：" + phase + "，消息：" + Volatile.Read(ref receivedPackets) + "）。");
        }

        void Receive(Map m) {
            if (m.ContainsKey("id")) {
                TaskCompletionSource<Map> task;
                if (pending.TryRemove(Convert.ToInt32(m["id"]), out task)) task.TrySetResult(m);
                return;
            }
            var data = m.Obj("params"); string session = data.Str("sessionId");
            if (m.Str("method") == "Target.detachedFromTarget") {
                bool old; active.TryRemove(session, out old);
            }
            if (m.Str("method") != "Target.attachedToTarget" || session.Length < 1) return;
            string kind = data.Obj("targetInfo").Str("type");
            string url = data.Obj("targetInfo").Str("url");
            bool paused = data.Str("waitingForDebugger") == "True";
            active[session] = true;
            Task.Run(() => Configure(session, kind, url, paused));
        }

        internal Map Send(string method, object args, string session = null) {
            if (closing || Fault != null) throw new IOException(Fault ?? "窗口已结束。");
            int id = Interlocked.Increment(ref number);
            var cmd = new Map { { "id", id }, { "method", method }, { "params", args ?? new object() } };
            if (!String.IsNullOrEmpty(session)) cmd["sessionId"] = session;
            var data = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(cmd) + "\0");
            var answer = new TaskCompletionSource<Map>(); pending[id] = answer;
            try {
                if (Fault != null) throw new IOException(Fault);
                lock (wire) { toBrowser.Write(data, 0, data.Length); toBrowser.Flush(); }
                if (!answer.Task.Wait(12000)) throw new TimeoutException("浏览器时区操作超时（" + method + "）。");
                var map = answer.Task.Result;
                if (map.ContainsKey("error")) {
#if CHECKS
                    Console.Error.WriteLine(method + " " + map.Obj("error").Str("message"));
#endif
                    throw new InvalidOperationException("浏览器拒绝时区校验（" + method + "）。");
                }
                return map.Obj("result");
            } finally { TaskCompletionSource<Map> a; pending.TryRemove(id, out a); }
        }

        internal string Evaluate(string session, string js) {
            var res = Send("Runtime.evaluate", new { expression = js, returnByValue = true, awaitPromise = true }, session);
            if (res == null || res.ContainsKey("exceptionDetails")) throw new Exception("无法读取浏览器的实际时区。");
            return res.Obj("result").Str("value");
        }

        const string CurrentZone = "Intl.DateTimeFormat().resolvedOptions().timeZone";
        const string CurrentLocale = "Intl.DateTimeFormat().resolvedOptions().locale";

        bool FormattingMatches(string session) {
            string check = "(()=>{const same=(t)=>{const x=new Intl.Locale(t).maximize();return x.language+'-'+x.region};" +
                "const expected=same(navigator.language);return String(same(" + CurrentLocale + ")==expected && same(Intl.NumberFormat().resolvedOptions().locale)==expected)})()";
            return Evaluate(session, check) == "true";
        }

        static string[] LocaleCandidates(string tag) {
            var list = new List<string>();
            // 优先使用 BCP-47 标准短横线形式，再回退到显式字形与 ICU 下划线形式。
            if (tag == "zh-TW" || tag == "zh-HK" || tag == "zh-MO") {
                list.Add("zh-Hant-" + tag.Substring(3));
                list.Add(tag);
                list.Add("zh_Hant_" + tag.Substring(3));
            } else if (tag == "zh-CN" || tag == "zh-SG") {
                list.Add("zh-Hans-" + tag.Substring(3));
                list.Add(tag);
                list.Add("zh_Hans_" + tag.Substring(3));
            } else {
                list.Add(tag);
                list.Add(tag.Replace('-', '_'));
            }
            return list.ToArray();
        }

        void ApplyLocaleFallback(string session) {
            string[] candidates = LocaleCandidates(language);
            for (int i = 0; i < candidates.Length; i++) {
                try {
                    Send("Emulation.setLocaleOverride", new { locale = candidates[i] }, session);
                    if (FormattingMatches(session)) return;
                } catch (InvalidOperationException) {
                    if (FormattingMatches(session)) return;
                }
            }
            if (!FormattingMatches(session)) FormattingWarning = true;
        }

        internal void CheckRegion(string session) {
            string actual = Evaluate(session, "[navigator.language,navigator.languages[0],Intl.DateTimeFormat().resolvedOptions().timeZone].join('|')");
#if CHECKS
            Console.WriteLine("Reported " + actual + " " + Evaluate(session, "[Intl.DateTimeFormat().resolvedOptions().locale,Intl.NumberFormat().resolvedOptions().locale].join('|')"));
#endif
            if (!String.Equals(actual, language + "|" + language + "|" + zone, StringComparison.OrdinalIgnoreCase))
                throw new Exception("浏览器首选语言或时区与出口地区不一致。");
            if (!FormattingMatches(session)) {
                // 在执行上下文已恢复后尝试全部候选区域格式。
                ApplyLocaleFallback(session);
            }
        }

        static bool IsWorkerKind(string kind) {
            return kind == "worker" || kind == "service_worker" || kind == "shared_worker";
        }

        // 根级仅挂载网页与跨进程子帧（不暂停浏览器内置后台 service_worker）；页面内部再挂载网页创建的 Worker。
        static object RootTargets() {
            return new {
                autoAttach = true,
                waitForDebuggerOnStart = true,
                flatten = true,
                filter = new[] {
                    new { type = "page" },
                    new { type = "iframe" }
                }
            };
        }

        static object ChildTargets() {
            return new {
                autoAttach = true,
                waitForDebuggerOnStart = true,
                flatten = true,
                filter = new[] {
                    new { type = "page" },
                    new { type = "iframe" },
                    new { type = "worker" },
                    new { type = "shared_worker" }
                }
            };
        }

        void Configure(string session, string kind, string url, bool paused) {
            bool isWorker = IsWorkerKind(kind);
            bool tzVerifyNeeded = false;
            try {
#if CHECKS
                Console.WriteLine("Target " + kind + " " + (url == "about:blank" ? "blank" : "new") + " paused=" + paused);
#endif
                // 暂停期间仅下发 Emulation 与 AutoAttach，不调用 Runtime.evaluate，避免跨进程子帧/Worker 阻塞超时。
                if (kind == "page" || kind == "iframe" || isWorker) {
                    try { Send("Emulation.setTimezoneOverride", new { timezoneId = zone }, session); }
                    catch (InvalidOperationException) { tzVerifyNeeded = true; }
                    try { Send("Emulation.setLocaleOverride", new { locale = LocaleCandidates(language)[0] }, session); }
                    catch (InvalidOperationException) { }
                    if (!isWorker) Send("Target.setAutoAttach", ChildTargets(), session);
                }
                if (paused) Send("Runtime.runIfWaitingForDebugger", null, session);
                if (tzVerifyNeeded) {
                    string currentTz = Evaluate(session, CurrentZone);
                    if (!String.Equals(currentTz, zone, StringComparison.OrdinalIgnoreCase))
                        throw new Exception("渲染进程时区覆盖失败。");
                }
                if (kind == "page") {
                    CheckRegion(session);
#if CHECKS
                    Console.WriteLine("Page verified " + zone);
                    pages[session] = true;
#endif
                    if (url == "" || url == "about:blank") first.TrySetResult(session);
                } else if (isWorker && (url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("blob:https://", StringComparison.OrdinalIgnoreCase))) {
                    string wz = Evaluate(session, CurrentZone);
                    if (!String.Equals(wz, zone, StringComparison.OrdinalIgnoreCase))
                        throw new Exception("Worker 时区与出口不一致。");
                }
            } catch (Exception e) {
                if (e is OutOfMemoryException) throw;
                if (closing || !active.ContainsKey(session)) return;
                // 浏览器内部组件或短生命周期 Worker 退出/超时时忽略，避免误杀主页面。
                if (isWorker && !(url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("blob:https://", StringComparison.OrdinalIgnoreCase))) return;
                if (isWorker && (e is InvalidOperationException || e is IOException || e is TimeoutException)) return;
#if CHECKS
                Console.Error.WriteLine("Configure " + kind + " " + e.GetBaseException().Message);
#endif
                Fail("无法校验窗口的浏览器语言或时区，已停止会话。");
            }
        }

        internal void Open(string address, Action verified) {
            phase = "附加空白页";
            Task.Factory.StartNew(Reader, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            Send("Target.setAutoAttach", RootTargets());
            if (!first.Task.Wait(24000)) throw new Exception("浏览器未能建立可验证的空白页。");
            MainPage = first.Task.Result;
            phase = "校验空白页时区语言";
            CheckRegion(MainPage);
            phase = "激活中转通道";
            verified();
            if (address == "about:blank") { phase = "出口核验"; return; }
            phase = "导航目标页面";
            var nav = Send("Page.navigate", new { url = address }, MainPage);
            if (nav == null || nav.Str("errorText") != "") throw new Exception("网页加载失败，请检查节点和网址。");
            phase = "运行中";
        }

#if CHECKS
        readonly ConcurrentDictionary<string, bool> pages = new ConcurrentDictionary<string, bool>();
        internal void VerifyAdditional(bool newWindow, string expected) {
            var old = new HashSet<string>(pages.Keys);
            string code = newWindow ? "void window.open('about:blank','_blank','popup,noopener,width=640,height=440')" : "void window.open('about:blank','_blank','noopener')";
            Send("Runtime.evaluate", new { expression = code, userGesture = true }, MainPage);
            for (int i = 0; i < 60; i++) {
                Thread.Sleep(150);
                foreach (string id in pages.Keys) if (!old.Contains(id)) {
                    CheckRegion(id);
                    string actual = Evaluate(id, CurrentZone);
                    Console.WriteLine((newWindow ? "Window " : "Tab ") + actual);
                    if (actual != expected) throw new Exception("Secondary timezone mismatch");
                    return;
                }
            }
            throw new Exception("No secondary page");
        }
#endif

        public void Dispose() {
            closing = true;
            try { toBrowser.Dispose(); } catch (IOException) { }
            try { fromBrowser.Dispose(); } catch (IOException) { }
        }
    }
}
