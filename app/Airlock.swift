// Airlock — menu bar app for a pf-based VPN kill switch on macOS.
// https://github.com/sky93/airlock   ·   build: ./build.sh

import SwiftUI
import AppKit
import Charts
import Darwin
import Carbon
import Network
import UserNotifications

let ctl = "/Library/PrivilegedHelperTools/airlock"
let installScript = Bundle.main.path(forResource: "install", ofType: "sh") ?? ""
let settingsFile = "/etc/airlock.conf"
let serversCache = "/var/db/airlock/servers"
let loginAgentLabel = "io.github.sky93.airlock.ui"
/// `Airlock --demo` shows the panel with sample data in a plain window (for README screenshots).
let demoMode = CommandLine.arguments.contains("--demo")
let loginAgent = NSHomeDirectory() + "/Library/LaunchAgents/\(loginAgentLabel).plist"

// MARK: - Shell helpers

func sh(_ path: String, _ args: [String]) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do { try p.run() } catch { return (-1, "\(error)") }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

func ksctl(_ args: String...) -> (Int32, String) { sh("/usr/bin/sudo", ["-n", ctl] + args) }

/// Interface the Internet route uses, if it is a VPN tunnel (split-tunnel VPNs don't count).
func routeTunnel() -> String? {
    let (_, out) = sh("/sbin/route", ["-n", "get", "1.1.1.1"])
    guard let line = out.split(separator: "\n").first(where: { $0.contains("interface:") }) else { return nil }
    let iface = line.split(separator: ":").last.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
    return iface.range(of: #"^(utun|ipsec|ppp|tun|tap|wg)[0-9]*$"#, options: .regularExpression) != nil ? iface : nil
}

/// VPN / proxy clients known to Airlock, by process name.
let knownClients: [(match: String, name: String)] = [
    ("Surge", "Surge"), ("openvpn", "OpenVPN"), ("Tunnelblick", "Tunnelblick"), ("OpenVPN Connect", "OpenVPN"),
    ("WireGuard", "WireGuard"), ("wireguard-go", "WireGuard"), ("sing-box", "sing-box"), ("xray", "Xray"),
    ("v2ray", "V2Ray"), ("mihomo", "Clash"), ("clash", "Clash"), ("ClashX", "Clash"), ("V2rayU", "V2Ray"),
    ("FoXray", "Xray"), ("Hiddify", "sing-box"), ("Tailscale", "Tailscale"), ("tailscaled", "Tailscale"),
]
/// VPN apps that run their own pf firewall and can fight with Airlock.
let conflictingClients = ["Windscribe", "Mullvad", "ProtonVPN", "NordVPN", "ExpressVPN", "Surfshark", "PIA"]

/// Executable paths of all running processes, newline-separated (libproc; no `ps` spawn).
func processPaths() -> [UInt8] {
    var pids = [pid_t](repeating: 0, count: 4096)
    let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
    var out: [UInt8] = []; out.reserveCapacity(max(n, 0) * 96)
    var buf = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
    for pid in pids.prefix(max(n, 0)) where pid > 0 {
        let len = Int(proc_pidpath(pid, &buf, UInt32(buf.count)))
        if len > 0 { out.append(contentsOf: buf[..<len]); out.append(10) }
    }
    return out
}

func runningClients() -> (clients: [String], conflicts: [String]) {
    let hay = processPaths()
    func has(_ needle: String) -> Bool {
        let nd = Array(needle.utf8)
        return hay.withUnsafeBytes { h in nd.withUnsafeBytes { memmem(h.baseAddress, h.count, $0.baseAddress, $0.count) != nil } }
    }
    var found: [String] = [], conflicts: [String] = []
    for (match, name) in knownClients where !found.contains(name) && has(match) { found.append(name) }
    for c in conflictingClients where has("/\(c)") || has("\(c).app") { conflicts.append(c) }
    return (found, conflicts)
}

// MARK: - Model

enum FWState { case on, off, notLoaded, notInstalled, unknown }

struct Tick: Identifiable { let id: Int; let blocked: Double }
struct BlockedHost: Identifiable { let id: String; let count: Int; let rule: String; let app: String }

let requiredVersion = 1
let chartPoints = 300   // 30 s at 100 ms

func flagEmoji(_ cc: String) -> String {
    cc.uppercased().unicodeScalars.compactMap { UnicodeScalar(127397 + $0.value) }.map { String($0) }.joined()
}

struct ServerEntry: Identifiable { let id: String; let source: String; let label: String }

/// Allowed servers as discovered by the daemon (world-readable cache).
func readServers() -> [ServerEntry] {
    guard let text = try? String(contentsOfFile: serversCache, encoding: .utf8) else { return [] }
    return text.split(separator: "\n").compactMap { line in
        let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        return f.count >= 3 ? ServerEntry(id: f[0], source: f[1], label: f[2]) : nil
    }
}

let surgeCLI = "/Applications/Surge.app/Contents/Applications/surge-cli"

struct SurgeSnapshot {
    var hosts: [BlockedHost] = []          // failed DIRECT requests
    var ipHost: [String: String] = [:]     // remote IP -> hostname, from Surge's notes
    var topPolicy: String?                 // policy carrying the most traffic right now
}

/// One read of Surge's recent requests.
func surgeSnapshot() -> SurgeSnapshot {
    var snap = SurgeSnapshot()
    let (code, out) = sh(surgeCLI, ["dump", "recent", "--raw"])
    guard code == 0, let data = out.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let reqs = obj["requests"] as? [[String: Any]] else { return snap }
    var agg: [String: (Int, String, String)] = [:]
    var policyBytes: [String: Double] = [:]
    for r in reqs {
        var host = (r["remoteHost"] as? String) ?? (r["URL"] as? String) ?? "?"
        if let i = host.lastIndex(of: ":") { host = String(host[..<i]) }
        let policy = (r["policyName"] as? String) ?? ""
        for n in (r["notes"] as? [String]) ?? [] {
            if let rg = n.range(of: #"Connecting with address: ([0-9a-fA-F.:]+)"#, options: .regularExpression) {
                let ip = n[rg].replacingOccurrences(of: "Connecting with address: ", with: "")
                    .trimmingCharacters(in: CharacterSet(charactersIn: ","))
                if policy == "DIRECT" { snap.ipHost[ip] = host }
            }
        }
        if policy != "DIRECT", !policy.hasPrefix("REJECT"), !policy.isEmpty {
            policyBytes[policy, default: 0] += ((r["inBytes"] as? Double) ?? 0) + ((r["outBytes"] as? Double) ?? 0)
        }
        guard policy == "DIRECT", (r["failed"] as? Bool) == true else { continue }
        let rule = (r["rule"] as? String) ?? ""
        let app = ((r["processPath"] as? String) ?? "").split(separator: "/").last.map(String.init) ?? ""
        let cur = agg[host] ?? (0, rule, app)
        agg[host] = (cur.0 + 1, cur.1, cur.2)
    }
    snap.hosts = agg.map { BlockedHost(id: $0.key, count: $0.value.0, rule: $0.value.1, app: $0.value.2) }
        .sorted { $0.count > $1.count }
    snap.topPolicy = policyBytes.max { $0.value < $1.value }?.key
    return snap
}

/// A destination the firewall dropped packets for (from pflog).
struct PFBlock: Identifiable {
    let id: String
    let dir: String, proto: String, ip: String, port: String, iface: String
    var count: Int
    var last: Date
}

func notify(_ title: String, _ body: String) {
    let c = UNUserNotificationCenter.current()
    c.getNotificationSettings { st in
        if st.authorizationStatus == .authorized || st.authorizationStatus == .provisional {
            let n = UNMutableNotificationContent()
            n.title = title; n.body = body; n.sound = .default
            c.add(UNNotificationRequest(identifier: UUID().uuidString, content: n, trigger: nil))
        } else {
            let esc = { (x: String) in x.replacingOccurrences(of: "\"", with: "'") }
            _ = sh("/usr/bin/osascript", ["-e", "display notification \"\(esc(body))\" with title \"\(esc(title))\" sound name \"Submarine\""])
        }
    }
}

/// Global hotkey ⌃⌥⌘K (Carbon; needs no accessibility permission).
enum HotKey {
    nonisolated(unsafe) static var handler: (() -> Void)?
    nonisolated(unsafe) static var ref: EventHotKeyRef?
    static func register() {
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), { _, _, _ in
            DispatchQueue.main.async { HotKey.handler?() }
            return noErr
        }, 1, &spec, nil, nil)
        let id = EventHotKeyID(signature: OSType(0x4B53_4B53), id: 1)
        RegisterEventHotKey(UInt32(kVK_ANSI_K), UInt32(cmdKey | optionKey | controlKey), id,
                            GetApplicationEventTarget(), 0, &ref)
    }
}

/// High-frequency (10 Hz) state lives here so only the traffic card redraws, not the whole panel.
@MainActor
final class LiveModel: ObservableObject {
    @Published var series: [Double] = Array(repeating: 0, count: chartPoints)       // blocked pkt/s
    @Published var proxySeries: [Double] = Array(repeating: 0, count: chartPoints)  // proxied B/s
    @Published var blockRate: Double = 0
    @Published var proxyRate: Double = 0
    @Published var chartHover: CGFloat?
    @Published var totalBlockedPackets: Double = 0
    @Published var totalBlockedBytes: Double = 0
    @Published var totalProxyBytes: Double = 0
}

@MainActor
final class Model: ObservableObject {
    let live = LiveModel()
    @Published var fw: FWState = .unknown
    @Published var clients: [String] = []
    @Published var conflicts: [String] = []
    @Published var vpnName: String?
    var surgeRunning: Bool { clients.contains("Surge") }
    @Published var tunnel: String?
    @Published var blockedPackets: Double = 0
    @Published var blockedBytes: Double = 0
    @Published var proxyBytes: Double = 0
    @Published var proxies: [String] = []
    @Published var direct: [String] = []
    private var installedVersion = 0
    private var streamProc: Process?
    private var streamBuf = ""
    private var window: [(t: TimeInterval, bp: Double, pb: Double)] = []
    private var smoothProxy: Double = 0
    private var blockRate: Double = 0
    private var proxyRate: Double = 0
    var visible = false
    private var lastProxy: Double?
    private var lastSample = Date()
    private var smooth: Double = 0
    private var pollN = 0
    @Published var blockedHosts: [BlockedHost] = []
    @Published var publicIP: String?
    @Published var country: String?
    @Published var flag: String = ""
    @Published var isp: String?
    @Published var allowDirect = false      // "bypass" in the CLI
    @Published var directOpen = false
    @Published var realIPBytes: Double = 0
    @Published var servers: [ServerEntry] = []
    @Published var outdated = false
    var labels: [String: String] { Dictionary(servers.map { ($0.id, $0.label) }, uniquingKeysWith: { a, _ in a }) }
    @Published var checkingIP = false
    @Published var busy = false
    @Published var message: String?
    @Published var showServers = false
    @Published var showBlocked = false
    @Published var hovered: String?
    @Published var pfBlocks: [PFBlock] = []
    @Published var ipHost: [String: String] = [:]
    @Published var topPolicy: String?
    private var pfMap: [String: PFBlock] = [:]
    private var pfDirty = false
    private var pfProc: Process?
    private var pfBuf = ""
    private var lastVerdict: String?
    private var ipFailures = 0
    @Published var startAtLogin = FileManager.default.fileExists(atPath: loginAgent)

    private var lastBlocked: Double?
    private var lastIPCheck = Date.distantPast
    private var lastNetKey = ""
    private var timer: Timer?
    private let pathMonitor = NWPathMonitor()

    init() {
        if demoMode { loadDemo(); return }
        localChecks()
        refresh()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        HotKey.handler = { [weak self] in
            Task { @MainActor in
                guard let self, self.fw != .notInstalled, self.fw != .unknown else { return }
                self.setEnabled(self.fw != .on)
            }
        }
        HotKey.register()
        // Network changes (VPN up/down) re-check the route right away, so notifications stay instant
        // while the periodic poll can be slow when the panel is closed.
        pathMonitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor in self?.localChecks() }
        }
        pathMonitor.start(queue: .main)
        // every second while the panel is open; every 5 s when closed
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.pollN += 1
                if self.visible || self.pollN % 5 == 0 {
                    self.localChecks()
                    self.refresh()
                }
                self.publishPF()
            }
        }
        timer?.tolerance = 0.5
    }

    /// Cheap local state (running clients, tunnel route); assigns only on change to avoid redrawing SwiftUI.
    func localChecks() {
        let rc = runningClients()
        if clients != rc.clients { clients = rc.clients }
        if conflicts != rc.conflicts { conflicts = rc.conflicts }
        let t = routeTunnel()
        if tunnel != t { tunnel = t }
        checkTransition()
    }

    /// Sample data only (documentation addresses from RFC 5737), never real state.
    private func loadDemo() {
        fw = .on; installedVersion = requiredVersion
        clients = ["WireGuard"]; vpnName = "WireGuard"; tunnel = "utun4"
        publicIP = "203.0.113.42"; country = "Amsterdam, NL"; flag = flagEmoji("NL")
        startAtLogin = true
        let now = Date()
        pfBlocks = [
            PFBlock(id: "a", dir: "out", proto: "tcp", ip: "198.51.100.23", port: "443", iface: "en0", count: 42, last: now),
            PFBlock(id: "b", dir: "out", proto: "udp", ip: "192.0.2.53", port: "53", iface: "en0", count: 17, last: now),
            PFBlock(id: "c", dir: "in", proto: "tcp", ip: "198.51.100.7", port: "22", iface: "en0", count: 6, last: now),
            PFBlock(id: "d", dir: "out", proto: "tcp", ip: "2001:db8::1", port: "443", iface: "en0", count: 3, last: now),
        ]
        showBlocked = true
        var bs: [Double] = [], ps: [Double] = []
        for i in 0..<chartPoints {
            let x = Double(i)
            let burst = (i > 150 && i < 175) ? 38 * sin((x - 150) / 25 * .pi) : 0
            bs.append(max(0, 4 + 3 * sin(x / 9) + 2 * sin(x / 3.7) + burst))
            ps.append(max(0, 1_400_000 + 900_000 * sin(x / 23) + 350_000 * sin(x / 5.3)))
        }
        live.series = bs; live.proxySeries = ps
        live.blockRate = bs.last ?? 0; live.proxyRate = ps.last ?? 0
        live.totalBlockedPackets = 12_408; live.totalBlockedBytes = 1_930_000; live.totalProxyBytes = 2_640_000_000
    }

    // MARK: notifications on state changes

    func checkTransition() {
        let now = verdict.title
        defer { lastVerdict = now }
        guard let prev = lastVerdict, prev != now,
              !["Checking…", "Not installed"].contains(prev), now != "Checking…" else { return }
        switch now {
        case "Offline":  notify("VPN dropped — Airlock holding", "All traffic is blocked until your VPN is back.")
        case "Exposed":  notify("⚠️ Exposed", "Your VPN is down and Airlock is off. Your real IP is in use.")
        case "Not protected": notify("Airlock off", "Traffic will leak if your VPN drops.")
        case "Protected":
            notify("Protected", prev == "Offline" || prev == "Exposed" ? "Back online through \(vpnName ?? "your VPN")." : "Airlock is on.")
        default: break
        }
    }

    // MARK: pflog watcher (what exactly is being dropped)

    func updatePFWatch() {
        let want = visible && installedVersion >= 1 && fw == .on
        if want && pfProc == nil {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            p.arguments = ["-n", ctl, "watch-blocked"]
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = FileHandle.nullDevice
            pipe.fileHandleForReading.readabilityHandler = { [weak self] h in
                let chunk = String(decoding: h.availableData, as: UTF8.self)
                guard !chunk.isEmpty else { return }
                Task { @MainActor in self?.consumePF(chunk) }
            }
            p.terminationHandler = { [weak self] _ in Task { @MainActor in self?.pfProc = nil } }
            do { try p.run(); pfProc = p } catch { pfProc = nil }
        }
        if !want, let p = pfProc { p.terminate(); pfProc = nil }
    }

    private static let pfRegex = try! NSRegularExpression(pattern: #"block (in|out) on (\S+): (\S+) > (\S+): (\S+)"#)

    private func consumePF(_ chunk: String) {
        pfBuf += chunk
        while let nl = pfBuf.firstIndex(of: "\n") {
            let line = String(pfBuf[..<nl]); pfBuf.removeSubrange(...nl)
            let ns = line as NSString
            guard let mt = Self.pfRegex.firstMatch(in: line, range: NSRange(location: 0, length: ns.length)) else { continue }
            let g = { (i: Int) in ns.substring(with: mt.range(at: i)) }
            let dir = g(1), iface = g(2)
            let remote = dir == "out" ? g(4) : g(3)
            var proto = g(5).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ","))
            if proto.hasPrefix("icmp") { proto = "icmp" }
            // split "a.b.c.d.port" / "v6::addr.port"
            var ip = remote, port = ""
            let parts = remote.split(separator: ".")
            if remote.contains(":") {
                if let d = remote.lastIndex(of: "."), remote[remote.index(after: d)...].allSatisfy(\.isNumber) {
                    ip = String(remote[..<d]); port = String(remote[remote.index(after: d)...])
                }
            } else if parts.count == 5 {
                ip = parts.prefix(4).joined(separator: "."); port = String(parts[4])
            }
            let key = "\(dir)|\(proto)|\(ip)|\(port)"
            if var e = pfMap[key] { e.count += 1; e.last = Date(); pfMap[key] = e }
            else { pfMap[key] = PFBlock(id: key, dir: dir, proto: proto, ip: ip, port: port, iface: iface, count: 1, last: Date()) }
            pfDirty = true
        }
    }

    private func publishPF() {
        let cutoff = Date().addingTimeInterval(-300)
        let before = pfMap.count
        pfMap = pfMap.filter { $0.value.last > cutoff }
        guard pfDirty || pfMap.count != before else { return }
        pfDirty = false
        pfBlocks = pfMap.values.sorted { $0.count > $1.count }
    }

    // Overall verdict shown in the header and menu bar
    var verdict: (title: String, detail: String, color: Color, icon: String) {
        let up = tunnel != nil
        switch (fw, up) {
        case (.on, true):
            return ("Protected", "via \(vpnName ?? "VPN")" + (allowDirect ? " · bypass allowed" : ""), .green, "lock.shield.fill")
        case (.on, false): return ("Offline", "VPN down · everything blocked", .orange, "shield.lefthalf.filled.slash")
        case (.off, true), (.notLoaded, true):
            return ("Not protected", "Airlock off · leaks if the VPN drops", .yellow, "exclamationmark.shield.fill")
        case (.notInstalled, _): return ("Not installed", "Install to get started", .gray, "shield")
        case (.unknown, _): return ("Checking…", "", .gray, "shield")
        default: return ("Exposed", "VPN down · real IP in use", .red, "shield.slash.fill")
        }
    }

    // MARK: 100 ms live counters (root stream process)

    func updateStream() {
        let want = visible && installedVersion >= 1 && fw == .on
        if want && streamProc == nil { startStream() }
        if !want && streamProc != nil { stopStream() }
    }

    private func startStream() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        p.arguments = ["-n", ctl, "stream"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        pipe.fileHandleForReading.readabilityHandler = { [weak self] h in
            let chunk = String(decoding: h.availableData, as: UTF8.self)
            guard !chunk.isEmpty else { return }
            Task { @MainActor in self?.consume(chunk) }
        }
        p.terminationHandler = { [weak self] _ in
            Task { @MainActor in self?.streamProc = nil }
        }
        do { try p.run(); streamProc = p; window.removeAll() } catch { streamProc = nil }
    }

    private func stopStream() {
        streamProc?.terminate()
        streamProc = nil
    }

    private func consume(_ chunk: String) {
        streamBuf += chunk
        while let nl = streamBuf.firstIndex(of: "\n") {
            let line = String(streamBuf[..<nl])
            streamBuf.removeSubrange(...nl)
            let f = line.split(separator: " ").compactMap { Double($0) }
            if f.count == 3 { sample(bp: f[0], bb: f[1], pb: f[2]) }
        }
    }

    private func sample(bp: Double, bb: Double, pb: Double) {
        let now = Date().timeIntervalSince1970
        live.totalBlockedPackets = bp; live.totalBlockedBytes = bb; live.totalProxyBytes = pb
        // counters reset on rule reload
        if let last = window.last, bp < last.bp || pb < last.pb { window.removeAll() }
        window.append((now, bp, pb))
        window.removeAll { now - $0.t > 1.0 }
        guard let first = window.first, now - first.t > 0.05 else { return }
        let dt = now - first.t
        blockRate = (bp - first.bp) / dt
        proxyRate = (pb - first.pb) / dt
        smooth = smooth * 0.7 + blockRate * 0.3
        smoothProxy = smoothProxy * 0.7 + proxyRate * 0.3
        live.blockRate = blockRate; live.proxyRate = proxyRate
        push(smooth, smoothProxy)
    }

    private func push(_ b: Double, _ p: Double) {
        var s1 = live.series, s2 = live.proxySeries
        s1.append(b); s2.append(p)
        if s1.count > chartPoints { s1.removeFirst(s1.count - chartPoints) }
        if s2.count > chartPoints { s2.removeFirst(s2.count - chartPoints) }
        live.series = s1; live.proxySeries = s2
    }

    func refresh() {
        if demoMode { return }
        Task.detached {
            let (code, out) = ksctl("stats")
            // Surge's request log only feeds the open panel
            let wantHosts = await MainActor.run { self.visible && (self.pollN % 3 == 0 || self.blockedHosts.isEmpty) }
            let surge = await MainActor.run { self.surgeRunning }
            let snap = wantHosts && surge ? surgeSnapshot() : nil
            await MainActor.run {
                self.apply(code: code, out: out)
                self.checkTransition()
                if let snap {
                    self.blockedHosts = snap.hosts
                    self.ipHost.merge(snap.ipHost) { _, new in new }
                    if let tp = snap.topPolicy { self.topPolicy = tp }
                }
            }
        }
    }

    private func apply(code: Int32, out: String) {
        guard code == 0 else {
            fw = FileManager.default.fileExists(atPath: ctl) ? .unknown : .notInstalled
            if fw == .unknown { message = "Can't talk to Airlock (sudoers missing?) — run Install again." }
            return
        }
        var kv: [String: String] = [:]
        for line in out.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1).map(String.init)
            if parts.count == 2 { kv[parts[0]] = parts[1] }
        }
        switch kv["state"] {
        case "on": fw = .on
        case "off": fw = .off
        case "notloaded": fw = .notLoaded
        default: fw = .unknown
        }
        installedVersion = Int(kv["version"] ?? "") ?? 1
        outdated = installedVersion < requiredVersion
        allowDirect = kv["allow_bypass"] == "1"
        directOpen = kv["bypass_open"] == "1"
        realIPBytes = Double(kv["bypass_bytes"] ?? "") ?? 0
        if let v = kv["vpn"], !v.isEmpty { vpnName = v }
        servers = readServers()
        let streaming = streamProc != nil
        if !streaming {
            blockedPackets = Double(kv["blocked_packets"] ?? "") ?? 0
            blockedBytes = Double(kv["blocked_bytes"] ?? "") ?? 0
            proxyBytes = Double(kv["server_bytes"] ?? "") ?? 0
        }
        proxies = (kv["servers"] ?? "").split(separator: ",").map(String.init)
        direct = []

        // fallback (old script / panel closed): 1 s sampling
        if !streaming {
            let now = Date()
            let dt = max(0.5, now.timeIntervalSince(lastSample))
            lastSample = now
            blockRate = lastBlocked.map { max(0, blockedPackets - $0) / dt } ?? 0
            proxyRate = lastProxy.map { max(0, proxyBytes - $0) / dt } ?? 0
            lastBlocked = blockedPackets
            lastProxy = proxyBytes
            smooth = smooth * 0.45 + blockRate * 0.55
            smoothProxy = smoothProxy * 0.45 + proxyRate * 0.55
            live.blockRate = blockRate; live.proxyRate = proxyRate
            live.totalBlockedPackets = blockedPackets; live.totalBlockedBytes = blockedBytes; live.totalProxyBytes = proxyBytes
            if visible { for _ in 0..<10 { push(smooth, smoothProxy) } }
        }
        updateStream()
        updatePFWatch()
        if message?.hasPrefix("Can't talk") == true { message = nil }

        let key = "\(fw)-\(tunnel ?? "-")-\(directOpen)"
        if key != lastNetKey || Date().timeIntervalSince(lastIPCheck) > 60 {
            lastNetKey = key
            checkIP()
        }
    }

    func setEnabled(_ on: Bool) {
        busy = true
        Task.detached {
            let (code, out) = ksctl(on ? "on" : "off")
            await MainActor.run {
                self.busy = false
                self.message = code == 0 ? nil : out.trimmingCharacters(in: .whitespacesAndNewlines)
                self.lastBlocked = nil; self.lastProxy = nil
                self.refresh()
            }
        }
    }

    func reload() {
        busy = true
        Task.detached {
            let (code, out) = ksctl("reload")
            await MainActor.run {
                self.busy = false
                self.message = code == 0 ? "Rules reloaded" : out
                self.lastBlocked = nil; self.lastProxy = nil
                self.refresh()
            }
        }
    }

    func install() {
        busy = true
        let cmd = "do shell script \"AIRLOCK_USER=\(NSUserName()) '\(installScript)'\" with administrator privileges"
        Task.detached {
            let (code, out) = sh("/usr/bin/osascript", ["-e", cmd])
            await MainActor.run {
                self.busy = false
                self.message = code == 0 ? "Installed" : out.trimmingCharacters(in: .whitespacesAndNewlines)
                self.refresh()
            }
        }
    }

    /// Public IP + country. Tries three services; keeps the last good answer on failure.
    func checkIP() {
        if demoMode { return }
        guard !checkingIP else { return }
        checkingIP = true
        lastIPCheck = Date()
        Task {
            let result = await Self.lookupIP()
            if let r = result {
                publicIP = r.ip; country = r.country
                flag = r.cc.isEmpty ? "" : flagEmoji(r.cc)
                isp = r.isp
                ipFailures = 0
            } else {
                ipFailures += 1
                if publicIP == nil || ipFailures >= 3 { publicIP = "No internet"; country = nil; flag = ""; isp = nil }
            }
            checkingIP = false
        }
    }

    private static func fetchJSON(_ url: String) async -> [String: Any]? {
        var req = URLRequest(url: URL(string: url)!)
        req.timeoutInterval = 8
        req.cachePolicy = .reloadIgnoringLocalCacheData
        guard let (data, resp) = try? await URLSession.shared.data(for: req),
              (resp as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    private static func cloudflareTrace() async -> (ip: String, cc: String)? {
        var req = URLRequest(url: URL(string: "https://cloudflare.com/cdn-cgi/trace")!)
        req.timeoutInterval = 6
        req.cachePolicy = .reloadIgnoringLocalCacheData
        guard let (data, resp) = try? await URLSession.shared.data(for: req),
              (resp as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        var kv: [String: String] = [:]
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let p = line.split(separator: "=", maxSplits: 1).map(String.init)
            if p.count == 2 { kv[p[0]] = p[1] }
        }
        guard let ip = kv["ip"] else { return nil }
        return (ip, kv["loc"] ?? "")
    }

    /// Cloudflare trace for IP + country (fast, reliable); ipwho.is only adds the ISP name.
    private static func lookupIP() async -> (ip: String, country: String?, cc: String, isp: String?)? {
        if let t = await cloudflareTrace() {
            let o = await fetchJSON("https://ipwho.is/\(t.ip)")
            let isp = (o?["connection"] as? [String: Any])?["isp"] as? String
            return (t.ip, Locale.current.localizedString(forRegionCode: t.cc), t.cc, isp)
        }
        if let o = await fetchJSON("https://ipwho.is/"), (o["success"] as? Bool) != false, let ip = o["ip"] as? String {
            return (ip, o["country"] as? String, (o["country_code"] as? String) ?? "",
                    (o["connection"] as? [String: Any])?["isp"] as? String)
        }
        return nil
    }

    func setDirect(_ on: Bool) {
        busy = true
        Task.detached {
            let (code, out) = ksctl("bypass", on ? "on" : "off")
            await MainActor.run {
                self.busy = false
                self.message = code == 0 ? nil : out.trimmingCharacters(in: .whitespacesAndNewlines)
                self.refresh()
            }
        }
    }

    func toggleLogin(_ on: Bool) {
        if on {
            let exe = Bundle.main.bundlePath
            let plist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
              <key>Label</key><string>\(loginAgentLabel)</string>
              <key>ProgramArguments</key><array><string>/usr/bin/open</string><string>\(exe)</string></array>
              <key>RunAtLoad</key><true/>
            </dict></plist>
            """
            try? FileManager.default.createDirectory(atPath: (loginAgent as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            try? plist.write(toFile: loginAgent, atomically: true, encoding: .utf8)
        } else {
            try? FileManager.default.removeItem(atPath: loginAgent)
        }
        startAtLogin = FileManager.default.fileExists(atPath: loginAgent)
    }
}

// MARK: - Views

func bytes(_ b: Double) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(b), countStyle: .binary)
}
func count(_ n: Double) -> String {
    n >= 1_000_000 ? String(format: "%.1fM", n / 1_000_000)
        : n >= 1_000 ? String(format: "%.1fK", n / 1_000) : String(Int(n))
}
func rateText(_ r: Double) -> String { r < 10 ? String(format: "%.1f", r) : String(Int(r)) }

/// Menu bar icon: green shield while Airlock is active, monochrome otherwise.
func menuBarIcon(active: Bool, warn: Bool) -> NSImage {
    let name = active ? "lock.shield.fill" : (warn ? "exclamationmark.shield.fill" : "shield")
    let base = NSImage(systemSymbolName: name, accessibilityDescription: "Airlock")!
    let size = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
    if active {
        let img = base.withSymbolConfiguration(size.applying(.init(paletteColors: [.systemGreen])))!
        img.isTemplate = false
        return img
    }
    let img = base.withSymbolConfiguration(size)!
    img.isTemplate = true
    return img
}

// MARK: Building blocks

struct Group<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(spacing: 0) { content }
            .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.primary.opacity(0.06)))
    }
}

struct Chip: View {
    let icon: String, label: String, ok: Bool
    var body: some View {
        let tint = ok ? Color.green : Color.red
        HStack(spacing: 6) {
            Image(systemName: icon).font(.system(size: 11, weight: .semibold))
            Text(label).font(.system(size: 11.5, weight: .semibold))
        }
        .foregroundStyle(ok ? Color.green : Color.red)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 7)
        .background(tint.opacity(0.18), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(tint.opacity(0.35)))
        .help(ok ? "\(label): OK" : "\(label): not active")
    }
}

struct SettingRow: View {
    let icon: String, tint: Color, title: String, subtitle: String?
    let isOn: Binding<Bool>
    var disabled = false
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 22, height: 22)
                .background(tint.gradient, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.system(size: 12.5))
                if let subtitle {
                    Text(subtitle).font(.system(size: 10.5)).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Toggle("", isOn: isOn).appSwitch(mini: true).labelsHidden().disabled(disabled)
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
    }
}

/// Native-looking menu row with hover highlight.
struct MenuRow: View {
    @EnvironmentObject var m: Model
    let id: String, title: String
    var trailing: String? = nil
    var chevron: Bool? = nil
    var disabled = false
    let action: () -> Void
    var body: some View {
        let hot = m.hovered == id && !disabled
        Button(action: action) {
            HStack {
                Text(title).font(.system(size: 13))
                Spacer()
                if let trailing { Text(trailing).font(.system(size: 12)).foregroundStyle(hot ? .white.opacity(0.8) : .secondary) }
                if let chevron {
                    Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold))
                        .rotationEffect(.degrees(chevron ? 90 : 0))
                        .foregroundStyle(hot ? .white.opacity(0.8) : .secondary)
                }
            }
            .foregroundStyle(hot ? Color.white : (disabled ? Color.secondary : Color.primary))
            .padding(.horizontal, 8).padding(.vertical, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(hot ? Color.accentColor : .clear, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .onHover { h in
            if h { m.hovered = id } else if m.hovered == id { m.hovered = nil }
        }
    }
}

/// Compact icon button with a subtle hover background.
struct IconButton: View {
    @EnvironmentObject var m: Model
    let id: String, icon: String, help: String
    var active = false
    var disabled = false
    let action: () -> Void
    var body: some View {
        let hot = m.hovered == id && !disabled
        Button(action: action) {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(disabled ? Color.secondary.opacity(0.5) : (active || hot ? Color.primary : Color.secondary))
                .frame(width: 30, height: 26)
                .background(Color.primary.opacity(hot || active ? 0.08 : 0), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .help(help)
        .onHover { h in
            if h { m.hovered = id } else if m.hovered == id { m.hovered = nil }
        }
    }
}

struct LiveChart: View {
    @ObservedObject var live: LiveModel
    var blocked: [Double] { live.series }
    var proxied: [Double] { live.proxySeries }

    private func path(_ v: [Double], in size: CGSize, peak: Double) -> Path {
        var p = Path()
        guard v.count > 1 else { return p }
        let step = size.width / CGFloat(v.count - 1)
        func pt(_ i: Int) -> CGPoint {
            CGPoint(x: CGFloat(i) * step, y: size.height - 2 - CGFloat(min(v[i] / peak, 1)) * (size.height - 4))
        }
        p.move(to: pt(0))
        for i in 1..<v.count {
            let a = pt(i - 1), b = pt(i)
            p.addQuadCurve(to: CGPoint(x: (a.x + b.x) / 2, y: (a.y + b.y) / 2), control: a)
        }
        p.addLine(to: pt(v.count - 1))
        return p
    }

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let n = blocked.count
            let idx: Int? = live.chartHover.map { min(max(Int(($0 / max(w, 1)) * CGFloat(n - 1) + 0.5), 0), n - 1) }
            let bpeak = max(blocked.max() ?? 0, 2) * 1.3
            let ppeak = max(proxied.max() ?? 0, 1024) * 1.25
            ZStack(alignment: .top) {
                Canvas { ctx, size in
                    ctx.stroke(path(proxied, in: size, peak: ppeak), with: .color(.green.opacity(0.55)),
                               style: StrokeStyle(lineWidth: 1, lineCap: .round, lineJoin: .round))
                    let line = path(blocked, in: size, peak: bpeak)
                    var area = line
                    area.addLine(to: CGPoint(x: size.width, y: size.height))
                    area.addLine(to: CGPoint(x: 0, y: size.height))
                    area.closeSubpath()
                    ctx.fill(area, with: .linearGradient(Gradient(colors: [.orange.opacity(0.3), .orange.opacity(0)]),
                                                        startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)))
                    ctx.stroke(line, with: .color(.orange), style: StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round))
                    if let i = idx, n > 1 {
                        let x = CGFloat(i) * size.width / CGFloat(n - 1)
                        var vline = Path(); vline.move(to: CGPoint(x: x, y: 0)); vline.addLine(to: CGPoint(x: x, y: size.height))
                        ctx.stroke(vline, with: .color(.primary.opacity(0.25)), style: StrokeStyle(lineWidth: 1, dash: [2, 2]))
                        for (v, peak, color) in [(blocked[i], bpeak, Color.orange), (proxied[i], ppeak, Color.green)] {
                            let y = size.height - 2 - CGFloat(min(v / peak, 1)) * (size.height - 4)
                            ctx.fill(Path(ellipseIn: CGRect(x: x - 3, y: y - 3, width: 6, height: 6)), with: .color(color))
                        }
                    }
                }
                if let i = idx {
                    let ago = Double(n - 1 - i) * 0.1
                    HStack(spacing: 8) {
                        Text(ago < 0.05 ? "now" : String(format: "−%.1fs", ago)).foregroundStyle(.secondary)
                        Text("\(rateText(blocked[i])) pkt/s").foregroundStyle(.orange)
                        Text("\(bytes(proxied[i]))/s").foregroundStyle(.green)
                    }
                    .font(.system(size: 10, weight: .medium).monospacedDigit())
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(.regularMaterial, in: Capsule())
                    .frame(maxWidth: .infinity, alignment: (live.chartHover ?? 0) > w / 2 ? .leading : .trailing)
                    .offset(y: -4)
                    .allowsHitTesting(false)
                }
            }
            .contentShape(Rectangle())
            .onContinuousHover { phase in
                switch phase {
                case .active(let p): live.chartHover = p.x
                case .ended: live.chartHover = nil
                }
            }
        }
        .frame(height: 52)
    }
}

/// What the firewall is dropping: live from pflog, plus Surge's failed DIRECT requests when Surge runs.
struct BlockedGroup: View {
    @EnvironmentObject var m: Model

    struct Item: Identifiable { let id: String; let icon: String; let title: String; let detail: String; let count: Int }

    var items: [Item] {
        if !m.pfBlocks.isEmpty {
            let direct = Dictionary(m.blockedHosts.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
            return m.pfBlocks.prefix(8).map { b in
                let host = m.ipHost[b.ip]
                var why: String
                if b.dir == "in" { why = "unsolicited incoming" }
                else if b.ip.contains(":") { why = "IPv6 outside tunnel" }
                else if let h = host, let d = direct[h] { why = "\(d.app) · \(d.rule)" }
                else if host != nil { why = "Surge DIRECT" }
                else { why = "outside the VPN" }
                let port = b.port.isEmpty ? "" : " \(b.port)"
                return Item(id: b.id, icon: b.dir == "out" ? "arrow.up.right" : "arrow.down.left",
                            title: host ?? b.ip, detail: "\(b.proto)\(port) · \(why)", count: b.count)
            }
        }
        return m.blockedHosts.prefix(6).map {
            Item(id: $0.id, icon: "arrow.up.right", title: $0.id, detail: "\($0.app) · \($0.rule)", count: $0.count)
        }
    }

    var body: some View {
        let list = items
        Group {
            Button { withAnimation(.easeInOut(duration: 0.2)) { m.showBlocked.toggle() } } label: {
                HStack(spacing: 10) {
                    Image(systemName: "nosign").font(.system(size: 11, weight: .semibold)).foregroundStyle(.white)
                        .frame(width: 22, height: 22)
                        .background(Color.orange.gradient, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Blocked").font(.system(size: 12.5))
                        Text(m.pfBlocks.isEmpty ? "Surge DIRECT requests" : "Last 5 minutes")
                            .font(.system(size: 10.5)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text("\(m.pfBlocks.isEmpty ? m.blockedHosts.count : m.pfBlocks.count)")
                        .font(.system(size: 11, weight: .semibold)).monospacedDigit()
                        .padding(.horizontal, 7).padding(.vertical, 1)
                        .background(Color.orange.opacity(0.2), in: Capsule())
                    Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary)
                        .rotationEffect(.degrees(m.showBlocked ? 90 : 0))
                }
                .padding(.horizontal, 10).padding(.vertical, 8)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if m.showBlocked {
                Divider().padding(.leading, 42)
                VStack(spacing: 7) {
                    ForEach(list) { it in
                        HStack(spacing: 8) {
                            Image(systemName: it.icon).font(.system(size: 9, weight: .bold)).foregroundStyle(.orange)
                                .frame(width: 12)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(it.title).font(.system(size: 11.5)).lineLimit(1).truncationMode(.middle)
                                Text(it.detail).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Spacer()
                            Text("×\(it.count)").font(.system(size: 10.5)).monospacedDigit().foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.leading, 32).padding(.trailing, 10).padding(.vertical, 8)
            }
        }
    }
}

struct TrafficCard: View {
    @ObservedObject var live: LiveModel
    var body: some View {
        Group {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 0) {
                        Text("BLOCKED").font(.system(size: 9.5, weight: .semibold)).foregroundStyle(.secondary)
                        HStack(alignment: .firstTextBaseline, spacing: 2) {
                            Text(rateText(live.blockRate)).font(.system(size: 20, weight: .semibold, design: .rounded)).monospacedDigit()
                            Text("pkt/s").font(.system(size: 10)).foregroundStyle(.secondary)
                        }
                        .foregroundStyle(.orange)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 0) {
                        Text("PROXIED").font(.system(size: 9.5, weight: .semibold)).foregroundStyle(.secondary)
                        HStack(alignment: .firstTextBaseline, spacing: 2) {
                            Text(bytes(live.proxyRate)).font(.system(size: 20, weight: .semibold, design: .rounded)).monospacedDigit()
                            Text("/s").font(.system(size: 10)).foregroundStyle(.secondary)
                        }
                        .foregroundStyle(.green)
                    }
                }
                LiveChart(live: live)
                HStack {
                    Text("\(count(live.totalBlockedPackets)) packets · \(bytes(live.totalBlockedBytes)) dropped")
                    Spacer()
                    Text("\(bytes(live.totalProxyBytes)) total")
                }
                .font(.system(size: 10)).foregroundStyle(.tertiary).monospacedDigit()
            }
            .padding(12)
        }
    }
}

/// Native blur that stays "active" even when the panel isn't focused (no flicker).
struct Blur: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let v = NSVisualEffectView()
        v.material = .popover
        v.blendingMode = .behindWindow
        v.state = .active
        return v
    }
    func updateNSView(_ v: NSVisualEffectView, context: Context) { v.state = .active }
}

/// Keeps the menu bar panel window stable (no fade, fixed alpha).
struct SolidWindow: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let v = NSView()
        DispatchQueue.main.async { configure(v.window) }
        return v
    }
    func updateNSView(_ v: NSView, context: Context) { DispatchQueue.main.async { configure(v.window) } }
    private func configure(_ w: NSWindow?) {
        guard let w else { return }
        w.isOpaque = false
        w.alphaValue = 1
        w.backgroundColor = .clear
        w.hasShadow = true
        w.animationBehavior = .none
    }
}

// MARK: Panel

struct ContentView: View {
    @EnvironmentObject var m: Model

    var hero: some View {
        let v = m.verdict
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                ZStack {
                    Circle().fill(v.color.opacity(0.18))
                    Image(systemName: v.icon).font(.system(size: 20, weight: .semibold)).foregroundStyle(v.color)
                }
                .frame(width: 42, height: 42)
                VStack(alignment: .leading, spacing: 2) {
                    Text(v.title).font(.system(size: 15, weight: .semibold))
                    Text(v.detail)
                        .font(.system(size: 11.5)).foregroundStyle(.secondary)
                }
                Spacer()
                if m.busy { ProgressView().controlSize(.small) }
                if m.fw != .notInstalled {
                    Toggle("", isOn: Binding(get: { m.fw == .on }, set: { m.setEnabled($0) }))
                        .appSwitch(mini: false).labelsHidden()
                        .disabled(m.busy || m.fw == .unknown)
                        .help("Airlock on/off  ⌃⌥⌘K")
                }
            }
            HStack(spacing: 6) {
                Text(m.flag.isEmpty ? "🌐" : m.flag).font(.system(size: 13))
                Text(m.publicIP ?? "Checking…").font(.system(size: 12, weight: .medium).monospacedDigit())
                if let c = m.country {
                    Text(c).font(.system(size: 11.5)).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer(minLength: 6)
                if m.checkingIP { ProgressView().controlSize(.mini) }
                if let p = m.topPolicy, m.tunnel != nil {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.triangle.turn.up.right.diamond.fill").font(.system(size: 9))
                        Text(p).lineLimit(1)
                    }
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(.secondary)
                    .help("Surge policy carrying most of your traffic right now")
                    .opacity(m.surgeRunning ? 1 : 0)
                }
            }
            .padding(.horizontal, 10).padding(.vertical, 7)
            .background(Color.primary.opacity(0.06), in: Capsule())
            .help(m.isp ?? "")
        }
        .padding(14)
        .background(
            LinearGradient(colors: [v.color.opacity(0.22), v.color.opacity(0.04)], startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            hero

            if m.fw == .notInstalled {
                Button { m.install() } label: { Text("Install Airlock…").frame(maxWidth: .infinity) }
                    .buttonStyle(.borderedProminent).controlSize(.large).disabled(m.busy)
            } else if m.outdated {
                Button { m.install() } label: { Text("Update Airlock…").frame(maxWidth: .infinity) }
                    .buttonStyle(.bordered).controlSize(.large).disabled(m.busy)
            }

            HStack(spacing: 6) {
                Chip(icon: "bolt.horizontal.fill", label: m.clients.first ?? "No VPN app", ok: !m.clients.isEmpty)
                Chip(icon: "point.3.connected.trianglepath.dotted", label: m.tunnel ?? "Tunnel", ok: m.tunnel != nil)
                Chip(icon: "flame.fill", label: "Firewall", ok: m.fw == .on)
            }

            if !m.conflicts.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.yellow)
                    Text("\(m.conflicts.joined(separator: ", ")) has its own firewall and may conflict with Airlock. Turn its firewall/kill switch off.")
                        .font(.system(size: 10.5)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(8)
                .background(Color.yellow.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            if m.fw == .on || m.fw == .notLoaded { TrafficCard(live: m.live) }

            Group {
                SettingRow(icon: "arrow.triangle.branch", tint: .blue,
                           title: "Allow bypass while connected",
                           subtitle: m.allowDirect ? (m.directOpen ? "Real IP used outside VPN · \(bytes(m.realIPBytes))" : "Waiting for VPN tunnel")
                                                   : "Off · for Surge DIRECT rules or split tunneling",
                           isOn: Binding(get: { m.allowDirect }, set: { m.setDirect($0) }),
                           disabled: m.busy || m.fw != .on || m.outdated)
                Divider().padding(.leading, 42)
                SettingRow(icon: "power", tint: .gray, title: "Open at login", subtitle: nil,
                           isOn: Binding(get: { m.startAtLogin }, set: { m.toggleLogin($0) }))
            }

            if !m.pfBlocks.isEmpty || (!m.blockedHosts.isEmpty && !m.directOpen) {
                BlockedGroup()
            }

            if let msg = m.message {
                Text(msg).font(.system(size: 10.5)).foregroundStyle(.secondary).lineLimit(3).padding(.horizontal, 4)
            }

            // Allowed servers (expands from the footer button)
            if m.showServers {
                Group {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("Firewall allows only these").font(.system(size: 10.5, weight: .medium)).foregroundStyle(.secondary)
                        ForEach(Array(Set(m.servers.map(\.source))).sorted(), id: \.self) { src in
                            Text(src).font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary).padding(.top, 2)
                            ForEach(m.servers.filter { $0.source == src }) { e in
                                HStack {
                                    Text(e.label).font(.system(size: 11.5)).lineLimit(1).truncationMode(.tail)
                                    Spacer()
                                    Text(e.id).font(.system(size: 10.5, design: .monospaced)).foregroundStyle(.secondary)
                                }
                            }
                        }
                        if m.servers.isEmpty { Text("No servers found yet").font(.system(size: 11)).foregroundStyle(.secondary) }
                    }
                    .padding(10)
                }
            }

            // Compact footer
            HStack(spacing: 2) {
                IconButton(id: "reload", icon: "arrow.clockwise", help: "Reload rules",
                           disabled: m.busy || m.fw == .notInstalled) { m.reload() }
                IconButton(id: "ip", icon: "globe", help: "Refresh public IP") { m.checkIP() }
                IconButton(id: "servers", icon: "server.rack", help: "Allowed servers", active: m.showServers) {
                    withAnimation(.easeInOut(duration: 0.2)) { m.showServers.toggle() }
                }
                IconButton(id: "edit", icon: "slider.horizontal.3", help: "Settings file (/etc/airlock.conf, edit with sudo)") {
                    NSWorkspace.shared.open([URL(fileURLWithPath: settingsFile)],
                                            withApplicationAt: URL(fileURLWithPath: "/System/Applications/TextEdit.app"),
                                            configuration: NSWorkspace.OpenConfiguration())
                }
                Spacer()
                IconButton(id: "quit", icon: "power", help: "Quit Airlock (protection keeps running)") {
                    NSApp.terminate(nil)
                }
                .keyboardShortcut("q")
            }
            .padding(.top, 2)
        }
        .padding(10)
        .frame(width: 360)
        .background(Blur().ignoresSafeArea())
        .background(SolidWindow())
        .onAppear { m.visible = true; m.localChecks(); m.refresh() }
        .onDisappear { m.visible = false; m.updateStream() }
    }
}

@main
struct AirlockApp: App {
    @StateObject private var model = Model()
    init() { if demoMode { DispatchQueue.main.async { DemoShot.show() } } }
    var body: some Scene {
        MenuBarExtra(isInserted: .constant(!demoMode)) {
            ContentView().environmentObject(model)
        } label: {
            Image(nsImage: menuBarIcon(active: model.fw == .on,
                                       warn: model.fw != .on && model.fw != .unknown && model.fw != .notInstalled))
        }
        .menuBarExtraStyle(.window)
    }
}

/// `Airlock --demo <out.png>`: renders the panel with sample data over a gradient and saves a PNG.
@MainActor
enum DemoShot {
    static var window: NSWindow?
    static func show() {
        let model = Model()
        let scene = ZStack {
            LinearGradient(colors: [Color(red: 0.10, green: 0.55, blue: 0.42), Color(red: 0.05, green: 0.22, blue: 0.34),
                                    Color(red: 0.10, green: 0.08, blue: 0.24)],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
            ContentView().environmentObject(model)
                .background(Color(nsColor: .windowBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.12)))
                .shadow(color: .black.opacity(0.45), radius: 24, y: 12)
                .padding(64)
        }
        let host = NSHostingView(rootView: scene.fixedSize())
        let size = host.fittingSize
        let w = KeyWindow(contentRect: NSRect(origin: CGPoint(x: -10_000, y: -10_000), size: size),
                          styleMask: .borderless, backing: .buffered, defer: false)
        w.contentView = host
        NSApp.setActivationPolicy(.accessory)
        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)
        window = w
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            let out = CommandLine.arguments.drop { $0 != "--demo" }.dropFirst().first ?? "airlock-demo.png"
            host.layoutSubtreeIfNeeded()
            let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds)!
            host.cacheDisplay(in: host.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: out))
            print("wrote \(out) \(rep.pixelsWide)x\(rep.pixelsHigh)")
            NSApp.terminate(nil)
        }
    }
}

/// Borderless windows can't become key by default; key windows draw controls in their active colours.
final class KeyWindow: NSWindow { override var canBecomeKey: Bool { true } }

/// The system switch, or (in --demo renders, where AppKit can't draw the accent) a SwiftUI look-alike.
struct DemoSwitch: ToggleStyle {
    let mini: Bool
    func makeBody(configuration: Configuration) -> some View {
        let w: CGFloat = mini ? 26 : 38, h: CGFloat = mini ? 15 : 22
        return Capsule()
            .fill(configuration.isOn ? Color.accentColor : Color.primary.opacity(0.15))
            .frame(width: w, height: h)
            .overlay(alignment: configuration.isOn ? .trailing : .leading) {
                Circle().fill(.white).shadow(color: .black.opacity(0.25), radius: 1, y: 0.5).padding(1.5)
            }
    }
}

extension View {
    @ViewBuilder func appSwitch(mini: Bool) -> some View {
        if demoMode { toggleStyle(DemoSwitch(mini: mini)) }
        else if mini { toggleStyle(.switch).controlSize(.mini) }
        else { toggleStyle(.switch) }
    }
}
