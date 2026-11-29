import AppKit
import CoreFoundation
import Network

@main
struct TunnelWatch {
    @MainActor static func main() {
        if CommandLine.arguments.dropFirst() == ["--check"] {
            runChecks()
            return
        }
        let app = NSApplication.shared
        if CommandLine.arguments.dropFirst() == ["--probe"] {
            app.setActivationPolicy(.prohibited)
            Task {
                let (snapshot, rtc) = await collect()
                printProbe(snapshot, rtc: rtc)
                CFRunLoopStop(CFRunLoopGetMain())
            }
            CFRunLoopRun()
            return
        }
        let delegate = Monitor()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) { app.run() }
    }

    @MainActor static func collect() async -> (Snapshot, ICEObservation?) {
        async let snapshot = Snapshot.collect()
        async let rtc = WebRTC.probe()
        return await (snapshot, rtc)
    }

    private static func printProbe(_ sample: Snapshot, rtc: ICEObservation?) {
        func presence(_ available: Bool) -> String { available ? "observed" : "unknown" }
        for family in Address.Family.allCases {
            let stun = sample.stun[family]
            let browser = rtc?.publicAddresses.contains(where: { $0.family == family }) == true
            print("\(family.title) HTTPS exit: \(presence(sample.ip[family] != nil))")
            print("\(family.title) primary route: \(presence(sample.system.routes[family] != nil))")
            print("\(family.title) STUN public/local: \(presence(stun?.mapped != nil))/\(presence(stun?.source != nil))")
            print("\(family.title) WebRTC STUN: \(presence(browser))")
        }
        let host = rtc?.host.isEmpty == false ? "observed" : rtc?.maskedHost == true ? "mDNS-masked" : "unknown"
        print("WebRTC host: \(host)")
        print("DNS resolver egress: \(presence(!sample.resolvers.isEmpty))")
        print("macOS VPN profile: \(presence(!sample.system.profiles.isEmpty))")
        for (name, service) in [("Claude", sample.claude), ("ChatGPT", sample.chatGPT)] {
            print("\(name) HTTPS: \(service.status.map(String.init) ?? "unknown") / egress: \(presence(service.egress != nil))")
        }
    }
}

@MainActor
private final class Monitor: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private struct FamilyRows {
        let exit: NSMenuItem
        let route: NSMenuItem
        let stun: NSMenuItem
        let local: NSMenuItem
        let webRTC: NSMenuItem
        var addressChange = Change<Address>()
        var flagChange = Change<String>()
        var routeChange = Change<SystemNetwork.Route>()
    }

    private let intervals = [(5, "5 seconds"), (15, "15 seconds"), (60, "1 minute"), (300, "5 minutes")]
    private let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let menu = NSMenu()
    private let path = NWPathMonitor()
    private var pathRow: NSMenuItem!
    private var rows: [Address.Family: FamilyRows] = [:]
    private var profileRow: NSMenuItem!
    private var dnsRow: NSMenuItem!
    private var webRTCHostRow: NSMenuItem!
    private var claudeRow: NSMenuItem!
    private var claudeTraceRow: NSMenuItem!
    private var chatGPTRow: NSMenuItem!
    private var chatGPTTraceRow: NSMenuItem!
    private var updateRow: NSMenuItem!
    private var configRow: NSMenuItem!
    private var timer: Timer?
    private var running = false
    private var refreshQueued = false
    private var lastUpdate: Date?
    private var profileChange = Change<[String]>()
    private var claudeChange = Change<Address>()
    private var chatGPTChange = Change<Address>()

    func applicationDidFinishLaunching(_ notification: Notification) {
        menu.autoenablesItems = false
        status.menu = menu
        status.button?.imagePosition = .imageLeading
        displayStatus(chatGPT: nil, claude: nil, general: nil, warning: false)

        action("Refresh Now", #selector(refreshNow), key: "r")
        let intervalItem = NSMenuItem(title: "Refresh Interval", action: nil, keyEquivalent: "")
        let choices = NSMenu()
        intervalItem.submenu = choices
        menu.addItem(intervalItem)
        let saved = UserDefaults.standard.integer(forKey: "RefreshInterval")
        let interval = intervals.contains { $0.0 == saved } ? saved : 60
        for (seconds, label) in intervals {
            let item = NSMenuItem(title: label, action: #selector(chooseInterval(_:)), keyEquivalent: "")
            item.target = self
            item.tag = seconds
            item.state = seconds == interval ? .on : .off
            choices.addItem(item)
        }

        menu.addItem(.separator())
        pathRow = info("Network path — Unknown")
        profileRow = info("VPN profile — Exact label unavailable")
        for family in Address.Family.allCases {
            rows[family] = FamilyRows(
                exit: info("Public \(family.title) — Unknown"),
                route: info("Primary \(family.title) route — Unknown"),
                stun: info("STUN \(family.title) — Unknown"),
                local: info("STUN \(family.title) local source — Unknown"),
                webRTC: info("WebRTC \(family.title) STUN — Unknown")
            )
        }
        webRTCHostRow = info("WebRTC host candidates — Unknown")
        dnsRow = info("DNS resolver egress — Unknown")
        menu.addItem(.separator())
        claudeRow = info("Claude HTTPS — Unknown")
        claudeTraceRow = info("Claude egress — Unknown")
        chatGPTRow = info("ChatGPT HTTPS — Unknown")
        chatGPTTraceRow = info("ChatGPT egress — Unknown")
        menu.addItem(.separator())
        updateRow = info("Waiting for first result")
        configRow = info("Expectations — Unknown")
        action("Open Expectations Folder", #selector(openExpectations))
        let domains = NSMenuItem(title: "FQDNs", action: nil, keyEquivalent: "")
        domains.submenu = fqdnMenu
        menu.addItem(domains)
        fqdnMenu.delegate = self
        menuNeedsUpdate(fqdnMenu)
        action("Quit TunnelWatch", #selector(NSApplication.terminate(_:)), key: "q", target: NSApp)

        path.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                let state: String
                switch path.status {
                case .satisfied: state = "Available"
                case .unsatisfied: state = "Unavailable"
                case .requiresConnection: state = "Connection required"
                @unknown default: state = "Unknown"
                }
                self?.pathRow.title = "Network path — \(state)"
            }
        }
        path.start(queue: DispatchQueue(label: "TunnelWatch.Path"))
        startTimer(interval)
        refresh()
    }

    private let fqdnMenu = NSMenu()

    func menuNeedsUpdate(_ menu: NSMenu) {
        guard menu === fqdnMenu else { return }
        fqdnMenu.removeAllItems()
        func row(_ title: String) {
            let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            fqdnMenu.addItem(item)
        }
        for family in Address.Family.allCases {
            row("\(family.title) HTTPS, STUN, WebRTC · \(ProbeHosts.exit(family))")
        }
        row("DNS queries · random labels under \(ProbeHosts.dnsSuffix)")
        row("DNS results · \(ProbeHosts.dnsResults)")
        row("Claude HTTPS and trace · \(ProbeHosts.claude)")
        row("ChatGPT HTTPS and trace · \(ProbeHosts.chatGPT)")
        fqdnMenu.addItem(.separator())
        row("Local routing reference · active SFM rules may differ")
        let file = Policy.directory.appending(path: "routing-domains.json")
        guard let routing = try? JSONDecoder().decode(RoutingDomains.self, from: Data(contentsOf: file)) else {
            row("Add a valid routing-domains.json in the Expectations folder")
            return
        }
        routing.domain.sorted().forEach { row("Exact · \($0)") }
        routing.domainSuffix.sorted().forEach { row("Domain and subdomains · \($0)") }
    }

    private func info(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        menu.addItem(item)
        return item
    }

    private func action(_ title: String, _ selector: Selector, key: String = "", target: AnyObject? = nil) {
        let item = NSMenuItem(title: title, action: selector, keyEquivalent: key)
        item.target = target ?? self
        menu.addItem(item)
    }

    private func startTimer(_ seconds: Int) {
        timer?.invalidate()
        let interval = TimeInterval(seconds)
        let timer = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        timer.tolerance = min(interval * 0.1, 2)
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    @objc private func chooseInterval(_ item: NSMenuItem) {
        UserDefaults.standard.set(item.tag, forKey: "RefreshInterval")
        item.menu?.items.forEach { $0.state = $0 === item ? .on : .off }
        startTimer(item.tag)
    }

    @objc private func refreshNow() {
        if running {
            refreshQueued = true
            updateRow.title = "Refresh queued after current check"
        } else {
            refresh()
        }
    }

    @objc private func openExpectations() {
        do {
            try FileManager.default.createDirectory(at: Policy.directory, withIntermediateDirectories: true)
            guard NSWorkspace.shared.open(Policy.directory) else { throw CocoaError(.fileReadUnknown) }
        } catch {
            let alert = NSAlert()
            alert.messageText = "Could not open the expectations folder"
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }

    private func refresh() {
        guard !running else { return }
        running = true
        updateRow.title = lastUpdate.map { "Checking… Last result \(time($0))" } ?? "Checking…"
        Task {
            let (snapshot, rtc) = await TunnelWatch.collect()
            apply(snapshot, rtc: rtc, now: Date())
            running = false
            if refreshQueued {
                refreshQueued = false
                refresh()
            }
        }
    }

    private func apply(_ sample: Snapshot, rtc: ICEObservation?, now: Date) {
        let (policy, configuration) = Policy.load()
        configRow.title = configuration
        var warning = policy == nil

        func verdict(_ addresses: Set<Address>, expected: Set<Address>?) -> String {
            guard let expected else { return "Invalid expectations" }
            let result = Verdict.compare(addresses, expected: expected)
            warning = warning || result == .differs
            return result.label
        }

        func publicVerdict(_ addresses: Set<Address>, family: Address.Family) -> String {
            if let policy, policy.egress.isEmpty {
                guard let exit = sample.ip[family]?.address else { return "HTTPS exit unknown" }
                let matches = addresses == [exit]
                warning = warning || !matches
                return matches ? "Matches HTTPS exit" : "Differs from HTTPS exit"
            }
            return verdict(addresses, expected: policy?.egress)
        }

        func addressList(_ addresses: Set<Address>) -> String {
            addresses.isEmpty ? "Unknown" : addresses.map(\.text).sorted().joined(separator: ", ")
        }

        func traceTitle(_ name: String, service: Service, change: inout Change<Address>) -> String {
            let address = service.egress
            change.observe(address, now: now)
            let exit = address.map { (service.flag.map { $0 + " " } ?? "") + $0.text } ?? "Unknown"
            var title = "\(name) egress — \(exit)"
            if let address { title += " — \(verdict([address], expected: policy?.serviceEgress))" }
            if let changed = change.date { title += " — Exit changed \(time(changed))" }
            return title
        }

        for family in Address.Family.allCases {
            guard var row = rows[family] else { continue }
            let exit = sample.ip[family]
            let address = exit?.address
            let flag = exit?.flag
            row.addressChange.observe(address, now: now)
            row.flagChange.observe(flag, now: now)
            let exitText = address.map { "\(flag.map { $0 + " " } ?? "")\($0.text)" } ?? "Unknown"
            row.exit.title = "Public \(family.title) — \(exitText)"
            if let address {
                row.exit.title += " — \(verdict([address], expected: policy?.egress))"
                if flag == nil { row.exit.title += " — Country unknown" }
            }
            if let changed = row.addressChange.date { row.exit.title += " — Exit changed \(time(changed))" }
            if let changed = row.flagChange.date { row.exit.title += " — Flag changed \(time(changed))" }

            let route = sample.system.routes[family]
            row.routeChange.observe(route, now: now)
            row.route.title = "Primary \(family.title) route — \(route?.interface ?? "Unknown")"
            if let changed = row.routeChange.date { row.route.title += " — Changed \(time(changed))" }

            let stun = sample.stun[family]
            row.stun.title = "STUN \(family.title) — \(stun?.mapped?.text ?? "Unknown")"
            if let mapped = stun?.mapped { row.stun.title += " — \(publicVerdict([mapped], family: family))" }
            row.local.title = "STUN \(family.title) local source — \(stun?.source?.text ?? "Unknown")"
            if let source = stun?.source { row.local.title += " — \(verdict([source], expected: policy?.local))" }

            let browserAddresses = Set(rtc?.publicAddresses.filter { $0.family == family } ?? [])
            row.webRTC.title = "WebRTC \(family.title) STUN — \(addressList(browserAddresses))"
            if !browserAddresses.isEmpty { row.webRTC.title += " — \(publicVerdict(browserAddresses, family: family))" }
            rows[family] = row
        }

        let profiles = sample.system.profiles
        profileChange.observe(profiles.isEmpty ? nil : profiles, now: now)
        profileRow.title = profiles.isEmpty ? "VPN profile — Exact label unavailable" : "macOS VPN profile — \(profiles.joined(separator: ", "))"
        if let changed = profileChange.date { profileRow.title += " — Observed label changed \(time(changed))" }

        let hosts = rtc?.host ?? []
        webRTCHostRow.title = "WebRTC host candidates — \(addressList(hosts))"
        if !hosts.isEmpty { webRTCHostRow.title += " — \(verdict(hosts, expected: policy?.local))" }
        if rtc?.maskedHost == true {
            webRTCHostRow.title = hosts.isEmpty ? "WebRTC host candidates — mDNS-masked" : webRTCHostRow.title + " — Also mDNS-masked"
        }

        dnsRow.title = "DNS resolver egress — \(addressList(sample.resolvers))"
        if !sample.resolvers.isEmpty { dnsRow.title += " — \(verdict(sample.resolvers, expected: policy?.dns))" }

        claudeRow.title = "Claude HTTPS — \(httpResult(sample.claude.status))"
        chatGPTRow.title = "ChatGPT HTTPS — \(httpResult(sample.chatGPT.status))"
        claudeTraceRow.title = traceTitle("Claude", service: sample.claude, change: &claudeChange)
        chatGPTTraceRow.title = traceTitle("ChatGPT", service: sample.chatGPT, change: &chatGPTChange)
        lastUpdate = now
        updateRow.title = "Updated \(time(now))"
        displayStatus(chatGPT: sample.chatGPT.flag, claude: sample.claude.flag,
                      general: sample.ip[.v4]?.flag ?? sample.ip[.v6]?.flag, warning: warning)
    }

    private func time(_ date: Date) -> String {
        date.formatted(date: .omitted, time: .standard)
    }

    private func httpResult(_ status: Int?) -> String {
        guard let status else { return "Unknown · No HTTP response" }
        return switch status {
        case 200..<300: "HTTP \(status) · OK"
        case 300..<400: "HTTP \(status) · Redirect"
        case 401, 403, 429, 451: "HTTP \(status) · Access limited"
        default: "HTTP \(status) · HTTPS replied"
        }
    }

    private func displayStatus(chatGPT: String?, claude: String?, general: String?, warning: Bool) {
        let title = NSMutableAttributedString(string: "")
        for (name, flag) in [("chatgpt", chatGPT), ("claude", claude)] {
            if let url = Bundle.main.url(forResource: name, withExtension: "png"),
               let icon = NSImage(contentsOf: url) {
                let attachment = NSTextAttachment()
                attachment.image = icon
                attachment.bounds = CGRect(x: 0, y: -2, width: 15, height: 15)
                title.append(NSAttributedString(attachment: attachment))
            } else {
                title.append(NSAttributedString(string: name == "claude" ? "Claude" : "GPT"))
            }
            title.append(NSAttributedString(string: " \(flag ?? "–")  "))
        }
        title.append(NSAttributedString(string: general ?? "–"))
        let description = "ChatGPT \(chatGPT ?? "unknown"), Claude \(claude ?? "unknown"), general exit \(general ?? "unknown")"
        status.button?.attributedTitle = title
        status.button?.image = warning ? NSImage(systemSymbolName: "exclamationmark.shield", accessibilityDescription: "Unexpected result") : nil
        status.button?.toolTip = description
        status.button?.setAccessibilityLabel(description)
    }
}
