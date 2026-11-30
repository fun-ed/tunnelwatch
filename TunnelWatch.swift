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
        for host in ProbeHosts.additionalClaude {
            let service = sample.additionalClaude[host]
            print("\(host) HTTPS: \(service?.status.map(String.init) ?? "unknown") / egress: \(presence(service?.egress != nil))")
        }
    }
}

private final class StatusPanel: NSPanel {
    override var canBecomeKey: Bool { true }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        let modifiers = event.modifierFlags.intersection([.command, .control, .option, .shift])
        if event.type == .keyDown, modifiers == .command, event.charactersIgnoringModifiers == "q" {
            NSApp.terminate(nil)
            return true
        }
        return super.performKeyEquivalent(with: event)
    }

    override func cancelOperation(_ sender: Any?) {
        orderOut(sender)
    }
}

@MainActor
private final class Monitor: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private struct FamilyRows {
        let exit: NSTextField
        let route: NSTextField
        let stun: NSTextField
        let local: NSTextField
        let webRTC: NSTextField
        var addressChange = Change<Address>()
        var flagChange = Change<String>()
        var routeChange = Change<SystemNetwork.Route>()
    }

    private let intervals = [(5, "5 seconds"), (15, "15 seconds"), (60, "1 minute"), (300, "5 minutes")]
    private let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let menu = NSMenu()
    private let panel = StatusPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
    private let content = NSStackView()
    private let projectURL = URL(string: "https://github.com/fun-ed/tunnelwatch")!
    private let path = NWPathMonitor()
    private var outsideClickMonitor: Any?
    private var pathRow: NSTextField!
    private var rows: [Address.Family: FamilyRows] = [:]
    private var profileRow: NSTextField!
    private var dnsRow: NSTextField!
    private var webRTCHostRow: NSTextField!
    private var claudeTraceRow: NSTextField!
    private var chatGPTTraceRow: NSTextField!
    private var additionalClaudeRows: [String: NSTextField] = [:]
    private var updateRow: NSTextField!
    private var configRow: NSTextField!
    private var timer: Timer?
    private var running = false
    private var refreshQueued = false
    private var profileChange = Change<[String]>()
    private var claudeChange = Change<Address>()
    private var chatGPTChange = Change<Address>()
    private var additionalClaudeChanges: [String: Change<Address>] = [:]

    func applicationDidFinishLaunching(_ notification: Notification) {
        menu.autoenablesItems = false
        status.button?.target = self
        status.button?.action = #selector(togglePanel)
        configurePanel()
        status.button?.imagePosition = .imageLeading
        displayStatus(chatGPT: nil, claude: nil, general: nil, warning: false)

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

        section("Exits")
        chatGPTTraceRow = info("ChatGPT", symbol: "sparkles")
        claudeTraceRow = info("Claude", symbol: "sparkle")
        for host in ProbeHosts.additionalClaude {
            additionalClaudeRows[host] = info(host, symbol: "sparkle", labelWidth: 128)
        }
        for family in Address.Family.allCases {
            rows[family] = FamilyRows(exit: info(family.title, symbol: "globe"),
                                      route: NSTextField(labelWithString: "–"),
                                      stun: NSTextField(labelWithString: "–"),
                                      local: NSTextField(labelWithString: "–"),
                                      webRTC: NSTextField(labelWithString: "–"))
        }
        dnsRow = info("DNS", symbol: "server.rack")

        section("Network")
        pathRow = info("Link", symbol: "wifi")
        profileRow = info("VPN", symbol: "lock.shield")
        for family in Address.Family.allCases {
            guard let row = rows[family] else { continue }
            addRow("Route \(family.title)", field: row.route, symbol: "arrow.triangle.branch")
            addRow("STUN \(family.title)", field: row.stun, symbol: "arrow.up.right")
            addRow("Local \(family.title)", field: row.local, symbol: "house")
            addRow("RTC \(family.title)", field: row.webRTC, symbol: "video")
        }
        webRTCHostRow = info("RTC host", symbol: "video")
        configRow = info("Policy", symbol: "checkmark.shield")
        addFooter()
        action("Edit Expectations…", #selector(editExpectations))
        action("Edit Routing Domains…", #selector(editRoutingDomains))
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
                self?.pathRow.stringValue = state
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
        for host in ProbeHosts.additionalClaude { row("Claude HTTPS and trace · \(host)") }
        row("ChatGPT HTTPS and trace · \(ProbeHosts.chatGPT)")
        fqdnMenu.addItem(.separator())
        row("Local routing reference · active SFM rules may differ")
        guard let routing = try? RoutingDomains.read() else {
            row("Add a valid routing-domains.json in the Expectations folder")
            return
        }
        for (title, hosts) in routing.exactGroups {
            hosts.forEach { row("\(title) · \($0)") }
        }
        routing.domainSuffix.sorted().forEach { row("Domain and subdomains · \($0)") }
    }

    private func configurePanel() {
        panel.isOpaque = true
        panel.backgroundColor = .windowBackgroundColor
        panel.hasShadow = true
        panel.hidesOnDeactivate = false
        panel.level = .popUpMenu
        panel.collectionBehavior = [.transient, .moveToActiveSpace, .fullScreenAuxiliary]
        outsideClickMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor in self?.panel.orderOut(nil) }
        }
        panel.title = "TunnelWatch"

        content.orientation = .vertical
        content.alignment = .leading
        content.spacing = 3
        content.edgeInsets = NSEdgeInsets(top: 9, left: 10, bottom: 8, right: 10)

        let title = NSTextField(labelWithString: "TunnelWatch")
        title.font = .systemFont(ofSize: 14, weight: .semibold)
        let refresh = iconButton("arrow.clockwise", label: "Refresh now", action: #selector(refreshNow))
        refresh.keyEquivalent = "r"
        refresh.keyEquivalentModifierMask = .command
        let tools = iconButton("ellipsis.circle", label: "Options", action: #selector(showOptions(_:)))
        let header = NSStackView(views: [title, NSView(), refresh, tools])
        header.spacing = 4
        addFullWidth(header)

        let scroll = NSScrollView()
        scroll.backgroundColor = .windowBackgroundColor
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.documentView = content
        panel.contentView = scroll
    }

    private func iconButton(_ symbol: String, label: String, action: Selector) -> NSButton {
        let button = NSButton(image: NSImage(systemSymbolName: symbol, accessibilityDescription: label) ?? NSImage(),
                              target: self, action: action)
        button.bezelStyle = .inline
        button.toolTip = label
        button.setAccessibilityLabel(label)
        return button
    }

    private func addFullWidth(_ view: NSView) {
        content.addArrangedSubview(view)
        view.widthAnchor.constraint(equalTo: content.widthAnchor, constant: -20).isActive = true
    }

    private func section(_ name: String) {
        let heading = NSTextField(labelWithString: name)
        heading.font = .systemFont(ofSize: 11, weight: .semibold)
        heading.textColor = .secondaryLabelColor
        content.addArrangedSubview(heading)
    }

    private func info(_ title: String, symbol: String, labelWidth: CGFloat = 70) -> NSTextField {
        let field = NSTextField(labelWithString: "–")
        addRow(title, field: field, symbol: symbol, labelWidth: labelWidth)
        return field
    }

    private func addRow(_ title: String, field: NSTextField, symbol: String, labelWidth: CGFloat = 70) {
        let icon = NSImageView(image: NSImage(systemSymbolName: symbol, accessibilityDescription: nil) ?? NSImage())
        icon.imageScaling = .scaleProportionallyDown
        icon.heightAnchor.constraint(equalToConstant: 13).isActive = true
        icon.widthAnchor.constraint(equalToConstant: 15).isActive = true
        icon.contentTintColor = .secondaryLabelColor
        icon.setAccessibilityElement(false)
        let label = NSTextField(labelWithString: title)
        label.font = .systemFont(ofSize: 11, weight: .medium)
        label.widthAnchor.constraint(equalToConstant: labelWidth).isActive = true
        field.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        field.lineBreakMode = .byTruncatingTail
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.setAccessibilityLabel(title)
        let row = NSStackView(views: [icon, label, field])
        row.spacing = 5
        addFullWidth(row)
    }

    private func addFooter() {
        updateRow = NSTextField(labelWithString: "Waiting for sample")
        updateRow.font = .systemFont(ofSize: 10)
        updateRow.textColor = .secondaryLabelColor
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "–"
        let project = NSButton(title: "v\(version) · GitHub ↗", target: self, action: #selector(openProject))
        project.bezelStyle = .inline
        project.font = .systemFont(ofSize: 10)
        project.toolTip = projectURL.absoluteString
        project.setAccessibilityLabel("TunnelWatch \(version), open GitHub repository")
        let footer = NSStackView(views: [updateRow, NSView(), project])
        footer.spacing = 4
        addFullWidth(footer)
    }

    @objc private func openProject() {
        NSWorkspace.shared.open(projectURL)
    }

    @objc private func showOptions(_ button: NSButton) {
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: button.bounds.maxY + 3), in: button)
    }

    @objc private func togglePanel() {
        if panel.isVisible {
            panel.orderOut(nil)
            return
        }
        guard let button = status.button, let window = button.window, let screen = window.screen else { return }
        let anchor = window.convertToScreen(button.convert(button.bounds, to: nil))
        let available = screen.visibleFrame
        let width = min(350, available.width)
        content.frame.size.width = width
        content.layoutSubtreeIfNeeded()
        let contentHeight = content.fittingSize.height
        let top = min(anchor.minY - 3, available.maxY)
        let height = min(contentHeight, top - available.minY)
        guard height > 0 else { return }
        let x = min(max(anchor.maxX - width, available.minX), available.maxX - width)
        panel.setFrame(NSRect(x: x, y: top - height, width: width, height: height), display: true)
        content.frame = NSRect(x: 0, y: 0, width: width, height: contentHeight)
        // The menu-bar button can be clicked while another app is active.
        panel.orderFrontRegardless()
        panel.makeKey()
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let outsideClickMonitor { NSEvent.removeMonitor(outsideClickMonitor) }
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
            updateRow.stringValue = "Refresh queued"
        } else {
            refresh()
        }
    }

    @objc private func editExpectations() {
        panel.orderOut(nil)
        do {
            let policy = try Policy.read()
            let alert = NSAlert()
            alert.messageText = "Edit Expectations"
            alert.informativeText = "Enter IP addresses or DNS names separated by commas or spaces. Choose which address family to compare."
            alert.addButton(withTitle: "Save")
            alert.addButton(withTitle: "Cancel")

            let form = NSStackView()
            form.orientation = .vertical
            form.alignment = .leading
            form.spacing = 8
            let labels = ["General exit", "ChatGPT and Claude", "DNS resolvers", "Local addresses"]
            let modes = Policy.FamilyMode.allCases
            var controls: [(Policy.Field, NSTextField, NSPopUpButton)] = []
            for (field, label) in zip(Policy.Field.allCases, labels) {
                let heading = NSTextField(labelWithString: label)
                heading.font = .systemFont(ofSize: 12, weight: .semibold)
                let input = NSTextField(string: (policy.entries[field] ?? []).joined(separator: ", "))
                input.placeholderString = "IP or DNS name"
                input.widthAnchor.constraint(equalToConstant: 260).isActive = true
                input.setAccessibilityLabel(label)
                let picker = NSPopUpButton()
                picker.addItems(withTitles: ["Dual-stack", "IPv4 only", "IPv6 only"])
                picker.selectItem(at: modes.firstIndex(of: policy.mode(for: field)) ?? 0)
                picker.setAccessibilityLabel("\(label) address family")
                form.addArrangedSubview(heading)
                form.addArrangedSubview(NSStackView(views: [input, picker]))
                controls.append((field, input, picker))
            }
            form.frame.size = form.fittingSize
            alert.accessoryView = form
            NSApp.activate(ignoringOtherApps: true)
            while alert.runModal() == .alertFirstButtonReturn {
                let entries = Dictionary(uniqueKeysWithValues: controls.map { field, input, _ in
                    (field, input.stringValue.split { $0 == "," || $0.isWhitespace }.map(String.init))
                })
                let families = Dictionary(uniqueKeysWithValues: controls.map { field, _, picker in
                    (field, modes[max(0, picker.indexOfSelectedItem)])
                })
                do {
                    try Policy.save(entries, families: families)
                    refreshNow()
                    return
                } catch {
                    showExpectationsError("Could not save expectations", detail: "Use valid IP addresses or fully qualified DNS names and check file permissions.")
                }
            }
        } catch {
            showExpectationsError("Could not read expectations", detail: "Check expectations.json in the Expectations folder before editing it here.")
        }
    }

    @objc private func editRoutingDomains() {
        panel.orderOut(nil)
        do {
            let routing = try RoutingDomains.read()
            let alert = NSAlert()
            alert.messageText = "Edit Routing Domains"
            alert.informativeText = "Enter domains separated by commas or spaces. Saving writes an app-local reference for the FQDNs menu."
            alert.addButton(withTitle: "Save")
            alert.addButton(withTitle: "Cancel")
            let exact = NSTextField(string: routing.domain.joined(separator: ", "))
            let suffix = NSTextField(string: routing.domainSuffix.joined(separator: ", "))
            exact.placeholderString = "service.example.net"
            suffix.placeholderString = "example.net"
            exact.setAccessibilityLabel("Exact domains")
            suffix.setAccessibilityLabel("Domains and subdomains")
            let form = NSStackView(views: [NSTextField(labelWithString: "Exact domains"), exact,
                                           NSTextField(labelWithString: "Domains and subdomains"), suffix])
            form.orientation = .vertical
            form.alignment = .leading
            form.spacing = 8
            for input in [exact, suffix] { input.widthAnchor.constraint(equalToConstant: 350).isActive = true }
            form.frame.size = form.fittingSize
            alert.accessoryView = form
            NSApp.activate(ignoringOtherApps: true)
            while alert.runModal() == .alertFirstButtonReturn {
                do {
                    let reference = try RoutingDomains(domain: domainNames(exact.stringValue),
                                                       domainSuffix: domainNames(suffix.stringValue))
                    let encoder = JSONEncoder()
                    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                    try Policy.writeLocalJSON(encoder.encode(reference), to: RoutingDomains.file)
                    return
                } catch {
                    showExpectationsError("Could not save routing domains", detail: "Use valid DNS names and check file permissions.")
                }
            }
        } catch {
            showExpectationsError("Could not read routing domains", detail: "Check routing-domains.json in the Expectations folder before editing it here.")
        }
    }

    private func domainNames(_ input: String) throws -> [String] {
        let names = input.split { $0 == "," || $0.isWhitespace }.map { $0.lowercased() }
        let normalized = names.map { $0.hasSuffix(".") ? String($0.dropLast()) : $0 }
        guard normalized.allSatisfy(Policy.isHostname) else { throw Policy.Invalid.format }
        return Set(normalized).sorted()
    }

    private func showExpectationsError(_ title: String, detail: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = detail
        alert.runModal()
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
        updateRow.stringValue = "Checking…"
        Task {
            let expectations = Task.detached(priority: .utility) { Policy.load() }
            let (snapshot, rtc) = await TunnelWatch.collect()
            apply(snapshot, rtc: rtc, expectations: await expectations.value, now: Date())
            running = false
            if refreshQueued {
                refreshQueued = false
                refresh()
            }
        }
    }

    private func apply(_ sample: Snapshot, rtc: ICEObservation?, expectations: (Policy?, String), now: Date) {
        let (policy, configuration) = expectations
        set(configRow, configuration)
        var warning = policy == nil || policy?.hasUnresolvedHostnames == true

        func verdict(_ addresses: Set<Address>, for field: Policy.Field) -> String {
            guard let result = policy?.compare(addresses, for: field) else { return "⚠" }
            warning = warning || result == .differs
            return switch result {
            case .matches: "✓"
            case .differs: "⚠"
            case .unknown, .unconfigured: ""
            }
        }

        func publicVerdict(_ addresses: Set<Address>, family: Address.Family) -> String {
            if policy?.mode(for: .egress).includes(family) == false { return "" }
            if policy?.egress?.isEmpty == true {
                guard let exit = sample.ip[family]?.address else { return "" }
                let matches = addresses == [exit]
                warning = warning || !matches
                return matches ? "✓" : "⚠"
            }
            return verdict(addresses, for: .egress)
        }

        func addressList(_ addresses: Set<Address>) -> String {
            addresses.isEmpty ? "–" : addresses.map(\.text).sorted().joined(separator: ", ")
        }

        func traceTitle(_ service: Service, change: inout Change<Address>) -> String {
            let address = service.egress
            change.observe(address, now: now)
            let exit = address.map { (service.flag.map { $0 + " " } ?? "") + $0.text } ?? "–"
            let marker = address.map { verdict([$0], for: .serviceEgress) } ?? ""
            return compact([httpResult(service.status), exit, marker, changedAt(change.date)])
        }

        for family in Address.Family.allCases {
            guard var row = rows[family] else { continue }
            let exit = sample.ip[family]
            let address = exit?.address
            let flag = exit?.flag
            row.addressChange.observe(address, now: now)
            row.flagChange.observe(flag, now: now)
            let exitText = address.map { "\(flag.map { $0 + " " } ?? "")\($0.text)" } ?? "–"
            let marker = address.map { verdict([$0], for: .egress) } ?? ""
            let flagChange = row.flagChange.date.map { "flag ↻\(time($0))" } ?? ""
            set(row.exit, compact([exitText, marker, changedAt(row.addressChange.date), flagChange]))

            let route = sample.system.routes[family]
            row.routeChange.observe(route, now: now)
            set(row.route, compact([route?.interface ?? "–", changedAt(row.routeChange.date)]))

            let stun = sample.stun[family]
            let mapped = stun?.mapped.map { publicVerdict([$0], family: family) } ?? ""
            set(row.stun, compact([stun?.mapped?.text ?? "–", mapped]))
            let local = stun?.source.map { verdict([$0], for: .local) } ?? ""
            set(row.local, compact([stun?.source?.text ?? "–", local]))

            let browserAddresses = Set(rtc?.publicAddresses.filter { $0.family == family } ?? [])
            let rtcMarker = browserAddresses.isEmpty ? "" : publicVerdict(browserAddresses, family: family)
            set(row.webRTC, compact([addressList(browserAddresses), rtcMarker]))
            rows[family] = row
        }

        let profiles = sample.system.profiles
        profileChange.observe(profiles.isEmpty ? nil : profiles, now: now)
        set(profileRow, compact([profiles.isEmpty ? "Label unavailable" : profiles.joined(separator: ", "),
                                 changedAt(profileChange.date)]))

        let hosts = rtc?.host ?? []
        let hostMarker = hosts.isEmpty ? "" : verdict(hosts, for: .local)
        let mask = rtc?.maskedHost == true ? "mDNS-masked" : ""
        set(webRTCHostRow, compact([hosts.isEmpty && !mask.isEmpty ? "" : addressList(hosts), hostMarker, mask]))

        let dnsAddresses = Set(sample.resolvers.map(\.address))
        let dnsMarker = dnsAddresses.isEmpty ? "" : verdict(dnsAddresses, for: .dns)
        let dnsText = sample.resolvers.map { resolver in
            [resolver.flag, resolver.address.text].compactMap { $0 }.joined(separator: " ")
        }.joined(separator: ", ")
        set(dnsRow, compact([dnsText.isEmpty ? "–" : dnsText, dnsMarker]))
        set(claudeTraceRow, traceTitle(sample.claude, change: &claudeChange))
        set(chatGPTTraceRow, traceTitle(sample.chatGPT, change: &chatGPTChange))
        for host in ProbeHosts.additionalClaude {
            guard let service = sample.additionalClaude[host], let row = additionalClaudeRows[host] else { continue }
            set(row, traceTitle(service, change: &additionalClaudeChanges[host, default: Change()]))
        }
        updateRow.stringValue = "Updated \(time(now))"
        displayStatus(chatGPT: sample.chatGPT.flag, claude: sample.claude.flag,
                      general: sample.ip[.v4]?.flag ?? sample.ip[.v6]?.flag, warning: warning)
    }

    private func time(_ date: Date) -> String {
        date.formatted(date: .omitted, time: .standard)
    }

    private func compact(_ parts: [String]) -> String {
        parts.filter { !$0.isEmpty }.joined(separator: "  ")
    }

    private func changedAt(_ date: Date?) -> String {
        date.map { "↻\(time($0))" } ?? ""
    }

    private func set(_ field: NSTextField, _ value: String) {
        field.stringValue = value
        field.toolTip = value
            .replacingOccurrences(of: "✓", with: "(OK)")
            .replacingOccurrences(of: "⚠", with: "(Check result)")
            .replacingOccurrences(of: "↻", with: "Changed at ")
    }

    private func httpResult(_ status: Int?) -> String {
        guard let status else { return "HTTP –" }
        return switch status {
        case 200..<300: "\(status) ✓"
        case 300..<400: "\(status) ↗"
        case 401, 403, 429, 451: "\(status) ⚠"
        default: "HTTP \(status)"
        }
    }

    private func displayStatus(chatGPT: String?, claude: String?, general: String?, warning: Bool) {
        let title = NSMutableAttributedString(string: "")
        for (name, flag) in [("chatgpt", chatGPT), ("claude", claude), ("globe", general)] {
            let icon = name == "globe"
                ? NSImage(systemSymbolName: "globe", accessibilityDescription: "General exit")
                : Bundle.main.url(forResource: name, withExtension: "png").flatMap { NSImage(contentsOf: $0) }
            if let icon {
                let attachment = NSTextAttachment()
                attachment.image = icon
                attachment.bounds = CGRect(x: 0, y: -2, width: 13, height: 13)
                title.append(NSAttributedString(attachment: attachment))
            } else {
                title.append(NSAttributedString(string: name == "claude" ? "Claude" : "GPT"))
            }
            title.append(NSAttributedString(string: flag ?? "–"))
            if name != "globe" { title.append(NSAttributedString(string: " ")) }
        }
        let description = "ChatGPT \(chatGPT ?? "unknown"), Claude \(claude ?? "unknown"), general exit \(general ?? "unknown")"
        status.button?.attributedTitle = title
        status.button?.image = warning ? NSImage(systemSymbolName: "exclamationmark.shield", accessibilityDescription: "Unexpected result") : nil
        status.button?.toolTip = description
        status.button?.setAccessibilityLabel(description)
    }
}
