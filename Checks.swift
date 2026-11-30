import Foundation

func runChecks() {
    let ipv4 = Address("192.0.2.1")!
    let ipv6 = Address("2001:db8::1")!
    precondition(ipv6 == Address("2001:0db8:0000:0000:0000:0000:0000:0001"))
    precondition(countryFlag("gb") == "🇬🇧" && countryFlag("???") == nil)

    let policy = try! Policy(Data(#"{"expectedEgress":["192.0.2.1"],"expectedServiceEgress":["2001:db8::1"],"expectedLocal":["2001:db8::1"]}"#.utf8))
    precondition(policy.egress == [ipv4] && policy.serviceEgress == [ipv6] && policy.local == [ipv6])
    precondition(Verdict.compare([], expected: policy.egress!) == .unknown)
    precondition(Verdict.compare([ipv4], expected: []) == .unconfigured)
    precondition(Verdict.compare([ipv4], expected: policy.egress!) == .matches)
    precondition(Verdict.compare([ipv4, ipv6], expected: policy.egress!) == .differs)
    precondition(Verdict.compare([ipv4], expected: policy.serviceEgress!) == .differs)
    precondition(Verdict.compare([ipv6], expected: policy.serviceEgress!) == .matches)
    precondition((try? Policy(Data("{}".utf8)))?.serviceEgress?.isEmpty == true)
    precondition((try? Policy(Data(#"{"expectedDNS":["bad address"]}"#.utf8))) == nil)
    precondition((try? Policy(Data(#"{"unexpectedKey":[]}"#.utf8))) == nil)

    let ddns = Data(#"{"expectedServiceEgress":["primary.example.net","backup.example.net","192.0.2.1"],"expectedDNS":["PRIMARY.example.net."],"expectedLocal":["192.0.2.1"]}"#.utf8)
    var resolved = try! Policy(ddns)
    var lookups: Set<String> = []
    precondition(resolved.resolveHostnames { name in
        precondition(lookups.insert(name).inserted)
        return name == "primary.example.net." ? [ipv6] : [ipv4]
    })
    precondition(resolved.serviceEgress == [ipv4, ipv6] && resolved.dns == [ipv6])
    var incomplete = try! Policy(ddns)
    precondition(!incomplete.resolveHostnames { $0 == "primary.example.net." ? [ipv6] : [] })
    precondition(incomplete.hasUnresolvedHostnames && incomplete.serviceEgress == nil)
    precondition(incomplete.dns == [ipv6] && incomplete.local == [ipv4])
    precondition((try? Policy(Data(#"{"expectedDNS":["999.0.0.1"]}"#.utf8))) == nil)

    let modes = try! Policy(Data(#"{"expectedEgress":["192.0.2.1","2001:db8::1"],"expectedDNS":["192.0.2.1","2001:db8::1"],"families":{"expectedEgress":"ipv4","expectedDNS":"ipv6"}}"#.utf8))
    precondition(modes.compare([ipv4, ipv6], for: .egress) == .matches)
    precondition(modes.compare([ipv6], for: .egress) == .unknown)
    precondition(modes.compare([ipv4], for: .dns) == .unknown)
    precondition(modes.compare([ipv6, Address("2001:db8::2")!], for: .dns) == .differs)
    precondition(policy.mode(for: .egress) == .dualStack)
    precondition((try? Policy(Data(#"{"families":{"expectedDNS":"invalid"}}"#.utf8))) == nil)
    var ipv6DNS = try! Policy(Data(#"{"expectedDNS":["resolver.example.net"],"families":{"expectedDNS":"ipv6"}}"#.utf8))
    precondition(!ipv6DNS.resolveHostnames { _ in [ipv4] })
    precondition(ipv6DNS.compare([ipv6], for: .dns) == nil)

    let first = Date(timeIntervalSince1970: 0)
    let second = first.addingTimeInterval(5)
    var change = Change<Address>()
    change.observe(ipv4, now: first)
    change.observe(nil, now: second)
    precondition(change.date == nil)
    change.observe(ipv6, now: second)
    change.observe(ipv6, now: first)
    precondition(change.date == second)

    let cookie: [UInt8] = [0x21, 0x12, 0xa4, 0x42]
    let transaction = Array(UInt8(0)..<12)
    let v4Response = Data([1, 1, 0, 12] + cookie + transaction + [0, 0x20, 0, 8, 0, 1, 0, 0, 0xe1, 0x12, 0xa6, 0x43])
    precondition(STUN.mappedAddress(v4Response, transaction: transaction) == ipv4)
    precondition(STUN.mappedAddress(v4Response, transaction: [UInt8](repeating: 0, count: 12)) == nil)
    precondition(STUN.mappedAddress(Data(v4Response.dropLast()), transaction: transaction) == nil)
    let v6Payload: [UInt8] = [0, 2, 0, 0, 0x01, 0x13, 0xa9, 0xfa] + Array(transaction.dropLast()) + [10]
    let v6Response = Data([1, 1, 0, 24] + cookie + transaction + [0, 0x20, 0, 20] + v6Payload)
    precondition(STUN.mappedAddress(v6Response, transaction: transaction) == ipv6)

    let trace = "h=claude.ai\nip=192.0.2.1\nloc=TW\n"
    let parsed = Service.parseTrace(trace, host: "claude.ai")
    precondition(parsed?.address == ipv4 && parsed?.flag == "🇹🇼")
    precondition(Service.parseTrace(trace, host: "chatgpt.com") == nil)
    for host in ProbeHosts.additionalClaude {
        let ownTrace = trace.replacingOccurrences(of: "h=claude.ai", with: "h=\(host)")
        precondition(Service.parseTrace(ownTrace, host: host)?.address == ipv4)
        precondition(Service.parseTrace(trace, host: host) == nil)
    }
    precondition(Service.parseTrace(trace.replacingOccurrences(of: "loc=TW", with: "loc=XX"), host: "claude.ai")?.flag == nil)
    precondition(DNSProbe.parseFlag(Data(#"{"country_code":"tw"}"#.utf8)) == "🇹🇼")
    precondition(DNSProbe.parseFlag(Data(#"{"country_code":"XX"}"#.utf8)) == nil)
    precondition(DNSProbe.parseFlag(Data("{}".utf8)) == nil)
    let ice = ICEObservation([["host", "masked.local"], ["host", "2001:db8::1"], ["srflx", "192.0.2.1"]])
    precondition(ice?.maskedHost == true && ice?.host == [ipv6] && ice?.publicAddresses == [ipv4])
    precondition(ICEObservation([["srflx", "invalid"]]) == nil)
    let domains = try! JSONDecoder().decode(RoutingDomains.self, from: Data(#"{"domain":["login.example.com"],"domain_suffix":["example.net"]}"#.utf8))
    precondition(domains.domain == ["login.example.com"] && domains.domainSuffix == ["example.net"])
    let grouped = RoutingDomains(domain: ["server.codeium.com", "aicode.googleapis.com", "custom.example.com"],
                                 domainSuffix: []).exactGroups
    precondition(grouped.map(\.title) == ["agy", "Devin", "Exact"])
    precondition(grouped.map(\.hosts) == [["aicode.googleapis.com"], ["server.codeium.com"], ["custom.example.com"]])
    precondition(RoutingDomains(domain: [], domainSuffix: []).exactGroups.allSatisfy { $0.hosts.isEmpty })
    let missingDomains = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let defaults = try! RoutingDomains.read(from: missingDomains)
    precondition(defaults.domain.contains("accounts.google.com") && defaults.domain.contains("login.microsoftonline.com"))
    precondition(defaults.exactGroups.prefix(2).map { $0.hosts.count } == [8, 9])
    precondition(defaults.domainSuffix.contains("claudeusercontent.com") && defaults.domainSuffix.contains("w.hcaptcha.com"))

    print("TunnelWatch checks passed")
}
