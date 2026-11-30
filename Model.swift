import Darwin
import Foundation
import Network

struct Address: Hashable {
    enum Family: Int, CaseIterable {
        case v4 = 4, v6 = 6
        var title: String { "IPv\(rawValue)" }
    }

    let text: String
    let family: Family

    init?(_ input: String) {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if let address = IPv4Address(value) {
            (text, family) = (address.debugDescription, .v4)
        } else if let address = IPv6Address(value), !value.contains("%") {
            (text, family) = (address.debugDescription, .v6)
        } else {
            return nil
        }
    }

    init?(_ bytes: Data, family: Family) {
        switch family {
        case .v4:
            guard let address = IPv4Address(bytes) else { return nil }
            self.init(address.debugDescription)
        case .v6:
            guard let address = IPv6Address(bytes) else { return nil }
            self.init(address.debugDescription)
        }
    }
}

func countryFlag(_ code: String?) -> String? {
    guard let code else { return nil }
    let scalars = code.uppercased().unicodeScalars
    guard scalars.count == 2, scalars.allSatisfy({ (65...90).contains($0.value) }) else { return nil }
    return String(String.UnicodeScalarView(scalars.compactMap { UnicodeScalar($0.value + 127397) }))
}

struct Exit: Decodable, Equatable {
    private let ip: String
    private let cc: String?
    var address: Address? { Address(ip) }
    var flag: String? { countryFlag(cc) }
}

struct Policy {
    static let directory = URL.applicationSupportDirectory.appending(path: "TunnelWatch", directoryHint: .isDirectory)
    static let file = directory.appending(path: "expectations.json")

    enum Field: String, CaseIterable {
        case egress = "expectedEgress", serviceEgress = "expectedServiceEgress"
        case dns = "expectedDNS", local = "expectedLocal"

        var keyPath: WritableKeyPath<Policy, Set<Address>?> {
            switch self {
            case .egress: \.egress
            case .serviceEgress: \.serviceEgress
            case .dns: \.dns
            case .local: \.local
            }
        }
    }

    enum FamilyMode: String, CaseIterable {
        case dualStack, ipv4, ipv6

        func includes(_ family: Address.Family) -> Bool {
            self == .dualStack || (self == .ipv4 && family == .v4) || (self == .ipv6 && family == .v6)
        }
    }

    private(set) var entries: [Field: [String]] = [:]
    private(set) var families: [Field: FamilyMode] = [:]

    func mode(for field: Field) -> FamilyMode { families[field] ?? .dualStack }

    func compare(_ observed: Set<Address>, for field: Field) -> Verdict? {
        let mode = mode(for: field)
        let selected = observed.filter { mode.includes($0.family) }
        guard !selected.isEmpty else { return .unknown }
        return self[keyPath: field.keyPath].map {
            Verdict.compare(selected, expected: $0.filter { mode.includes($0.family) })
        }
    }

    var egress: Set<Address>? = []
    var serviceEgress: Set<Address>? = []
    var dns: Set<Address>? = []
    var local: Set<Address>? = []
    private var hostnames: [Field: Set<String>] = [:]

    var hasUnresolvedHostnames: Bool { [egress, serviceEgress, dns, local].contains(nil) }

    enum Invalid: Error { case format }

    init() {}

    init(_ data: Data) throws {
        guard let values = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw Invalid.format }
        for (key, value) in values {
            if key == "families" {
                guard let modes = value as? [String: String] else { throw Invalid.format }
                for (name, value) in modes {
                    guard let field = Field(rawValue: name), let mode = FamilyMode(rawValue: value) else { throw Invalid.format }
                    families[field] = mode
                }
                continue
            }
            guard let field = Field(rawValue: key), let strings = value as? [String] else { throw Invalid.format }
            entries[field] = strings
            var addresses: Set<Address> = []
            for string in strings {
                if let address = Address(string) {
                    addresses.insert(address)
                } else {
                    let name = string.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard Self.isHostname(name) else { throw Invalid.format }
                    hostnames[field, default: []].insert(name.hasSuffix(".") ? name : name + ".")
                }
            }
            self[keyPath: field.keyPath] = addresses
        }
    }

    static func isHostname(_ name: String) -> Bool {
        let hostnamePattern = #"^(?=.{1,254}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$"#
        return name.range(of: hostnamePattern, options: .regularExpression) != nil
    }

    mutating func resolveHostnames(using lookup: (String) -> Set<Address>) -> Bool {
        let names = Set(hostnames.values.flatMap { $0 })
        let answers = Dictionary(uniqueKeysWithValues: names.map { ($0, lookup($0)) })
        var complete = true
        for (field, hosts) in hostnames {
            let mode = mode(for: field)
            let resolved = hosts.compactMap { answers[$0]?.filter { mode.includes($0.family) } }
                .filter { !$0.isEmpty }
            guard resolved.count == hosts.count else {
                self[keyPath: field.keyPath] = nil
                complete = false
                continue
            }
            self[keyPath: field.keyPath]?.formUnion(resolved.flatMap { $0 })
        }
        return complete
    }

    private static func lookup(_ hostname: String) -> Set<Address> {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(hostname, nil, &hints, &result) == 0, let result else { return [] }
        defer { freeaddrinfo(result) }
        var addresses: Set<Address> = []
        var entry: UnsafeMutablePointer<addrinfo>? = result
        while let current = entry {
            let info = current.pointee
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(info.ai_addr, info.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0,
               let address = Address(String(decoding: host.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)) {
                addresses.insert(address)
            }
            entry = info.ai_next
        }
        return addresses
    }

    static func read() throws -> Policy {
        do {
            return try Policy(Data(contentsOf: file))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return Policy()
        }
    }

    static func save(_ entries: [Field: [String]], families: [Field: FamilyMode]) throws {
        var values: [String: Any] = Dictionary(uniqueKeysWithValues: entries.map { ($0.key.rawValue, $0.value) })
        values["families"] = Dictionary(uniqueKeysWithValues: families.map { ($0.key.rawValue, $0.value.rawValue) })
        let data = try JSONSerialization.data(withJSONObject: values, options: [.prettyPrinted, .sortedKeys])
        _ = try Policy(data)
        try writeLocalJSON(data, to: file)
    }

    static func writeLocalJSON(_ data: Data, to file: URL) throws {
        let manager = FileManager.default
        try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let staging = directory.appending(path: UUID().uuidString)
        try manager.createDirectory(at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? manager.removeItem(at: staging) }
        let candidate = staging.appending(path: file.lastPathComponent)
        try data.write(to: candidate)
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: candidate.path)
        guard rename(candidate.path, file.path) == 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
    }

    static func load() -> (Policy?, String) {
        do {
            var policy = try Policy(Data(contentsOf: file))
            let complete = policy.resolveHostnames(using: lookup)
            return (policy, complete ? "Expectations loaded" : "DDNS lookup incomplete")
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return (Policy(), "Expectations file absent")
        } catch {
            return (nil, "Expectations unreadable or invalid")
        }
    }

}

enum Verdict: Equatable {
    case unknown, unconfigured, matches, differs

    static func compare(_ observed: Set<Address>, expected: Set<Address>) -> Self {
        if observed.isEmpty { return .unknown }
        if expected.isEmpty { return .unconfigured }
        return observed.isSubset(of: expected) ? .matches : .differs
    }

    var label: String {
        switch self {
        case .unknown: "Unknown"
        case .unconfigured: "No expectation set"
        case .matches: "Matches expected"
        case .differs: "Unexpected address"
        }
    }
}

struct Change<Value: Equatable> {
    private var last: Value?
    private(set) var date: Date?

    mutating func observe(_ value: Value?, now: Date) {
        guard let value else { return }
        if let last, last != value { date = now }
        last = value
    }
}

enum ProbeHosts {
    static let claude = "claude.ai"
    static let chatGPT = "chatgpt.com"
    static let additionalClaude = ["downloads.claude.ai", "claude.com", "platform.claude.com"]
    static let dnsResults = "ip.net.coffee"
    static let dnsSuffix = "d.\(dnsResults)"
    static let stunPort: NWEndpoint.Port = 3478

    static func exit(_ family: Address.Family) -> String {
        "\(family.rawValue).ident.me"
    }
}

struct RoutingDomains: Codable {
    static let file = Policy.directory.appending(path: "routing-domains.json")
    private static let agy = ["play.googleapis.com", "aicode.googleapis.com", "daily-cloudcode-pa.googleapis.com",
                              "www.googleapis.com", "oauth2.googleapis.com", "www.gstatic.com", "lh3.googleusercontent.com",
                              "antigravity-cli-auto-updater-974169037036.us-central1.run.app"]
    private static let devin = ["server.codeium.com", "unleash.codeium.com", "windsurf-stable.codeium.com",
                                "api.devin.ai", "static.devin.ai", "app.devin.ai", "marketplace.windsurf.com",
                                "cdn.agentclientprotocol.com", "main.vscode-cdn.net"]

    let domain: [String]
    let domainSuffix: [String]

    var exactGroups: [(title: String, hosts: [String])] {
        let agy = Set(Self.agy)
        let devin = Set(Self.devin)
        return [
            ("agy", domain.filter { agy.contains($0) }.sorted()),
            ("Devin", domain.filter { devin.contains($0) }.sorted()),
            ("Exact", domain.filter { !agy.contains($0) && !devin.contains($0) }.sorted()),
        ]
    }

    static func read(from url: URL = file) throws -> Self {
        do {
            return try JSONDecoder().decode(Self.self, from: Data(contentsOf: url))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return Self(domain: ["accounts.google.com", "ssl.gstatic.com",
                                 "login.microsoftonline.com", "login.microsoft.com", "login.windows.net",
                                 "login.mso.msidentity.com", "aadcdn.msauth.net", "aadcdn.msftauth.net",
                                 "js.hcaptcha.com", "newassets.hcaptcha.com", "api.hcaptcha.com"] + agy + devin,
                        domainSuffix: [ProbeHosts.chatGPT, "openai.com", "oaistatic.com", "oaiusercontent.com",
                                       ProbeHosts.claude, "claude.com", "anthropic.com", "claudeusercontent.com",
                                       "w.hcaptcha.com"])
        }
    }

    enum CodingKeys: String, CodingKey {
        case domain
        case domainSuffix = "domain_suffix"
    }
}
