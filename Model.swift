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

    var egress: Set<Address> = []
    var serviceEgress: Set<Address> = []
    var dns: Set<Address> = []
    var local: Set<Address> = []

    enum Invalid: Error { case format }

    init() {}

    init(_ data: Data) throws {
        guard let values = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(values.keys).isSubset(of: ["expectedEgress", "expectedServiceEgress", "expectedDNS", "expectedLocal"]) else {
            throw Invalid.format
        }
        func addresses(_ key: String) throws -> Set<Address> {
            guard let value = values[key] else { return [] }
            guard let strings = value as? [String] else { throw Invalid.format }
            return try Set(strings.map { value in
                guard let address = Address(value) else { throw Invalid.format }
                return address
            })
        }
        egress = try addresses("expectedEgress")
        serviceEgress = try addresses("expectedServiceEgress")
        dns = try addresses("expectedDNS")
        local = try addresses("expectedLocal")
    }

    static func load() -> (Policy?, String) {
        do {
            let policy = try Policy(Data(contentsOf: file))
            return (policy, "Expectations loaded")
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
    static let dnsResults = "ip.net.coffee"
    static let dnsSuffix = "d.\(dnsResults)"
    static let stunPort: NWEndpoint.Port = 3478

    static func exit(_ family: Address.Family) -> String {
        "\(family.rawValue).ident.me"
    }
}

struct RoutingDomains: Decodable {
    let domain: [String]
    let domainSuffix: [String]

    enum CodingKeys: String, CodingKey {
        case domain
        case domainSuffix = "domain_suffix"
    }
}
