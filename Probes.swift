import Darwin
import dnssd
import Foundation
import Network
import SystemConfiguration

struct Snapshot {
    let ip: [Address.Family: Exit]
    let stun: [Address.Family: STUN.Observation]
    let resolvers: [DNSProbe.Resolver]
    let claude: Service
    let chatGPT: Service
    let additionalClaude: [String: Service]
    let system: SystemNetwork

    static func collect() async -> Self {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 4
        configuration.timeoutIntervalForResource = 4
        let session = URLSession(configuration: configuration, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        async let v4 = exit(.v4, using: session)
        async let v6 = exit(.v6, using: session)
        async let udp4 = STUN.probe(.v4)
        async let udp6 = STUN.probe(.v6)
        async let dns = DNSProbe.resolvers(using: session)
        async let claude = Service.probe(ProbeHosts.claude, using: session)
        async let chatGPT = Service.probe(ProbeHosts.chatGPT, using: session)
        async let additionalClaude = withTaskGroup(of: (String, Service).self) { group in
            for host in ProbeHosts.additionalClaude {
                group.addTask { (host, await Service.probe(host, using: session)) }
            }
            var results: [String: Service] = [:]
            for await (host, service) in group { results[host] = service }
            return results
        }
        let system = SystemNetwork()
        return await Self(
            ip: [.v4: v4, .v6: v6].compactMapValues { $0 },
            stun: [.v4: udp4, .v6: udp6],
            resolvers: dns,
            claude: claude,
            chatGPT: chatGPT,
            additionalClaude: additionalClaude,
            system: system
        )
    }

    private static func exit(_ family: Address.Family, using session: URLSession) async -> Exit? {
        let url = URL(string: "https://\(ProbeHosts.exit(family))/json")!
        guard let (data, response) = try? await session.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200,
              data.count <= 16384,
              let exit = try? JSONDecoder().decode(Exit.self, from: data),
              exit.address?.family == family else { return nil }
        return exit
    }

}

private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

struct Service {
    let status: Int?
    let trace: Trace?
    var egress: Address? { trace?.address }
    var flag: String? { trace?.flag }

    struct Trace {
        let address: Address
        let flag: String?
    }

    static func probe(_ host: String, using session: URLSession) async -> Self {
        async let status = status(host, using: session)
        async let trace = fetchTrace(host, using: session)
        return await Self(status: status, trace: trace)
    }

    private static func status(_ host: String, using session: URLSession) async -> Int? {
        var request = URLRequest(url: URL(string: "https://\(host)/")!)
        request.httpMethod = "HEAD"
        guard let (_, response) = try? await session.data(for: request) else { return nil }
        return (response as? HTTPURLResponse)?.statusCode
    }

    private static func fetchTrace(_ host: String, using session: URLSession) async -> Trace? {
        let url = URL(string: "https://\(host)/cdn-cgi/trace")!
        guard let (data, response) = try? await session.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200, data.count <= 4096,
              let body = String(data: data, encoding: .utf8) else { return nil }
        return parseTrace(body, host: host)
    }

    static func parseTrace(_ body: String, host: String) -> Trace? {
        let lines = body.split(whereSeparator: \.isNewline)
        guard lines.contains("h=\(host)"),
              let ip = lines.first(where: { $0.hasPrefix("ip=") }),
              let address = Address(String(ip.dropFirst(3))) else { return nil }
        let code = lines.first(where: { $0.hasPrefix("loc=") }).map { String($0.dropFirst(4)) }
        return Trace(address: address, flag: code == "XX" || code == "T1" ? nil : countryFlag(code))
    }
}

enum DNSProbe {
    struct Resolver {
        let address: Address
        let flag: String?
    }

    private struct Location: Decodable {
        let country_code: String?
    }

    static func parseFlag(_ data: Data) -> String? {
        let code = (try? JSONDecoder().decode(Location.self, from: data))?.country_code?.uppercased()
        guard let code, code != "XX" else { return nil }
        return countryFlag(code)
    }

    private static func flag(for address: Address, using session: URLSession) async -> String? {
        let url = URL(string: "https://\(ProbeHosts.dnsResults)/api/geoip/\(address.text)")!
        let request = URLRequest(url: url, timeoutInterval: 1.3)
        guard let (data, response) = try? await session.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200, data.count <= 16_384 else { return nil }
        return parseFlag(data)
    }

    private struct Result: Decodable {
        let token: String
        let dns_servers: [String]
    }

    static func resolvers(using session: URLSession) async -> [Resolver] {
        let token = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(20).lowercased()
        async let a: Void = sendQuery("\(token)-1.\(ProbeHosts.dnsSuffix).", type: kDNSServiceType_A)
        async let aaaa: Void = sendQuery("\(token)-2.\(ProbeHosts.dnsSuffix).", type: kDNSServiceType_AAAA)
        _ = await (a, aaaa)

        let url = URL(string: "https://\(ProbeHosts.dnsResults)/api/dns/result/\(token)")!
        var request = URLRequest(url: url, timeoutInterval: 1.3)
        request.setValue("TunnelWatch/1.0", forHTTPHeaderField: "User-Agent")
        for attempt in 0..<2 {
            if attempt > 0 { try? await Task.sleep(for: .milliseconds(300)) }
            guard let (data, response) = try? await session.data(for: request),
                  (response as? HTTPURLResponse)?.statusCode == 200,
                  data.count <= 16_384,
                  let result = try? JSONDecoder().decode(Result.self, from: data), result.token == token else { continue }
            let addresses = Set(result.dns_servers.compactMap(Address.init))
            guard !addresses.isEmpty else { continue }
            let ordered = addresses.sorted { $0.text < $1.text }
            return await withTaskGroup(of: Resolver.self) { group in
                for address in ordered.prefix(8) {
                    group.addTask { Resolver(address: address, flag: await flag(for: address, using: session)) }
                }
                var resolvers = ordered.dropFirst(8).map { Resolver(address: $0, flag: nil) }
                for await resolver in group { resolvers.append(resolver) }
                return resolvers.sorted { $0.address.text < $1.address.text }
            }
        }
        return []
    }

    private static func sendQuery(_ name: String, type: Int) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            DispatchQueue.global(qos: .utility).async {
                defer { continuation.resume() }
                var service: DNSServiceRef?
                let error = DNSServiceQueryRecord(&service, 0, 0, name, UInt16(type), UInt16(kDNSServiceClass_IN),
                                                  { _, _, _, _, _, _, _, _, _, _, _ in }, nil)
                guard error == kDNSServiceErr_NoError, let service else { return }
                defer { DNSServiceRefDeallocate(service) }
                var descriptor = pollfd(fd: DNSServiceRefSockFD(service), events: Int16(POLLIN), revents: 0)
                if poll(&descriptor, 1, 1200) > 0, descriptor.revents & Int16(POLLIN) != 0 {
                    _ = DNSServiceProcessResult(service)
                }
            }
        }
    }
}

struct SystemNetwork {
    struct Route: Equatable {
        let interface: String
        let gateway: String?
    }

    let routes: [Address.Family: Route]
    let profiles: [String]

    init() {
        let store = SCDynamicStoreCreate(nil, "TunnelWatch" as CFString, nil, nil)
        routes = Dictionary(uniqueKeysWithValues: Address.Family.allCases.compactMap { family in
            let key = "State:/Network/Global/\(family.title)" as CFString
            guard let fields = SCDynamicStoreCopyValue(store, key) as? [String: Any],
                  let interface = fields["PrimaryInterface"] as? String else { return nil }
            return (family, Route(interface: interface, gateway: fields["Router"] as? String))
        })

        guard let preferences = SCPreferencesCreate(nil, "TunnelWatch" as CFString, nil),
              let location = SCNetworkSetCopyCurrent(preferences),
              let services = SCNetworkSetCopyServices(location) as? [SCNetworkService] else {
            profiles = []
            return
        }
        profiles = services.compactMap { service in
            guard SCNetworkServiceGetEnabled(service), let interface = SCNetworkServiceGetInterface(service),
                  let type = SCNetworkInterfaceGetInterfaceType(interface) as String?,
                  isVPN(interface, type: type),
                  let id = SCNetworkServiceGetServiceID(service),
                  let connection = SCNetworkConnectionCreateWithServiceID(nil, id, nil, nil),
                  SCNetworkConnectionGetStatus(connection) == .connected else { return nil }
            return SCNetworkServiceGetName(service) as String?
        }.sorted()
    }
}

private func isVPN(_ interface: SCNetworkInterface, type: String) -> Bool {
    if type == "IPSec" || type == "VPN" { return true }
    guard type == "PPP", let layer = SCNetworkInterfaceGetInterface(interface),
          let underlying = SCNetworkInterfaceGetInterfaceType(layer) as String? else { return false }
    return underlying == "L2TP" || underlying == "PPTP"
}

struct STUN {
    struct Observation {
        var mapped: Address?
        var source: Address?
    }

    private static let cookie: [UInt8] = [0x21, 0x12, 0xa4, 0x42]

    static func probe(_ family: Address.Family) async -> Observation {
        await withCheckedContinuation { continuation in
            let operation = Binding(family: family, continuation: continuation)
            operation.start()
        }
    }

    static func mappedAddress(_ data: Data, transaction: [UInt8]) -> Address? {
        let bytes = [UInt8](data)
        guard transaction.count == 12, bytes.count >= 20, bytes[0...1].elementsEqual([0x01, 0x01]),
              bytes[4..<8].elementsEqual(cookie), bytes[8..<20].elementsEqual(transaction) else { return nil }
        func word(_ index: Int) -> Int { Int(bytes[index]) << 8 | Int(bytes[index + 1]) }
        let end = 20 + word(2)
        guard end == bytes.count, end.isMultiple(of: 4) else { return nil }
        var index = 20
        while index + 4 <= end {
            let type = word(index)
            let length = word(index + 2)
            let start = index + 4
            let next = start + ((length + 3) & ~3)
            guard next <= end else { return nil }
            if type == 0x0020, length >= 4, bytes[start] == 0 {
                let family = bytes[start + 1]
                if (family == 1 && length == 8) || (family == 2 && length == 20) {
                    let mask = cookie + transaction
                    let decoded = zip(bytes[(start + 4)..<(start + length)], mask).map { $0.0 ^ $0.1 }
                    return Address(Data(decoded), family: family == 1 ? .v4 : .v6)
                }
            }
            index = next
        }
        return nil
    }

    // Network.framework delivers callbacks and timeout on the same private queue.
    private final class Binding: @unchecked Sendable {
        let queue = DispatchQueue(label: "TunnelWatch.STUN")
        let family: Address.Family
        let connection: NWConnection
        let transaction = (0..<12).map { _ in UInt8.random(in: .min ... .max) }
        var continuation: CheckedContinuation<Observation, Never>?
        var observation = Observation()

        init(family: Address.Family, continuation: CheckedContinuation<Observation, Never>) {
            self.family = family
            self.continuation = continuation
            let parameters = NWParameters.udp
            let ip = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options
            ip?.version = family == .v4 ? .v4 : .v6
            connection = NWConnection(host: NWEndpoint.Host(ProbeHosts.exit(family)), port: ProbeHosts.stunPort, using: parameters)
        }

        func start() {
            connection.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    receive()
                    send()
                    queue.asyncAfter(deadline: .now() + .milliseconds(700)) { [weak self] in self?.send() }
                case .failed, .cancelled: finish()
                default: break
                }
            }
            queue.asyncAfter(deadline: .now() + .milliseconds(3500)) { self.finish() }
            connection.start(queue: queue)
        }

        private func send() {
            guard continuation != nil else { return }
            let request = Data([0, 1, 0, 0] + STUN.cookie + transaction)
            connection.send(content: request, completion: .contentProcessed { [weak self] error in
                self?.observeSource()
                if error != nil { self?.finish() }
            })
        }

        private func receive() {
            connection.receiveMessage { [weak self] data, _, _, error in
                guard let self, continuation != nil else { return }
                if let data, let address = STUN.mappedAddress(data, transaction: transaction), address.family == family {
                    observation.mapped = address
                    finish()
                } else if error != nil {
                    finish()
                } else {
                    receive()
                }
            }
        }

        private func finish() {
            guard let continuation else { return }
            observeSource()
            self.continuation = nil
            connection.stateUpdateHandler = nil
            connection.cancel()
            continuation.resume(returning: observation)
        }

        private func observeSource() {
            guard case let .hostPort(host, _) = connection.currentPath?.localEndpoint else { return }
            switch host {
            case let .ipv4(address): observation.source = Address(address.rawValue, family: .v4)
            case let .ipv6(address): observation.source = Address(address.rawValue, family: .v6)
            default: break
            }
        }
    }
}
