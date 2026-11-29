import Foundation
import WebKit

struct ICEObservation {
    var host: Set<Address> = []
    var publicAddresses: Set<Address> = []
    var maskedHost = false

    init?(_ rows: [[String]]) {
        for row in rows where row.count == 2 {
            switch row[0] {
            case "host":
                if let address = Address(row[1]) {
                    host.insert(address)
                } else if row[1].lowercased().hasSuffix(".local") {
                    maskedHost = true
                }
            case "srflx":
                if let address = Address(row[1]) { publicAddresses.insert(address) }
            default: break
            }
        }
        guard !host.isEmpty || !publicAddresses.isEmpty || maskedHost else { return nil }
    }
}
@MainActor
final class WebRTC: NSObject, WKScriptMessageHandler {
    private var continuation: CheckedContinuation<ICEObservation?, Never>?
    private var timeout: Task<Void, Never>?
    private let view: WKWebView = {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        return WKWebView(frame: CGRect(x: 0, y: 0, width: 2, height: 2), configuration: configuration)
    }()

    static func probe() async -> ICEObservation? {
        let probe = WebRTC()
        return await probe.gather()
    }

    private func gather() async -> ICEObservation? {
        await withCheckedContinuation { continuation in
            self.continuation = continuation
            view.configuration.userContentController.add(self, name: "ice")
            let html = "<!doctype html><meta charset=utf-8><script>" + Self.script + "</script>"
            view.loadHTMLString(html, baseURL: URL(string: "https://localhost/"))
            timeout = Task {
                try? await Task.sleep(for: .seconds(4))
                if !Task.isCancelled { finish(nil) }
            }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        let rows = message.body as? [[String]]
        finish(rows.flatMap(ICEObservation.init))
    }

    private func finish(_ result: ICEObservation?) {
        guard let continuation else { return }
        self.continuation = nil
        timeout?.cancel()
        timeout = nil
        view.configuration.userContentController.removeScriptMessageHandler(forName: "ice")
        view.stopLoading()
        continuation.resume(returning: result)
    }

    private static let script = """
        (async () => {
        if (typeof RTCPeerConnection !== 'function') return [];
        const peer = new RTCPeerConnection({iceServers: [{urls: [
            'stun:\(ProbeHosts.exit(.v4)):\(ProbeHosts.stunPort.rawValue)', 'stun:\(ProbeHosts.exit(.v6)):\(ProbeHosts.stunPort.rawValue)'
        ]}]});
        const candidates = [];
        let timeout;
        try {
            const done = new Promise(resolve => {
                timeout = setTimeout(resolve, 2800);
                peer.onicecandidate = ({candidate}) => {
                    if (!candidate) { resolve(); return; }
                    const fields = candidate.candidate.split(/\\s+/);
                    const address = candidate.address || fields[4];
                    const type = candidate.type || fields[7];
                    if (address && (type === 'host' || type === 'srflx')) {
                        candidates.push([type, address]);
                    }
                };
            });
            peer.createDataChannel('probe');
            await peer.setLocalDescription(await peer.createOffer());
            await done;
            return candidates;
        } catch {
            return candidates;
        } finally {
            clearTimeout(timeout);
            peer.close();
        }
        })().then(rows => window.webkit.messageHandlers.ice.postMessage(rows),
                  () => window.webkit.messageHandlers.ice.postMessage([]));
        """
}
