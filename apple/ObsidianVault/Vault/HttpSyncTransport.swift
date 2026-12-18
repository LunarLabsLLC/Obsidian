import Foundation

private final class RedirectRefusingDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

public final class HttpSyncTransport: SyncTransport, @unchecked Sendable {
    public static let proofHeader = "obsidian-proof"
    public static let cborMediaType = "application/cbor"
    public static let defaultTimeoutSeconds: TimeInterval = 30
    public static let defaultMaxResponseBytes = 16 * 1024 * 1024

    private let allowLoopbackHttp: Bool
    private let timeoutSeconds: TimeInterval
    private let maxResponseBytes: Int
    private let delegate = RedirectRefusingDelegate()
    private let session: URLSession

    public init(
        allowLoopbackHttp: Bool = false,
        timeoutSeconds: TimeInterval = HttpSyncTransport.defaultTimeoutSeconds,
        maxResponseBytes: Int = HttpSyncTransport.defaultMaxResponseBytes,
        protocolClasses: [AnyClass]? = nil
    ) {
        self.allowLoopbackHttp = allowLoopbackHttp
        self.timeoutSeconds = timeoutSeconds
        self.maxResponseBytes = maxResponseBytes
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = timeoutSeconds
        configuration.timeoutIntervalForResource = timeoutSeconds
        if let protocolClasses {
            configuration.protocolClasses = protocolClasses
        }
        self.session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    public func send(request: SyncRequest) throws -> SyncResponse {
        let url = try validateUrl(request.url)
        var urlRequest = URLRequest(
            url: url,
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: timeoutSeconds
        )
        urlRequest.setValue(Self.cborMediaType, forHTTPHeaderField: "Accept")
        if let proof = request.proof {
            urlRequest.setValue(proof, forHTTPHeaderField: Self.proofHeader)
        }
        if let secret = request.mailboxReadSecret {
            let token = Self.base64UrlNoPad(secret)
            urlRequest.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        switch request.method {
        case .get:
            urlRequest.httpMethod = "GET"
        case .delete:
            urlRequest.httpMethod = "DELETE"
        case .post:
            urlRequest.httpMethod = "POST"
            urlRequest.setValue(Self.cborMediaType, forHTTPHeaderField: "Content-Type")
            urlRequest.httpBody = request.body
        }

        let semaphore = DispatchSemaphore(value: 0)
        var result: Result<SyncResponse, SyncTransportError> = .failure(.Failed)
        let maxBytes = maxResponseBytes
        let task = session.dataTask(with: urlRequest) { data, response, error in
            defer { semaphore.signal() }
            if error != nil {
                result = .failure(.Failed)
                return
            }
            guard let http = response as? HTTPURLResponse else {
                result = .failure(.Failed)
                return
            }
            let status = http.statusCode
            if status < 100 || status > 599 || (300...399).contains(status) {
                result = .failure(.Failed)
                return
            }
            let body = data ?? Data()
            if body.count > maxBytes {
                result = .failure(.Failed)
                return
            }
            result = .success(SyncResponse(status: UInt16(status), body: body))
        }
        task.resume()
        semaphore.wait()
        return try result.get()
    }

    private func validateUrl(_ raw: String) throws -> URL {
        guard let components = URLComponents(string: raw),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty,
              components.user == nil,
              components.password == nil,
              components.fragment == nil,
              let url = components.url
        else {
            throw SyncTransportError.Failed
        }
        let allowed: Bool
        switch scheme {
        case "https":
            allowed = true
        case "http":
            allowed = allowLoopbackHttp && Self.isLoopbackHost(host)
        default:
            allowed = false
        }
        guard allowed else {
            throw SyncTransportError.Failed
        }
        return url
    }

    private static func isLoopbackHost(_ host: String) -> Bool {
        host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
    }

    private static func base64UrlNoPad(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
