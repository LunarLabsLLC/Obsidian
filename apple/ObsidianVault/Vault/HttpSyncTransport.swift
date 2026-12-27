import Foundation

private class RedirectRefusingDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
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

private final class BoundedSyncResponseDelegate: RedirectRefusingDelegate, URLSessionDataDelegate, @unchecked Sendable {
    private let maxBytes: Int
    private let semaphore = DispatchSemaphore(value: 0)
    private var body: Data? = Data()
    private var result: Result<SyncResponse, SyncTransportError> = .failure(.Failed)

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
    }

    func waitForResponse() throws -> SyncResponse {
        semaphore.wait()
        return try result.get()
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard let receivedBytes = body?.count else {
            return
        }
        guard receivedBytes <= maxBytes, data.count <= maxBytes - receivedBytes else {
            body = nil
            dataTask.cancel()
            return
        }
        body?.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        defer {
            self.body = nil
            semaphore.signal()
        }
        guard error == nil,
              let http = task.response as? HTTPURLResponse,
              let body, body.count <= maxBytes
        else {
            return
        }
        let status = http.statusCode
        guard (100...599).contains(status), !(300...399).contains(status) else {
            return
        }
        result = .success(SyncResponse(status: UInt16(status), body: body))
    }
}

public final class HttpSyncTransport: SyncTransport, @unchecked Sendable {
    public static let proofHeader = "obsidian-proof"
    public static let ticketHeader = "obsidian-ticket"
    public static let cborMediaType = "application/cbor"
    public static let jsonMediaType = "application/json"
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
        let mediaType = request.json ? Self.jsonMediaType : Self.cborMediaType
        urlRequest.setValue(mediaType, forHTTPHeaderField: "Accept")
        if let proof = request.proof {
            urlRequest.setValue(proof, forHTTPHeaderField: Self.proofHeader)
        }
        if let secret = request.mailboxReadSecret {
            let token = Self.base64UrlNoPad(secret)
            urlRequest.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let ticket = request.ticket {
            urlRequest.setValue(Self.base64UrlNoPad(ticket), forHTTPHeaderField: Self.ticketHeader)
        }
        switch request.method {
        case .get:
            urlRequest.httpMethod = "GET"
        case .delete:
            urlRequest.httpMethod = "DELETE"
        case .post, .put:
            urlRequest.httpMethod = request.method == .put ? "PUT" : "POST"
            urlRequest.setValue(mediaType, forHTTPHeaderField: "Content-Type")
            urlRequest.httpBody = request.body
        }

        let responseDelegate = BoundedSyncResponseDelegate(maxBytes: maxResponseBytes)
        let task = session.dataTask(with: urlRequest)
        task.delegate = responseDelegate
        task.resume()
        return try responseDelegate.waitForResponse()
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
