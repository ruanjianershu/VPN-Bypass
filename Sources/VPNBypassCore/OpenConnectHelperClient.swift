import Foundation

protocol OpenConnectHelperServing: Sendable {
    func ensureRuntimeReady() async throws
    func start(request: OpenConnectStartRequest, password: Data) async throws -> ManagedOpenConnectStatus
    func renewLease(_ request: OpenConnectLeaseRequest) async throws
    func status(sessionID: String?) async throws -> ManagedOpenConnectStatus
    func stop(sessionID: String, reason: OpenConnectStopReason) async throws -> ManagedOpenConnectStatus
}

protocol OpenConnectHelperTransport: Sendable {
    func registerInvalidationHandler(
        _ handler: @escaping @Sendable () -> Void
    ) -> OpenConnectHelperInvalidationRegistration
    func invalidate()
    func installBundledOpenConnectRuntime(withReply reply: @escaping @Sendable (Bool, String?) -> Void)
    func getOpenConnectRuntimeStatus(withReply reply: @escaping @Sendable (Data?, String?) -> Void)
    func startOpenConnect(
        requestData: Data,
        passwordData: Data,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    )
    func renewOpenConnectLease(
        requestData: Data,
        withReply reply: @escaping @Sendable (Bool, String?) -> Void
    )
    func getOpenConnectStatus(
        requestData: Data?,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    )
    func stopOpenConnect(
        requestData: Data,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    )
}

struct OpenConnectHelperInvalidationRegistration: Sendable {
    private let cancelHandler: @Sendable () -> Void

    init(_ cancelHandler: @escaping @Sendable () -> Void) {
        self.cancelHandler = cancelHandler
    }

    func cancel() {
        cancelHandler()
    }
}

final class OpenConnectHelperClient: OpenConnectHelperServing, @unchecked Sendable {
    private let transport: OpenConnectHelperTransport
    private let timeout: TimeInterval

    init(
        transport: OpenConnectHelperTransport = OpenConnectXPCTransport(),
        timeout: TimeInterval = 10
    ) {
        self.transport = transport
        self.timeout = timeout
    }

    func ensureRuntimeReady() async throws {
        let initial = try await runtimeStatus()
        guard initial.state != .valid else { return }

        let installed: Bool = try await performRPC { [transport] completion in
            transport.installBundledOpenConnectRuntime { success, error in
                guard error == nil, success else {
                    completion(.failure(OpenConnectFailure.prerequisite))
                    return
                }
                completion(.success(true))
            }
        }
        guard installed else { throw OpenConnectFailure.prerequisite }

        let current = try await runtimeStatus()
        guard current.state == .valid else { throw OpenConnectFailure.prerequisite }
    }

    func start(request: OpenConnectStartRequest, password: Data) async throws -> ManagedOpenConnectStatus {
        let requestData: Data
        let passwordData: Data
        do {
            requestData = try request.encoded()
            passwordData = try OpenConnectIPC.validateCredential(password)
        } catch {
            throw openConnectFailure(for: error)
        }

        return try await performStatusRPC { [transport] completion in
            transport.startOpenConnect(
                requestData: requestData,
                passwordData: passwordData
            ) { data, error in
                completion(Self.decodeStatus(data: data, error: error))
            }
        }
    }

    func renewLease(_ request: OpenConnectLeaseRequest) async throws {
        let requestData: Data
        do {
            requestData = try request.encoded()
        } catch {
            throw openConnectFailure(for: error)
        }

        let _: Bool = try await performRPC { [transport] completion in
            transport.renewOpenConnectLease(requestData: requestData) { success, error in
                guard error == nil, success else {
                    completion(.failure(OpenConnectFailure.prerequisite))
                    return
                }
                completion(.success(true))
            }
        }
    }

    func status(sessionID: String? = nil) async throws -> ManagedOpenConnectStatus {
        let requestData: Data?
        do {
            requestData = try sessionID.map { try OpenConnectStatusRequest(sessionID: $0).encoded() }
        } catch {
            throw openConnectFailure(for: error)
        }

        return try await performStatusRPC { [transport] completion in
            transport.getOpenConnectStatus(requestData: requestData) { data, error in
                completion(Self.decodeStatus(data: data, error: error))
            }
        }
    }

    func stop(sessionID: String, reason: OpenConnectStopReason) async throws -> ManagedOpenConnectStatus {
        let requestData: Data
        do {
            requestData = try OpenConnectStopRequest(sessionID: sessionID, reason: reason).encoded()
        } catch {
            throw openConnectFailure(for: error)
        }

        return try await performStatusRPC { [transport] completion in
            transport.stopOpenConnect(requestData: requestData) { data, error in
                completion(Self.decodeStatus(data: data, error: error))
            }
        }
    }

    private func runtimeStatus() async throws -> OpenConnectRuntimeStatus {
        try await performRPC { [transport] completion in
            transport.getOpenConnectRuntimeStatus { data, error in
                guard error == nil,
                      let data,
                      data.count <= OpenConnectRuntimeStatus.maxEncodedBytes,
                      let status = try? JSONDecoder().decode(OpenConnectRuntimeStatus.self, from: data) else {
                    completion(.failure(OpenConnectFailure.prerequisite))
                    return
                }
                completion(.success(status))
            }
        }
    }

    private func performStatusRPC(
        _ operation: @escaping @Sendable (@escaping @Sendable (Result<ManagedOpenConnectStatus, Error>) -> Void) -> Void
    ) async throws -> ManagedOpenConnectStatus {
        try await performRPC(operation)
    }

    private func performRPC<T: Sendable>(
        _ operation: @escaping @Sendable (@escaping @Sendable (Result<T, Error>) -> Void) -> Void
    ) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            let gate = OpenConnectHelperReplyGate(continuation: continuation)
            let workItem = DispatchWorkItem { [transport] in
                transport.invalidate()
                gate.complete(.failure(OpenConnectFailure.prerequisite))
            }
            let invalidationRegistration = transport.registerInvalidationHandler {
                workItem.cancel()
                gate.complete(.failure(OpenConnectFailure.prerequisite))
            }

            DispatchQueue.global().asyncAfter(
                deadline: .now() + max(timeout, 0),
                execute: workItem
            )

            operation { result in
                invalidationRegistration.cancel()
                workItem.cancel()
                gate.complete(result)
            }
        }
    }

    private static func decodeStatus(
        data: Data?,
        error: String?
    ) -> Result<ManagedOpenConnectStatus, Error> {
        guard error == nil,
              let data,
              let status = try? ManagedOpenConnectStatus.decode(data) else {
            return .failure(OpenConnectFailure.prerequisite)
        }
        return .success(status)
    }

    private func openConnectFailure(for error: Error) -> OpenConnectFailure {
        if let failure = error as? OpenConnectFailure {
            return failure
        }
        if let ipcError = error as? OpenConnectIPCError,
           ipcError == .invalidCredential {
            return .missingCredential
        }
        return .prerequisite
    }
}

private final class OpenConnectHelperReplyGate<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?

    init(continuation: CheckedContinuation<T, Error>) {
        self.continuation = continuation
    }

    func complete(_ result: Result<T, Error>) {
        lock.lock()
        let continuation = continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }
}

final class OpenConnectXPCTransport: OpenConnectHelperTransport, @unchecked Sendable {
    private let machServiceName: String
    private let lock = NSLock()
    private let invalidationLock = NSLock()
    private var connection: NSXPCConnection?
    private var invalidationHandlers: [UUID: @Sendable () -> Void] = [:]

    init(machServiceName: String = kHelperToolMachServiceName) {
        self.machServiceName = machServiceName
    }

    deinit {
        invalidate()
    }

    func registerInvalidationHandler(
        _ handler: @escaping @Sendable () -> Void
    ) -> OpenConnectHelperInvalidationRegistration {
        let token = UUID()
        invalidationLock.lock()
        invalidationHandlers[token] = handler
        invalidationLock.unlock()

        return OpenConnectHelperInvalidationRegistration { [weak self] in
            self?.removeInvalidationHandler(token)
        }
    }

    func invalidate() {
        lock.lock()
        let current = connection
        connection = nil
        lock.unlock()
        current?.invalidate()
        notifyInvalidationHandlers()
    }

    func installBundledOpenConnectRuntime(withReply reply: @escaping @Sendable (Bool, String?) -> Void) {
        guard let helper = helperProxy(boolReply: reply) else { return }
        helper.installBundledOpenConnectRuntime { success, error in
            reply(success, error)
        }
    }

    func getOpenConnectRuntimeStatus(withReply reply: @escaping @Sendable (Data?, String?) -> Void) {
        guard let helper = helperProxy(dataReply: reply) else { return }
        helper.getOpenConnectRuntimeStatus { data, error in
            reply(data, error)
        }
    }

    func startOpenConnect(
        requestData: Data,
        passwordData: Data,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        guard let helper = helperProxy(dataReply: reply) else { return }
        helper.startOpenConnect(
            requestData: requestData,
            passwordData: passwordData
        ) { data, error in
            reply(data, error)
        }
    }

    func renewOpenConnectLease(
        requestData: Data,
        withReply reply: @escaping @Sendable (Bool, String?) -> Void
    ) {
        guard let helper = helperProxy(boolReply: reply) else { return }
        helper.renewOpenConnectLease(requestData: requestData) { success, error in
            reply(success, error)
        }
    }

    func getOpenConnectStatus(
        requestData: Data?,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        guard let helper = helperProxy(dataReply: reply) else { return }
        helper.getOpenConnectStatus(requestData: requestData) { data, error in
            reply(data, error)
        }
    }

    func stopOpenConnect(
        requestData: Data,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        guard let helper = helperProxy(dataReply: reply) else { return }
        helper.stopOpenConnect(requestData: requestData) { data, error in
            reply(data, error)
        }
    }

    private func helperProxy(
        dataReply: @escaping @Sendable (Data?, String?) -> Void
    ) -> HelperProtocol? {
        helperProxy { error in
            dataReply(nil, error)
        }
    }

    private func helperProxy(
        boolReply: @escaping @Sendable (Bool, String?) -> Void
    ) -> HelperProtocol? {
        helperProxy { error in
            boolReply(false, error)
        }
    }

    private func helperProxy(
        errorReply: @escaping @Sendable (String?) -> Void
    ) -> HelperProtocol? {
        let connection = getOrCreateConnection()
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ [weak self] _ in
            self?.invalidate()
            errorReply("Helper connection failed")
        }) as? HelperProtocol else {
            errorReply("Helper connection failed")
            return nil
        }
        return proxy
    }

    private func getOrCreateConnection() -> NSXPCConnection {
        lock.lock()
        if let connection {
            lock.unlock()
            return connection
        }

        let connection = NSXPCConnection(machServiceName: machServiceName, options: .privileged)
        connection.remoteObjectInterface = HelperProtocolXPCInterface.makeInterface()
        connection.invalidationHandler = { [weak self, weak connection] in
            guard let connection else { return }
            self?.connectionDidClose(connection)
        }
        connection.interruptionHandler = { [weak self, weak connection] in
            guard let connection else { return }
            self?.connectionDidClose(connection)
        }
        connection.resume()
        self.connection = connection
        lock.unlock()
        return connection
    }

    private func connectionDidClose(_ candidate: NSXPCConnection) {
        clearConnection(candidate)
        notifyInvalidationHandlers()
    }

    private func clearConnection(_ candidate: NSXPCConnection) {
        lock.lock()
        if connection === candidate {
            connection = nil
        }
        lock.unlock()
    }

    private func removeInvalidationHandler(_ token: UUID) {
        invalidationLock.lock()
        invalidationHandlers.removeValue(forKey: token)
        invalidationLock.unlock()
    }

    private func notifyInvalidationHandlers() {
        invalidationLock.lock()
        let handlers = Array(invalidationHandlers.values)
        invalidationHandlers.removeAll()
        invalidationLock.unlock()

        handlers.forEach { $0() }
    }
}
