import CryptoKit
import Foundation
import Darwin

protocol OpenConnectProcessServing {
    func start(
        request: OpenConnectStartRequest,
        password: Data
    ) async -> Result<ManagedOpenConnectStatus, OpenConnectFailure>
    func renewLease(_ request: OpenConnectLeaseRequest) async -> Bool
    func status(sessionID: String?) async -> ManagedOpenConnectStatus
    func stop(sessionID: String, reason: OpenConnectStopReason) async -> ManagedOpenConnectStatus
    func recoverOrphanedSession() async
}

actor OpenConnectProcessService: OpenConnectProcessServing {
    static let shared = OpenConnectProcessService()

    private let fileManager = FileManager.default
    private let sessionDirectory = URL(fileURLWithPath: OpenConnectCommandPolicy.sessionDirectory, isDirectory: true)
    private let leaseDuration: TimeInterval = 15
    private let authenticationWindowDuration: TimeInterval = 60
    private var session: ManagedSession?

    func start(
        request: OpenConnectStartRequest,
        password: Data
    ) async -> Result<ManagedOpenConnectStatus, OpenConnectFailure> {
        if let existing = session {
            guard !existing.isActive, existing.terminalArtifactsCleaned else {
                return .failure(.conflictingVPN)
            }
            clearFinishedSession(existing)
            session = nil
        }

        guard OpenConnectRuntimeInstaller().status().state == .valid else {
            return .failure(.prerequisite)
        }

        let validatedRequest: OpenConnectStartRequest
        var credentialData: Data
        do {
            validatedRequest = try request.validated()
            credentialData = try OpenConnectIPC.validateCredential(password)
        } catch {
            return .failure(.missingCredential)
        }

        do {
            try prepareSessionDirectory(for: validatedRequest.sessionID)
            let authenticated = try OpenConnectAuthenticatedStartRequest(authorizedRequest: validatedRequest)
            let command = try OpenConnectCommandPolicy.build(
                authenticatedRequest: authenticated,
                runtimeRoot: OpenConnectRuntimeLocation.installedRoot
            )
            try disableCoreDumps()

            let credential = SecureCredentialBuffer(credentialData)
            zeroize(&credentialData)
            var credentialTransferredToSession = false
            defer {
                if !credentialTransferredToSession {
                    credential.zeroize()
                }
            }

            let spawned = try spawn(command: command)
            var stdinOpen = true
            var shouldCleanupSpawnedProcess = true
            defer {
                if shouldCleanupSpawnedProcess {
                    cleanupSpawnedProcess(spawned, stdinOpen: stdinOpen)
                }
            }

            do {
                try writeCredential(credential, to: spawned.stdinWrite)
            } catch {
                return .failure(.missingCredential)
            }
            close(spawned.stdinWrite)
            stdinOpen = false

            let identity = try processIdentity(
                pid: spawned.pid,
                processGroupID: spawned.processGroupID
            )
            let leaseDeadline = Date().addingTimeInterval(leaseDuration)
            let managed = ManagedSession(
                request: validatedRequest,
                command: command,
                pid: spawned.pid,
                processGroupID: spawned.processGroupID,
                identity: identity,
                credential: credential,
                stdoutFD: spawned.stdoutRead,
                stderrFD: spawned.stderrRead,
                leaseDeadline: leaseDeadline
            )
            credentialTransferredToSession = true
            try writeJournal(for: managed, phase: .starting)
            session = managed

            managed.stdoutTask = readerTask(fd: spawned.stdoutRead, sessionID: managed.sessionID)
            managed.stderrTask = readerTask(fd: spawned.stderrRead, sessionID: managed.sessionID)
            managed.waitTask = processWaitTask(pid: spawned.pid, sessionID: managed.sessionID)
            managed.leaseTask = leaseExpiryTask(
                sessionID: managed.sessionID,
                generation: managed.generation,
                deadline: leaseDeadline
            )
            managed.authTimeoutTask = authenticationTimeoutTask(
                sessionID: managed.sessionID,
                generation: managed.generation
            )

            shouldCleanupSpawnedProcess = false
            return .success(managed.status)
        } catch {
            zeroize(&credentialData)
            return .failure(.prerequisite)
        }
    }

    func renewLease(_ request: OpenConnectLeaseRequest) async -> Bool {
        guard let validated = try? request.validated(),
              let session,
              session.sessionID == validated.sessionID,
              session.generation == validated.generation,
              session.isActive else {
            return false
        }
        let deadline = Date().addingTimeInterval(leaseDuration)
        session.leaseDeadline = deadline
        session.leaseTask?.cancel()
        session.leaseTask = leaseExpiryTask(
            sessionID: session.sessionID,
            generation: session.generation,
            deadline: deadline
        )
        return true
    }

    func status(sessionID: String?) async -> ManagedOpenConnectStatus {
        guard let session else {
            return ManagedOpenConnectStatus(phase: .stopped, sanitizedMessage: "No managed OpenConnect session")
        }
        guard sessionID == nil || session.sessionID == sessionID else {
            return ManagedOpenConnectStatus(phase: .stopped, sanitizedMessage: "No matching managed OpenConnect session")
        }
        if session.isActive, Date() > session.leaseDeadline {
            return await stop(sessionID: session.sessionID, reason: .leaseExpired)
        }
        return session.status
    }

    func stop(sessionID: String, reason: OpenConnectStopReason) async -> ManagedOpenConnectStatus {
        guard let session, session.sessionID == sessionID else {
            return ManagedOpenConnectStatus(phase: .stopped, sanitizedMessage: "No matching managed OpenConnect session")
        }
        if session.terminalArtifactsCleaned {
            return session.status
        }

        session.phase = .stopping
        session.diagnosticStream.authenticationWindowDidEnd()
        try? writeJournal(for: session, phase: .stopping)

        guard ManagedProcessStopPolicy.maySignal(
            journaled: session.identity,
            observed: observedIdentity(for: session)
        ) else {
            session.phase = .failed
            session.failure = .prerequisite
            session.sanitizedMessage = "Managed OpenConnect process identity mismatch"
            try? writeJournal(for: session, phase: .failed)
            return session.status
        }

        for step in ManagedProcessStopPolicy.escalationPlan(processGroupID: session.processGroupID) {
            signal(step.signal, target: step.target)
            if await waitUntilExited(pid: session.pid, seconds: step.waitSecondsAfterSignal) {
                markStopped(session, message: "Managed OpenConnect stopped")
                return session.status
            }
        }

        session.sanitizedMessage = "Managed OpenConnect stop signal sent"
        try? writeJournal(for: session, phase: .stopping)
        return session.status
    }

    func recoverOrphanedSession() async {
        // Exact crash-recovery ownership is implemented in the durable journal
        // stage. Task 8 keeps the live process under one daemon-global actor.
    }

    private func readerTask(fd: Int32, sessionID: String) -> Task<Void, Never> {
        Task.detached { [weak self] in
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            while !Task.isCancelled {
                let data = handle.readData(ofLength: 4_096)
                if data.isEmpty {
                    await self?.finishDiagnostics(sessionID: sessionID)
                    return
                }
                await self?.consumeDiagnostics(data, sessionID: sessionID)
            }
        }
    }

    private func consumeDiagnostics(_ data: Data, sessionID: String) {
        guard let session, session.sessionID == sessionID else { return }
        guard !session.terminalArtifactsCleaned else { return }
        _ = session.diagnosticStream.consume(data)
        applyDiagnosticFacts(for: session)
    }

    private func finishDiagnostics(sessionID: String) {
        guard let session, session.sessionID == sessionID else { return }
        guard !session.terminalArtifactsCleaned else { return }
        _ = session.diagnosticStream.finish()
        applyDiagnosticFacts(for: session)
    }

    private func applyDiagnosticFacts(for session: ManagedSession) {
        let facts = session.diagnosticStream.facts
        let allowsStateTransitions = session.phase == .starting || session.phase == .cstpConnected
        if allowsStateTransitions, facts.cstpConnected, session.phase == .starting {
            session.phase = .cstpConnected
            endAuthenticationWindow(for: session)
        }
        if let tunnelAddress = facts.tunnelAddress {
            session.tunnelAddress = tunnelAddress
        }
        if allowsStateTransitions, let failure = facts.failure {
            session.phase = .failed
            session.failure = failure
            endAuthenticationWindow(for: session)
        }
        session.sanitizedMessage = session.diagnosticStream.sanitizedTail
        try? writeJournal(for: session, phase: session.phase)
    }

    private func endAuthenticationWindow(for session: ManagedSession) {
        session.diagnosticStream.authenticationWindowDidEnd()
        session.authTimeoutTask?.cancel()
        session.authTimeoutTask = nil
    }

    private func processWaitTask(pid: pid_t, sessionID: String) -> Task<Void, Never> {
        Task.detached { [weak self] in
            var statusValue: Int32 = 0
            while waitpid(pid, &statusValue, 0) < 0 {
                if errno == EINTR { continue }
                break
            }
            await self?.processDidExit(statusValue: statusValue, sessionID: sessionID)
        }
    }

    private func leaseExpiryTask(
        sessionID: String,
        generation: UInt64,
        deadline: Date
    ) -> Task<Void, Never> {
        Task.detached { [weak self] in
            let seconds = max(0, deadline.timeIntervalSinceNow)
            let nanoseconds = UInt64(seconds * 1_000_000_000)
            try? await Task.sleep(nanoseconds: nanoseconds)
            guard !Task.isCancelled else { return }
            await self?.expireLease(sessionID: sessionID, generation: generation, deadline: deadline)
        }
    }

    private func authenticationTimeoutTask(
        sessionID: String,
        generation: UInt64
    ) -> Task<Void, Never> {
        let timeout = authenticationWindowDuration
        return Task.detached { [weak self] in
            let nanoseconds = UInt64(timeout * 1_000_000_000)
            try? await Task.sleep(nanoseconds: nanoseconds)
            guard !Task.isCancelled else { return }
            await self?.authenticationTimedOut(sessionID: sessionID, generation: generation)
        }
    }

    private func expireLease(sessionID: String, generation: UInt64, deadline: Date) async {
        guard let session,
              session.sessionID == sessionID,
              session.generation == generation,
              session.isActive,
              session.leaseDeadline <= deadline || Date() >= session.leaseDeadline else {
            return
        }
        _ = await stop(sessionID: sessionID, reason: .leaseExpired)
    }

    private func authenticationTimedOut(sessionID: String, generation: UInt64) {
        guard let session,
              session.sessionID == sessionID,
              session.generation == generation,
              session.isActive,
              !session.diagnosticStream.facts.cstpConnected else {
            return
        }
        session.diagnosticStream.authenticationWindowDidEnd()
        session.authTimeoutTask = nil
        session.sanitizedMessage = session.diagnosticStream.sanitizedTail
    }

    private func processDidExit(statusValue: Int32, sessionID: String) {
        guard let session, session.sessionID == sessionID else { return }
        if session.terminalArtifactsCleaned {
            return
        }
        _ = session.diagnosticStream.finish()
        applyDiagnosticFacts(for: session)
        endAuthenticationWindow(for: session)
        if session.phase == .stopping {
            markStopped(session, message: "Managed OpenConnect stopped")
        } else if session.phase == .cstpConnected && statusValue == 0 {
            markStopped(session, message: "Managed OpenConnect exited")
        } else {
            markFailedAfterExit(
                session,
                failure: session.failure ?? .transientNetwork,
                message: session.diagnosticStream.sanitizedTail
            )
        }
    }

    private func markStopped(_ session: ManagedSession, message: String) {
        session.phase = .stopped
        session.sanitizedMessage = message
        session.failure = nil
        session.terminalArtifactsCleaned = true
        cancelSessionTasks(session)
        session.credential.zeroize()
        try? removeJournal(for: session.sessionID)
    }

    private func markFailedAfterExit(
        _ session: ManagedSession,
        failure: OpenConnectFailure,
        message: String?
    ) {
        session.phase = .failed
        session.failure = failure
        session.sanitizedMessage = message
        session.terminalArtifactsCleaned = true
        cancelSessionTasks(session)
        session.credential.zeroize()
        try? removeJournal(for: session.sessionID)
    }

    private func clearFinishedSession(_ session: ManagedSession) {
        cancelSessionTasks(session)
        session.credential.zeroize()
        try? removeJournal(for: session.sessionID)
    }

    private func cancelSessionTasks(_ session: ManagedSession) {
        session.stdoutTask?.cancel()
        session.stderrTask?.cancel()
        session.leaseTask?.cancel()
        session.authTimeoutTask?.cancel()
    }

    private func prepareSessionDirectory(for sessionID: String) throws {
        try ensureOwnedDirectory(sessionDirectory)
        let perSessionDirectory = URL(
            fileURLWithPath: OpenConnectCommandPolicy.sessionDirectoryPath(for: sessionID),
            isDirectory: true
        )
        try ensureOwnedDirectory(perSessionDirectory)
    }

    private func ensureOwnedDirectory(_ directory: URL) throws {
        var info = stat()
        if lstat(directory.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFDIR else {
                throw OpenConnectProcessServiceError.invalidSessionDirectory
            }
        } else {
            try fileManager.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [
                    .posixPermissions: 0o700,
                    .ownerAccountID: 0,
                    .groupOwnerAccountID: 0
                ]
            )
        }
        guard chmod(directory.path, 0o700) == 0,
              chown(directory.path, 0, 0) == 0 else {
            throw OpenConnectProcessServiceError.invalidSessionDirectory
        }
    }

    private func disableCoreDumps() throws {
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        guard setrlimit(RLIMIT_CORE, &limit) == 0 else {
            throw OpenConnectProcessServiceError.spawnFailed(errno)
        }
    }

    private func spawn(command: OpenConnectCommand) throws -> SpawnedProcess {
        var stdinPipe = [Int32](repeating: -1, count: 2)
        var stdoutPipe = [Int32](repeating: -1, count: 2)
        var stderrPipe = [Int32](repeating: -1, count: 2)
        var pipesTransferred = false
        defer {
            if !pipesTransferred {
                closePipe(&stdinPipe)
                closePipe(&stdoutPipe)
                closePipe(&stderrPipe)
            }
        }

        guard pipe(&stdinPipe) == 0,
              pipe(&stdoutPipe) == 0,
              pipe(&stderrPipe) == 0 else {
            throw OpenConnectProcessServiceError.spawnFailed(errno)
        }
        try markCloseOnExec(stdinPipe + stdoutPipe + stderrPipe)

        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else {
            throw OpenConnectProcessServiceError.spawnFailed(errno)
        }
        guard posix_spawnattr_init(&attributes) == 0 else {
            posix_spawn_file_actions_destroy(&actions)
            throw OpenConnectProcessServiceError.spawnFailed(errno)
        }
        defer {
            posix_spawn_file_actions_destroy(&actions)
            posix_spawnattr_destroy(&attributes)
        }

        guard posix_spawn_file_actions_adddup2(&actions, stdinPipe[0], STDIN_FILENO) == 0,
              posix_spawn_file_actions_adddup2(&actions, stdoutPipe[1], STDOUT_FILENO) == 0,
              posix_spawn_file_actions_adddup2(&actions, stderrPipe[1], STDERR_FILENO) == 0,
              posix_spawn_file_actions_addclose(&actions, stdinPipe[1]) == 0,
              posix_spawn_file_actions_addclose(&actions, stdoutPipe[0]) == 0,
              posix_spawn_file_actions_addclose(&actions, stderrPipe[0]) == 0 else {
            throw OpenConnectProcessServiceError.spawnFailed(errno)
        }
        let chdirResult = command.workingDirectory.path.withCString { path in
            posix_spawn_file_actions_addchdir_np(&actions, path)
        }
        guard chdirResult == 0 else {
            throw OpenConnectProcessServiceError.spawnFailed(chdirResult)
        }
        guard posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP)) == 0,
              posix_spawnattr_setpgroup(&attributes, 0) == 0 else {
            throw OpenConnectProcessServiceError.spawnFailed(errno)
        }

        let argvStrings = [command.executable.path] + command.arguments
        let envStrings = command.environment
            .map { "\($0.key)=\($0.value)" }
            .sorted()
        var pid: pid_t = 0
        let result = try withCStringArray(argvStrings) { argv in
            try withCStringArray(envStrings) { envp in
                command.executable.path.withCString { executable in
                    posix_spawn(&pid, executable, &actions, &attributes, argv, envp)
                }
            }
        }

        closeFD(&stdinPipe[0])
        closeFD(&stdoutPipe[1])
        closeFD(&stderrPipe[1])

        guard result == 0, pid > 0 else {
            throw OpenConnectProcessServiceError.spawnFailed(result)
        }
        let processGroupID = getpgid(pid)
        guard processGroupID > 0 else {
            _ = kill(pid, SIGKILL)
            throw OpenConnectProcessServiceError.spawnFailed(errno)
        }
        let spawned = SpawnedProcess(
            pid: pid,
            processGroupID: processGroupID,
            stdinWrite: stdinPipe[1],
            stdoutRead: stdoutPipe[0],
            stderrRead: stderrPipe[0]
        )
        stdinPipe[1] = -1
        stdoutPipe[0] = -1
        stderrPipe[0] = -1
        pipesTransferred = true
        return spawned
    }

    private func closePipe(_ fds: inout [Int32]) {
        for index in fds.indices {
            closeFD(&fds[index])
        }
    }

    private func closeFD(_ fd: inout Int32) {
        if fd >= 0 {
            close(fd)
            fd = -1
        }
    }

    private func markCloseOnExec(_ fds: [Int32]) throws {
        for fd in fds where fd >= 0 {
            let flags = fcntl(fd, F_GETFD)
            guard flags >= 0,
                  fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0 else {
                throw OpenConnectProcessServiceError.spawnFailed(errno)
            }
        }
    }

    private func cleanupSpawnedProcess(_ spawned: SpawnedProcess, stdinOpen: Bool) {
        if stdinOpen {
            close(spawned.stdinWrite)
        }
        close(spawned.stdoutRead)
        close(spawned.stderrRead)
        if spawned.processGroupID > 0 {
            _ = kill(-spawned.processGroupID, SIGKILL)
        } else if spawned.pid > 0 {
            _ = kill(spawned.pid, SIGKILL)
        }
        reapBestEffort(pid: spawned.pid)
    }

    private func writeCredential(_ credential: SecureCredentialBuffer, to fd: Int32) throws {
        var data = credential.snapshot()
        data.append(0x0A)
        defer { zeroize(&data) }
        try data.withUnsafeBytes { buffer in
            guard let baseAddress = buffer.bindMemory(to: UInt8.self).baseAddress else { return }
            var cursor = baseAddress
            var remaining = data.count
            while remaining > 0 {
                let written = write(fd, cursor, remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw OpenConnectProcessServiceError.writeFailed(errno)
                }
                if written == 0 {
                    throw OpenConnectProcessServiceError.writeFailed(EPIPE)
                }
                cursor = cursor.advanced(by: written)
                remaining -= written
            }
        }
    }

    private func processIdentity(
        pid: pid_t,
        processGroupID: pid_t
    ) throws -> ManagedOpenConnectProcessIdentity {
        let observed = try observedProcessIdentity(pid: pid)
        guard observed.processGroupID == processGroupID else {
            throw OpenConnectProcessServiceError.invalidExecutable
        }
        return ManagedOpenConnectProcessIdentity(
            pid: pid,
            processGroupID: processGroupID,
            startTimeMicroseconds: observed.startTimeMicroseconds,
            executableDevice: observed.executableDevice,
            executableInode: observed.executableInode,
            executableSHA256: observed.executableSHA256
        )
    }

    private func observedIdentity(for session: ManagedSession) -> ObservedOpenConnectProcessIdentity? {
        guard let observed = try? observedProcessIdentity(pid: session.pid),
              observed.processGroupID == session.processGroupID else {
            return nil
        }
        return observed
    }

    private func observedProcessIdentity(pid: pid_t) throws -> ObservedOpenConnectProcessIdentity {
        guard kill(pid, 0) == 0 else {
            throw OpenConnectProcessServiceError.invalidExecutable
        }
        let processGroupID = getpgid(pid)
        guard processGroupID > 0 else {
            throw OpenConnectProcessServiceError.invalidExecutable
        }
        let executablePath = try processExecutablePath(pid: pid)
        let metadata = try executableMetadata(URL(fileURLWithPath: executablePath, isDirectory: false))
        return ObservedOpenConnectProcessIdentity(
            pid: pid,
            processGroupID: processGroupID,
            startTimeMicroseconds: try processStartTimeMicroseconds(pid: pid),
            executableDevice: metadata.device,
            executableInode: metadata.inode,
            executableSHA256: metadata.sha256
        )
    }

    private func processExecutablePath(pid: pid_t) throws -> String {
        var buffer = [CChar](repeating: 0, count: 4_096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else {
            throw OpenConnectProcessServiceError.invalidExecutable
        }
        return String(cString: buffer)
    }

    private func processStartTimeMicroseconds(pid: pid_t) throws -> UInt64 {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var processInfo = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        let result = mib.withUnsafeMutableBufferPointer { pointer in
            sysctl(pointer.baseAddress, u_int(pointer.count), &processInfo, &size, nil, 0)
        }
        let startTime = processInfo.kp_proc.p_starttime
        guard result == 0,
              size >= MemoryLayout<kinfo_proc>.stride,
              startTime.tv_sec > 0,
              startTime.tv_usec >= 0 else {
            throw OpenConnectProcessServiceError.invalidExecutable
        }
        return UInt64(startTime.tv_sec) * 1_000_000 + UInt64(startTime.tv_usec)
    }

    private func executableMetadata(_ url: URL) throws -> ExecutableMetadata {
        var info = stat()
        guard lstat(url.path, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG else {
            throw OpenConnectProcessServiceError.invalidExecutable
        }
        let data = try Data(contentsOf: url)
        let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return ExecutableMetadata(
            device: UInt64(info.st_dev),
            inode: UInt64(info.st_ino),
            sha256: hash
        )
    }

    private func signal(_ signal: ManagedProcessSignal, target: ManagedProcessSignalTarget) {
        switch target {
        case .processGroup(let processGroupID):
            _ = kill(-processGroupID, signal.rawValue)
        }
    }

    private func waitUntilExited(pid: pid_t, seconds: Int) async -> Bool {
        if processExited(pid: pid) { return true }
        guard seconds > 0 else { return processExited(pid: pid) }
        let deadline = Date().addingTimeInterval(TimeInterval(seconds))
        while Date() < deadline {
            try? await Task.sleep(nanoseconds: 100_000_000)
            if processExited(pid: pid) { return true }
        }
        return processExited(pid: pid)
    }

    private func processExited(pid: pid_t) -> Bool {
        kill(pid, 0) != 0 && errno == ESRCH
    }

    private func reapBestEffort(pid: pid_t) {
        var statusValue: Int32 = 0
        for _ in 0..<20 {
            let result = waitpid(pid, &statusValue, WNOHANG)
            if result == pid || result < 0 { return }
            usleep(50_000)
        }
    }

    private func writeJournal(for session: ManagedSession, phase: ManagedOpenConnectPhase) throws {
        let journal = ManagedOpenConnectProcessJournal(
            sessionID: session.sessionID,
            generation: session.generation,
            pid: session.pid,
            processGroupID: session.processGroupID,
            identity: session.identity,
            phase: phase,
            updatedAt: Date().timeIntervalSince1970
        )
        let data = try JSONEncoder().encode(journal)
        let url = journalURL(sessionID: session.sessionID)
        try data.write(to: url, options: .atomic)
        chmod(url.path, 0o600)
        chown(url.path, 0, 0)
    }

    private func removeJournal(for sessionID: String) throws {
        let url = journalURL(sessionID: sessionID)
        if fileManager.fileExists(atPath: url.path) {
            try fileManager.removeItem(at: url)
        }
    }

    private func journalURL(sessionID: String) -> URL {
        sessionDirectory.appendingPathComponent("session-\(sessionID).json")
    }

    private func zeroize(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
        }
    }

    private func withCStringArray<T>(
        _ strings: [String],
        _ body: (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) throws -> T
    ) throws -> T {
        var cStrings = strings.map { strdup($0) }
        cStrings.append(nil)
        defer {
            for pointer in cStrings where pointer != nil {
                free(pointer)
            }
        }
        return try cStrings.withUnsafeMutableBufferPointer { buffer in
            try body(buffer.baseAddress)
        }
    }
}

private final class ManagedSession {
    let sessionID: String
    let generation: UInt64 = 1
    let command: OpenConnectCommand
    let pid: pid_t
    let processGroupID: pid_t
    let identity: ManagedOpenConnectProcessIdentity
    let credential: SecureCredentialBuffer
    let stdoutFD: Int32
    let stderrFD: Int32
    var stdoutTask: Task<Void, Never>?
    var stderrTask: Task<Void, Never>?
    var waitTask: Task<Void, Never>?
    var leaseTask: Task<Void, Never>?
    var authTimeoutTask: Task<Void, Never>?
    var diagnosticStream: OpenConnectDiagnosticStream
    var phase: ManagedOpenConnectPhase = .starting
    var tunnelAddress: String?
    var sanitizedMessage: String?
    var failure: OpenConnectFailure?
    var leaseDeadline: Date
    var terminalArtifactsCleaned = false

    init(
        request: OpenConnectStartRequest,
        command: OpenConnectCommand,
        pid: pid_t,
        processGroupID: pid_t,
        identity: ManagedOpenConnectProcessIdentity,
        credential: SecureCredentialBuffer,
        stdoutFD: Int32,
        stderrFD: Int32,
        leaseDeadline: Date
    ) {
        self.sessionID = request.sessionID
        self.command = command
        self.pid = pid
        self.processGroupID = processGroupID
        self.identity = identity
        self.credential = credential
        self.stdoutFD = stdoutFD
        self.stderrFD = stderrFD
        self.leaseDeadline = leaseDeadline
        self.diagnosticStream = OpenConnectDiagnosticStream(secretOwner: credential)
    }

    var isActive: Bool {
        switch phase {
        case .starting, .cstpConnected, .stopping:
            return true
        case .stopped, .failed:
            return false
        }
    }

    var status: ManagedOpenConnectStatus {
        ManagedOpenConnectStatus(
            sessionID: sessionID,
            phase: phase,
            pid: pid,
            tunnelAddress: tunnelAddress,
            sanitizedMessage: boundedStatusMessage(sanitizedMessage ?? diagnosticStream.sanitizedTail),
            failure: phase == .failed ? (failure ?? .transientNetwork) : nil
        )
    }

    private func boundedStatusMessage(_ value: String?) -> String? {
        guard let value else { return nil }
        guard value.utf8.count > 4_096 else { return value }
        var suffix = String(value.suffix(4_096))
        while suffix.utf8.count > 4_096 {
            suffix.removeFirst()
        }
        return suffix
    }
}

private struct SpawnedProcess {
    let pid: pid_t
    let processGroupID: pid_t
    let stdinWrite: Int32
    let stdoutRead: Int32
    let stderrRead: Int32
}

private struct ExecutableMetadata {
    let device: UInt64
    let inode: UInt64
    let sha256: String
}

private struct ManagedOpenConnectProcessJournal: Codable {
    let sessionID: String
    let generation: UInt64
    let pid: Int32
    let processGroupID: Int32
    let identity: ManagedOpenConnectProcessIdentity
    let phase: ManagedOpenConnectPhase
    let updatedAt: TimeInterval
}

private enum OpenConnectProcessServiceError: Error {
    case invalidSessionDirectory
    case invalidExecutable
    case spawnFailed(Int32)
    case writeFailed(Int32)
}
