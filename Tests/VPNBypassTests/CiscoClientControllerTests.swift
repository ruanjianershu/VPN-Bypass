import Foundation
import XCTest
@testable import VPNBypassCore

final class CiscoClientControllerTests: XCTestCase {
    func testAllowedExecutablePathsAreExactlyCiscoVPNCLIs() {
        XCTAssertEqual(CiscoClientController.allowedExecutablePaths, [
            "/opt/cisco/secureclient/bin/vpn",
            "/opt/cisco/anyconnect/bin/vpn"
        ])
    }

    func testParserUsesLastRecognizedStateAfterLeadingUnknown() {
        let output = """
        >> state: Unknown
        >> state: Connected
        """

        XCTAssertEqual(CiscoStateParser.parse(output), .connected)
    }

    func testConnectedCiscoRunsOnlyFixedDisconnectCommand() async {
        let runner = FakeCiscoCommandRunner(states: [.connected, .disconnected])
        let controller = CiscoClientController(runner: runner, pollInterval: 0.001)

        let disconnected = await controller.disconnectAndWait(timeout: 1)
        XCTAssertTrue(disconnected)
        XCTAssertEqual(runner.commands.filter { $0.arguments == ["disconnect"] }.count, 1)
        XCTAssertEqual(runner.commands.first { $0.arguments == ["disconnect"] }?.executable, "/opt/cisco/secureclient/bin/vpn")
        XCTAssertTrue(runner.commands.allSatisfy { $0.arguments == ["state"] || $0.arguments == ["disconnect"] })
    }

    func testMissingCiscoCLIIsAlreadyNonConflicting() async {
        let runner = FakeCiscoCommandRunner(executableExists: false)
        let controller = CiscoClientController(runner: runner, pollInterval: 0.001)

        let state = await controller.state()
        let disconnected = await controller.disconnectAndWait(timeout: 1)
        XCTAssertEqual(state, .unavailable)
        XCTAssertTrue(disconnected)
        XCTAssertTrue(runner.commands.isEmpty)
    }
}

private final class FakeCiscoCommandRunner: CiscoCommandRunning, @unchecked Sendable {
    struct Command: Equatable {
        let executable: String
        let arguments: [String]
    }

    private let executableExists: Bool
    private var states: [CiscoConnectionState]
    private(set) var commands: [Command] = []

    init(executableExists: Bool = true, states: [CiscoConnectionState] = [.disconnected]) {
        self.executableExists = executableExists
        self.states = states
    }

    func firstAvailableExecutable(from allowedPaths: [String]) -> String? {
        executableExists ? allowedPaths.first : nil
    }

    func run(executable: String, arguments: [String], timeout: TimeInterval) async throws -> CiscoCommandResult {
        commands.append(Command(executable: executable, arguments: arguments))
        if arguments == ["state"] {
            let state = states.isEmpty ? CiscoConnectionState.disconnected : states.removeFirst()
            return CiscoCommandResult(exitCode: 0, output: state.cliOutput)
        }
        return CiscoCommandResult(exitCode: 0, output: "")
    }
}

private extension CiscoConnectionState {
    var cliOutput: String {
        switch self {
        case .unavailable:
            ""
        case .disconnected:
            ">> state: Disconnected\n"
        case .connected:
            ">> state: Connected\n"
        case .unknown:
            ">> state: Unknown\n"
        }
    }
}
