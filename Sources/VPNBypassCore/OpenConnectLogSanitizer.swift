import Foundation

/// A bounded, byte-oriented sanitizer for OpenConnect diagnostics.  The byte
/// implementation is intentional: authentication material can contain bytes
/// that are not valid UTF-8 and must still be removed before a String is made.
struct OpenConnectLogSanitizer: Sendable {
    static let maximumLineBytes = 4_096
    static let maximumDiagnosticTailBytes = 65_536
    static let redactionMarker = Data("[REDACTED]".utf8)
    static let truncationMarker = Data("[TRUNCATED]".utf8)

    private var secrets: [Data]
    private var pending = Data()
    private var retainedLines: [Data] = []
    private var retainedBytes = 0

    init(secrets: [Data] = []) {
        self.secrets = Self.sortedSecrets(secrets)
    }

    var diagnosticTail: String {
        String(decoding: retainedLines.joined(), as: UTF8.self)
    }

    mutating func consume(_ data: Data) -> String {
        pending.append(data)
        while let newlineIndex = pending.firstIndex(of: 0x0A) {
            let end = pending.index(after: newlineIndex)
            let rawLine = Data(pending[..<end])
            pending.removeSubrange(..<end)
            appendSanitizedLine(Self.sanitizeLine(rawLine, secrets: secrets))
        }
        return diagnosticTail
    }

    mutating func consume(_ input: String) -> String {
        consume(Data(input.utf8))
    }

    mutating func finish() -> String {
        guard !pending.isEmpty else { return diagnosticTail }
        appendSanitizedLine(Self.sanitizeLine(pending, secrets: secrets))
        pending.removeAll(keepingCapacity: false)
        return diagnosticTail
    }

    mutating func updateSecrets(_ secrets: [Data]) {
        self.secrets = Self.sortedSecrets(secrets)
    }

    static func redact(_ input: String, secrets: [Data]) -> String {
        String(decoding: sanitize(Data(input.utf8), secrets: sortedSecrets(secrets)), as: UTF8.self)
    }

    static func redact(_ input: Data, secrets: [Data]) -> String {
        String(decoding: sanitize(input, secrets: sortedSecrets(secrets)), as: UTF8.self)
    }

    static func redactData(_ input: Data, secrets: [Data]) -> Data {
        sanitize(input, secrets: sortedSecrets(secrets))
    }

    private mutating func appendSanitizedLine(_ line: Data) {
        retainedLines.append(line)
        retainedBytes += line.count
        while retainedBytes > Self.maximumDiagnosticTailBytes, !retainedLines.isEmpty {
            retainedBytes -= retainedLines.removeFirst().count
        }
    }

    private static func sanitize(_ input: Data, secrets: [Data]) -> Data {
        var output = Data()
        var start = input.startIndex
        while start < input.endIndex {
            guard let newline = input[start...].firstIndex(of: 0x0A) else {
                output.append(sanitizeLine(Data(input[start...]), secrets: secrets))
                break
            }
            let end = input.index(after: newline)
            output.append(sanitizeLine(Data(input[start..<end]), secrets: secrets))
            start = end
        }
        return output
    }

    private static func sanitizeLine(_ lineWithNewline: Data, secrets: [Data]) -> Data {
        let hasNewline = lineWithNewline.last == 0x0A
        let bodyEnd = hasNewline ? lineWithNewline.index(before: lineWithNewline.endIndex) : lineWithNewline.endIndex
        let body = Data(lineWithNewline[..<bodyEnd])
        guard body.count <= maximumLineBytes else {
            var result = truncationMarker
            if hasNewline { result.append(0x0A) }
            return result
        }

        let fieldRedacted = redactFields(body)
        let secretRedacted = replaceSecrets(fieldRedacted, secrets: secrets)
        guard secretRedacted.count <= maximumLineBytes else {
            var result = truncationMarker
            if hasNewline { result.append(0x0A) }
            return result
        }
        var result = secretRedacted
        if hasNewline { result.append(0x0A) }
        return result
    }

    private static let sensitiveFields: [(name: [UInt8], wholeValue: Bool)] = [
        (Array("x-cstp-cookie".utf8), true),
        (Array("set-cookie".utf8), true),
        (Array("authorization".utf8), true),
        (Array("password".utf8), false),
        (Array("passwd".utf8), false),
        (Array("username".utf8), false),
        (Array("cookie".utf8), true),
        (Array("webvpn".utf8), true),
        (Array("token".utf8), false),
        (Array("user".utf8), false),
    ]

    private static func redactFields(_ data: Data) -> Data {
        let bytes = Array(data)
        var result = Data()
        var index = 0
        while index < bytes.count {
            guard let match = fieldMatch(in: bytes, at: index) else {
                result.append(bytes[index])
                index += 1
                continue
            }

            result.append(contentsOf: bytes[index..<(index + match.name.count)])
            var delimiterIndex = index + match.name.count
            while delimiterIndex < bytes.count,
                  bytes[delimiterIndex] == 0x20 || bytes[delimiterIndex] == 0x09 {
                result.append(bytes[delimiterIndex])
                delimiterIndex += 1
            }
            guard delimiterIndex < bytes.count else {
                result.append(contentsOf: redactionMarker)
                break
            }
            result.append(bytes[delimiterIndex])
            delimiterIndex += 1
            while delimiterIndex < bytes.count,
                  bytes[delimiterIndex] == 0x20 || bytes[delimiterIndex] == 0x09 {
                result.append(bytes[delimiterIndex])
                delimiterIndex += 1
            }
            result.append(contentsOf: redactionMarker)

            // A field's value is never copied.  For headers/cookies this is
            // explicitly the complete remainder; for credential fields the
            // same conservative rule prevents a secret containing separators
            // from surviving in a diagnostic line.
            break
        }
        return result
    }

    private static func fieldMatch(
        in bytes: [UInt8],
        at index: Int
    ) -> (name: [UInt8], wholeValue: Bool)? {
        for field in sensitiveFields {
            guard index + field.name.count <= bytes.count else { continue }
            guard index == 0 || !isFieldNameByte(bytes[index - 1]) else { continue }
            let candidate = bytes[index..<(index + field.name.count)]
            guard zip(candidate, field.name).allSatisfy({ lowerASCII($0) == $1 }) else { continue }
            var delimiter = index + field.name.count
            while delimiter < bytes.count,
                  bytes[delimiter] == 0x20 || bytes[delimiter] == 0x09 {
                delimiter += 1
            }
            guard delimiter < bytes.count,
                  bytes[delimiter] == 0x3A || bytes[delimiter] == 0x2F || bytes[delimiter] == 0x3D else {
                continue
            }
            return field
        }
        return nil
    }

    private static func isFieldNameByte(_ byte: UInt8) -> Bool {
        (byte >= 48 && byte <= 57) ||
            (byte >= 65 && byte <= 90) ||
            (byte >= 97 && byte <= 122) ||
            byte == 0x5F || byte == 0x2D
    }

    private static func lowerASCII(_ byte: UInt8) -> UInt8 {
        byte >= 65 && byte <= 90 ? byte + 32 : byte
    }

    private static func sortedSecrets(_ secrets: [Data]) -> [Data] {
        secrets
            .filter { !$0.isEmpty }
            .sorted { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return Array(lhs).lexicographicallyPrecedes(Array(rhs))
            }
    }

    private static func replaceSecrets(_ data: Data, secrets: [Data]) -> Data {
        guard !secrets.isEmpty, !data.isEmpty else { return data }
        let bytes = Array(data)
        var output = Data()
        var index = 0
        while index < bytes.count {
            var matched: Data?
            for secret in secrets {
                guard index + secret.count <= bytes.count else { continue }
                let candidate = bytes[index..<(index + secret.count)]
                if candidate.elementsEqual(secret) {
                    matched = secret
                    break
                }
            }
            if let matched {
                output.append(contentsOf: redactionMarker)
                index += matched.count
            } else {
                output.append(bytes[index])
                index += 1
            }
        }
        return output
    }
}
