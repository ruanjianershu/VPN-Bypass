import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// A bounded, byte-oriented sanitizer for OpenConnect diagnostics.  The byte
/// implementation is intentional: authentication material can contain bytes
/// that are not valid UTF-8 and must still be removed before a String is made.
struct OpenConnectLogSanitizer: Sendable {
    static let maximumLineBytes = 4_096
    static let maximumDiagnosticTailBytes = 65_536
    static let redactionMarker = Data("[REDACTED]".utf8)
    static let truncationMarker = Data("[TRUNCATED]".utf8)

    private var secrets: SecretStore
    private var pendingLine = Data()
    private var pendingOverflowed = false
    private var droppingDetachedLine = false
    private var retainedLines: [Data] = []
    private var retainedBytes = 0

    init(secrets: [Data] = []) {
        self.secrets = SecretStore(secrets: secrets)
    }

    var diagnosticTail: String {
        String(decoding: retainedLines.joined(), as: UTF8.self)
    }

    mutating func consume(_ data: Data) -> String {
        // Consume a byte at a time so an attacker cannot grow an unterminated
        // line without bound.  Once a line exceeds 4 KiB, retain only the
        // overflow bit until its newline arrives.
        for byte in data {
            if droppingDetachedLine {
                if byte == 0x0A {
                    droppingDetachedLine = false
                }
                continue
            }

            if byte == 0x0A {
                if pendingOverflowed {
                    var marker = Self.truncationMarker
                    marker.append(0x0A)
                    appendSanitizedLine(marker)
                } else {
                    pendingLine.append(byte)
                    appendSanitizedLine(secrets.withSecrets { Self.sanitizeLine(pendingLine, secrets: $0) })
                }
                clearPendingLine(keepingCapacity: true)
                pendingOverflowed = false
            } else if !pendingOverflowed {
                if pendingLine.count < Self.maximumLineBytes {
                    pendingLine.append(byte)
                } else {
                    clearPendingLine(keepingCapacity: true)
                    pendingOverflowed = true
                }
            }
        }
        return diagnosticTail
    }

    mutating func consume(_ input: String) -> String {
        consume(Data(input.utf8))
    }

    mutating func finish() -> String {
        if droppingDetachedLine {
            droppingDetachedLine = false
            clearPendingLine(keepingCapacity: false)
            pendingOverflowed = false
            return diagnosticTail
        }
        guard pendingOverflowed || !pendingLine.isEmpty else { return diagnosticTail }
        if pendingOverflowed {
            appendSanitizedLine(Self.truncationMarker)
        } else {
            appendSanitizedLine(secrets.withSecrets { Self.sanitizeLine(pendingLine, secrets: $0) })
        }
        clearPendingLine(keepingCapacity: false)
        pendingOverflowed = false
        return diagnosticTail
    }

    mutating func updateSecrets(_ secrets: [Data]) {
        self.secrets.replace(with: secrets)
    }

    mutating func detachSecretsAndDropPendingLine() {
        let hadPendingLine = pendingOverflowed || !pendingLine.isEmpty
        clearPendingLine(keepingCapacity: false)
        pendingOverflowed = false
        secrets.zeroize()
        if hadPendingLine {
            droppingDetachedLine = true
        }
    }

    static func redact(_ input: String, secrets: [Data]) -> String {
        redact(Data(input.utf8), secrets: secrets)
    }

    static func redact(_ input: Data, secrets: [Data]) -> String {
        String(decoding: redactData(input, secrets: secrets), as: UTF8.self)
    }

    static func redactData(_ input: Data, secrets: [Data]) -> Data {
        var secretStore = SecretStore(secrets: secrets)
        defer { secretStore.zeroize() }
        return secretStore.withSecrets { sanitize(input, secrets: $0) }
    }

    private mutating func appendSanitizedLine(_ line: Data) {
        retainedLines.append(line)
        retainedBytes += line.count
        while retainedBytes > Self.maximumDiagnosticTailBytes, !retainedLines.isEmpty {
            retainedBytes -= retainedLines.removeFirst().count
        }
    }

    private mutating func clearPendingLine(keepingCapacity: Bool) {
        pendingLine.withUnsafeMutableBytes { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            #if canImport(Darwin)
            _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
            #else
            memset(baseAddress, 0, buffer.count)
            #endif
        }
        pendingLine.removeAll(keepingCapacity: keepingCapacity)
    }

    private static func sanitize(_ input: Data, secrets: [[UInt8]]) -> Data {
        // Keep the static redaction path bounded just like the streaming
        // path.  Diagnostics can contain an arbitrary number of short lines;
        // appending every sanitized line to one Data value would otherwise
        // let a large peer response grow without limit.
        var retainedLines = BoundedLineBuffer()
        var line = Data()
        line.reserveCapacity(maximumLineBytes)
        var overflowed = false

        // Keep this loop byte-oriented just like `consume(_:)`.  In
        // particular, never materialize `Data(input[start...])` for an
        // unterminated line: a peer can send an arbitrarily large diagnostic
        // chunk and static redaction must remain bounded before sanitizing it.
        for byte in input {
            if byte == 0x0A {
                if overflowed {
                    var sanitizedLine = truncationMarker
                    sanitizedLine.append(byte)
                    retainedLines.append(sanitizedLine)
                } else {
                    line.append(byte)
                    retainedLines.append(sanitizeLine(line, secrets: secrets))
                }
                line.removeAll(keepingCapacity: true)
                overflowed = false
            } else if !overflowed {
                if line.count < maximumLineBytes {
                    line.append(byte)
                } else {
                    line.removeAll(keepingCapacity: true)
                    overflowed = true
                }
            }
        }

        if overflowed {
            retainedLines.append(truncationMarker)
        } else if !line.isEmpty {
            retainedLines.append(sanitizeLine(line, secrets: secrets))
        }

        return retainedLines.data
    }

    /// A fixed-capacity FIFO for sanitized lines.  A ring avoids both an
    /// unbounded output Data and repeated Array.removeFirst shifts when a
    /// peer sends millions of short diagnostic lines.
    private struct BoundedLineBuffer {
        private static let maximumBytes = OpenConnectLogSanitizer.maximumDiagnosticTailBytes
        private static let initialSlotCapacity = 64

        private var slots = Array<Data?>(
            repeating: nil,
            count: BoundedLineBuffer.initialSlotCapacity
        )
        private var head = 0
        private var count = 0
        private var byteCount = 0

        mutating func append(_ line: Data) {
            guard !line.isEmpty else { return }

            // Sanitized lines are normally <= maximumLineBytes, but keep the
            // invariant explicit if a future sanitizer emits a larger line.
            let boundedLine: Data
            if line.count > Self.maximumBytes {
                boundedLine = Data(line.suffix(Self.maximumBytes))
                slots = Array<Data?>(repeating: nil, count: Self.initialSlotCapacity)
                head = 0
                count = 0
                byteCount = 0
            } else {
                boundedLine = line
            }

            while count > 0, byteCount + boundedLine.count > Self.maximumBytes {
                if let evicted = slots[head] {
                    byteCount -= evicted.count
                }
                slots[head] = nil
                head = (head + 1) % slots.count
                count -= 1
            }

            growSlotsIfNeeded()
            let index = (head + count) % slots.count
            slots[index] = boundedLine
            count += 1
            byteCount += boundedLine.count
        }

        private mutating func growSlotsIfNeeded() {
            guard count == slots.count, slots.count < Self.maximumBytes else { return }
            let newCapacity = min(slots.count * 2, Self.maximumBytes)
            var expanded = Array<Data?>(repeating: nil, count: newCapacity)
            for offset in 0..<count {
                expanded[offset] = slots[(head + offset) % slots.count]
            }
            slots = expanded
            head = 0
        }

        var data: Data {
            var output = Data(capacity: byteCount)
            for offset in 0..<count {
                if let line = slots[(head + offset) % slots.count] {
                    output.append(line)
                }
            }
            return output
        }
    }

    private static func sanitizeLine(_ lineWithNewline: Data, secrets: [[UInt8]]) -> Data {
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
        (Array("x-auth-token".utf8), true),
        (Array("x-csrf-token".utf8), true),
        (Array("x-access-token".utf8), true),
        (Array("access-token".utf8), true),
        (Array("refresh-token".utf8), true),
        (Array("x-token".utf8), true),
        (Array("auth-token".utf8), true),
        (Array("proxy-authorization".utf8), true),
        (Array("x-api-token".utf8), true),
        (Array("x-id-token".utf8), true),
        (Array("id-token".utf8), true),
        (Array("password".utf8), true),
        (Array("passwd".utf8), true),
        (Array("username".utf8), true),
        (Array("cookie".utf8), true),
        (Array("webvpn".utf8), true),
        (Array("token".utf8), true),
        (Array("user".utf8), true),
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

            // Sensitive values may contain spaces and separators, so every
            // currently supported field is opaque through the end of the
            // line.  The guarded boundary path remains conservative if a
            // future field is explicitly declared as non-opaque.
            guard !match.wholeValue else { break }
            while delimiterIndex < bytes.count,
                  !isValueBoundary(bytes[delimiterIndex]) {
                delimiterIndex += 1
            }
            index = delimiterIndex
        }
        return result
    }

    private static func isValueBoundary(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x2C || byte == 0x3B || byte == 0x26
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

    private static func sortedSecrets(_ secrets: [Data]) -> [[UInt8]] {
        secrets
            .filter { !$0.isEmpty }
            .map(Array.init)
            .sorted { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.lexicographicallyPrecedes(rhs)
            }
    }

    private static func replaceSecrets(_ data: Data, secrets: [[UInt8]]) -> Data {
        guard !secrets.isEmpty, !data.isEmpty else { return data }
        let bytes = Array(data)
        var output = Data()
        var index = 0
        while index < bytes.count {
            var matchedByteCount: Int?
            for secret in secrets {
                guard index + secret.count <= bytes.count else { continue }
                let candidate = bytes[index..<(index + secret.count)]
                if candidate.elementsEqual(secret) {
                    matchedByteCount = secret.count
                    break
                }
            }
            if let matchedByteCount {
                output.append(contentsOf: redactionMarker)
                index += matchedByteCount
            } else {
                output.append(bytes[index])
                index += 1
            }
        }
        return output
    }

    private struct SecretStore: Sendable {
        private var values: [[UInt8]]

        init(secrets: [Data]) {
            self.values = OpenConnectLogSanitizer.sortedSecrets(secrets)
        }

        func withSecrets<T>(_ body: ([[UInt8]]) -> T) -> T {
            body(values)
        }

        mutating func replace(with secrets: [Data]) {
            zeroize()
            values = OpenConnectLogSanitizer.sortedSecrets(secrets)
        }

        mutating func zeroize() {
            for index in values.indices {
                values[index].withUnsafeMutableBufferPointer { buffer in
                    guard let baseAddress = buffer.baseAddress else { return }
                    #if canImport(Darwin)
                    _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
                    #else
                    memset(baseAddress, 0, buffer.count)
                    #endif
                }
                values[index].removeAll(keepingCapacity: false)
            }
            values.removeAll(keepingCapacity: false)
        }
    }
}
