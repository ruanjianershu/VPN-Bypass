// DNSPacket.swift
// Minimal, bounded DNS parser for the suffix-direct proxy. It reads only the
// first question and IPv4 answers while safely skipping every other RR type.

import Foundation

struct DNSQuestion: Equatable, Sendable {
    let name: String
    let type: UInt16
}

struct DNSIPv4Answer: Equatable, Sendable {
    let owner: String
    let address: String
    let ttl: UInt32
}

struct DNSCNAMEAnswer: Equatable, Sendable {
    let owner: String
    let target: String
    let ttl: UInt32
}

enum DNSPacketError: Error, Equatable {
    case truncated
    case noQuestion
    case malformedName
    case compressionLoop
}

enum DNSPacket {
    static func firstQuestion(in data: Data) throws -> DNSQuestion {
        let bytes = [UInt8](data)
        try requireHeader(bytes)
        guard try readUInt16(bytes, at: 4) > 0 else {
            throw DNSPacketError.noQuestion
        }

        let decoded = try decodeName(bytes, at: 12)
        guard !decoded.name.isEmpty else {
            throw DNSPacketError.malformedName
        }
        let type = try readUInt16(bytes, at: decoded.nextOffset)
        _ = try readUInt16(bytes, at: decoded.nextOffset + 2)
        return DNSQuestion(name: decoded.name.lowercased(), type: type)
    }

    static func ipv4Answers(in data: Data) throws -> [DNSIPv4Answer] {
        let (bytes, records) = try answerRecords(in: data)
        var answers: [DNSIPv4Answer] = []
        for record in records {
            if record.type == 1, record.recordClass == 1, record.dataLength == 4 {
                answers.append(
                    DNSIPv4Answer(
                        owner: record.owner,
                        address: bytes[record.dataOffset..<(record.dataOffset + 4)]
                            .map(String.init)
                            .joined(separator: "."),
                        ttl: record.ttl
                    )
                )
            }
        }
        return answers
    }

    static func cnameAnswers(in data: Data) throws -> [DNSCNAMEAnswer] {
        let (bytes, records) = try answerRecords(in: data)
        var answers: [DNSCNAMEAnswer] = []
        for record in records where record.type == 5 && record.recordClass == 1 {
            let decoded = try decodeName(bytes, at: record.dataOffset)
            guard decoded.nextOffset == record.dataOffset + record.dataLength,
                  !decoded.name.isEmpty else {
                throw DNSPacketError.malformedName
            }
            answers.append(
                DNSCNAMEAnswer(
                    owner: record.owner,
                    target: decoded.name.lowercased(),
                    ttl: record.ttl
                )
            )
        }
        return answers
    }

    static func servfailResponse(for query: Data) -> Data {
        emptyResponse(for: query, rcode: 2)
    }

    static func noDataResponse(for query: Data) -> Data {
        emptyResponse(for: query, rcode: 0)
    }

    private static func emptyResponse(for query: Data, rcode: UInt16) -> Data {
        var bytes = [UInt8](query)
        guard bytes.count >= 12 else { return Data() }

        let originalFlags = (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
        let responseFlags = UInt16(0x8000)
            | (originalFlags & 0x7900)
            | UInt16(0x0080)
            | rcode
        bytes[2] = UInt8(responseFlags >> 8)
        bytes[3] = UInt8(responseFlags & 0xFF)
        for index in 6...11 {
            bytes[index] = 0
        }
        return Data(bytes)
    }

    static func isResponse(_ response: Data, to query: Data) -> Bool {
        guard response.count >= 12,
              query.count >= 12,
              response[0] == query[0],
              response[1] == query[1],
              response[2] & 0x80 != 0,
              let queryQuestion = try? firstQuestion(in: query),
              let responseQuestion = try? firstQuestion(in: response) else {
            return false
        }
        return queryQuestion == responseQuestion
    }

    private static func requireHeader(_ bytes: [UInt8]) throws {
        guard bytes.count >= 12 else {
            throw DNSPacketError.truncated
        }
    }

    private struct AnswerRecord {
        let owner: String
        let type: UInt16
        let recordClass: UInt16
        let ttl: UInt32
        let dataOffset: Int
        let dataLength: Int
    }

    private static func answerRecords(in data: Data) throws -> ([UInt8], [AnswerRecord]) {
        let bytes = [UInt8](data)
        try requireHeader(bytes)
        let questionCount = Int(try readUInt16(bytes, at: 4))
        let answerCount = Int(try readUInt16(bytes, at: 6))
        var offset = 12

        for _ in 0..<questionCount {
            let decoded = try decodeName(bytes, at: offset)
            offset = decoded.nextOffset
            _ = try readUInt16(bytes, at: offset)
            _ = try readUInt16(bytes, at: offset + 2)
            offset += 4
        }

        var records: [AnswerRecord] = []
        records.reserveCapacity(answerCount)
        for _ in 0..<answerCount {
            let decoded = try decodeName(bytes, at: offset)
            offset = decoded.nextOffset

            let type = try readUInt16(bytes, at: offset)
            let recordClass = try readUInt16(bytes, at: offset + 2)
            let ttl = try readUInt32(bytes, at: offset + 4)
            let dataLength = Int(try readUInt16(bytes, at: offset + 8))
            let dataOffset = offset + 10
            guard dataOffset <= bytes.count,
                  dataLength <= bytes.count - dataOffset else {
                throw DNSPacketError.truncated
            }
            records.append(
                AnswerRecord(
                    owner: decoded.name.lowercased(),
                    type: type,
                    recordClass: recordClass,
                    ttl: ttl,
                    dataOffset: dataOffset,
                    dataLength: dataLength
                )
            )
            offset = dataOffset + dataLength
        }
        return (bytes, records)
    }

    private static func readUInt16(_ bytes: [UInt8], at offset: Int) throws -> UInt16 {
        guard offset >= 0, offset <= bytes.count - 2 else {
            throw DNSPacketError.truncated
        }
        return (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    private static func readUInt32(_ bytes: [UInt8], at offset: Int) throws -> UInt32 {
        guard offset >= 0, offset <= bytes.count - 4 else {
            throw DNSPacketError.truncated
        }
        return (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    private static func decodeName(
        _ bytes: [UInt8],
        at startOffset: Int
    ) throws -> (name: String, nextOffset: Int) {
        guard startOffset >= 0, startOffset < bytes.count else {
            throw DNSPacketError.truncated
        }

        var cursor = startOffset
        var nextOffset = startOffset
        var followedPointer = false
        var pointerTargets: Set<Int> = []
        var labels: [String] = []
        var decodedLength = 0
        var steps = 0

        while true {
            steps += 1
            guard steps <= 128 else {
                throw DNSPacketError.compressionLoop
            }
            guard cursor < bytes.count else {
                throw DNSPacketError.truncated
            }

            let lengthByte = bytes[cursor]
            if lengthByte == 0 {
                if !followedPointer {
                    nextOffset = cursor + 1
                }
                return (labels.joined(separator: "."), nextOffset)
            }

            if lengthByte & 0xC0 == 0xC0 {
                guard cursor <= bytes.count - 2 else {
                    throw DNSPacketError.truncated
                }
                let target = (Int(lengthByte & 0x3F) << 8) | Int(bytes[cursor + 1])
                guard target < bytes.count else {
                    throw DNSPacketError.malformedName
                }
                guard pointerTargets.insert(target).inserted else {
                    throw DNSPacketError.compressionLoop
                }
                if !followedPointer {
                    nextOffset = cursor + 2
                    followedPointer = true
                }
                cursor = target
                continue
            }

            guard lengthByte & 0xC0 == 0 else {
                throw DNSPacketError.malformedName
            }
            let labelLength = Int(lengthByte)
            guard labelLength > 0, labelLength <= 63 else {
                throw DNSPacketError.malformedName
            }
            let labelStart = cursor + 1
            guard labelStart <= bytes.count,
                  labelLength <= bytes.count - labelStart else {
                throw DNSPacketError.truncated
            }
            let labelEnd = labelStart + labelLength
            guard let label = String(bytes: bytes[labelStart..<labelEnd], encoding: .utf8),
                  !label.contains(".") else {
                throw DNSPacketError.malformedName
            }

            decodedLength += labelLength + (labels.isEmpty ? 0 : 1)
            guard decodedLength <= 253 else {
                throw DNSPacketError.malformedName
            }
            labels.append(label)
            cursor = labelEnd
        }
    }
}
