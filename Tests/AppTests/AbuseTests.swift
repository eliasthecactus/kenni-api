import XCTVapor
import Crypto
import Fluent
@testable import App

/// Attempts to get around blocks, replay protection and rate limits.
final class AbuseTests: XCTestCase {
    typealias Key = Curve25519.Signing.PrivateKey

    var app: Application!

    override func setUp() async throws {
        app = try await Application.make(.testing)
        try await configure(app, businessConfiguration: BusinessConfiguration(
            adminPSK: "test-admin-key", businessSecret: "test-business-token-secret"))
    }

    override func tearDown() async throws {
        try await app.asyncShutdown()
        app = nil
    }

    // MARK: Helpers

    private func id(_ key: Key) -> String { key.publicKey.rawRepresentation.base64URLEncodedString() }

    private func headers(_ method: HTTPMethod, _ path: String, _ body: String, _ key: Key,
                         legacy: Bool = false) throws -> HTTPHeaders {
        let timestamp = String(Int(Date().timeIntervalSince1970))
        let nonce = legacy ? nil : AppTests.nonce()
        let signature = try key.signature(for: SignedRequest.message(
            context: "api", host: AppTests.host, method: method.rawValue, path: path,
            timestamp: timestamp, nonce: nonce, body: body))
        var headers = HTTPHeaders()
        headers.add(name: "Host", value: AppTests.host)
        headers.add(name: "X-Kenni-Id", value: id(key))
        headers.add(name: "X-Kenni-Timestamp", value: timestamp)
        if let nonce { headers.add(name: "X-Kenni-Nonce", value: nonce) }
        headers.add(name: "X-Kenni-Signature", value: signature.base64URLEncodedString())
        headers.contentType = .json
        return headers
    }

    private func send(_ method: HTTPMethod, _ path: String, _ body: String,
                      _ headers: HTTPHeaders) async throws -> HTTPStatus {
        var status = HTTPStatus.internalServerError
        try await app.test(method, String(path.dropFirst()), beforeRequest: { req in
            req.headers = headers
            if !body.isEmpty { req.body = ByteBuffer(string: body) }
        }) { res async in status = res.status }
        return status
    }

    private func register(_ key: Key, apns: Character = "a", tokens: [String]? = nil,
                          contactsOnly: Bool? = nil) async throws -> HTTPStatus {
        var fields = [#""apnsToken":"\#(AppTests.token(apns))""#]
        if let tokens {
            fields.append(#""contactTokens":[\#(tokens.map { "\"\($0)\"" }.joined(separator: ","))]"#)
        }
        if let contactsOnly { fields.append(#""contactsOnly":\#(contactsOnly)"#) }
        let body = "{\(fields.joined(separator: ","))}"
        return try await send(.POST, "/v1/devices", body, headers(.POST, "/v1/devices", body, key))
    }

    /// `network` is what the trusted proxy in front reports as the client address.
    private func check(from sender: Key, to recipient: Key, token: String? = nil,
                       network: String? = nil) async throws -> HTTPStatus {
        let extra = token.map { #","contactToken":"\#($0)""# } ?? ""
        let body = #"{"requestID":"\#(UUID().uuidString)","to":"\#(id(recipient))","payload":"x"\#(extra)}"#
        var headers = try headers(.POST, "/v1/verify/requests", body, sender)
        if let network { headers.add(name: "X-Forwarded-For", value: network) }
        return try await send(.POST, "/v1/verify/requests", body, headers)
    }

    /// Requests in tests have no TCP peer, so say how many proxies are in front.
    private func trustOneProxy() { app.clientIPResolver = .fromEnvironment("1") }

    private func makeToken() -> (token: String, digest: String) {
        let token = Data((0..<32).map { _ in UInt8.random(in: 0...255) }).base64URLEncodedString()
        return (token, InboundPolicy.digest(ofToken: token)!)
    }

    // MARK: One spelling per key

    func testKeyIDsHaveOneSpelling() {
        let canonical = Data(repeating: 0xFB, count: 32).base64URLEncodedString()
        XCTAssertTrue(KeyID.isValid(canonical))
        XCTAssertFalse(KeyID.isValid(canonical + "="))
        XCTAssertFalse(KeyID.isValid(canonical.replacingOccurrences(of: "-", with: "+")))
        // The last character carries two unused bits: 's' and 't' decode to the same key.
        XCTAssertEqual(canonical.last, "s")
        XCTAssertEqual(Data(base64URLEncoded: canonical.dropLast() + "t"),
                       Data(base64URLEncoded: canonical))
        XCTAssertFalse(KeyID.isValid(canonical.dropLast() + "t"))
        XCTAssertFalse(KeyID.isValid(""))
    }

    func testBlockHoldsForEverySpellingOfAKey() async throws {
        let victim = Key(), pest = Key()
        _ = try await register(victim)
        let block = #"{"key":"\#(id(pest))"}"#
        let blocked = try await send(.POST, "/v1/blocks", block,
                                     headers(.POST, "/v1/blocks", block, victim))
        XCTAssertEqual(blocked, .ok)
        let normal = try await check(from: pest, to: victim)
        XCTAssertEqual(normal, .notFound)

        let body = #"{"requestID":"r2","to":"\#(id(victim))","payload":"x"}"#
        var respelled = try headers(.POST, "/v1/verify/requests", body, pest)
        respelled.replaceOrAdd(name: "X-Kenni-Id", value: id(pest) + "=")
        let sneaky = try await send(.POST, "/v1/verify/requests", body, respelled)
        XCTAssertEqual(sneaky, .unauthorized)

        // A block for another spelling would never match anything: refuse it.
        let odd = #"{"key":"\#(id(pest))="}"#
        let refused = try await send(.POST, "/v1/blocks", odd,
                                     headers(.POST, "/v1/blocks", odd, victim))
        XCTAssertEqual(refused, .badRequest)
    }

    func testRespelledRequestsAreStillReplays() async throws {
        let key = Key()
        let body = #"{"blob":"x"}"#
        for legacy in [false, true] {
            let original = try headers(.PUT, "/v1/backup", body, key, legacy: legacy)
            let first = try await send(.PUT, "/v1/backup", body, original)
            XCTAssertEqual(first, .ok)
            for header in ["X-Kenni-Id", "X-Kenni-Signature"] {
                var respelled = original
                respelled.replaceOrAdd(name: header, value: original.first(name: header)! + "=")
                let replay = try await send(.PUT, "/v1/backup", body, respelled)
                XCTAssertEqual(replay, .unauthorized, "\(header), legacy: \(legacy)")
            }
        }
    }

    // MARK: Networks

    func testRateLimitsCountIPv6Networks() {
        let network = IPAddress.network(of:)
        XCTAssertEqual(network("2001:db8:1:2::1"), network("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        XCTAssertEqual(network("2001:db8:1:2::1"), network("2001:0DB8:0001:0002::1"))
        XCTAssertNotEqual(network("2001:db8:1:2::1"), network("2001:db8:1:3::1"))
        XCTAssertEqual(network("1.2.3.4"), "1.2.3.4")
        XCTAssertEqual(network("::ffff:102:304"), "1.2.3.4")
        XCTAssertEqual(network("unknown"), "unknown")
    }

    func testAdminLoginLimitCoversAWholeIPv6Network() async throws {
        trustOneProxy()
        func login(from address: String) async throws -> HTTPStatus {
            var headers = HTTPHeaders()
            headers.contentType = .urlEncodedForm
            headers.add(name: "X-Forwarded-For", value: address)
            return try await send(.POST, "/admin/login", "psk=wrong", headers)
        }
        for attempt in 1...10 {
            let status = try await login(from: "2001:db8::\(attempt)")
            XCTAssertNotEqual(status, .tooManyRequests)
        }
        let eleventh = try await login(from: "2001:db8::aaaa")
        XCTAssertEqual(eleventh, .tooManyRequests)
        let neighbour = try await login(from: "2001:db8:0:1::1")
        XCTAssertNotEqual(neighbour, .tooManyRequests)
    }

    func testOneNetworkCannotDrainTheSharedPINBudget() async throws {
        trustOneProxy()
        // Lift the per-minute limit, which would otherwise hide the 10-minute one.
        let limits = app.rateLimits
        for _ in 0..<20 { await limits.pinFailuresPerNetwork.record("9.9.9.9") }
        func verify(from address: String) async throws -> HTTPStatus {
            var headers = HTTPHeaders()
            headers.contentType = .json
            headers.add(name: "X-Forwarded-For", value: address)
            return try await send(.POST, "/v1/business-verifications/verify",
                                  #"{"pin":"000000"}"#, headers)
        }
        let attacker = try await verify(from: "9.9.9.9")
        XCTAssertEqual(attacker, .tooManyRequests)
        let customer = try await verify(from: "8.8.8.8")
        XCTAssertEqual(customer, .gone)
    }

    // MARK: Reaching someone

    func testOneNetworkCannotLockOutARealContact() async throws {
        trustOneProxy()
        let victim = Key()
        _ = try await register(victim)
        var accepted = 0
        for _ in 0..<20 where try await check(from: Key(), to: victim, network: "9.9.9.9") == .created {
            accepted += 1
        }
        XCTAssertEqual(accepted, 8)
        let friend = try await check(from: Key(), to: victim, network: "8.8.8.8")
        XCTAssertEqual(friend, .created)
    }

    func testRefusedRequestsDoNotCountAgainstTheRecipient() async throws {
        trustOneProxy()
        let victim = Key(), pest = Key()
        _ = try await register(victim)
        for attempt in 0..<40 {
            _ = try await check(from: pest, to: victim, network: "9.9.9.\(attempt)")
        }
        let friend = try await check(from: Key(), to: victim, network: "8.8.8.8")
        XCTAssertEqual(friend, .created)
    }

    func testContactsAreNeverLockedOutByStrangers() async throws {
        trustOneProxy()
        let bob = Key(), alice = Key()
        let (token, digest) = makeToken()
        let registered = try await register(bob, tokens: [digest], contactsOnly: false)
        XCTAssertEqual(registered, .ok)
        // Strangers on many networks use up everything they can.
        for network in 0..<25 {
            _ = try await check(from: Key(), to: bob, network: "9.9.\(network).1")
        }
        let stranger = try await check(from: Key(), to: bob, network: "7.7.7.7")
        XCTAssertEqual(stranger, .tooManyRequests)
        let contact = try await check(from: alice, to: bob, token: token, network: "7.7.7.7")
        XCTAssertEqual(contact, .created)
    }

    func testContactsOnlyLooksLikeAnUnknownRecipient() async throws {
        let bob = Key(), alice = Key(), stranger = Key()
        let (token, digest) = makeToken()
        _ = try await register(bob, tokens: [digest], contactsOnly: true)
        let without = try await check(from: stranger, to: bob)
        XCTAssertEqual(without, .notFound)
        let guessed = try await check(from: stranger, to: bob, token: makeToken().token)
        XCTAssertEqual(guessed, .notFound)
        // The stored digest is not the token.
        let digestAsToken = try await check(from: stranger, to: bob, token: digest)
        XCTAssertEqual(digestAsToken, .notFound)
        let contact = try await check(from: alice, to: bob, token: token)
        XCTAssertEqual(contact, .created)

        // Family alerts follow the same rule.
        func alert(_ extra: String) async throws -> HTTPStatus {
            let body = #"{"alertID":"\#(UUID().uuidString)","to":"\#(id(bob))","payload":"x"\#(extra)}"#
            return try await send(.POST, "/v1/alerts", body, headers(.POST, "/v1/alerts", body, alice))
        }
        let anonymous = try await alert("")
        XCTAssertEqual(anonymous, .notFound)
        let known = try await alert(#","contactToken":"\#(token)""#)
        XCTAssertEqual(known, .created)

        // Bob removes Alice: his phone registers a list without her.
        _ = try await register(bob, tokens: [makeToken().digest], contactsOnly: true)
        let removed = try await check(from: alice, to: bob, token: token)
        XCTAssertEqual(removed, .notFound)
    }

    func testAnOlderPhoneKeepsItsOwnerReachableWithoutTokens() async throws {
        let bob = Key()
        _ = try await register(bob, apns: "a", tokens: [makeToken().digest], contactsOnly: true)
        // Bob's iPad still runs an app version that sends no tokens.
        _ = try await register(bob, apns: "b")
        let sender = try await check(from: Key(), to: bob)
        XCTAssertEqual(sender, .created)
    }

    func testMalformedContactTokensAreRefused() async throws {
        let status = try await register(Key(), tokens: ["short"], contactsOnly: true)
        XCTAssertEqual(status, .badRequest)
    }
}
