import Crypto
import Fluent
import Vapor

/// Contact tokens let a phone say "only my contacts may reach me" without telling the
/// relay who they are.
///
/// Two contacts share a secret the relay never sees. From it both derive the same
/// random-looking token for "messages to Bob". Bob's phone registers the SHA-256 of
/// every token it expects; Alice sends the token itself with her request. Tokens differ
/// per direction, so two people's lists can't be matched up to see who knows whom, and
/// phones pad their list with random entries so its length only hints at how many
/// contacts there are.
///
/// Requests with a valid token have their own rate limit, which strangers can't use up.
/// Requests without one share a small one — or are refused like an unknown recipient
/// once every phone of the recipient asked for `contactsOnly`.
enum InboundPolicy {
    static let maxTokens = 4_096

    static func digest(ofToken token: String) -> String? {
        KeyID.decode(token).map { Data(SHA256.hash(data: $0)).base64URLEncodedString() }
    }

    /// Finds the recipient's phones and checks that `sender` may reach them now. Every
    /// refusal that isn't a rate limit looks the same from outside: 404.
    static func authorize(_ req: Request, from sender: String, to recipient: String,
                          contactToken: String?) async throws -> [DeviceRegistration] {
        let notReachable = Abort(.notFound, reason: "recipient is not reachable")
        guard KeyID.isValid(recipient) else { throw notReachable }
        let registrations = try await DeviceRegistration.query(on: req.db)
            .filter(\.$keyID == recipient).all()
        guard !registrations.isEmpty,
              try await !Block.exists(blocker: recipient, blocked: sender, on: req.db) else {
            throw notReachable
        }

        let limits = req.application.rateLimits
        if let digest = contactToken.flatMap(digest(ofToken:)),
           registrations.contains(where: { $0.expects(tokenDigest: digest) }) {
            try await req.enforce(limits.perContact, key: "\(digest)>\(recipient)")
            return registrations
        }
        guard !registrations.allSatisfy({ $0.contactsOnly == true }) else { throw notReachable }
        // The sender's own shares come first: what they refuse must not count against
        // the recipient's shared limit.
        try await req.enforce(limits.strangerPerSender, key: "\(sender)>\(recipient)")
        try await req.enforce(limits.strangerPerNetwork, key: "\(req.clientNetwork)>\(recipient)")
        try await req.enforce(limits.perRecipient, key: recipient)
        return registrations
    }
}

extension DeviceRegistration {
    func expects(tokenDigest: String) -> Bool {
        contactTokens?.split(separator: ",").contains { $0 == tokenDigest } ?? false
    }

    /// Replaces this phone's list. App versions without contact tokens send none, which
    /// keeps the recipient reachable the old way.
    func setContactTokens(_ tokens: [String]?, contactsOnly: Bool?) throws {
        guard let tokens else {
            contactTokens = nil
            self.contactsOnly = nil
            return
        }
        guard tokens.count <= InboundPolicy.maxTokens, tokens.allSatisfy(KeyID.isValid) else {
            throw Abort(.badRequest, reason: "malformed contact tokens")
        }
        contactTokens = tokens.joined(separator: ",")
        self.contactsOnly = contactsOnly ?? false
    }
}

struct AddContactTokens: AsyncMigration {
    func prepare(on database: any Database) async throws {
        try await database.schema(DeviceRegistration.schema)
            .field("contact_tokens", .string)
            .update()
        try await database.schema(DeviceRegistration.schema)
            .field("contacts_only", .bool)
            .update()
    }

    func revert(on database: any Database) async throws {
        try await database.schema(DeviceRegistration.schema).deleteField("contacts_only").update()
        try await database.schema(DeviceRegistration.schema).deleteField("contact_tokens").update()
    }
}
