import AxionKit
import Foundation
import XCTest

final class AxionKitTests: XCTestCase {
    func testSyncEnvelopeRoundTripAndTamperRejection() throws {
        let keyHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        let key = try XCTUnwrap(AxionCrypto.hexToData(keyHex))

        var vault = VaultDocument(vaultId: "vault-swift-test")
        vault.items.append(
            VaultItem(
                id: "login-1",
                title: "GitHub",
                payload: .login(LoginData(username: "razeen", password: "test-password", urls: ["https://github.com"], totp: "JBSWY3DPEHPK3PXP")),
                createdMs: 100,
                updatedMs: 200
            )
        )

        let (hdr, blob) = try AxionCrypto.sealEnvelope(vault: vault, masterKey: key, sourceDevice: "iPhone")
        XCTAssertTrue(blob.starts(with: AxionCrypto.syncMagicV2))

        let (openedHdr, openedVault) = try AxionCrypto.openEnvelope(blob, masterKey: key)
        XCTAssertEqual(openedHdr.digest, hdr.digest)
        XCTAssertEqual(openedVault.items.count, 1)
        XCTAssertEqual(openedVault.items[0].title, "GitHub")

        // Flip a header byte: AAD verification must reject.
        var tampered = blob
        tampered[14] ^= 0x01
        XCTAssertThrowsError(try AxionCrypto.openEnvelope(tampered, masterKey: key))
    }

    func testPairingURIRoundTrip() throws {
        let bundle = PairingBundle(
            vaultId: "vid-123",
            deviceName: "Tsukuyomi",
            peerUrl: "http://100.123.2.114:4747",
            syncToken: "abcd1234",
            vaultKeyHex: String(repeating: "aa", count: 32),
            icloudMirror: true
        )
        let uri = try bundle.toPairingURI()
        XCTAssertTrue(uri.hasPrefix("axion-pair://v1?p="))
        let decoded = try PairingBundle.fromPairingURI(uri)
        XCTAssertEqual(decoded, bundle)
    }

    func testRFC6238TotpVector() {
        // RFC 6238 SHA1 test secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1"
        let code = AxionTotp.compute(uri: uri, now: Date(timeIntervalSince1970: 59))
        XCTAssertEqual(code?.code, "94287082")
    }
}
