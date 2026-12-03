/*
Familee (private fork): tests for the keyholder Megolm-import listener in `client.ts`.
*/

import { ClientEvent, MatrixClient, MatrixEvent } from "../../src";
import { type OlmEncryptionInfo } from "../../src/crypto-api";

const IMPORT_TYPE = "com.familee.megolm_import.v1";
const KEYHOLDER = "@agent-nm:familee.online";
const ROOM_ID = "!lane:familee.online";
const SECRET = "SECRET-SESSION-KEY-MATERIAL";

const session = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
    algorithm: "m.megolm.v1.aes-sha2",
    room_id: ROOM_ID,
    sender_key: "curve",
    session_id: "sid",
    session_key: SECRET,
    sender_claimed_keys: { ed25519: "ed" },
    forwarding_curve25519_key_chain: [],
    ...overrides,
});

const decrypted = (overrides: Partial<OlmEncryptionInfo> = {}): OlmEncryptionInfo => ({
    sender: KEYHOLDER,
    senderDevice: "BOTDEVICE",
    senderCurve25519KeyBase64: "curve",
    senderVerified: false,
    ...overrides,
});

interface Delivery {
    type?: string;
    envelopeSender?: string;
    content?: Record<string, unknown>;
    encryptionInfo?: OlmEncryptionInfo | null;
}

describe("Familee megolm import listener", () => {
    let client: MatrixClient;
    let importRoomKeys: ReturnType<typeof vi.fn>;
    let getDeviceVerificationStatus: ReturnType<typeof vi.fn>;
    let getUserDeviceInfo: ReturnType<typeof vi.fn>;
    let consoleOutput: unknown[][];

    /** The crypto stack's view of the keyholder's device. */
    function knownDevice({ verified = true, crossSigned = false, identityKey = "curve" } = {}): void {
        getDeviceVerificationStatus.mockResolvedValue({
            isVerified: () => verified || crossSigned,
            localVerified: verified,
            crossSigningVerified: crossSigned,
        });
        getUserDeviceInfo.mockResolvedValue(
            new Map([[KEYHOLDER, new Map([["BOTDEVICE", { getIdentityKey: () => identityKey }]])]]),
        );
    }

    beforeEach(() => {
        client = new MatrixClient({ baseUrl: "https://server.example", userId: "@john:familee.online" });
        importRoomKeys = vi.fn().mockResolvedValue(undefined);
        getDeviceVerificationStatus = vi.fn();
        getUserDeviceInfo = vi.fn();
        knownDevice();
        vi.spyOn(client, "getCrypto").mockReturnValue({
            importRoomKeys,
            getDeviceVerificationStatus,
            getUserDeviceInfo,
        } as any);
        consoleOutput = [];
        for (const level of ["log", "info", "warn", "error", "debug"] as const) {
            vi.spyOn(console, level).mockImplementation((...args) => void consoleOutput.push(args));
        }
        (client as any).installFamileeMegolmImportListener();
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    /** Emit a to-device message the way `SyncApi.processToDeviceMessages` does: both client events. */
    async function deliver({
        type = IMPORT_TYPE,
        envelopeSender = KEYHOLDER,
        content = { room_id: ROOM_ID, sessions: [session()] },
        encryptionInfo = decrypted(),
    }: Delivery = {}): Promise<void> {
        const message = { type, sender: envelopeSender, content };
        const legacyEvent = new MatrixEvent(structuredClone(message));
        if (encryptionInfo) {
            legacyEvent.makeEncrypted("m.room.encrypted", {}, encryptionInfo.senderCurve25519KeyBase64, "");
        }
        client.emit(ClientEvent.ToDeviceEvent, legacyEvent);
        client.emit(ClientEvent.ReceivedToDeviceMessage, { message, encryptionInfo });
        await new Promise((resolve) => setTimeout(resolve, 0));
    }

    it.each(["@agent-nm:familee.online", "@agent-om:familee.online"])(
        "imports a bundle from keyholder %s exactly once",
        async (sender) => {
            getUserDeviceInfo.mockResolvedValue(
                new Map([[sender, new Map([["BOTDEVICE", { getIdentityKey: () => "curve" }]])]]),
            );
            await deliver({ envelopeSender: sender, encryptionInfo: decrypted({ sender }) });

            expect(importRoomKeys).toHaveBeenCalledTimes(1);
            expect(importRoomKeys).toHaveBeenCalledWith([session()]);
        },
    );

    it("ignores other to-device event types", async () => {
        await deliver({ type: "m.something.else" });

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it("ignores a plaintext message", async () => {
        await deliver({ encryptionInfo: null });

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it("ignores a sender that is not a keyholder", async () => {
        const sender = "@mallory:familee.online";
        await deliver({ envelopeSender: sender, encryptionInfo: decrypted({ sender }) });

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it("goes by the sender from decryption, not the one on the message", async () => {
        await deliver({ encryptionInfo: decrypted({ sender: "@mallory:familee.online" }) });

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it("ignores a message with no known sending device", async () => {
        await deliver({ encryptionInfo: decrypted({ senderDevice: undefined }) });

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    // Decision 8 (2026-12-02): only a verified sending device. The keyholders run matrix-nio,
    // which does not cross-sign, so in practice John pins each agent device in Element Web.
    it("rejects a bundle from an unverified device", async () => {
        knownDevice({ verified: false });

        await deliver();

        expect(getDeviceVerificationStatus).toHaveBeenCalledWith(KEYHOLDER, "BOTDEVICE");
        expect(importRoomKeys).not.toHaveBeenCalled();
        expect(consoleOutput).toEqual([[expect.stringContaining("not verified")]]);
    });

    it("rejects a bundle when the device's verification status is unknown", async () => {
        getDeviceVerificationStatus.mockResolvedValue(null);

        await deliver();

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it("rejects a bundle when the verification lookup throws, logging only the error name", async () => {
        getDeviceVerificationStatus.mockRejectedValue(new TypeError(`store closed ${SECRET}`));

        await deliver();

        expect(importRoomKeys).not.toHaveBeenCalled();
        expect(consoleOutput).toEqual([[expect.stringContaining("TypeError")]]);
        expect(JSON.stringify(consoleOutput)).not.toContain(SECRET);
    });

    it("rejects a device verified only through cross-signing", async () => {
        // Decision 8 says verified locally in this client; cross-signing trust is account-wide.
        knownDevice({ verified: false, crossSigned: true });

        await deliver();

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it("reads the device list from the local store only", async () => {
        // Downloading would take the identity key from the server while the verification status
        // comes from the store, which an unpublished device claiming a pinned id could exploit.
        await deliver();

        expect(getUserDeviceInfo).toHaveBeenCalledWith([KEYHOLDER]);
        expect(getUserDeviceInfo.mock.calls.every((args: unknown[]) => args.length === 1)).toBe(true);
    });

    it("rejects a verified device id whose identity key is not the one that sent it", async () => {
        knownDevice({ identityKey: "another-curve" });

        await deliver();

        expect(importRoomKeys).not.toHaveBeenCalled();
        expect(consoleOutput).toEqual([[expect.stringContaining("identity key does not match")]]);
    });

    it("rejects when the verified device is missing from the device list", async () => {
        getUserDeviceInfo.mockResolvedValue(new Map());

        await deliver();

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it("ignores senderVerified from decryption when the device is not verified", async () => {
        knownDevice({ verified: false });

        await deliver({ encryptionInfo: decrypted({ senderVerified: true }) });

        expect(importRoomKeys).not.toHaveBeenCalled();
    });

    it.each<[string, Record<string, unknown>]>([
        ["no room_id", { sessions: [session()] }],
        ["a non-string room_id", { room_id: 1, sessions: [session({ room_id: 1 })] }],
        ["a session for another room", { room_id: ROOM_ID, sessions: [session(), session({ room_id: "!other:x" })] }],
        ["a session with another algorithm", { room_id: ROOM_ID, sessions: [session({ algorithm: "m.other" })] }],
        ["a session that is not an object", { room_id: ROOM_ID, sessions: [null] }],
        ["no sessions", { room_id: ROOM_ID, sessions: [] }],
        ["sessions that is not a list", { room_id: ROOM_ID, sessions: session() }],
    ])("imports nothing from a bundle with %s", async (_label, content) => {
        await deliver({ content });

        expect(importRoomKeys).not.toHaveBeenCalled();
        expect(consoleOutput.length).toBeGreaterThan(0);
        expect(JSON.stringify(consoleOutput)).not.toContain(SECRET);
    });

    it("rejects a bundle with null content without throwing", async () => {
        await deliver({ content: null as any });

        expect(importRoomKeys).not.toHaveBeenCalled();
        expect(consoleOutput).toEqual([[expect.stringContaining("malformed bundle")]]);
    });

    it("does not log key material when the import throws", async () => {
        importRoomKeys.mockRejectedValue(new Error(`invalid value: ${SECRET}`));

        await deliver();

        expect(consoleOutput.length).toBeGreaterThan(0);
        expect(consoleOutput.flat().map((arg) => String((arg as Error)?.message ?? JSON.stringify(arg)))).not.toEqual(
            expect.arrayContaining([expect.stringContaining(SECRET)]),
        );
    });
});
